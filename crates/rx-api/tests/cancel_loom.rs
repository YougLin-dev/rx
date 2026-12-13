#![cfg(loom)]

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use loom::model::Builder;
use loom::thread;
use rx_api::CancelToken;
use rx_ir::CancelReason;

fn check_bounded_preemptions(max_preemptions: usize, f: impl Fn() + Sync + Send + 'static) {
    let mut builder = Builder::new();
    if builder.preemption_bound.is_none() {
        builder.preemption_bound = Some(max_preemptions);
    }
    builder.check(f);
}

#[test]
fn loom_concurrent_child_creation_and_parent_cancel_never_loses_cascade() {
    loom::model(|| {
        let parent = CancelToken::new();
        let parent_for_cancel = parent.clone();
        let parent_for_child = parent.clone();

        let t_cancel = thread::spawn(move || {
            parent_for_cancel.cancel(CancelReason::UserAbort);
        });

        let t_child = thread::spawn(move || parent_for_child.child_token());

        assert!(t_cancel.join().is_ok());
        let child_res = t_child.join();
        assert!(child_res.is_ok());
        if let Ok(child) = child_res {
            assert_eq!(parent.reason(), Some(CancelReason::UserAbort));
            assert_eq!(child.reason(), Some(CancelReason::UserAbort));
        }
    });
}

#[test]
fn loom_concurrent_competing_cancels_lock_single_monotonic_reason() {
    check_bounded_preemptions(3, || {
        let root = CancelToken::new();
        let child = root.child_token();
        let r1 = root.clone();
        let c1 = child.clone();
        let r2 = root.clone();
        let c2 = child.clone();

        let t1 = thread::spawn(move || {
            r1.cancel(CancelReason::UserAbort);
            // Linearizability: child MUST already be cancelled when cancel() returns.
            assert!(c1.is_cancelled());
        });
        let t2 = thread::spawn(move || {
            r2.cancel(CancelReason::Timeout);
            assert!(c2.is_cancelled());
        });

        assert!(t1.join().is_ok());
        assert!(t2.join().is_ok());

        let winner = root.reason();
        assert!(winner == Some(CancelReason::UserAbort) || winner == Some(CancelReason::Timeout));
        assert_eq!(child.reason(), winner);

        // Subsequent cancellation cannot overwrite the first locked reason.
        root.cancel(CancelReason::Shutdown);
        assert_eq!(root.reason(), winner);
        assert_eq!(child.reason(), winner);
    });
}

#[test]
fn loom_concurrent_parent_and_child_cancel_guarantees_grandchild_cancelled_on_parent_return() {
    check_bounded_preemptions(3, || {
        let root = CancelToken::new();
        let child = root.child_token();
        let grandchild = child.child_token();

        let root_c = root.clone();
        let gc_for_root = grandchild.clone();
        let child_c = child.clone();

        let t_child = thread::spawn(move || {
            child_c.cancel(CancelReason::Timeout);
        });
        let t_root = thread::spawn(move || {
            root_c.cancel(CancelReason::Shutdown);
            // Cooperative helping guarantees grandchild is ALREADY cancelled on return.
            assert!(gc_for_root.is_cancelled());
        });

        assert!(t_child.join().is_ok());
        assert!(t_root.join().is_ok());

        assert_eq!(root.reason(), Some(CancelReason::Shutdown));
        let child_reason = child.reason();
        assert!(
            child_reason == Some(CancelReason::Timeout)
                || child_reason == Some(CancelReason::Shutdown)
        );
        // Grandchild inherits its immediate ancestor's winning reason consistently.
        assert_eq!(grandchild.reason(), child_reason);
    });
}

#[test]
fn loom_concurrent_cancel_and_future_wait_never_loses_wakeup() {
    loom::model(|| {
        let root = CancelToken::new();
        let child = root.child_token();
        let canceller = root.clone();

        let t_cancel = thread::spawn(move || {
            canceller.cancel(CancelReason::Shutdown);
        });

        let observed = loom::future::block_on(child.cancelled_future());
        assert_eq!(observed, CancelReason::Shutdown);
        assert!(t_cancel.join().is_ok());
    });
}

#[test]
fn loom_concurrent_cancelled_future_drop_and_cancel_reclaims_without_deadlock() {
    loom::model(|| {
        let root = CancelToken::new();
        let mut fut = root.cancelled_future();
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);

        let canceller = root.clone();
        let t_cancel = thread::spawn(move || {
            canceller.cancel(CancelReason::UserAbort);
        });
        let t_drop = thread::spawn(move || {
            drop(fut);
        });

        assert!(t_cancel.join().is_ok());
        assert!(t_drop.join().is_ok());
        assert_eq!(root.live_waker_count(), 0);
    });
}

#[test]
fn loom_concurrent_waker_migration_and_cancel_never_loses_wakeup() {
    loom::model(|| {
        let root = CancelToken::new();
        let mut fut = root.cancelled_future();
        // Initial poll registers Waker A (noop).
        let mut cx = Context::from_waker(Waker::noop());
        let first = Pin::new(&mut fut).poll(&mut cx);
        assert_eq!(first, Poll::Pending);

        let canceller = root.clone();
        let t_cancel = thread::spawn(move || {
            canceller.cancel(CancelReason::UserAbort);
        });

        // Migrating `fut` to loom's task waker (Waker B) concurrently with `cancel()`.
        let observed = loom::future::block_on(fut);
        assert_eq!(observed, CancelReason::UserAbort);
        assert!(t_cancel.join().is_ok());
    });
}

#[test]
fn loom_concurrent_child_drop_and_parent_cancel_reclaims_cleanly() {
    loom::model(|| {
        let root = CancelToken::new();
        let child_a = root.child_token();
        let child_b = root.child_token();

        let r_cancel = root.clone();
        let t_drop = thread::spawn(move || {
            drop(child_a);
        });
        let t_cancel = thread::spawn(move || {
            r_cancel.cancel(CancelReason::Preempted);
        });

        assert!(t_drop.join().is_ok());
        assert!(t_cancel.join().is_ok());
        assert_eq!(child_b.reason(), Some(CancelReason::Preempted));
        assert_eq!(root.live_child_count(), 0);
    });
}

#[test]
fn loom_concurrent_child_drop_reclaims_weak_slot_on_live_parent() {
    loom::model(|| {
        let root = CancelToken::new();
        let c1 = root.child_token();
        let c2 = root.child_token();

        let t1 = thread::spawn(move || drop(c1));
        let t2 = thread::spawn(move || drop(c2));

        assert!(t1.join().is_ok());
        assert!(t2.join().is_ok());
        assert_eq!(root.live_child_count(), 0);
        assert!(!root.is_cancelled());
    });
}

#[test]
fn loom_concurrent_child_create_and_sibling_drop_exercises_slotmap_reuse() {
    loom::model(|| {
        let root = CancelToken::new();
        let c1 = root.child_token();
        let r_create = root.clone();

        let t_drop = thread::spawn(move || drop(c1));
        let t_create = thread::spawn(move || r_create.child_token());

        assert!(t_drop.join().is_ok());
        let c2_res = t_create.join();
        assert!(c2_res.is_ok());
        if let Ok(c2) = c2_res {
            assert_eq!(root.live_child_count(), 1);
            root.cancel(CancelReason::Timeout);
            assert_eq!(c2.reason(), Some(CancelReason::Timeout));
        }
    });
}

#[test]
fn loom_intermediate_node_drop_concurrent_with_root_cancel_still_cancels_leaf() {
    loom::model(|| {
        let root = CancelToken::new();
        let mid = root.child_token();
        let leaf = mid.child_token();

        let root_cancel = root.clone();
        let t_drop_mid = thread::spawn(move || drop(mid));
        let t_cancel = thread::spawn(move || root_cancel.cancel(CancelReason::UserAbort));

        assert!(t_drop_mid.join().is_ok());
        assert!(t_cancel.join().is_ok());
        assert_eq!(leaf.reason(), Some(CancelReason::UserAbort));
    });
}
