use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use rx_ir::CancelReason;

use crate::async_ext::BoxFuture;
#[cfg(loom)]
use crate::sync_prim::OnLastStrongDrop;
use crate::sync_prim::{
    Arc, AtomicBool, AtomicU8, Mutex, Ordering, Weak, lock_unpoisoned, release_if_last,
};

const NOT_CANCELLED: u8 = 0;
const REASON_USER_ABORT: u8 = 1;
const REASON_TIMEOUT: u8 = 2;
const REASON_BUDGET_EXHAUSTED: u8 = 3;
const REASON_PARENT_CANCELLED: u8 = 4;
const REASON_PREEMPTED: u8 = 5;
const REASON_SHUTDOWN: u8 = 6;
const SLOTMAP_SHRINK_THRESHOLD: usize = 64;

const fn encode_reason(reason: CancelReason) -> u8 {
    match reason {
        CancelReason::UserAbort => REASON_USER_ABORT,
        CancelReason::Timeout => REASON_TIMEOUT,
        CancelReason::BudgetExhausted => REASON_BUDGET_EXHAUSTED,
        CancelReason::ParentCancelled => REASON_PARENT_CANCELLED,
        CancelReason::Preempted => REASON_PREEMPTED,
        CancelReason::Shutdown => REASON_SHUTDOWN,
    }
}

const fn decode_reason(code: u8) -> Option<CancelReason> {
    match code {
        REASON_USER_ABORT => Some(CancelReason::UserAbort),
        REASON_TIMEOUT => Some(CancelReason::Timeout),
        REASON_BUDGET_EXHAUSTED => Some(CancelReason::BudgetExhausted),
        REASON_PARENT_CANCELLED => Some(CancelReason::ParentCancelled),
        REASON_PREEMPTED => Some(CancelReason::Preempted),
        REASON_SHUTDOWN => Some(CancelReason::Shutdown),
        _ => None,
    }
}

#[derive(Debug)]
struct SlotMap<T> {
    entries: Vec<Option<T>>,
    free: Vec<usize>,
    live: usize,
}

impl<T> Default for SlotMap<T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            free: Vec::new(),
            live: 0,
        }
    }
}

impl<T> SlotMap<T> {
    fn reserve_slot(&mut self) -> usize {
        if let Some(idx) = self.free.pop() {
            idx
        } else {
            let idx = self.entries.len();
            self.entries.push(None);
            idx
        }
    }

    fn fill_slot(&mut self, idx: usize, value: T) {
        if let Some(slot) = self.entries.get_mut(idx) {
            if slot.is_none() {
                self.live += 1;
            }
            *slot = Some(value);
        }
    }

    fn insert(&mut self, value: T) -> usize {
        let idx = self.reserve_slot();
        self.fill_slot(idx, value);
        idx
    }

    fn get_mut(&mut self, idx: usize) -> Option<&mut T> {
        self.entries.get_mut(idx).and_then(Option::as_mut)
    }

    fn remove(&mut self, idx: usize) -> Option<T> {
        let removed = self.entries.get_mut(idx)?.take()?;
        self.live = self.live.saturating_sub(1);
        if self.live == 0 {
            self.entries.clear();
            self.free.clear();
            if self.entries.capacity() > SLOTMAP_SHRINK_THRESHOLD {
                self.entries.shrink_to(SLOTMAP_SHRINK_THRESHOLD);
            }
            if self.free.capacity() > SLOTMAP_SHRINK_THRESHOLD {
                self.free.shrink_to(SLOTMAP_SHRINK_THRESHOLD);
            }
        } else {
            self.free.push(idx);
        }
        Some(removed)
    }

    /// Extracts all live items and releases internal heap buffers back to the allocator.
    fn take_all_and_release(&mut self) -> Vec<T> {
        let entries = core::mem::take(&mut self.entries);
        self.free = Vec::new();
        let live = self.live;
        self.live = 0;

        let mut items = Vec::with_capacity(live);
        for item in entries.into_iter().flatten() {
            items.push(item);
        }
        items
    }

    fn live_len(&self) -> usize {
        self.live
    }

    #[cfg(all(test, not(loom)))]
    fn entries_capacity(&self) -> usize {
        self.entries.capacity()
    }
}

type OwnedDropPayload = (
    Option<(Arc<CancelNode>, usize)>,
    Vec<Waker>,
    Vec<Weak<CancelNode>>,
    Vec<Weak<CancelNode>>,
);

#[derive(Default)]
struct CancelState {
    /// Mirror of `CancelNode::reason` for lock-held reads without redundant atomic loads.
    reason_code: u8,
    /// Mirror of `CancelNode::propagated` for lock-held reads without redundant atomic loads.
    propagated: bool,
    /// Strong reference to parent keeps intermediate nodes alive while any descendant lives,
    /// while parent -> child edges are `Weak` so dropped children reclaim cleanly in O(1).
    /// Stored inside `CancelState` so both `std` and `loom` iteratively drop ancestors at
    /// strong-count 0 without `unsafe` or stack recursion.
    parent: Option<(Arc<CancelNode>, usize)>,
    wakers: SlotMap<Waker>,
    children: SlotMap<Weak<CancelNode>>,
    /// Retained while subtree propagation is in progress so racing cancellers on ancestors or
    /// the same node can cooperatively help complete propagation before returning.
    pending_children: Vec<Weak<CancelNode>>,
}

struct CancelNode {
    reason: AtomicU8,
    /// Monotonically flips `false -> true` (Release) ONLY after `reason != NOT_CANCELLED`
    /// and every child registered prior to `reason` being set has `propagated == true`.
    propagated: AtomicBool,
    state: Mutex<CancelState>,
}

impl CancelNode {
    fn new_root(initial_code: u8) -> Self {
        let already_cancelled = initial_code != NOT_CANCELLED;
        Self {
            reason: AtomicU8::new(initial_code),
            propagated: AtomicBool::new(already_cancelled),
            state: Mutex::new(CancelState {
                reason_code: initial_code,
                propagated: already_cancelled,
                ..CancelState::default()
            }),
        }
    }

    fn new_child(parent: Arc<CancelNode>, slot: usize) -> Self {
        Self {
            reason: AtomicU8::new(NOT_CANCELLED),
            propagated: AtomicBool::new(false),
            state: Mutex::new(CancelState {
                reason_code: NOT_CANCELLED,
                propagated: false,
                parent: Some((parent, slot)),
                wakers: SlotMap::default(),
                children: SlotMap::default(),
                pending_children: Vec::new(),
            }),
        }
    }

    fn detach_from_parent(parent: &CancelNode, slot: usize) {
        if parent.reason.load(Ordering::Acquire) == NOT_CANCELLED {
            let removed = {
                let mut state = lock_unpoisoned(&parent.state);
                if state.reason_code == NOT_CANCELLED {
                    state.children.remove(slot)
                } else {
                    None
                }
            };
            // Drop extracted `Weak<CancelNode>` strictly outside `parent.state` lock.
            drop(removed);
        }
    }

    fn take_owned_for_drop(&self) -> OwnedDropPayload {
        let mut state = lock_unpoisoned(&self.state);
        (
            state.parent.take(),
            state.wakers.take_all_and_release(),
            state.children.take_all_and_release(),
            core::mem::take(&mut state.pending_children),
        )
    }

    fn teardown_iteratively(&self) {
        let (mut cur_parent, wakers, children, pending) = self.take_owned_for_drop();
        drop((wakers, children, pending));

        while let Some((parent, slot)) = cur_parent {
            Self::detach_from_parent(&parent, slot);
            match release_if_last(parent) {
                Some(last_parent) => {
                    let (next_parent, w, c, p) = last_parent.take_owned_for_drop();
                    drop((w, c, p));
                    cur_parent = next_parent;
                    // `last_parent` drops here with empty state and `parent == None` (O(1)).
                }
                None => break,
            }
        }
    }
}

#[cfg(loom)]
impl OnLastStrongDrop for CancelNode {
    fn on_last_strong_drop(&self) {
        self.teardown_iteratively();
    }
}

#[cfg(not(loom))]
impl Drop for CancelNode {
    fn drop(&mut self) {
        let needs_teardown = {
            let state = self
                .state
                .get_mut()
                .unwrap_or_else(|poison| poison.into_inner());
            state.parent.is_some()
                || state.wakers.live_len() > 0
                || state.children.live_len() > 0
                || !state.pending_children.is_empty()
        };
        if needs_teardown {
            self.teardown_iteratively();
        }
    }
}

/// Zero-`tokio` cooperative cancellation tree with monotonic first-write `CancelReason`,
/// linearizable subtree propagation, iterative O(1)-stack drop, and O(1) weak-reference reclamation.
#[derive(Clone)]
pub struct CancelToken {
    node: Arc<CancelNode>,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelToken")
            .field("reason", &self.reason())
            .finish()
    }
}

enum CancelFrame {
    Enter { node: Arc<CancelNode>, code: u8 },
    Finish(Arc<CancelNode>),
}

impl CancelToken {
    pub fn new() -> Self {
        Self {
            node: Arc::new(CancelNode::new_root(NOT_CANCELLED)),
        }
    }

    pub fn new_cancelled(reason: CancelReason) -> Self {
        Self {
            node: Arc::new(CancelNode::new_root(encode_reason(reason))),
        }
    }

    /// Creates a child token cancelled whenever this token (or any ancestor) is cancelled.
    /// Dropping the child reclaims its slot in the parent without leaking memory.
    pub fn child_token(&self) -> Self {
        if let Some(reason) = self.reason() {
            return Self::new_cancelled(reason);
        }
        let mut parent_state = lock_unpoisoned(&self.node.state);
        if let Some(reason) = decode_reason(parent_state.reason_code) {
            drop(parent_state);
            return Self::new_cancelled(reason);
        }
        let slot = parent_state.children.reserve_slot();
        let child = Arc::new(CancelNode::new_child(Arc::clone(&self.node), slot));
        parent_state
            .children
            .fill_slot(slot, Arc::downgrade(&child));
        drop(parent_state);
        Self { node: child }
    }

    /// Monotonic first-write cancellation with two-phase post-order cooperative helping:
    /// 1. Marks this node and iteratively cancels (or cooperatively helps finish cancelling)
    ///    every live descendant until `propagated == true` across the entire reachable subtree.
    /// 2. Wakes all collected wakers strictly AFTER the entire subtree is cancelled, ensuring
    ///    causal visibility and zero descendant orphaning even if a waker panics.
    pub fn cancel(&self, reason: CancelReason) {
        let mut all_wakers = Vec::new();
        let mut stack = Vec::new();
        stack.push(CancelFrame::Enter {
            node: Arc::clone(&self.node),
            code: encode_reason(reason),
        });

        while let Some(frame) = stack.pop() {
            match frame {
                CancelFrame::Enter { node, code } => {
                    if node.propagated.load(Ordering::Acquire) {
                        continue;
                    }

                    let (wakers, weak_snapshot, effective_code, is_leaf_done) = {
                        let mut state = lock_unpoisoned(&node.state);
                        if state.propagated {
                            (Vec::new(), Vec::new(), code, true)
                        } else if state.reason_code == NOT_CANCELLED {
                            state.reason_code = code;
                            node.reason.store(code, Ordering::Release);
                            let wakers = state.wakers.take_all_and_release();
                            let children = state.children.take_all_and_release();
                            if children.is_empty() {
                                state.propagated = true;
                                node.propagated.store(true, Ordering::Release);
                                (wakers, Vec::new(), code, true)
                            } else {
                                state.pending_children = children;
                                let snapshot = state.pending_children.clone();
                                (wakers, snapshot, code, false)
                            }
                        } else {
                            // Another thread won `node.reason` while propagation is still
                            // underway: help propagate its locked winning reason `cur`.
                            let cur = state.reason_code;
                            let snapshot = state.pending_children.clone();
                            (Vec::new(), snapshot, cur, false)
                        }
                    };

                    all_wakers.extend(wakers);
                    if is_leaf_done {
                        continue;
                    }

                    stack.push(CancelFrame::Finish(node));
                    for weak_child in weak_snapshot {
                        if let Some(child) = weak_child.upgrade() {
                            stack.push(CancelFrame::Enter {
                                node: child,
                                code: effective_code,
                            });
                        }
                    }
                }
                CancelFrame::Finish(node) => {
                    if node.propagated.load(Ordering::Acquire) {
                        continue;
                    }
                    let dropped_pending = {
                        let mut state = lock_unpoisoned(&node.state);
                        if state.propagated {
                            Vec::new()
                        } else {
                            let pending = core::mem::take(&mut state.pending_children);
                            state.propagated = true;
                            node.propagated.store(true, Ordering::Release);
                            pending
                        }
                    };
                    // Drop `Weak<CancelNode>` entries strictly outside `node.state` lock.
                    drop(dropped_pending);
                }
            }
        }

        // Unwind-safe drain: if one waker panics, ALL remaining waiters are still woken before
        // propagating the first panic payload (preventing waiter starvation or double-panic abort).
        let mut first_panic = None;
        for waker in all_wakers {
            if let Err(payload) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| waker.wake()))
            {
                let _ = first_panic.get_or_insert(payload);
            }
        }
        if let Some(payload) = first_panic {
            std::panic::resume_unwind(payload);
        }
    }

    pub fn reason(&self) -> Option<CancelReason> {
        decode_reason(self.node.reason.load(Ordering::Acquire))
    }

    pub fn is_cancelled(&self) -> bool {
        self.node.reason.load(Ordering::Acquire) != NOT_CANCELLED
    }

    /// Returns a zero-allocation `'static` future resolving to the locked `CancelReason`.
    pub fn cancelled_future(&self) -> Cancelled {
        Cancelled {
            node: Arc::clone(&self.node),
            waker_slot: None,
        }
    }

    /// Returns a boxed `'static` future resolving to the locked `CancelReason`.
    pub fn cancelled(&self) -> BoxFuture<'static, CancelReason> {
        Box::pin(self.cancelled_future())
    }

    /// Diagnostic count of currently live child registrations attached to this node.
    pub fn live_child_count(&self) -> usize {
        if self.is_cancelled() {
            return 0;
        }
        let state = lock_unpoisoned(&self.node.state);
        state.children.live_len()
    }

    /// Diagnostic count of currently registered waiter wakers attached to this node.
    pub fn live_waker_count(&self) -> usize {
        if self.is_cancelled() {
            return 0;
        }
        let state = lock_unpoisoned(&self.node.state);
        state.wakers.live_len()
    }
}

/// Future returned by [`CancelToken::cancelled_future`] that cleans up its waker slot on drop
/// without ever dropping user `Waker`s while holding internal locks.
pub struct Cancelled {
    node: Arc<CancelNode>,
    waker_slot: Option<usize>,
}

impl fmt::Debug for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cancelled")
            .field(
                "reason",
                &decode_reason(self.node.reason.load(Ordering::Acquire)),
            )
            .field("registered", &self.waker_slot.is_some())
            .finish()
    }
}

impl Future for Cancelled {
    type Output = CancelReason;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(reason) = decode_reason(this.node.reason.load(Ordering::Acquire)) {
            this.waker_slot = None;
            return Poll::Ready(reason);
        }

        // Clone user `Waker` strictly BEFORE locking `node.state` so custom `RawWaker::clone`,
        // `will_wake`, and `drop` NEVER execute while internal mutexes are held.
        let fresh_waker = cx.waker().clone();
        let (result, displaced_waker) = {
            let mut state = lock_unpoisoned(&this.node.state);
            if let Some(reason) = decode_reason(state.reason_code) {
                this.waker_slot = None;
                (Poll::Ready(reason), Some(fresh_waker))
            } else {
                let displaced = match this.waker_slot {
                    Some(slot) => {
                        if let Some(existing) = state.wakers.get_mut(slot) {
                            Some(core::mem::replace(existing, fresh_waker))
                        } else {
                            this.waker_slot = Some(state.wakers.insert(fresh_waker));
                            None
                        }
                    }
                    None => {
                        this.waker_slot = Some(state.wakers.insert(fresh_waker));
                        None
                    }
                };
                (Poll::Pending, displaced)
            }
        };

        // Drop any replaced or unused `Waker` strictly outside `this.node.state` lock to prevent
        // re-entrant self-deadlocks when `Waker::drop` drops sibling futures/tokens.
        drop(displaced_waker);
        result
    }
}

impl Drop for Cancelled {
    fn drop(&mut self) {
        if let Some(slot) = self.waker_slot.take() {
            if self.node.reason.load(Ordering::Acquire) == NOT_CANCELLED {
                let removed = {
                    let mut state = lock_unpoisoned(&self.node.state);
                    if state.reason_code == NOT_CANCELLED {
                        state.wakers.remove(slot)
                    } else {
                        None
                    }
                };
                // Drop removed `Waker` strictly outside `self.node.state` lock.
                drop(removed);
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::task::Wake;

    use rx_ir::CancelReason;

    use super::{CancelToken, SLOTMAP_SHRINK_THRESHOLD, lock_unpoisoned};

    struct CountingWaker(AtomicUsize);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct ReentrantDropWaker {
        token: CancelToken,
        held_child: Mutex<Option<CancelToken>>,
        ran: Arc<AtomicBool>,
        wakes: AtomicUsize,
    }

    impl Wake for ReentrantDropWaker {
        fn wake(self: Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Drop for ReentrantDropWaker {
        fn drop(&mut self) {
            // Re-enters `token`'s lock via child drop and live count query.
            let child = lock_unpoisoned(&self.held_child).take();
            drop(child);
            let _ = self.token.live_waker_count();
            self.ran.store(true, Ordering::SeqCst);
        }
    }

    struct CausalCheckWaker {
        child: CancelToken,
        saw_child_cancelled: Arc<AtomicBool>,
    }

    impl Wake for CausalCheckWaker {
        fn wake(self: Arc<Self>) {
            self.saw_child_cancelled
                .store(self.child.is_cancelled(), Ordering::SeqCst);
        }
    }

    struct UnwindingWaker;

    impl Wake for UnwindingWaker {
        fn wake(self: Arc<Self>) {
            std::panic::resume_unwind(Box::new("simulated waker unwind"));
        }
    }

    #[test]
    fn monotonic_first_write_and_one_way_cascade() {
        let root = CancelToken::new();
        let child = root.child_token();
        let grandchild = child.child_token();

        // Cancelling child does NOT cancel root.
        child.cancel(CancelReason::Timeout);
        assert_eq!(child.reason(), Some(CancelReason::Timeout));
        assert_eq!(grandchild.reason(), Some(CancelReason::Timeout));
        assert_eq!(root.reason(), None);

        // Cancelling root later cannot overwrite child's locked first reason.
        root.cancel(CancelReason::UserAbort);
        assert_eq!(root.reason(), Some(CancelReason::UserAbort));
        assert_eq!(child.reason(), Some(CancelReason::Timeout));
        assert_eq!(grandchild.reason(), Some(CancelReason::Timeout));

        // Subsequent cancel on root cannot overwrite its first reason.
        root.cancel(CancelReason::Shutdown);
        assert_eq!(root.reason(), Some(CancelReason::UserAbort));
    }

    #[test]
    fn intermediate_token_drop_preserves_ancestor_to_leaf_cascade() {
        let root = CancelToken::new();
        let leaf = {
            let mid = root.child_token();
            mid.child_token()
        };
        assert_eq!(root.live_child_count(), 1);
        root.cancel(CancelReason::UserAbort);
        assert_eq!(leaf.reason(), Some(CancelReason::UserAbort));
    }

    #[test]
    fn dropped_children_and_futures_reclaim_weak_slots_and_shrink_after_burst() {
        let root = CancelToken::new();
        let mut burst = Vec::with_capacity(512);
        for _ in 0..512 {
            burst.push(root.child_token());
        }
        assert_eq!(root.live_child_count(), 512);
        burst.clear();
        assert_eq!(root.live_child_count(), 0);
        let cap = lock_unpoisoned(&root.node.state)
            .children
            .entries_capacity();
        assert!(cap <= SLOTMAP_SHRINK_THRESHOLD);

        let wake_counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wake_counter));
        let mut cx = Context::from_waker(&waker);

        {
            let mut fut = pin!(root.cancelled_future());
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
            assert_eq!(root.live_waker_count(), 1);
        }
        assert_eq!(root.live_waker_count(), 0);
        assert_eq!(wake_counter.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn child_of_already_cancelled_parent_is_immediately_cancelled() {
        let root = CancelToken::new();
        root.cancel(CancelReason::BudgetExhausted);
        let child = root.child_token();
        assert_eq!(child.reason(), Some(CancelReason::BudgetExhausted));
    }

    #[test]
    fn reentrant_waker_drop_does_not_deadlock_on_drop_or_poll_replacement() {
        // Case 1: Cancelled::drop triggers Waker::drop re-entering the same CancelToken.
        let root = CancelToken::new();
        let ran_drop = Arc::new(AtomicBool::new(false));
        {
            let waker = Waker::from(Arc::new(ReentrantDropWaker {
                token: root.clone(),
                held_child: Mutex::new(Some(root.child_token())),
                ran: Arc::clone(&ran_drop),
                wakes: AtomicUsize::new(0),
            }));
            let mut cx = Context::from_waker(&waker);
            let mut fut = pin!(root.cancelled_future());
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
            drop(waker);
        }
        assert!(ran_drop.load(Ordering::SeqCst));
        assert_eq!(root.live_waker_count(), 0);
        assert_eq!(root.live_child_count(), 0);

        // Case 2: Cancelled::poll replaces an existing Waker whose Drop re-enters the token.
        let ran_replace = Arc::new(AtomicBool::new(false));
        let mut fut = pin!(root.cancelled_future());
        {
            let waker_a = Waker::from(Arc::new(ReentrantDropWaker {
                token: root.clone(),
                held_child: Mutex::new(Some(root.child_token())),
                ran: Arc::clone(&ran_replace),
                wakes: AtomicUsize::new(0),
            }));
            let mut cx_a = Context::from_waker(&waker_a);
            assert_eq!(fut.as_mut().poll(&mut cx_a), Poll::Pending);
            drop(waker_a);
        }
        let mut cx_b = Context::from_waker(Waker::noop());
        assert_eq!(fut.as_mut().poll(&mut cx_b), Poll::Pending);
        assert!(ran_replace.load(Ordering::SeqCst));
        assert_eq!(root.live_child_count(), 0);
    }

    #[test]
    fn deep_chain_drop_is_iterative_and_does_not_overflow_stack() {
        let mut cur = CancelToken::new();
        for _ in 0..50_000 {
            cur = cur.child_token();
        }
        drop(cur);
    }

    #[test]
    fn cancel_marks_entire_subtree_before_waking_and_does_not_orphan_on_waker_unwind() {
        // Causal visibility: root's waker sees child already cancelled.
        let root = CancelToken::new();
        let child = root.child_token();
        let grandchild = child.child_token();
        let saw_child_cancelled = Arc::new(AtomicBool::new(false));
        let waker = Waker::from(Arc::new(CausalCheckWaker {
            child: grandchild.clone(),
            saw_child_cancelled: Arc::clone(&saw_child_cancelled),
        }));
        let mut cx = Context::from_waker(&waker);
        let mut fut = pin!(root.cancelled_future());
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);

        root.cancel(CancelReason::UserAbort);
        assert!(saw_child_cancelled.load(Ordering::SeqCst));
        assert_eq!(grandchild.reason(), Some(CancelReason::UserAbort));

        // Panic resilience: multiple unwinding wakers still wake ALL remaining waiters and
        // leave zero orphaned descendants, propagating the first panic cleanly without aborting.
        let root2 = CancelToken::new();
        let child2 = root2.child_token();
        let grandchild2 = child2.child_token();
        let bad_waker1 = Waker::from(Arc::new(UnwindingWaker));
        let good1 = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let good_waker1 = Waker::from(Arc::clone(&good1));
        let bad_waker2 = Waker::from(Arc::new(UnwindingWaker));
        let good2 = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let good_waker2 = Waker::from(Arc::clone(&good2));

        let mut fut_b1 = pin!(root2.cancelled_future());
        let mut fut_g1 = pin!(root2.cancelled_future());
        let mut fut_b2 = pin!(child2.cancelled_future());
        let mut fut_g2 = pin!(grandchild2.cancelled_future());
        assert_eq!(
            fut_b1.as_mut().poll(&mut Context::from_waker(&bad_waker1)),
            Poll::Pending
        );
        assert_eq!(
            fut_g1.as_mut().poll(&mut Context::from_waker(&good_waker1)),
            Poll::Pending
        );
        assert_eq!(
            fut_b2.as_mut().poll(&mut Context::from_waker(&bad_waker2)),
            Poll::Pending
        );
        assert_eq!(
            fut_g2.as_mut().poll(&mut Context::from_waker(&good_waker2)),
            Poll::Pending
        );

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            root2.cancel(CancelReason::Shutdown);
        }));
        assert!(res.is_err());
        assert_eq!(child2.reason(), Some(CancelReason::Shutdown));
        assert_eq!(grandchild2.reason(), Some(CancelReason::Shutdown));
        assert_eq!(good1.0.load(Ordering::SeqCst), 1);
        assert_eq!(good2.0.load(Ordering::SeqCst), 1);
    }
}
