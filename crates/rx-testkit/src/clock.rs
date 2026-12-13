use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::{Arc, Mutex, MutexGuard};

use rx_api::{BoxFuture, CancelToken, Cancelled, Clock};
use rx_ir::CancelReason;

const NS_PER_MS: u128 = 1_000_000;
const NS_PER_MS_SIGNED: i128 = 1_000_000;

#[derive(Debug)]
struct TimerEntry {
    id: u64,
    deadline_mono_ns: u128,
    waker: Option<Waker>,
}

#[derive(Debug)]
struct ClockState {
    wall_ns: i128,
    mono_ns: u128,
    next_timer_id: u64,
    timers: Vec<TimerEntry>,
}

fn lock_state(m: &Mutex<ClockState>) -> MutexGuard<'_, ClockState> {
    m.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn remove_timer_entry(timers: &mut Vec<TimerEntry>, timer_id: u64) -> Option<TimerEntry> {
    let idx = timers.iter().position(|t| t.id == timer_id)?;
    Some(timers.swap_remove(idx))
}

/// Deterministic controllable [`Clock`] test double with internal nanosecond precision.
/// Never touches OS clock APIs or sleeps, and never drops user `Waker`s under its lock.
#[derive(Clone, Debug)]
pub struct ManualClock {
    state: Arc<Mutex<ClockState>>,
}

impl ManualClock {
    pub fn new(start_wall_ms: i64) -> Self {
        Self {
            state: Arc::new(Mutex::new(ClockState {
                wall_ns: i128::from(start_wall_ms).saturating_mul(NS_PER_MS_SIGNED),
                mono_ns: 0,
                next_timer_id: 1,
                timers: Vec::new(),
            })),
        }
    }

    /// Advances both monotonic and wall clocks by `dur` (preserving sub-ms precision) and
    /// wakes all timers whose deadlines are met.
    pub fn advance(&self, dur: Duration) {
        let delta_ns = dur.as_nanos();
        let delta_signed = i128::try_from(delta_ns).unwrap_or(i128::MAX);

        let wakers_to_wake = {
            let mut state = lock_state(&self.state);
            state.mono_ns = state.mono_ns.saturating_add(delta_ns);
            state.wall_ns = state.wall_ns.saturating_add(delta_signed);

            let now = state.mono_ns;
            let mut remaining = Vec::with_capacity(state.timers.len());
            let mut ready_wakers = Vec::new();
            for entry in state.timers.drain(..) {
                if entry.deadline_mono_ns <= now {
                    if let Some(waker) = entry.waker {
                        ready_wakers.push(waker);
                    }
                } else {
                    remaining.push(entry);
                }
            }
            state.timers = remaining;
            ready_wakers
        };

        let mut first_panic = None;
        for waker in wakers_to_wake {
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

    /// Simulates a wall-clock jump (e.g., NTP adjustment) without affecting monotonic timers.
    pub fn set_wall_ms(&self, wall_ms: i64) {
        let mut state = lock_state(&self.state);
        state.wall_ns = i128::from(wall_ms).saturating_mul(NS_PER_MS_SIGNED);
    }

    /// Number of currently active (not yet fired or cancelled) timers.
    pub fn pending_timers(&self) -> usize {
        lock_state(&self.state).timers.len()
    }
}

struct ManualSleep {
    state: Arc<Mutex<ClockState>>,
    timer_id: u64,
    deadline_mono_ns: u128,
    cancel: Cancelled,
    completed: bool,
}

impl Future for ManualSleep {
    type Output = Result<(), CancelReason>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Poll::Ready(reason) = Pin::new(&mut this.cancel).poll(cx) {
            this.remove_timer();
            this.completed = true;
            return Poll::Ready(Err(reason));
        }

        // Clone user `Waker` strictly BEFORE acquiring `ClockState` mutex so custom
        // `RawWaker::clone`, `will_wake`, and `drop` never run while holding internal locks.
        let fresh_waker = cx.waker().clone();
        let (result, dropped_entry, displaced_waker) = {
            let mut state = lock_state(&this.state);
            if state.mono_ns >= this.deadline_mono_ns {
                let removed = remove_timer_entry(&mut state.timers, this.timer_id);
                this.completed = true;
                (Poll::Ready(Ok(())), removed, Some(fresh_waker))
            } else {
                let displaced =
                    if let Some(entry) = state.timers.iter_mut().find(|t| t.id == this.timer_id) {
                        match &mut entry.waker {
                            Some(existing) => Some(core::mem::replace(existing, fresh_waker)),
                            None => {
                                entry.waker = Some(fresh_waker);
                                None
                            }
                        }
                    } else {
                        state.timers.push(TimerEntry {
                            id: this.timer_id,
                            deadline_mono_ns: this.deadline_mono_ns,
                            waker: Some(fresh_waker),
                        });
                        None
                    };
                (Poll::Pending, None, displaced)
            }
        };

        // Drop extracted entries / replaced or unused `Waker`s strictly outside `ClockState` lock.
        drop((dropped_entry, displaced_waker));
        result
    }
}

impl ManualSleep {
    fn remove_timer(&self) {
        let removed = {
            let mut state = lock_state(&self.state);
            remove_timer_entry(&mut state.timers, self.timer_id)
        };
        drop(removed);
    }
}

impl Drop for ManualSleep {
    fn drop(&mut self) {
        if !self.completed {
            self.remove_timer();
        }
    }
}

impl Clock for ManualClock {
    fn now_wall_ms(&self) -> i64 {
        let ms = lock_state(&self.state).wall_ns / NS_PER_MS_SIGNED;
        i64::try_from(ms).unwrap_or(if ms < 0 { i64::MIN } else { i64::MAX })
    }

    fn now_monotonic_ms(&self) -> u64 {
        let ms = lock_state(&self.state).mono_ns / NS_PER_MS;
        u64::try_from(ms).unwrap_or(u64::MAX)
    }

    fn sleep(
        &self,
        dur: Duration,
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<(), CancelReason>> {
        if let Some(reason) = cancel.reason() {
            return Box::pin(core::future::ready(Err(reason)));
        }
        if dur.is_zero() {
            return Box::pin(core::future::ready(Ok(())));
        }

        let delta_ns = dur.as_nanos();
        let (timer_id, deadline_mono_ns) = {
            let mut state = lock_state(&self.state);
            let id = state.next_timer_id;
            state.next_timer_id = state.next_timer_id.saturating_add(1);
            let deadline = state.mono_ns.saturating_add(delta_ns);
            state.timers.push(TimerEntry {
                id,
                deadline_mono_ns: deadline,
                waker: None,
            });
            (id, deadline)
        };

        Box::pin(ManualSleep {
            state: Arc::clone(&self.state),
            timer_id,
            deadline_mono_ns,
            cancel: cancel.cancelled_future(),
            completed: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use core::time::Duration;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::task::Wake;

    use rx_api::{CancelToken, Clock};
    use rx_ir::CancelReason;

    use super::ManualClock;

    struct CountingWaker(AtomicUsize);
    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct ReentrantClockDropWaker {
        clock: ManualClock,
        ran: Arc<AtomicBool>,
        wakes: AtomicUsize,
    }

    impl Wake for ReentrantClockDropWaker {
        fn wake(self: Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Drop for ReentrantClockDropWaker {
        fn drop(&mut self) {
            // Re-enters `ClockState` lock during `Waker::drop`.
            let _ = self.clock.pending_timers();
            self.ran.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn manual_clock_advances_deterministically_and_isolates_wall_jumps() {
        let clock = ManualClock::new(1_700_000_000_000);
        let cancel = CancelToken::new();
        let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        let mut fut = pin!(clock.sleep(Duration::from_millis(250), cancel));
        assert_eq!(clock.pending_timers(), 1);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);

        // Backward wall-clock jump must NOT perturb monotonic deadline.
        clock.set_wall_ms(100);
        assert_eq!(clock.now_wall_ms(), 100);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);

        clock.advance(Duration::from_millis(249));
        assert_eq!(clock.now_monotonic_ms(), 249);
        assert_eq!(clock.pending_timers(), 1);
        assert_eq!(counter.0.load(Ordering::SeqCst), 0);

        clock.advance(Duration::from_millis(1));
        assert_eq!(clock.pending_timers(), 0);
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
    }

    #[test]
    fn manual_clock_preserves_sub_millisecond_precision() {
        let clock = ManualClock::new(0);
        let cancel = CancelToken::new();
        let mut cx = Context::from_waker(Waker::noop());

        let mut fut = pin!(clock.sleep(Duration::from_micros(500), cancel));
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(clock.pending_timers(), 1);

        clock.advance(Duration::from_micros(499));
        assert_eq!(clock.now_monotonic_ms(), 0);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);

        clock.advance(Duration::from_micros(1));
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        assert_eq!(clock.pending_timers(), 0);

        clock.advance(Duration::from_micros(500));
        assert_eq!(clock.now_monotonic_ms(), 1);
    }

    #[test]
    fn manual_clock_sleep_cancels_cleanly_and_cleans_up_timer() {
        let clock = ManualClock::new(0);
        let cancel = CancelToken::new();
        let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        let mut fut = pin!(clock.sleep(Duration::from_secs(60), cancel.clone()));
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(clock.pending_timers(), 1);

        cancel.cancel(CancelReason::UserAbort);
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            fut.as_mut().poll(&mut cx),
            Poll::Ready(Err(CancelReason::UserAbort))
        );
        assert_eq!(clock.pending_timers(), 0);
    }

    #[test]
    fn manual_sleep_does_not_deadlock_on_reentrant_waker_drop() {
        let clock = ManualClock::new(0);
        let ran_drop = Arc::new(AtomicBool::new(false));
        {
            let waker = Waker::from(Arc::new(ReentrantClockDropWaker {
                clock: clock.clone(),
                ran: Arc::clone(&ran_drop),
                wakes: AtomicUsize::new(0),
            }));
            let mut cx = Context::from_waker(&waker);
            let mut fut = pin!(clock.sleep(Duration::from_secs(10), CancelToken::new()));
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
            drop(waker);
        }
        assert!(ran_drop.load(Ordering::SeqCst));
        assert_eq!(clock.pending_timers(), 0);

        // Also test waker replacement in poll().
        let ran_replace = Arc::new(AtomicBool::new(false));
        let mut fut = pin!(clock.sleep(Duration::from_secs(10), CancelToken::new()));
        {
            let waker_a = Waker::from(Arc::new(ReentrantClockDropWaker {
                clock: clock.clone(),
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
    }

    struct UnwindingTimerWaker;

    impl Wake for UnwindingTimerWaker {
        fn wake(self: Arc<Self>) {
            std::panic::resume_unwind(Box::new("simulated timer waker panic"));
        }
    }

    #[test]
    fn manual_clock_advance_wakes_all_ready_timers_even_when_waker_panics() {
        let clock = ManualClock::new(0);
        let bad_waker = Waker::from(Arc::new(UnwindingTimerWaker));
        let good_counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let good_waker = Waker::from(Arc::clone(&good_counter));

        let mut fut1 = pin!(clock.sleep(Duration::from_millis(5), CancelToken::new()));
        let mut fut2 = pin!(clock.sleep(Duration::from_millis(5), CancelToken::new()));
        assert_eq!(
            fut1.as_mut().poll(&mut Context::from_waker(&bad_waker)),
            Poll::Pending
        );
        assert_eq!(
            fut2.as_mut().poll(&mut Context::from_waker(&good_waker)),
            Poll::Pending
        );

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            clock.advance(Duration::from_millis(5));
        }));
        assert!(res.is_err());
        assert_eq!(good_counter.0.load(Ordering::SeqCst), 1);
        assert_eq!(clock.pending_timers(), 0);
    }
}
