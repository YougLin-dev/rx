use core::time::Duration;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rx_api::{BoxFuture, CancelToken, Clock};
use rx_ir::CancelReason;

/// Production Tokio-backed [`Clock`] implementation.
#[derive(Debug)]
pub struct TokioClock {
    origin: Instant,
}

impl Default for TokioClock {
    fn default() -> Self {
        Self::new()
    }
}

impl TokioClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for TokioClock {
    fn now_wall_ms(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(dur) => i64::try_from(dur.as_millis()).unwrap_or(i64::MAX),
            Err(err) => {
                let before = i64::try_from(err.duration().as_millis()).unwrap_or(i64::MAX);
                before.saturating_neg()
            }
        }
    }

    fn now_monotonic_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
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
        // Anchor deadline eagerly at `sleep()` call time (aligned with `ManualClock`) while
        // deferring `tokio::time::sleep` creation until polled inside a Tokio runtime.
        let deadline = Instant::now().checked_add(dur);
        Box::pin(async move {
            let remaining = match deadline {
                Some(target) => target.saturating_duration_since(Instant::now()),
                None => dur,
            };
            if remaining.is_zero() {
                return match cancel.reason() {
                    Some(reason) => Err(reason),
                    None => Ok(()),
                };
            }
            #[allow(clippy::disallowed_methods)]
            let timer = tokio::time::sleep(remaining);
            tokio::select! {
                biased;
                reason = cancel.cancelled_future() => Err(reason),
                () = timer => Ok(()),
            }
        })
    }
}
