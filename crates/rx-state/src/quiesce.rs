/// Pure monotonic-clock quiesce state machine.
///
/// Guarantees:
/// 1. Cross-prompt reset: each new `begin_prompt` clears prior dispatch & stop state.
/// 2. Liveness: the first request of a prompt NEVER yields with zero progress.
/// 3. Pre-dispatch rollback safety: rolling back a pre-dispatch failure decrements the
///    dispatched counter rather than erasing earlier completed steps within the same prompt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuiesceMachine {
    active_prompt: Option<u64>,
    dispatched_requests: u64,
    stop_requested: bool,
    deadline_mono_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuiesceDecision {
    Proceed,
    Yield,
}

impl QuiesceMachine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_prompt(&self) -> Option<u64> {
        self.active_prompt
    }

    pub fn dispatched_requests(&self) -> u64 {
        self.dispatched_requests
    }

    pub fn begin_prompt(&mut self, prompt_id: u64, deadline_mono_ms: Option<u64>) {
        self.active_prompt = Some(prompt_id);
        self.dispatched_requests = 0;
        self.stop_requested = false;
        self.deadline_mono_ms = deadline_mono_ms;
    }

    pub fn before_request(&self, now_mono_ms: u64) -> QuiesceDecision {
        if self.dispatched_requests == 0 {
            return QuiesceDecision::Proceed;
        }
        if self.stop_requested || self.deadline_mono_ms.is_some_and(|d| now_mono_ms >= d) {
            QuiesceDecision::Yield
        } else {
            QuiesceDecision::Proceed
        }
    }

    pub fn mark_request_dispatched(&mut self) {
        self.dispatched_requests = self.dispatched_requests.saturating_add(1);
    }

    pub fn rollback_pre_dispatch_failure(&mut self) {
        self.dispatched_requests = self.dispatched_requests.saturating_sub(1);
    }

    pub fn request_stop(&mut self) {
        self.stop_requested = true;
    }
}
