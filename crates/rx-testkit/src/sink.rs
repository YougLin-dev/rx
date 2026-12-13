use std::sync::{Arc, Mutex, MutexGuard};

use rx_api::{BoxFuture, EventSink};
use rx_ir::{AgentFault, EventEnvelope};

#[derive(Debug, Default)]
struct SinkState {
    deltas: Vec<EventEnvelope>,
    criticals: Vec<EventEnvelope>,
    all: Vec<EventEnvelope>,
    next_critical_fault: Option<AgentFault>,
}

fn lock_state(m: &Mutex<SinkState>) -> MutexGuard<'_, SinkState> {
    m.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// Deterministic [`EventSink`] test double recording delta and critical channels separately
/// while also preserving combined emission order.
#[derive(Clone, Debug, Default)]
pub struct RecordingSink {
    state: Arc<Mutex<SinkState>>,
}

impl RecordingSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fail_next_critical(&self, fault: AgentFault) {
        lock_state(&self.state).next_critical_fault = Some(fault);
    }

    pub fn deltas(&self) -> Vec<EventEnvelope> {
        lock_state(&self.state).deltas.clone()
    }

    pub fn criticals(&self) -> Vec<EventEnvelope> {
        lock_state(&self.state).criticals.clone()
    }

    pub fn all_events(&self) -> Vec<EventEnvelope> {
        lock_state(&self.state).all.clone()
    }

    pub fn clear(&self) {
        let mut state = lock_state(&self.state);
        state.deltas.clear();
        state.criticals.clear();
        state.all.clear();
        state.next_critical_fault = None;
    }
}

impl EventSink for RecordingSink {
    fn emit_delta(&self, env: EventEnvelope) {
        let mut state = lock_state(&self.state);
        state.deltas.push(env.clone());
        state.all.push(env);
    }

    fn emit_critical(&self, env: EventEnvelope) -> BoxFuture<'static, Result<(), AgentFault>> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let mut state = lock_state(&state);
            if let Some(fault) = state.next_critical_fault.take() {
                Err(fault)
            } else {
                state.criticals.push(env.clone());
                state.all.push(env);
                Ok(())
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    use rx_api::EventSink;
    use rx_ir::{AgentEvent, AgentFault, EventEnvelope, ModelId, Seq, SessionId};

    use super::RecordingSink;

    fn envelope(seq: u64, event: AgentEvent) -> EventEnvelope {
        EventEnvelope {
            seq: Seq(seq),
            ts_ms: 42,
            session_id: SessionId::new("s1"),
            parent_session_id: None,
            turn_id: None,
            step_id: None,
            event,
        }
    }

    #[test]
    fn recording_sink_tracks_channels_and_supports_fault_injection() {
        let sink = RecordingSink::new();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        sink.emit_delta(envelope(
            0,
            AgentEvent::TextDelta {
                delta: String::from("hello"),
            },
        ));

        let critical = envelope(
            1,
            AgentEvent::TurnStarted {
                model: ModelId::new("claude"),
            },
        );
        let poll = pin!(sink.emit_critical(critical.clone())).poll(&mut cx);
        assert_eq!(poll, Poll::Ready(Ok(())));
        assert_eq!(sink.deltas().len(), 1);
        assert_eq!(sink.criticals().len(), 1);
        assert_eq!(sink.all_events().len(), 2);

        sink.fail_next_critical(AgentFault::StoreIo {
            message: String::from("closed"),
        });
        let failed = pin!(sink.emit_critical(critical)).poll(&mut cx);
        assert!(matches!(
            failed,
            Poll::Ready(Err(AgentFault::StoreIo { .. }))
        ));
        assert_eq!(sink.criticals().len(), 1);
    }

    #[test]
    fn emit_critical_future_is_lazy_and_has_no_side_effects_when_dropped_unpolled() {
        let sink = RecordingSink::new();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let critical = envelope(
            1,
            AgentEvent::TurnStarted {
                model: ModelId::new("claude"),
            },
        );

        // Dropping unpolled emit_critical must neither record the event nor consume an armed fault.
        drop(sink.emit_critical(critical.clone()));
        assert!(sink.criticals().is_empty());
        assert!(sink.all_events().is_empty());

        sink.fail_next_critical(AgentFault::StoreIo {
            message: String::from("armed"),
        });
        drop(sink.emit_critical(critical.clone()));
        assert!(sink.criticals().is_empty());

        let failed = pin!(sink.emit_critical(critical.clone())).poll(&mut cx);
        assert!(matches!(
            failed,
            Poll::Ready(Err(AgentFault::StoreIo { .. }))
        ));
        assert!(sink.criticals().is_empty());

        let ok = pin!(sink.emit_critical(critical)).poll(&mut cx);
        assert_eq!(ok, Poll::Ready(Ok(())));
        assert_eq!(sink.criticals().len(), 1);
        assert_eq!(sink.all_events().len(), 1);
    }
}
