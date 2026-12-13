use proptest::prelude::*;
use rx_ir::{AgentEvent, BatchId, EventEnvelope, Seq, SessionId, TurnId, TurnOutcome, Usage};
use rx_state::{FoldError, PureFoldState, QuiesceDecision, QuiesceMachine, SeqFold};

fn env_notice(sid: &SessionId, seq: u64, msg: &str) -> EventEnvelope {
    EventEnvelope {
        seq: Seq(seq),
        ts_ms: 100,
        session_id: sid.clone(),
        parent_session_id: None,
        turn_id: None,
        step_id: None,
        event: AgentEvent::Notice {
            message: String::from(msg),
        },
    }
}

fn env_turn_ended(sid: &SessionId, seq: u64, turn_id: Option<TurnId>) -> EventEnvelope {
    EventEnvelope {
        seq: Seq(seq),
        ts_ms: 200,
        session_id: sid.clone(),
        parent_session_id: None,
        turn_id,
        step_id: None,
        event: AgentEvent::TurnEnded {
            outcome: TurnOutcome::Completed,
            usage: Usage::default(),
        },
    }
}

#[test]
fn seq_fold_two_phase_validates_events_and_never_mutates_memory_until_commit()
-> Result<(), FoldError> {
    let sid = SessionId::new("sess-1");
    let mut fold = SeqFold::new(sid.clone(), 1);

    let e0 = env_notice(&sid, 0, "e1");
    let e1 = env_turn_ended(&sid, 1, Some(TurnId(1)));
    let batch = fold.plan_batch(
        sid.clone(),
        1,
        BatchId([1; 16]),
        vec![e0.clone(), e1.clone()],
        true,
    )?;
    assert_eq!(fold.next_seq(), Seq(0));
    assert!(fold.applied().is_empty());
    assert!(fold.settled_turns().is_empty());

    // Mismatched receipt seq is rejected without mutating memory.
    let bad = fold.commit_applied(Seq(99), batch.clone());
    assert_eq!(
        bad,
        Err(FoldError::SeqMismatch {
            expected: Seq(2),
            actual: Seq(99),
        })
    );
    assert_eq!(fold.next_seq(), Seq(0));

    // Exact receipt advances in-memory state cleanly.
    fold.commit_applied(Seq(2), batch)?;
    assert_eq!(fold.next_seq(), Seq(2));
    assert_eq!(fold.applied(), &[e0, e1]);
    assert!(fold.settled_turns().contains(&TurnId(1)));

    // Epoch regression is rejected.
    let regressed = fold.plan_batch(
        sid.clone(),
        0,
        BatchId([2; 16]),
        vec![env_notice(&sid, 2, "e3")],
        false,
    );
    assert_eq!(
        regressed,
        Err(FoldError::EpochMismatch {
            expected: 1,
            actual: 0,
        })
    );

    // Per-event session mismatch rejected before minting AdmittedBatch.
    let other = SessionId::new("other");
    assert_eq!(
        fold.plan_batch(
            sid.clone(),
            1,
            BatchId([3; 16]),
            vec![env_notice(&other, 2, "bad-sid")],
            true,
        ),
        Err(FoldError::EventSessionMismatch {
            index: 0,
            expected: sid.clone(),
            actual: other,
        })
    );

    // Non-contiguous event seq rejected before minting AdmittedBatch.
    assert_eq!(
        fold.plan_batch(
            sid.clone(),
            1,
            BatchId([4; 16]),
            vec![env_notice(&sid, 99, "bad-seq")],
            true,
        ),
        Err(FoldError::EventSeqMismatch {
            index: 0,
            expected: Seq(2),
            actual: Seq(99),
        })
    );

    // TurnEnded missing TurnId rejected before minting AdmittedBatch.
    assert_eq!(
        fold.plan_batch(
            sid.clone(),
            1,
            BatchId([5; 16]),
            vec![env_turn_ended(&sid, 2, None)],
            true,
        ),
        Err(FoldError::MissingTurnIdForTerminal { index: 0 })
    );

    // Duplicate TurnEnded within a single batch rejected before minting AdmittedBatch.
    assert_eq!(
        fold.plan_batch(
            sid.clone(),
            1,
            BatchId([6; 16]),
            vec![
                env_turn_ended(&sid, 2, Some(TurnId(2))),
                env_turn_ended(&sid, 3, Some(TurnId(2))),
            ],
            true,
        ),
        Err(FoldError::DuplicateTurnEnded { turn_id: TurnId(2) })
    );

    // Re-settling already-settled Turn 1 rejected before minting AdmittedBatch.
    assert_eq!(
        fold.plan_batch(
            sid.clone(),
            1,
            BatchId([7; 16]),
            vec![env_turn_ended(&sid, 2, Some(TurnId(1)))],
            true,
        ),
        Err(FoldError::TurnAlreadySettled { turn_id: TurnId(1) })
    );
    Ok(())
}

#[test]
fn quiesce_resets_across_prompts_and_handles_multi_step_rollback() {
    let mut q = QuiesceMachine::new();
    q.begin_prompt(1, Some(100));

    // Even past deadline and after stop requested, first request MUST proceed (liveness).
    q.request_stop();
    assert_eq!(q.before_request(200), QuiesceDecision::Proceed);

    // Pre-dispatch failure on first request rolls back to 0 so retry still proceeds.
    q.mark_request_dispatched();
    q.rollback_pre_dispatch_failure();
    assert_eq!(q.before_request(200), QuiesceDecision::Proceed);

    // Once first request succeeds, stop/deadline causes yield on second step.
    q.mark_request_dispatched();
    assert_eq!(q.before_request(200), QuiesceDecision::Yield);

    // If a second step starts and rolls back pre-dispatch, step 1 progress is NOT erased.
    q.mark_request_dispatched();
    q.rollback_pre_dispatch_failure();
    assert_eq!(q.before_request(200), QuiesceDecision::Yield);

    // Beginning a new prompt cleanly resets both stop_requested and dispatched count.
    q.begin_prompt(2, Some(500));
    assert_eq!(q.before_request(400), QuiesceDecision::Proceed);
    q.mark_request_dispatched();
    assert_eq!(q.before_request(400), QuiesceDecision::Proceed);
    assert_eq!(q.before_request(500), QuiesceDecision::Yield);
}

proptest! {
    #[test]
    fn quiesce_first_request_always_proceeds(
        prompt_id in any::<u64>(),
        deadline in proptest::option::of(any::<u64>()),
        now in any::<u64>(),
        stop in any::<bool>(),
    ) {
        let mut q = QuiesceMachine::new();
        q.begin_prompt(prompt_id, deadline);
        if stop {
            q.request_stop();
        }
        prop_assert_eq!(q.before_request(now), QuiesceDecision::Proceed);
    }
}

#[test]
fn seq_fold_commit_rejects_interior_mutable_log_event_tampering()
-> Result<(), Box<dyn std::error::Error>> {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use rx_state::LogEvent;
    use std::sync::Arc;

    #[derive(Clone, Debug)]
    struct MutableEvent {
        session_id: SessionId,
        seq: Arc<AtomicU64>,
        turn_id: Arc<AtomicU64>,
        terminal: Arc<AtomicBool>,
    }

    impl LogEvent for MutableEvent {
        fn session_id(&self) -> &SessionId {
            &self.session_id
        }

        fn seq(&self) -> Seq {
            Seq(self.seq.load(Ordering::SeqCst))
        }

        fn turn_id(&self) -> Option<TurnId> {
            let v = self.turn_id.load(Ordering::SeqCst);
            if v == 0 { None } else { Some(TurnId(v)) }
        }

        fn is_turn_ended(&self) -> bool {
            self.terminal.load(Ordering::SeqCst)
        }
    }

    let sid = SessionId::new("sess-mut-log");
    let mut fold = SeqFold::new(sid.clone(), 1);

    // 1. Mutating `seq` after `plan_batch` MUST be rejected with zero fold mutation.
    let seq_atom = Arc::new(AtomicU64::new(0));
    let ev1 = MutableEvent {
        session_id: sid.clone(),
        seq: Arc::clone(&seq_atom),
        turn_id: Arc::new(AtomicU64::new(0)),
        terminal: Arc::new(AtomicBool::new(false)),
    };
    let admitted1 = fold.plan_batch(sid.clone(), 1, BatchId([1; 16]), vec![ev1], true)?;
    seq_atom.store(99, Ordering::SeqCst);
    assert_eq!(
        fold.commit_applied(Seq(1), admitted1),
        Err(FoldError::EventSeqMismatch {
            index: 0,
            expected: Seq(0),
            actual: Seq(99),
        })
    );
    assert_eq!(fold.next_seq(), Seq::ZERO);
    assert!(fold.applied().is_empty());

    // 2. Mutating `turn_id` or `is_turn_ended` after `plan_batch` MUST be rejected with EventMetadataMutated.
    let term_atom = Arc::new(AtomicBool::new(false));
    let tid_atom = Arc::new(AtomicU64::new(1));
    let ev2 = MutableEvent {
        session_id: sid.clone(),
        seq: Arc::new(AtomicU64::new(0)),
        turn_id: Arc::clone(&tid_atom),
        terminal: Arc::clone(&term_atom),
    };
    let admitted2 = fold.plan_batch(sid, 1, BatchId([2; 16]), vec![ev2], true)?;
    term_atom.store(true, Ordering::SeqCst);
    assert_eq!(
        fold.commit_applied(Seq(1), admitted2),
        Err(FoldError::EventMetadataMutated { index: 0 })
    );
    assert_eq!(fold.next_seq(), Seq::ZERO);
    assert!(fold.settled_turns().is_empty());
    Ok(())
}
