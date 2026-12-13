use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rx_api::{AppendReceipt, SessionLogEvent, SessionStore, WriterLease};
use rx_ir::{AgentEvent, AgentFault, SessionId, TurnId, TurnOutcome};
use rx_state::AdmittedBatch;

/// Shared poison flag flipped whenever an [`OpenTurnGuard`] drops without durable settlement,
/// signalling the session actor to rehydrate from durable storage before continuing.
#[derive(Clone, Debug, Default)]
pub struct TurnPoisonFlag {
    poisoned: Arc<AtomicBool>,
}

impl TurnPoisonFlag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_poisoned(&self) {
        self.poisoned.store(true, Ordering::Release);
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
    }

    pub fn clear(&self) {
        self.poisoned.store(false, Ordering::Release);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardState {
    Open,
    Settled,
}

/// Cancellation-safe, retryable, non-panicking turn settlement guard:
/// 1. Validates that the guard is still open and that the settlement batch belongs to this
///    session/turn/epoch, requests fsync, and terminates with a single matching
///    `AgentEvent::TurnEnded { outcome, .. }`.
/// 2. Borrows `&mut self` and `&AdmittedBatch<SessionLogEvent>` so dropping the `settle` future
///    mid-flight (cancellation, `select!` loss, or transient store error) preserves BOTH the
///    unsettled guard AND the caller's batch (including its `BatchId` for idempotent retry)
///    without prematurely poisoning the session.
/// 3. Marks `Settled` only after `SessionStore::append` returns a matching durable
///    `AppendReceipt`; any subsequent `settle` call on an already-settled guard fails closed with
///    [`AgentFault::InternalInvariant`] without touching the store.
/// 4. Never panics on `Drop`; instead marks the session's [`TurnPoisonFlag`] for rehydration if
///    dropped while still unsettled.
#[derive(Debug)]
pub struct OpenTurnGuard {
    session_id: SessionId,
    turn_id: TurnId,
    lease: WriterLease,
    poison: TurnPoisonFlag,
    state: GuardState,
}

impl OpenTurnGuard {
    pub fn open(lease: WriterLease, turn_id: TurnId, poison: TurnPoisonFlag) -> Self {
        Self {
            session_id: lease.session_id().clone(),
            turn_id,
            lease,
            poison,
            state: GuardState::Open,
        }
    }

    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    pub fn turn_id(&self) -> TurnId {
        self.turn_id
    }

    pub fn lease(&self) -> &WriterLease {
        &self.lease
    }

    pub fn is_settled(&self) -> bool {
        self.state == GuardState::Settled
    }

    fn validate_settlement_batch(
        &self,
        expected_outcome: &TurnOutcome,
        batch: &AdmittedBatch<SessionLogEvent>,
    ) -> Result<(), AgentFault> {
        if batch.session_id() != &self.session_id {
            return Err(AgentFault::InternalInvariant {
                message: format!(
                    "settlement batch session_id `{}` does not match guarded session `{}`",
                    batch.session_id().as_str(),
                    self.session_id.as_str()
                ),
            });
        }
        if batch.writer_epoch() != self.lease.epoch() {
            return Err(AgentFault::InternalInvariant {
                message: format!(
                    "settlement batch writer_epoch {} does not match lease epoch {}",
                    batch.writer_epoch(),
                    self.lease.epoch()
                ),
            });
        }
        if !batch.requires_fsync() {
            return Err(AgentFault::InternalInvariant {
                message: String::from("turn settlement batch must require fsync"),
            });
        }

        let events = batch.events();
        if events.is_empty() {
            return Err(AgentFault::InternalInvariant {
                message: String::from("turn settlement batch cannot be empty"),
            });
        }

        let mut terminal_count = 0usize;
        for (idx, ev) in events.iter().enumerate() {
            if ev.envelope.session_id != self.session_id {
                return Err(AgentFault::InternalInvariant {
                    message: format!(
                        "event[{idx}] session_id `{}` does not match guarded session `{}`",
                        ev.envelope.session_id.as_str(),
                        self.session_id.as_str()
                    ),
                });
            }
            if ev.envelope.turn_id != Some(self.turn_id) {
                return Err(AgentFault::InternalInvariant {
                    message: format!(
                        "event[{idx}] turn_id {:?} does not match guarded turn {:?}",
                        ev.envelope.turn_id, self.turn_id
                    ),
                });
            }
            if let AgentEvent::TurnEnded { outcome, .. } = &ev.envelope.event {
                terminal_count += 1;
                if idx + 1 != events.len() {
                    return Err(AgentFault::InternalInvariant {
                        message: String::from(
                            "TurnEnded must be the final event in a settlement batch",
                        ),
                    });
                }
                if outcome != expected_outcome {
                    return Err(AgentFault::InternalInvariant {
                        message: String::from(
                            "TurnEnded outcome does not match expected settlement outcome",
                        ),
                    });
                }
            }
        }

        if terminal_count != 1 {
            return Err(AgentFault::InternalInvariant {
                message: format!(
                    "settlement batch must contain exactly one TurnEnded event, found {terminal_count}"
                ),
            });
        }

        Ok(())
    }

    pub async fn settle(
        &mut self,
        store: &dyn SessionStore,
        outcome: &TurnOutcome,
        batch: &AdmittedBatch<SessionLogEvent>,
    ) -> Result<AppendReceipt, AgentFault> {
        if self.state == GuardState::Settled {
            return Err(AgentFault::InternalInvariant {
                message: String::from("OpenTurnGuard has already been settled"),
            });
        }
        self.validate_settlement_batch(outcome, batch)?;

        let expected_head =
            batch
                .expected_head_seq()
                .map_err(|err| AgentFault::InternalInvariant {
                    message: format!("invalid settlement batch head sequence: {err}"),
                })?;

        let receipt = store.append(self.lease.clone(), batch.clone()).await?;
        if receipt.new_head_seq != expected_head {
            return Err(AgentFault::InternalInvariant {
                message: format!(
                    "store receipt head_seq {} does not match expected {}",
                    receipt.new_head_seq.0, expected_head.0
                ),
            });
        }
        self.state = GuardState::Settled;
        Ok(receipt)
    }
}

impl Drop for OpenTurnGuard {
    fn drop(&mut self) {
        if self.state != GuardState::Settled {
            self.poison.mark_poisoned();
        }
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use rx_api::{AppendReceipt, BoxFuture, SessionLogEvent, SessionStore, WriterLease};
    use rx_ir::{
        AgentEvent, AgentFault, BatchId, Blake3Hash, BlobRef, CancelReason, EventEnvelope, Seq,
        SessionId, TurnId, TurnOutcome, Usage,
    };
    use rx_state::{AdmittedBatch, PureFoldState, SeqFold};
    use rx_testkit::MemorySessionStore;

    use super::{OpenTurnGuard, TurnPoisonFlag};

    fn poll_ready<F: Future>(fut: F) -> Option<F::Output> {
        let mut cx = Context::from_waker(Waker::noop());
        match pin!(fut).poll(&mut cx) {
            Poll::Ready(val) => Some(val),
            Poll::Pending => None,
        }
    }

    fn envelope_event(
        seq: u64,
        session_id: SessionId,
        turn_id: Option<TurnId>,
        event: AgentEvent,
    ) -> SessionLogEvent {
        SessionLogEvent {
            envelope: EventEnvelope {
                seq: Seq(seq),
                ts_ms: 1_000,
                session_id,
                parent_session_id: None,
                turn_id,
                step_id: None,
                event,
            },
        }
    }

    #[test]
    fn guard_retries_on_transient_error_and_poisons_without_panicking_on_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = MemorySessionStore::new();
        let sid = SessionId::new("s1");
        let lease =
            poll_ready(store.acquire_writer(sid.clone())).ok_or("acquire_writer pending")??;
        let fold = SeqFold::new(sid.clone(), lease.epoch());
        let batch = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([7; 16]),
            vec![envelope_event(
                0,
                sid.clone(),
                Some(TurnId(1)),
                AgentEvent::TurnEnded {
                    outcome: TurnOutcome::Completed,
                    usage: Usage::default(),
                },
            )],
            true,
        )?;

        // Inject one transient error, verify guard stays open for retry and succeeds on attempt 2.
        store.fail_next_append(AgentFault::StoreIo {
            message: String::from("transient disk hiccup"),
        });
        let poison = TurnPoisonFlag::new();
        let mut guard = OpenTurnGuard::open(lease.clone(), TurnId(1), poison.clone());

        let first = poll_ready(guard.settle(&store, &TurnOutcome::Completed, &batch))
            .ok_or("first settle pending")?;
        assert!(matches!(first, Err(AgentFault::StoreIo { .. })));
        assert!(!guard.is_settled());
        assert!(!poison.is_poisoned());

        let second = poll_ready(guard.settle(&store, &TurnOutcome::Completed, &batch))
            .ok_or("second settle pending")?;
        let receipt = match second {
            Ok(r) => r,
            Err(fault) => return Err(format!("unexpected fault: {fault}").into()),
        };
        assert_eq!(receipt.new_head_seq, Seq(1));
        assert!(guard.is_settled());
        drop(guard);
        assert!(!poison.is_poisoned());

        // Dropping an unsettled guard must NOT panic and MUST flip the poison flag.
        let poison_drop = TurnPoisonFlag::new();
        {
            let _unsettled = OpenTurnGuard::open(lease, TurnId(2), poison_drop.clone());
        }
        assert!(poison_drop.is_poisoned());
        Ok(())
    }

    #[test]
    fn guard_rejects_mismatched_turn_outcome_missing_terminal_or_non_fsync_without_appending()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = MemorySessionStore::new();
        let sid = SessionId::new("s-check");
        let lease =
            poll_ready(store.acquire_writer(sid.clone())).ok_or("acquire_writer pending")??;
        let fold = SeqFold::new(sid.clone(), lease.epoch());
        let poison = TurnPoisonFlag::new();
        let mut guard = OpenTurnGuard::open(lease.clone(), TurnId(5), poison.clone());

        // 1. Missing TurnEnded event
        let notice_only = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([1; 16]),
            vec![envelope_event(
                0,
                sid.clone(),
                Some(TurnId(5)),
                AgentEvent::Notice {
                    message: String::from("not terminal"),
                },
            )],
            true,
        )?;
        assert!(matches!(
            poll_ready(guard.settle(&store, &TurnOutcome::Completed, &notice_only))
                .ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // 2. Mismatched TurnId
        let wrong_turn = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([2; 16]),
            vec![envelope_event(
                0,
                sid.clone(),
                Some(TurnId(999)),
                AgentEvent::TurnEnded {
                    outcome: TurnOutcome::Completed,
                    usage: Usage::default(),
                },
            )],
            true,
        )?;
        assert!(matches!(
            poll_ready(guard.settle(&store, &TurnOutcome::Completed, &wrong_turn))
                .ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // 3. Mismatched TurnOutcome
        let wrong_outcome = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([3; 16]),
            vec![envelope_event(
                0,
                sid.clone(),
                Some(TurnId(5)),
                AgentEvent::TurnEnded {
                    outcome: TurnOutcome::Cancelled(CancelReason::UserAbort),
                    usage: Usage::default(),
                },
            )],
            true,
        )?;
        assert!(matches!(
            poll_ready(guard.settle(&store, &TurnOutcome::Completed, &wrong_outcome))
                .ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // 4. requires_fsync == false
        let no_fsync = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([4; 16]),
            vec![envelope_event(
                0,
                sid.clone(),
                Some(TurnId(5)),
                AgentEvent::TurnEnded {
                    outcome: TurnOutcome::Completed,
                    usage: Usage::default(),
                },
            )],
            false,
        )?;
        assert!(matches!(
            poll_ready(guard.settle(&store, &TurnOutcome::Completed, &no_fsync))
                .ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // 5. TurnEnded not last in batch
        let non_final_terminal = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([5; 16]),
            vec![
                envelope_event(
                    0,
                    sid.clone(),
                    Some(TurnId(5)),
                    AgentEvent::TurnEnded {
                        outcome: TurnOutcome::Completed,
                        usage: Usage::default(),
                    },
                ),
                envelope_event(
                    1,
                    sid.clone(),
                    Some(TurnId(5)),
                    AgentEvent::Notice {
                        message: String::from("trailing"),
                    },
                ),
            ],
            true,
        )?;
        assert!(matches!(
            poll_ready(guard.settle(&store, &TurnOutcome::Completed, &non_final_terminal))
                .ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // 6. Non-terminal event from another turn (`Some(999)`) MUST be rejected.
        let mixed_turn = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([6; 16]),
            vec![
                envelope_event(
                    0,
                    sid.clone(),
                    Some(TurnId(999)),
                    AgentEvent::Notice {
                        message: String::from("foreign turn event"),
                    },
                ),
                envelope_event(
                    1,
                    sid.clone(),
                    Some(TurnId(5)),
                    AgentEvent::TurnEnded {
                        outcome: TurnOutcome::Completed,
                        usage: Usage::default(),
                    },
                ),
            ],
            true,
        )?;
        assert!(matches!(
            poll_ready(guard.settle(&store, &TurnOutcome::Completed, &mixed_turn))
                .ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // 7. Non-terminal event with `turn_id: None` MUST be rejected in a turn settlement batch.
        let missing_turn = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([7; 16]),
            vec![
                envelope_event(
                    0,
                    sid.clone(),
                    None,
                    AgentEvent::Notice {
                        message: String::from("unscoped event"),
                    },
                ),
                envelope_event(
                    1,
                    sid.clone(),
                    Some(TurnId(5)),
                    AgentEvent::TurnEnded {
                        outcome: TurnOutcome::Completed,
                        usage: Usage::default(),
                    },
                ),
            ],
            true,
        )?;
        assert!(matches!(
            poll_ready(guard.settle(&store, &TurnOutcome::Completed, &missing_turn))
                .ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // Verify store was NEVER written by any rejected batch.
        let persisted = poll_ready(store.load(sid.clone(), Seq::ZERO)).ok_or("load pending")??;
        assert!(persisted.is_empty());

        // Finally settle legitimately with a matching multi-event batch so `guard` disarms cleanly.
        let valid = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([8; 16]),
            vec![
                envelope_event(
                    0,
                    sid.clone(),
                    Some(TurnId(5)),
                    AgentEvent::Notice {
                        message: String::from("same turn notice"),
                    },
                ),
                envelope_event(
                    1,
                    sid,
                    Some(TurnId(5)),
                    AgentEvent::TurnEnded {
                        outcome: TurnOutcome::Completed,
                        usage: Usage::default(),
                    },
                ),
            ],
            true,
        )?;
        let receipt = match poll_ready(guard.settle(&store, &TurnOutcome::Completed, &valid))
            .ok_or("valid pending")?
        {
            Ok(r) => r,
            Err(fault) => return Err(format!("unexpected fault: {fault}").into()),
        };
        assert_eq!(receipt.new_head_seq, Seq(2));
        assert!(guard.is_settled());
        drop(guard);
        assert!(!poison.is_poisoned());
        Ok(())
    }

    struct PendingOnceStore {
        inner: MemorySessionStore,
        pend_next_append: AtomicBool,
    }

    impl SessionStore for PendingOnceStore {
        fn acquire_writer(
            &self,
            session_id: SessionId,
        ) -> BoxFuture<'static, Result<WriterLease, AgentFault>> {
            self.inner.acquire_writer(session_id)
        }

        fn append(
            &self,
            lease: WriterLease,
            batch: AdmittedBatch<SessionLogEvent>,
        ) -> BoxFuture<'static, Result<AppendReceipt, AgentFault>> {
            if self.pend_next_append.swap(false, Ordering::AcqRel) {
                Box::pin(core::future::pending())
            } else {
                self.inner.append(lease, batch)
            }
        }

        fn load(
            &self,
            session_id: SessionId,
            after: Seq,
        ) -> BoxFuture<'static, Result<Vec<SessionLogEvent>, AgentFault>> {
            self.inner.load(session_id, after)
        }

        fn fork(
            &self,
            source: SessionId,
            at_seq: Seq,
        ) -> BoxFuture<'static, Result<SessionId, AgentFault>> {
            self.inner.fork(source, at_seq)
        }

        fn put_blob(
            &self,
            bytes: Vec<u8>,
            mime: Arc<str>,
        ) -> BoxFuture<'static, Result<BlobRef, AgentFault>> {
            self.inner.put_blob(bytes, mime)
        }

        fn get_blob(
            &self,
            hash: Blake3Hash,
            offset: u64,
            limit: u64,
        ) -> BoxFuture<'static, Result<Vec<u8>, AgentFault>> {
            self.inner.get_blob(hash, offset, limit)
        }
    }

    struct FailAfterCommitStore {
        inner: MemorySessionStore,
        fail_after_first_commit: AtomicBool,
        append_calls: AtomicUsize,
    }

    impl SessionStore for FailAfterCommitStore {
        fn acquire_writer(
            &self,
            session_id: SessionId,
        ) -> BoxFuture<'static, Result<WriterLease, AgentFault>> {
            self.inner.acquire_writer(session_id)
        }

        fn append(
            &self,
            lease: WriterLease,
            batch: AdmittedBatch<SessionLogEvent>,
        ) -> BoxFuture<'static, Result<AppendReceipt, AgentFault>> {
            self.append_calls.fetch_add(1, Ordering::AcqRel);
            let inner = self.inner.clone();
            let fail_after = self.fail_after_first_commit.swap(false, Ordering::AcqRel);
            Box::pin(async move {
                let receipt = inner.append(lease, batch).await?;
                if fail_after {
                    Err(AgentFault::StoreIo {
                        message: String::from("connection dropped after commit"),
                    })
                } else {
                    Ok(receipt)
                }
            })
        }

        fn load(
            &self,
            session_id: SessionId,
            after: Seq,
        ) -> BoxFuture<'static, Result<Vec<SessionLogEvent>, AgentFault>> {
            self.inner.load(session_id, after)
        }

        fn fork(
            &self,
            source: SessionId,
            at_seq: Seq,
        ) -> BoxFuture<'static, Result<SessionId, AgentFault>> {
            self.inner.fork(source, at_seq)
        }

        fn put_blob(
            &self,
            bytes: Vec<u8>,
            mime: Arc<str>,
        ) -> BoxFuture<'static, Result<BlobRef, AgentFault>> {
            self.inner.put_blob(bytes, mime)
        }

        fn get_blob(
            &self,
            hash: Blake3Hash,
            offset: u64,
            limit: u64,
        ) -> BoxFuture<'static, Result<Vec<u8>, AgentFault>> {
            self.inner.get_blob(hash, offset, limit)
        }
    }

    #[test]
    fn guard_settle_is_cancellation_safe_when_dropped_while_pending_and_retries_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = PendingOnceStore {
            inner: MemorySessionStore::new(),
            pend_next_append: AtomicBool::new(true),
        };
        let sid = SessionId::new("s-cancel");
        let lease =
            poll_ready(store.acquire_writer(sid.clone())).ok_or("acquire_writer pending")??;
        let fold = SeqFold::new(sid.clone(), lease.epoch());
        let batch = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([9; 16]),
            vec![envelope_event(
                0,
                sid.clone(),
                Some(TurnId(1)),
                AgentEvent::TurnEnded {
                    outcome: TurnOutcome::Completed,
                    usage: Usage::default(),
                },
            )],
            true,
        )?;
        let poison = TurnPoisonFlag::new();
        let mut guard = OpenTurnGuard::open(lease, TurnId(1), poison.clone());

        // Start settle, hit Poll::Pending, then drop the future (simulating select! cancellation).
        {
            let mut cx = Context::from_waker(Waker::noop());
            let fut = pin!(guard.settle(&store, &TurnOutcome::Completed, &batch));
            assert!(matches!(fut.poll(&mut cx), Poll::Pending));
        }
        // Guard AND batch survive intact; session is NOT poisoned while guard is still alive.
        assert!(!guard.is_settled());
        assert!(!poison.is_poisoned());
        assert!(
            poll_ready(store.load(sid, Seq::ZERO))
                .ok_or("load pending")??
                .is_empty()
        );

        // Retry with the exact same guard and batch succeeds cleanly.
        let receipt = poll_ready(guard.settle(&store, &TurnOutcome::Completed, &batch))
            .ok_or("retry pending")??;
        assert_eq!(receipt.new_head_seq, Seq(1));
        assert!(!receipt.deduplicated);
        assert!(guard.is_settled());
        drop(guard);
        assert!(!poison.is_poisoned());
        Ok(())
    }

    #[test]
    fn guard_retry_after_commit_deduplicates_and_double_settle_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = FailAfterCommitStore {
            inner: MemorySessionStore::new(),
            fail_after_first_commit: AtomicBool::new(true),
            append_calls: AtomicUsize::new(0),
        };
        let sid = SessionId::new("s-retry");
        let lease =
            poll_ready(store.acquire_writer(sid.clone())).ok_or("acquire_writer pending")??;
        let fold = SeqFold::new(sid.clone(), lease.epoch());
        let batch = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([11; 16]),
            vec![envelope_event(
                0,
                sid,
                Some(TurnId(3)),
                AgentEvent::TurnEnded {
                    outcome: TurnOutcome::Completed,
                    usage: Usage::default(),
                },
            )],
            true,
        )?;
        let poison = TurnPoisonFlag::new();
        let mut guard = OpenTurnGuard::open(lease, TurnId(3), poison.clone());

        // Attempt 1 commits durably but fails returning the ack; caller keeps guard AND batch.
        let first = poll_ready(guard.settle(&store, &TurnOutcome::Completed, &batch))
            .ok_or("first pending")?;
        assert!(matches!(first, Err(AgentFault::StoreIo { .. })));
        assert!(!guard.is_settled());
        assert!(!poison.is_poisoned());
        assert_eq!(store.append_calls.load(Ordering::Acquire), 1);

        // Attempt 2 retries the exact same `&batch` (same BatchId) and receives a deduplicated receipt.
        let receipt = poll_ready(guard.settle(&store, &TurnOutcome::Completed, &batch))
            .ok_or("second pending")??;
        assert_eq!(receipt.new_head_seq, Seq(1));
        assert!(receipt.deduplicated);
        assert!(guard.is_settled());
        assert_eq!(store.append_calls.load(Ordering::Acquire), 2);

        // Attempt 3 on an already-settled guard fails closed WITHOUT touching the store.
        let third = poll_ready(guard.settle(&store, &TurnOutcome::Completed, &batch))
            .ok_or("third pending")?;
        assert!(matches!(third, Err(AgentFault::InternalInvariant { .. })));
        assert_eq!(store.append_calls.load(Ordering::Acquire), 2);
        drop(guard);
        assert!(!poison.is_poisoned());
        Ok(())
    }
}
