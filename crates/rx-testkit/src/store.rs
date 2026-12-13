use core::num::NonZeroU64;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use rx_api::{AppendReceipt, BoxFuture, SessionLogEvent, SessionStore, WriterLease};
use rx_ir::{AgentEvent, AgentFault, BatchId, Blake3Hash, BlobRef, Seq, SessionId, TurnId};
use rx_state::AdmittedBatch;

#[derive(Clone, Debug, PartialEq, Eq)]
struct CommittedBatch {
    base_seq: Seq,
    head_seq: Seq,
    requires_fsync: bool,
    events: Vec<SessionLogEvent>,
}

#[derive(Debug, Default)]
struct SessionRecord {
    writer_epoch: u64,
    active_lease_id: Option<u64>,
    parent_session_id: Option<SessionId>,
    fork_seq: Option<Seq>,
    events: Vec<SessionLogEvent>,
    seen_batches: BTreeMap<BatchId, CommittedBatch>,
    /// Tracks terminal `TurnEnded` records per `(session_id, turn_id)`.
    /// `Some(batch_id)` identifies the locally committed settlement batch;
    /// `None` marks a turn already settled in an inherited fork prefix.
    settled_turns: BTreeMap<TurnId, Option<BatchId>>,
}

#[derive(Debug, Default)]
struct StoreState {
    sessions: BTreeMap<SessionId, SessionRecord>,
    blobs: BTreeMap<Blake3Hash, Vec<u8>>,
    next_lease_id: u64,
    next_fork_id: u64,
    next_append_fault: Option<AgentFault>,
}

fn lock_state(m: &Mutex<StoreState>) -> MutexGuard<'_, StoreState> {
    m.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// Deterministic in-memory [`SessionStore`] reference oracle enforcing:
/// - Explicit `acquire_writer` lease issuance (no unleased epoch-0 appends, no phantom sessions),
/// - Monotonic writer epoch + active `lease_id` fencing,
/// - Exact `BatchId` idempotency returning the original `head_seq` and rejecting payload conflicts,
/// - Per-`(session_id, turn_id)` unique terminal settlement idempotency (independent of `BatchId`),
/// - Per-event `session_id` and contiguous `seq` validation,
/// - Bounds-checked, collision-free `fork` rewriting session & immediate parent lineage consistently.
#[derive(Clone, Debug, Default)]
pub struct MemorySessionStore {
    state: Arc<Mutex<StoreState>>,
}

impl MemorySessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fail_next_append(&self, fault: AgentFault) {
        lock_state(&self.state).next_append_fault = Some(fault);
    }

    pub fn session_exists(&self, session_id: &SessionId) -> bool {
        lock_state(&self.state).sessions.contains_key(session_id)
    }

    pub fn fork_metadata(&self, session_id: &SessionId) -> Option<(SessionId, Seq)> {
        let state = lock_state(&self.state);
        let rec = state.sessions.get(session_id)?;
        match (&rec.parent_session_id, rec.fork_seq) {
            (Some(parent), Some(seq)) => Some((parent.clone(), seq)),
            _ => None,
        }
    }
}

impl SessionStore for MemorySessionStore {
    fn acquire_writer(
        &self,
        session_id: SessionId,
    ) -> BoxFuture<'static, Result<WriterLease, AgentFault>> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let mut state = lock_state(&state);
            state.next_lease_id = state.next_lease_id.saturating_add(1);
            let lease_id = state.next_lease_id;

            let rec = state.sessions.entry(session_id.clone()).or_default();
            let next_epoch = match rec.writer_epoch.checked_add(1).and_then(NonZeroU64::new) {
                Some(epoch) => epoch,
                None => {
                    return Err(AgentFault::InternalInvariant {
                        message: String::from("writer epoch overflow"),
                    });
                }
            };
            rec.writer_epoch = next_epoch.get();
            rec.active_lease_id = Some(lease_id);

            Ok(WriterLease::new(session_id, next_epoch, lease_id, i64::MAX))
        })
    }

    fn append(
        &self,
        lease: WriterLease,
        batch: AdmittedBatch<SessionLogEvent>,
    ) -> BoxFuture<'static, Result<AppendReceipt, AgentFault>> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let mut state = lock_state(&state);
            if let Some(fault) = state.next_append_fault.take() {
                Err(fault)
            } else if lease.session_id() != batch.session_id() {
                Err(AgentFault::InternalInvariant {
                    message: String::from("lease session_id does not match batch session_id"),
                })
            } else if let Some(rec) = state.sessions.get_mut(lease.session_id()) {
                if rec.writer_epoch == 0
                    || lease.epoch() != rec.writer_epoch
                    || Some(lease.lease_id()) != rec.active_lease_id
                    || batch.writer_epoch() != rec.writer_epoch
                {
                    Err(AgentFault::StoreConflict {
                        expected_seq: Seq(rec.events.len() as u64),
                    })
                } else if let Some(existing) = rec.seen_batches.get(batch.batch_id()) {
                    if existing.base_seq == batch.base_seq()
                        && existing.requires_fsync == batch.requires_fsync()
                        && existing.events.as_slice() == batch.events()
                    {
                        Ok(AppendReceipt {
                            new_head_seq: existing.head_seq,
                            deduplicated: true,
                        })
                    } else {
                        Err(AgentFault::InternalInvariant {
                            message: String::from(
                                "batch_id reused with conflicting base_seq, fsync, or event payload",
                            ),
                        })
                    }
                } else {
                    // Validate terminal TurnEnded uniqueness per `(session_id, turn_id)` BEFORE
                    // checking `base_seq`, so an equivalent retry (including multi-terminal
                    // batches) with a regenerated `BatchId` returns the original receipt while
                    // conflicting duplicate terminals fail closed.
                    let mut batch_terminals = BTreeSet::new();
                    let mut terminal_err: Option<AgentFault> = None;
                    let mut already_settled = Vec::new();

                    for (offset, ev) in batch.events().iter().enumerate() {
                        if matches!(ev.envelope.event, AgentEvent::TurnEnded { .. }) {
                            let Some(tid) = ev.envelope.turn_id else {
                                terminal_err = Some(AgentFault::InternalInvariant {
                                    message: format!(
                                        "event[{offset}] TurnEnded must carry a TurnId"
                                    ),
                                });
                                break;
                            };
                            if !batch_terminals.insert(tid) {
                                terminal_err = Some(AgentFault::InternalInvariant {
                                    message: format!(
                                        "duplicate TurnEnded for turn {:?} within a single batch",
                                        tid
                                    ),
                                });
                                break;
                            }
                            if rec.settled_turns.contains_key(&tid) {
                                already_settled.push(tid);
                            }
                        }
                    }

                    if let Some(err) = terminal_err {
                        Err(err)
                    } else if !already_settled.is_empty() {
                        // Exact retry of a previously committed batch (single- or multi-terminal)
                        // with a regenerated BatchId is idempotent iff EVERY terminal in this
                        // batch was already settled by the EXACT SAME original `BatchId` and the
                        // committed batch matches `base_seq`, `requires_fsync`, and `events`
                        // byte-for-byte. Record the regenerated BatchId alias into `seen_batches`
                        // so any later conflicting reuse of that BatchId fails closed.
                        let matching_batch = if already_settled.len() == batch_terminals.len() {
                            let mut orig_batch_id: Option<BatchId> = None;
                            let mut all_same_origin = true;
                            for tid in &already_settled {
                                match rec.settled_turns.get(tid).and_then(|opt| opt.as_ref()) {
                                    Some(bid) => match orig_batch_id {
                                        None => orig_batch_id = Some(*bid),
                                        Some(prev_bid) if prev_bid == *bid => {}
                                        Some(_) => {
                                            all_same_origin = false;
                                            break;
                                        }
                                    },
                                    None => {
                                        all_same_origin = false;
                                        break;
                                    }
                                }
                            }
                            if all_same_origin {
                                orig_batch_id
                                    .and_then(|bid| rec.seen_batches.get(&bid))
                                    .filter(|prev| {
                                        prev.base_seq == batch.base_seq()
                                            && prev.requires_fsync == batch.requires_fsync()
                                            && prev.events.as_slice() == batch.events()
                                    })
                                    .cloned()
                            } else {
                                None
                            }
                        } else {
                            None
                        };

                        if let Some(committed) = matching_batch {
                            let head_seq = committed.head_seq;
                            rec.seen_batches.insert(*batch.batch_id(), committed);
                            Ok(AppendReceipt {
                                new_head_seq: head_seq,
                                deduplicated: true,
                            })
                        } else {
                            Err(AgentFault::InternalInvariant {
                                message: format!(
                                    "turn(s) {:?} in session `{}` already have a conflicting terminal TurnEnded record",
                                    already_settled,
                                    lease.session_id().as_str()
                                ),
                            })
                        }
                    } else {
                        let current_seq = Seq(rec.events.len() as u64);
                        if batch.base_seq() != current_seq {
                            Err(AgentFault::StoreConflict {
                                expected_seq: current_seq,
                            })
                        } else {
                            let mut event_err = None;
                            for (offset, ev) in batch.events().iter().enumerate() {
                                if &ev.envelope.session_id != lease.session_id() {
                                    event_err = Some(AgentFault::InternalInvariant {
                                        message: format!(
                                            "event[{offset}] session_id `{}` does not match `{}`",
                                            ev.envelope.session_id.as_str(),
                                            lease.session_id().as_str()
                                        ),
                                    });
                                    break;
                                }
                                let expected_ev_seq = current_seq.0.checked_add(offset as u64);
                                if expected_ev_seq.map(Seq) != Some(ev.envelope.seq) {
                                    event_err = Some(AgentFault::InternalInvariant {
                                        message: format!(
                                            "event[{offset}] seq {} is not contiguous with expected {:?}",
                                            ev.envelope.seq.0, expected_ev_seq
                                        ),
                                    });
                                    break;
                                }
                            }

                            if let Some(err) = event_err {
                                Err(err)
                            } else {
                                let events_vec = batch.events().to_vec();
                                rec.events.extend_from_slice(&events_vec);
                                let head_seq = Seq(rec.events.len() as u64);
                                let batch_id = *batch.batch_id();
                                rec.seen_batches.insert(
                                    batch_id,
                                    CommittedBatch {
                                        base_seq: current_seq,
                                        head_seq,
                                        requires_fsync: batch.requires_fsync(),
                                        events: events_vec,
                                    },
                                );
                                for tid in batch_terminals {
                                    rec.settled_turns.insert(tid, Some(batch_id));
                                }
                                Ok(AppendReceipt {
                                    new_head_seq: head_seq,
                                    deduplicated: false,
                                })
                            }
                        }
                    }
                }
            } else {
                // Unknown session: never auto-create phantom sessions on append.
                Err(AgentFault::StoreConflict {
                    expected_seq: Seq::ZERO,
                })
            }
        })
    }

    fn load(
        &self,
        session_id: SessionId,
        after: Seq,
    ) -> BoxFuture<'static, Result<Vec<SessionLogEvent>, AgentFault>> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let state = lock_state(&state);
            let events = state
                .sessions
                .get(&session_id)
                .map(|rec| {
                    let start = usize::try_from(after.0).unwrap_or(rec.events.len());
                    if start >= rec.events.len() {
                        Vec::new()
                    } else {
                        rec.events[start..].to_vec()
                    }
                })
                .unwrap_or_default();
            Ok(events)
        })
    }

    fn fork(
        &self,
        source: SessionId,
        at_seq: Seq,
    ) -> BoxFuture<'static, Result<SessionId, AgentFault>> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let mut state = lock_state(&state);
            let source_events = match state.sessions.get(&source) {
                Some(rec) => {
                    let current_len = rec.events.len() as u64;
                    if at_seq.0 > current_len {
                        return Err(AgentFault::StoreConflict {
                            expected_seq: Seq(current_len),
                        });
                    }
                    let end = usize::try_from(at_seq.0).unwrap_or(rec.events.len());
                    rec.events[..end].to_vec()
                }
                None => {
                    return Err(AgentFault::StoreIo {
                        message: format!("source session not found: {}", source.as_str()),
                    });
                }
            };

            let new_id = loop {
                state.next_fork_id = state.next_fork_id.saturating_add(1);
                let candidate =
                    SessionId::new(format!("{}-fork-{}", source.as_str(), state.next_fork_id));
                if !state.sessions.contains_key(&candidate) {
                    break candidate;
                }
            };

            let rewritten: Vec<SessionLogEvent> = source_events
                .into_iter()
                .map(|mut ev| {
                    ev.envelope.session_id = new_id.clone();
                    ev.envelope.parent_session_id = Some(source.clone());
                    ev
                })
                .collect();

            let mut settled_turns = BTreeMap::new();
            for ev in &rewritten {
                if matches!(ev.envelope.event, AgentEvent::TurnEnded { .. }) {
                    if let Some(tid) = ev.envelope.turn_id {
                        settled_turns.insert(tid, None);
                    }
                }
            }

            state.sessions.insert(
                new_id.clone(),
                SessionRecord {
                    writer_epoch: 0,
                    active_lease_id: None,
                    parent_session_id: Some(source),
                    fork_seq: Some(at_seq),
                    events: rewritten,
                    seen_batches: BTreeMap::new(),
                    settled_turns,
                },
            );
            Ok(new_id)
        })
    }

    fn put_blob(
        &self,
        bytes: Vec<u8>,
        mime: Arc<str>,
    ) -> BoxFuture<'static, Result<BlobRef, AgentFault>> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let hash = Blake3Hash::hash_bytes(&bytes);
            let size_bytes = bytes.len() as u64;
            lock_state(&state).blobs.insert(hash, bytes);
            Ok(BlobRef {
                hash,
                size_bytes,
                mime,
            })
        })
    }

    fn get_blob(
        &self,
        hash: Blake3Hash,
        offset: u64,
        limit: u64,
    ) -> BoxFuture<'static, Result<Vec<u8>, AgentFault>> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let state = lock_state(&state);
            match state.blobs.get(&hash) {
                Some(bytes) => {
                    let start = usize::try_from(offset)
                        .unwrap_or(bytes.len())
                        .min(bytes.len());
                    let len = usize::try_from(limit).unwrap_or(bytes.len());
                    let end = start.saturating_add(len).min(bytes.len());
                    Ok(bytes[start..end].to_vec())
                }
                None => Err(AgentFault::StoreIo {
                    message: format!("blob not found: {hash}"),
                }),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::num::NonZeroU64;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use std::sync::Arc;

    use rx_api::{SessionLogEvent, SessionStore, WriterLease};
    use rx_ir::{
        AgentEvent, AgentFault, BatchId, CancelReason, EventEnvelope, Seq, SessionId, TurnId,
        TurnOutcome, Usage,
    };
    use rx_state::{PureFoldState, SeqFold};

    use super::MemorySessionStore;

    fn poll_ready<F: Future>(fut: F) -> Option<F::Output> {
        let mut cx = Context::from_waker(Waker::noop());
        match pin!(fut).poll(&mut cx) {
            Poll::Ready(val) => Some(val),
            Poll::Pending => None,
        }
    }

    fn notice(sid: &SessionId, seq: u64, msg: &str) -> SessionLogEvent {
        SessionLogEvent {
            envelope: EventEnvelope {
                seq: Seq(seq),
                ts_ms: 100,
                session_id: sid.clone(),
                parent_session_id: None,
                turn_id: None,
                step_id: None,
                event: AgentEvent::Notice {
                    message: String::from(msg),
                },
            },
        }
    }

    #[test]
    fn append_rejects_unacquired_forged_leases_without_creating_phantom_sessions()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = MemorySessionStore::new();
        let sid = SessionId::new("ghost");
        let forged_epoch = NonZeroU64::new(1).ok_or("non-zero")?;
        let forged = WriterLease::new(sid.clone(), forged_epoch, 999, i64::MAX);
        let fold = SeqFold::new(sid.clone(), 1);
        let batch = fold.plan_batch(
            sid.clone(),
            1,
            BatchId([1; 16]),
            vec![notice(&sid, 0, "hi")],
            true,
        )?;

        let res = poll_ready(store.append(forged, batch)).ok_or("pending")?;
        assert!(matches!(res, Err(AgentFault::StoreConflict { .. })));
        assert!(!store.session_exists(&sid));
        Ok(())
    }

    #[test]
    fn append_enforces_epoch_fencing_exact_idempotency_conflict_detection_and_event_validation()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = MemorySessionStore::new();
        let sid = SessionId::new("s1");
        let lease1 = poll_ready(store.acquire_writer(sid.clone())).ok_or("pending")??;
        let mut fold = SeqFold::new(sid.clone(), lease1.epoch());

        // Batch A (seq 0..2)
        let batch_a = fold.plan_batch(
            sid.clone(),
            lease1.epoch(),
            BatchId([10; 16]),
            vec![notice(&sid, 0, "a0"), notice(&sid, 1, "a1")],
            true,
        )?;
        let rec_a =
            poll_ready(store.append(lease1.clone(), batch_a.clone())).ok_or("pending")??;
        assert_eq!(rec_a.new_head_seq, Seq(2));
        assert!(!rec_a.deduplicated);
        fold.commit_applied(rec_a.new_head_seq, batch_a.clone())?;

        // Batch B (seq 2..3)
        let batch_b = fold.plan_batch(
            sid.clone(),
            lease1.epoch(),
            BatchId([20; 16]),
            vec![notice(&sid, 2, "b2")],
            true,
        )?;
        let rec_b =
            poll_ready(store.append(lease1.clone(), batch_b.clone())).ok_or("pending")??;
        assert_eq!(rec_b.new_head_seq, Seq(3));
        fold.commit_applied(rec_b.new_head_seq, batch_b)?;

        // Late retry of Batch A MUST return Batch A's original committed head (Seq(2)), not Seq(3).
        let retry_a = poll_ready(store.append(lease1.clone(), batch_a)).ok_or("pending")??;
        assert_eq!(retry_a.new_head_seq, Seq(2));
        assert!(retry_a.deduplicated);

        // Reusing Batch A's BatchId with different payload/base_seq MUST fail as invariant error.
        let colliding = fold.plan_batch(
            sid.clone(),
            lease1.epoch(),
            BatchId([10; 16]),
            vec![notice(&sid, 3, "collision")],
            true,
        )?;
        let collide_res = poll_ready(store.append(lease1.clone(), colliding)).ok_or("pending")?;
        assert!(matches!(
            collide_res,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // Non-contiguous event seq and mismatched event session_id are rejected upfront
        // by `SeqFold::plan_batch` before an `AdmittedBatch` can even be minted.
        assert!(matches!(
            fold.plan_batch(
                sid.clone(),
                lease1.epoch(),
                BatchId([30; 16]),
                vec![notice(&sid, 99, "bad-seq")],
                true,
            ),
            Err(rx_state::FoldError::EventSeqMismatch { .. })
        ));
        let other_sid = SessionId::new("other");
        assert!(matches!(
            fold.plan_batch(
                sid.clone(),
                lease1.epoch(),
                BatchId([31; 16]),
                vec![notice(&other_sid, 3, "bad-sid")],
                true,
            ),
            Err(rx_state::FoldError::EventSessionMismatch { .. })
        ));

        // Cross-session lease vs AdmittedBatch mismatch is rejected by the store.
        let other_fold = SeqFold::new(other_sid.clone(), lease1.epoch());
        let other_batch = other_fold.plan_batch(
            other_sid.clone(),
            lease1.epoch(),
            BatchId([31; 16]),
            vec![notice(&other_sid, 0, "other-sess")],
            true,
        )?;
        let bad_sid_res = poll_ready(store.append(lease1.clone(), other_batch)).ok_or("pending")?;
        assert!(matches!(
            bad_sid_res,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // Acquiring a newer writer fences out lease1.
        let lease2 = poll_ready(store.acquire_writer(sid.clone())).ok_or("pending")??;
        assert!(lease2.epoch() > lease1.epoch());
        let stale_batch = fold.plan_batch(
            sid.clone(),
            lease1.epoch(),
            BatchId([32; 16]),
            vec![notice(&sid, 3, "stale")],
            true,
        )?;
        let stale_res = poll_ready(store.append(lease1, stale_batch)).ok_or("pending")?;
        assert!(matches!(stale_res, Err(AgentFault::StoreConflict { .. })));
        Ok(())
    }

    #[test]
    fn fork_validates_bounds_rewrites_identity_avoids_collisions_and_requires_fresh_lease()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = MemorySessionStore::new();
        let src = SessionId::new("root");
        let lease = poll_ready(store.acquire_writer(src.clone())).ok_or("pending")??;
        let fold = SeqFold::new(src.clone(), lease.epoch());
        let batch = fold.plan_batch(
            src.clone(),
            lease.epoch(),
            BatchId([1; 16]),
            vec![notice(&src, 0, "e0"), notice(&src, 1, "e1")],
            true,
        )?;
        let _ = poll_ready(store.append(lease, batch)).ok_or("pending")??;

        // Out-of-bounds `at_seq` MUST fail rather than silently clamping.
        let oob = poll_ready(store.fork(src.clone(), Seq(99))).ok_or("pending")?;
        assert!(matches!(
            oob,
            Err(AgentFault::StoreConflict {
                expected_seq: Seq(2)
            })
        ));

        // Pre-create `root-fork-1` so fork must skip it without overwriting.
        let existing_collision = SessionId::new("root-fork-1");
        let _ = poll_ready(store.acquire_writer(existing_collision.clone())).ok_or("pending")??;

        let forked_id = poll_ready(store.fork(src.clone(), Seq(1))).ok_or("pending")??;
        assert_ne!(forked_id, existing_collision);
        assert!(store.session_exists(&existing_collision));
        assert_eq!(store.fork_metadata(&forked_id), Some((src.clone(), Seq(1))));

        let forked_events =
            poll_ready(store.load(forked_id.clone(), Seq::ZERO)).ok_or("pending")??;
        assert_eq!(forked_events.len(), 1);
        assert_eq!(forked_events[0].envelope.session_id, forked_id);
        assert_eq!(forked_events[0].envelope.parent_session_id, Some(src));

        // Freshly forked session requires explicit `acquire_writer` before appending.
        let forged_epoch = NonZeroU64::new(1).ok_or("non-zero")?;
        let unacquired = WriterLease::new(forked_id.clone(), forged_epoch, 999, i64::MAX);
        let fork_fold = SeqFold::with_head(forked_id.clone(), 1, Seq(1));
        let bad_batch = fork_fold.plan_batch(
            forked_id.clone(),
            1,
            BatchId([2; 16]),
            vec![notice(&forked_id, 1, "nope")],
            true,
        )?;
        assert!(matches!(
            poll_ready(store.append(unacquired, bad_batch)).ok_or("pending")?,
            Err(AgentFault::StoreConflict { .. })
        ));

        // Blob put/get slice check.
        let blob = poll_ready(store.put_blob(b"abcdef".to_vec(), Arc::from("text/plain")))
            .ok_or("pending")??;
        let slice = poll_ready(store.get_blob(blob.hash, 2, 3)).ok_or("pending")??;
        assert_eq!(slice, b"cde");
        Ok(())
    }

    fn turn_ended(
        sid: &SessionId,
        seq: u64,
        turn_id: Option<TurnId>,
        outcome: TurnOutcome,
    ) -> SessionLogEvent {
        SessionLogEvent {
            envelope: EventEnvelope {
                seq: Seq(seq),
                ts_ms: 200,
                session_id: sid.clone(),
                parent_session_id: None,
                turn_id,
                step_id: None,
                event: AgentEvent::TurnEnded {
                    outcome,
                    usage: Usage::default(),
                },
            },
        }
    }

    #[test]
    fn append_enforces_per_turn_terminal_uniqueness_and_nested_fork_lineage()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = MemorySessionStore::new();
        let root = SessionId::new("root");
        let lease = poll_ready(store.acquire_writer(root.clone())).ok_or("pending")??;
        let mut fold = SeqFold::new(root.clone(), lease.epoch());

        // TurnEnded with `turn_id: None` and duplicate TurnEnded in one batch are rejected
        // upfront by `SeqFold::plan_batch` before an `AdmittedBatch` can even be minted.
        assert!(matches!(
            fold.plan_batch(
                root.clone(),
                lease.epoch(),
                BatchId([1; 16]),
                vec![turn_ended(&root, 0, None, TurnOutcome::Completed)],
                true,
            ),
            Err(rx_state::FoldError::MissingTurnIdForTerminal { index: 0 })
        ));
        assert!(matches!(
            fold.plan_batch(
                root.clone(),
                lease.epoch(),
                BatchId([2; 16]),
                vec![
                    turn_ended(&root, 0, Some(TurnId(1)), TurnOutcome::Completed),
                    turn_ended(&root, 1, Some(TurnId(1)), TurnOutcome::Completed),
                ],
                true,
            ),
            Err(rx_state::FoldError::DuplicateTurnEnded { turn_id: TurnId(1) })
        ));

        // Legitimate settlement of Turn 1.
        let settle_t1 = fold.plan_batch(
            root.clone(),
            lease.epoch(),
            BatchId([3; 16]),
            vec![turn_ended(
                &root,
                0,
                Some(TurnId(1)),
                TurnOutcome::Completed,
            )],
            true,
        )?;
        let r1 = poll_ready(store.append(lease.clone(), settle_t1.clone())).ok_or("pending")??;
        assert_eq!(r1.new_head_seq, Seq(1));
        assert!(!r1.deduplicated);

        // Equivalent retry with a regenerated BatchId (same base_seq/fsync/events) is idempotent
        // AND records the regenerated BatchId in `seen_batches` so later conflicting reuse fails.
        let retry_regen = fold.plan_batch(
            root.clone(),
            lease.epoch(),
            BatchId([4; 16]),
            vec![turn_ended(
                &root,
                0,
                Some(TurnId(1)),
                TurnOutcome::Completed,
            )],
            true,
        )?;
        let r_dup =
            poll_ready(store.append(lease.clone(), retry_regen.clone())).ok_or("pending")??;
        assert_eq!(r_dup.new_head_seq, Seq(1));
        assert!(r_dup.deduplicated);

        // Re-sending the same regenerated BatchId identically remains deduplicated.
        let r_dup2 = poll_ready(store.append(lease.clone(), retry_regen)).ok_or("pending")??;
        assert_eq!(r_dup2.new_head_seq, Seq(1));
        assert!(r_dup2.deduplicated);

        // Reusing regenerated BatchId [4; 16] for an unrelated batch at seq 1 MUST fail closed!
        let conflicting_reuse_fold = SeqFold::with_head(root.clone(), lease.epoch(), Seq(1));
        let conflict_reuse = conflicting_reuse_fold.plan_batch(
            root.clone(),
            lease.epoch(),
            BatchId([4; 16]),
            vec![notice(&root, 1, "conflicting-reuse-of-regen-batch-id")],
            true,
        )?;
        assert!(matches!(
            poll_ready(store.append(lease.clone(), conflict_reuse)).ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));
        assert_eq!(
            poll_ready(store.load(root.clone(), Seq::ZERO))
                .ok_or("pending")??
                .len(),
            1
        );

        // Another distinct regenerated BatchId [9; 16] also deduplicates and is recorded.
        let retry_regen_c = fold.plan_batch(
            root.clone(),
            lease.epoch(),
            BatchId([9; 16]),
            vec![turn_ended(
                &root,
                0,
                Some(TurnId(1)),
                TurnOutcome::Completed,
            )],
            true,
        )?;
        let r_dup_c = poll_ready(store.append(lease.clone(), retry_regen_c)).ok_or("pending")??;
        assert_eq!(r_dup_c.new_head_seq, Seq(1));
        assert!(r_dup_c.deduplicated);
        let conflict_reuse_c = conflicting_reuse_fold.plan_batch(
            root.clone(),
            lease.epoch(),
            BatchId([9; 16]),
            vec![notice(&root, 1, "conflicting-reuse-c")],
            true,
        )?;
        assert!(matches!(
            poll_ready(store.append(lease.clone(), conflict_reuse_c)).ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // Conflicting TurnOutcome for already-settled Turn 1 with a different BatchId MUST fail.
        let conflict_same_seq = fold.plan_batch(
            root.clone(),
            lease.epoch(),
            BatchId([5; 16]),
            vec![turn_ended(
                &root,
                0,
                Some(TurnId(1)),
                TurnOutcome::Cancelled(CancelReason::UserAbort),
            )],
            true,
        )?;
        assert!(matches!(
            poll_ready(store.append(lease.clone(), conflict_same_seq)).ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        fold.commit_applied(r1.new_head_seq, settle_t1)?;

        // Committed fold rejects re-settling Turn 1 upfront; even a stale fold that missed
        // settled_turns is rejected by the store's per-(session_id, turn_id) uniqueness guard.
        assert!(matches!(
            fold.plan_batch(
                root.clone(),
                lease.epoch(),
                BatchId([6; 16]),
                vec![turn_ended(
                    &root,
                    1,
                    Some(TurnId(1)),
                    TurnOutcome::Completed,
                )],
                true,
            ),
            Err(rx_state::FoldError::TurnAlreadySettled { turn_id: TurnId(1) })
        ));
        let stale_fold = SeqFold::with_head(root.clone(), lease.epoch(), Seq(1));
        let second_t1 = stale_fold.plan_batch(
            root.clone(),
            lease.epoch(),
            BatchId([6; 16]),
            vec![turn_ended(
                &root,
                1,
                Some(TurnId(1)),
                TurnOutcome::Completed,
            )],
            true,
        )?;
        assert!(matches!(
            poll_ready(store.append(lease.clone(), second_t1)).ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // Nested forks `root -> fork1 -> fork2` MUST update parent_session_id to immediate parent
        // and inherit settled turns from the copied prefix.
        let fork1 = poll_ready(store.fork(root.clone(), Seq(1))).ok_or("pending")??;
        assert_eq!(store.fork_metadata(&fork1), Some((root.clone(), Seq(1))));
        let f1_lease = poll_ready(store.acquire_writer(fork1.clone())).ok_or("pending")??;
        let f1_fold = SeqFold::with_head(fork1.clone(), f1_lease.epoch(), Seq(1));

        // Fork1 inherited settled Turn 1, so attempting to settle Turn 1 again MUST fail.
        let dup_inherited = f1_fold.plan_batch(
            fork1.clone(),
            f1_lease.epoch(),
            BatchId([7; 16]),
            vec![turn_ended(
                &fork1,
                1,
                Some(TurnId(1)),
                TurnOutcome::Completed,
            )],
            true,
        )?;
        assert!(matches!(
            poll_ready(store.append(f1_lease.clone(), dup_inherited)).ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // Append a new event to fork1, then fork fork1 -> fork2.
        let f1_extra = f1_fold.plan_batch(
            fork1.clone(),
            f1_lease.epoch(),
            BatchId([8; 16]),
            vec![notice(&fork1, 1, "fork1-extra")],
            true,
        )?;
        let _ = poll_ready(store.append(f1_lease, f1_extra)).ok_or("pending")??;

        let fork2 = poll_ready(store.fork(fork1.clone(), Seq(2))).ok_or("pending")??;
        assert_eq!(store.fork_metadata(&fork2), Some((fork1.clone(), Seq(2))));
        let f2_events = poll_ready(store.load(fork2.clone(), Seq::ZERO)).ok_or("pending")??;
        assert_eq!(f2_events.len(), 2);
        for ev in &f2_events {
            assert_eq!(ev.envelope.session_id, fork2);
            assert_eq!(ev.envelope.parent_session_id, Some(fork1.clone()));
        }
        Ok(())
    }

    #[test]
    fn multi_terminal_regenerated_batch_retry_is_idempotent_and_conflicts_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = MemorySessionStore::new();
        let sid = SessionId::new("sess-multi-term");
        let lease = poll_ready(store.acquire_writer(sid.clone())).ok_or("pending")??;
        let mut fold = SeqFold::new(sid.clone(), lease.epoch());

        let events = vec![
            turn_ended(&sid, 0, Some(TurnId(1)), TurnOutcome::Completed),
            turn_ended(&sid, 1, Some(TurnId(2)), TurnOutcome::Completed),
        ];
        let b1 = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([31; 16]),
            events.clone(),
            true,
        )?;
        let r1 = poll_ready(store.append(lease.clone(), b1.clone())).ok_or("pending")??;
        assert_eq!(r1.new_head_seq, Seq(2));
        assert!(!r1.deduplicated);
        fold.commit_applied(r1.new_head_seq, b1)?;

        // 1. Exact retry with a regenerated BatchId MUST deduplicate and record the new BatchId alias.
        let retry_fold = SeqFold::new(sid.clone(), lease.epoch());
        let b1_regen = retry_fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([32; 16]),
            events.clone(),
            true,
        )?;
        let r1_regen = poll_ready(store.append(lease.clone(), b1_regen)).ok_or("pending")??;
        assert_eq!(r1_regen.new_head_seq, Seq(2));
        assert!(r1_regen.deduplicated);

        // 2. Conflicting reuse of the regenerated BatchId MUST fail closed.
        let conflicting_reuse = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([32; 16]),
            vec![notice(&sid, 2, "different-payload")],
            true,
        )?;
        assert!(matches!(
            poll_ready(store.append(lease.clone(), conflicting_reuse)).ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // 3. Strict subset retry (only Turn 1) with regenerated BatchId MUST fail closed.
        let subset_retry = retry_fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([33; 16]),
            vec![turn_ended(&sid, 0, Some(TurnId(1)), TurnOutcome::Completed)],
            true,
        )?;
        assert!(matches!(
            poll_ready(store.append(lease.clone(), subset_retry)).ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // 4. Mixed already-settled Turn 1 + new Turn 3 MUST fail closed.
        let mixed_retry = retry_fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([34; 16]),
            vec![
                turn_ended(&sid, 0, Some(TurnId(1)), TurnOutcome::Completed),
                turn_ended(&sid, 1, Some(TurnId(3)), TurnOutcome::Completed),
            ],
            true,
        )?;
        assert!(matches!(
            poll_ready(store.append(lease.clone(), mixed_retry)).ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // 5. Commit Turn 3 in a second batch, then try a regenerated batch referencing Turn 2 + Turn 3
        //    (from two different original batches) -> MUST fail closed.
        let b2 = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([35; 16]),
            vec![turn_ended(&sid, 2, Some(TurnId(3)), TurnOutcome::Completed)],
            true,
        )?;
        let r2 = poll_ready(store.append(lease.clone(), b2.clone())).ok_or("pending")??;
        fold.commit_applied(r2.new_head_seq, b2)?;

        let cross_origin_fold = SeqFold::with_head(sid.clone(), lease.epoch(), Seq(1));
        let cross_origin = cross_origin_fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([36; 16]),
            vec![
                turn_ended(&sid, 1, Some(TurnId(2)), TurnOutcome::Completed),
                turn_ended(&sid, 2, Some(TurnId(3)), TurnOutcome::Completed),
            ],
            true,
        )?;
        assert!(matches!(
            poll_ready(store.append(lease, cross_origin)).ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));

        // 6. Forked session inherits settled Turn 1 & Turn 2 with origin None -> regenerated retry fails closed.
        let fork = poll_ready(store.fork(sid, Seq(2))).ok_or("pending")??;
        let f_lease = poll_ready(store.acquire_writer(fork.clone())).ok_or("pending")??;
        let f_retry_fold = SeqFold::new(fork.clone(), f_lease.epoch());
        let f_retry = f_retry_fold.plan_batch(
            fork.clone(),
            f_lease.epoch(),
            BatchId([37; 16]),
            vec![
                turn_ended(&fork, 0, Some(TurnId(1)), TurnOutcome::Completed),
                turn_ended(&fork, 1, Some(TurnId(2)), TurnOutcome::Completed),
            ],
            true,
        )?;
        assert!(matches!(
            poll_ready(store.append(f_lease, f_retry)).ok_or("pending")?,
            Err(AgentFault::InternalInvariant { .. })
        ));
        Ok(())
    }

    #[test]
    fn session_store_futures_are_lazy_and_have_no_side_effects_when_dropped_unpolled()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = MemorySessionStore::new();
        let sid = SessionId::new("lazy-sess");

        // 1. acquire_writer dropped unpolled must not create session or advance epoch/lease_id.
        drop(store.acquire_writer(sid.clone()));
        assert!(!store.session_exists(&sid));
        let lease = poll_ready(store.acquire_writer(sid.clone())).ok_or("pending")??;
        assert_eq!(lease.epoch(), 1);
        assert_eq!(lease.lease_id(), 1);

        // 2. append dropped unpolled must not append or consume armed fail_next_append.
        let fold = SeqFold::new(sid.clone(), lease.epoch());
        let batch = fold.plan_batch(
            sid.clone(),
            lease.epoch(),
            BatchId([77; 16]),
            vec![notice(&sid, 0, "lazy-event")],
            true,
        )?;
        store.fail_next_append(AgentFault::StoreIo {
            message: String::from("armed-fault"),
        });
        drop(store.append(lease.clone(), batch.clone()));
        assert!(
            poll_ready(store.load(sid.clone(), Seq::ZERO))
                .ok_or("pending")??
                .is_empty()
        );
        // Armed fault is still intact until an append future is actually polled.
        assert!(matches!(
            poll_ready(store.append(lease.clone(), batch.clone())).ok_or("pending")?,
            Err(AgentFault::StoreIo { .. })
        ));

        // 3. load created BEFORE an append observes the event once polled AFTER the append.
        let load_fut = store.load(sid.clone(), Seq::ZERO);
        let _ = poll_ready(store.append(lease, batch)).ok_or("pending")??;
        let loaded = poll_ready(load_fut).ok_or("pending")??;
        assert_eq!(loaded.len(), 1);

        // 4. fork dropped unpolled must not create a forked session or advance fork counter.
        drop(store.fork(sid.clone(), Seq(1)));
        assert!(!store.session_exists(&SessionId::new("lazy-sess-fork-1")));
        let fork_id = poll_ready(store.fork(sid, Seq(1))).ok_or("pending")??;
        assert_eq!(fork_id, SessionId::new("lazy-sess-fork-1"));

        // 5. put_blob dropped unpolled must not insert; get_blob created before put_blob sees
        //    the blob only when polled after put_blob executes.
        let payload = b"lazy-blob".to_vec();
        let hash = rx_ir::Blake3Hash::hash_bytes(&payload);
        drop(store.put_blob(payload.clone(), Arc::from("application/octet-stream")));
        assert!(matches!(
            poll_ready(store.get_blob(hash, 0, 16)).ok_or("pending")?,
            Err(AgentFault::StoreIo { .. })
        ));
        let get_fut = store.get_blob(hash, 0, 16);
        let put_ref = poll_ready(store.put_blob(payload.clone(), Arc::from("text/plain")))
            .ok_or("pending")??;
        assert_eq!(put_ref.hash, hash);
        assert_eq!(poll_ready(get_fut).ok_or("pending")??, payload);
        Ok(())
    }
}
