use alloc::{collections::BTreeSet, vec::Vec};
use rx_ir::{AgentEvent, BatchId, EventEnvelope, Seq, SessionId, TurnId};
use thiserror::Error;

/// Metadata contract required on every log event admitted through two-phase folding.
/// Ensures [`SeqFold`] validates per-event session ownership, sequence continuity, and unique
/// terminal turn settlement BEFORE minting an [`AdmittedBatch`].
pub trait LogEvent {
    fn session_id(&self) -> &SessionId;
    fn seq(&self) -> Seq;
    fn turn_id(&self) -> Option<TurnId>;
    fn is_turn_ended(&self) -> bool;
}

impl LogEvent for EventEnvelope {
    fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    fn seq(&self) -> Seq {
        self.seq
    }

    fn turn_id(&self) -> Option<TurnId> {
        self.turn_id
    }

    fn is_turn_ended(&self) -> bool {
        matches!(self.event, AgentEvent::TurnEnded { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum FoldError {
    #[error("cannot plan an empty event batch")]
    EmptyBatch,
    #[error("session id mismatch: expected {}, got {}", expected.as_str(), actual.as_str())]
    SessionMismatch {
        expected: SessionId,
        actual: SessionId,
    },
    #[error(
        "event[{index}] session id mismatch: expected {}, got {}",
        expected.as_str(),
        actual.as_str()
    )]
    EventSessionMismatch {
        index: usize,
        expected: SessionId,
        actual: SessionId,
    },
    #[error("sequence mismatch: expected {}, got {}", expected.0, actual.0)]
    SeqMismatch { expected: Seq, actual: Seq },
    #[error("event[{index}] sequence mismatch: expected {}, got {}", expected.0, actual.0)]
    EventSeqMismatch {
        index: usize,
        expected: Seq,
        actual: Seq,
    },
    #[error("sequence overflow")]
    SeqOverflow,
    #[error("writer epoch regressed: expected >= {expected}, got {actual}")]
    EpochMismatch { expected: u64, actual: u64 },
    #[error("event[{index}] TurnEnded must carry a TurnId")]
    MissingTurnIdForTerminal { index: usize },
    #[error("duplicate TurnEnded for turn {:?} within a single batch", turn_id)]
    DuplicateTurnEnded { turn_id: TurnId },
    #[error("turn {:?} is already settled in this session", turn_id)]
    TurnAlreadySettled { turn_id: TurnId },
    #[error("event[{index}] metadata mutated between admission and commit")]
    EventMetadataMutated { index: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PlannedEventMeta {
    seq: Seq,
    turn_id: Option<TurnId>,
    is_turn_ended: bool,
}

/// Sealed, validated event batch produced exclusively by two-phase state folding inside `rx-state`.
/// Intentionally does NOT implement `Deserialize` so unvalidated batches cannot enter `SessionStore`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedBatch<E> {
    session_id: SessionId,
    base_seq: Seq,
    writer_epoch: u64,
    batch_id: BatchId,
    events: Vec<E>,
    planned_meta: Vec<PlannedEventMeta>,
    requires_fsync: bool,
    _seal: (),
}

impl<E> AdmittedBatch<E> {
    fn new_admitted(
        session_id: SessionId,
        base_seq: Seq,
        writer_epoch: u64,
        batch_id: BatchId,
        events: Vec<E>,
        planned_meta: Vec<PlannedEventMeta>,
        requires_fsync: bool,
    ) -> Self {
        Self {
            session_id,
            base_seq,
            writer_epoch,
            batch_id,
            events,
            planned_meta,
            requires_fsync,
            _seal: (),
        }
    }

    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    pub fn base_seq(&self) -> Seq {
        self.base_seq
    }

    pub fn writer_epoch(&self) -> u64 {
        self.writer_epoch
    }

    pub fn batch_id(&self) -> &BatchId {
        &self.batch_id
    }

    pub fn events(&self) -> &[E] {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn expected_head_seq(&self) -> Result<Seq, FoldError> {
        let count = u64::try_from(self.events.len()).map_err(|_| FoldError::SeqOverflow)?;
        self.base_seq
            .0
            .checked_add(count)
            .map(Seq)
            .ok_or(FoldError::SeqOverflow)
    }

    pub fn requires_fsync(&self) -> bool {
        self.requires_fsync
    }
}

/// Two-phase split-brain-free fold contract:
/// 1. `plan_batch(&self, ...)` validates against current in-memory state WITHOUT mutating it.
/// 2. Durable store persists the `AdmittedBatch` and returns the new head `Seq`.
/// 3. `commit_applied(&mut self, new_head_seq, batch)` advances in-memory state only after commit.
pub trait PureFoldState<E> {
    type Error;

    fn next_seq(&self) -> Seq;

    fn plan_batch(
        &self,
        session_id: SessionId,
        writer_epoch: u64,
        batch_id: BatchId,
        events: Vec<E>,
        requires_fsync: bool,
    ) -> Result<AdmittedBatch<E>, Self::Error>;

    fn commit_applied(
        &mut self,
        new_head_seq: Seq,
        batch: AdmittedBatch<E>,
    ) -> Result<(), Self::Error>;
}

/// Sequence- and invariant-validating two-phase fold used by core tests and built upon by full `SessionFold`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeqFold<E: LogEvent> {
    session_id: SessionId,
    head_seq: Seq,
    writer_epoch: u64,
    applied: Vec<E>,
    settled_turns: BTreeSet<TurnId>,
}

impl<E: LogEvent> SeqFold<E> {
    pub fn new(session_id: SessionId, writer_epoch: u64) -> Self {
        Self::with_head(session_id, writer_epoch, Seq::ZERO)
    }

    pub fn with_head(session_id: SessionId, writer_epoch: u64, head_seq: Seq) -> Self {
        Self::with_head_and_settled(session_id, writer_epoch, head_seq, core::iter::empty())
    }

    pub fn with_head_and_settled(
        session_id: SessionId,
        writer_epoch: u64,
        head_seq: Seq,
        settled_turns: impl IntoIterator<Item = TurnId>,
    ) -> Self {
        Self {
            session_id,
            head_seq,
            writer_epoch,
            applied: Vec::new(),
            settled_turns: settled_turns.into_iter().collect(),
        }
    }

    pub fn applied(&self) -> &[E] {
        &self.applied
    }

    pub fn writer_epoch(&self) -> u64 {
        self.writer_epoch
    }

    pub fn settled_turns(&self) -> &BTreeSet<TurnId> {
        &self.settled_turns
    }
}

impl<E: LogEvent> PureFoldState<E> for SeqFold<E> {
    type Error = FoldError;

    fn next_seq(&self) -> Seq {
        self.head_seq
    }

    fn plan_batch(
        &self,
        session_id: SessionId,
        writer_epoch: u64,
        batch_id: BatchId,
        events: Vec<E>,
        requires_fsync: bool,
    ) -> Result<AdmittedBatch<E>, Self::Error> {
        if events.is_empty() {
            return Err(FoldError::EmptyBatch);
        }
        if session_id != self.session_id {
            return Err(FoldError::SessionMismatch {
                expected: self.session_id.clone(),
                actual: session_id,
            });
        }
        if writer_epoch < self.writer_epoch {
            return Err(FoldError::EpochMismatch {
                expected: self.writer_epoch,
                actual: writer_epoch,
            });
        }

        let mut batch_terminals = BTreeSet::new();
        let mut planned_meta = Vec::with_capacity(events.len());
        for (index, ev) in events.iter().enumerate() {
            if ev.session_id() != &self.session_id {
                return Err(FoldError::EventSessionMismatch {
                    index,
                    expected: self.session_id.clone(),
                    actual: ev.session_id().clone(),
                });
            }
            let expected_seq = self
                .head_seq
                .0
                .checked_add(index as u64)
                .map(Seq)
                .ok_or(FoldError::SeqOverflow)?;
            let ev_seq = ev.seq();
            if ev_seq != expected_seq {
                return Err(FoldError::EventSeqMismatch {
                    index,
                    expected: expected_seq,
                    actual: ev_seq,
                });
            }
            let ev_turn_id = ev.turn_id();
            let ev_is_terminal = ev.is_turn_ended();
            if ev_is_terminal {
                let Some(turn_id) = ev_turn_id else {
                    return Err(FoldError::MissingTurnIdForTerminal { index });
                };
                if !batch_terminals.insert(turn_id) {
                    return Err(FoldError::DuplicateTurnEnded { turn_id });
                }
                if self.settled_turns.contains(&turn_id) {
                    return Err(FoldError::TurnAlreadySettled { turn_id });
                }
            }
            planned_meta.push(PlannedEventMeta {
                seq: ev_seq,
                turn_id: ev_turn_id,
                is_turn_ended: ev_is_terminal,
            });
        }

        let batch = AdmittedBatch::new_admitted(
            session_id,
            self.head_seq,
            writer_epoch,
            batch_id,
            events,
            planned_meta,
            requires_fsync,
        );
        let _ = batch.expected_head_seq()?;
        Ok(batch)
    }

    fn commit_applied(
        &mut self,
        new_head_seq: Seq,
        batch: AdmittedBatch<E>,
    ) -> Result<(), Self::Error> {
        if batch.events.is_empty() {
            return Err(FoldError::EmptyBatch);
        }
        if batch.session_id != self.session_id {
            return Err(FoldError::SessionMismatch {
                expected: self.session_id.clone(),
                actual: batch.session_id,
            });
        }
        if batch.base_seq != self.head_seq {
            return Err(FoldError::SeqMismatch {
                expected: self.head_seq,
                actual: batch.base_seq,
            });
        }
        if batch.writer_epoch < self.writer_epoch {
            return Err(FoldError::EpochMismatch {
                expected: self.writer_epoch,
                actual: batch.writer_epoch,
            });
        }
        let expected_head = batch.expected_head_seq()?;
        if new_head_seq != expected_head {
            return Err(FoldError::SeqMismatch {
                expected: expected_head,
                actual: new_head_seq,
            });
        }
        if batch.events.len() != batch.planned_meta.len() {
            return Err(FoldError::EventMetadataMutated { index: 0 });
        }

        let mut new_terminals = BTreeSet::new();
        for (index, (ev, planned)) in batch
            .events
            .iter()
            .zip(batch.planned_meta.iter())
            .enumerate()
        {
            if ev.session_id() != &self.session_id {
                return Err(FoldError::EventSessionMismatch {
                    index,
                    expected: self.session_id.clone(),
                    actual: ev.session_id().clone(),
                });
            }
            let expected_seq = self
                .head_seq
                .0
                .checked_add(index as u64)
                .map(Seq)
                .ok_or(FoldError::SeqOverflow)?;
            let ev_seq = ev.seq();
            if ev_seq != expected_seq {
                return Err(FoldError::EventSeqMismatch {
                    index,
                    expected: expected_seq,
                    actual: ev_seq,
                });
            }
            let ev_turn_id = ev.turn_id();
            let ev_is_terminal = ev.is_turn_ended();
            if ev_seq != planned.seq
                || ev_turn_id != planned.turn_id
                || ev_is_terminal != planned.is_turn_ended
            {
                return Err(FoldError::EventMetadataMutated { index });
            }
            if ev_is_terminal {
                let Some(turn_id) = ev_turn_id else {
                    return Err(FoldError::MissingTurnIdForTerminal { index });
                };
                if !new_terminals.insert(turn_id) {
                    return Err(FoldError::DuplicateTurnEnded { turn_id });
                }
                if self.settled_turns.contains(&turn_id) {
                    return Err(FoldError::TurnAlreadySettled { turn_id });
                }
            }
        }

        self.head_seq = new_head_seq;
        self.writer_epoch = batch.writer_epoch;
        self.settled_turns.extend(new_terminals);
        self.applied.extend(batch.events);
        Ok(())
    }
}
