use core::num::NonZeroU64;
use std::sync::Arc;

use rx_ir::{AgentFault, Blake3Hash, BlobRef, EventEnvelope, Seq, SessionId, TurnId};
use rx_state::{AdmittedBatch, LogEvent};
use serde::{Deserialize, Serialize};

use crate::async_ext::{BoxFuture, MaybeSend, MaybeSync};

/// Fencing lease issued by `SessionStore::acquire_writer`. `NonZeroU64` epoch makes unleased
/// `epoch == 0` unrepresentable at compile time, and `lease_id` identifies the specific grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterLease {
    session_id: SessionId,
    epoch: NonZeroU64,
    lease_id: u64,
    expires_at_ms: i64,
}

impl WriterLease {
    pub fn new(
        session_id: SessionId,
        epoch: NonZeroU64,
        lease_id: u64,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            session_id,
            epoch,
            lease_id,
            expires_at_ms,
        }
    }

    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.get()
    }

    pub fn epoch_nonzero(&self) -> NonZeroU64 {
        self.epoch
    }

    pub fn lease_id(&self) -> u64 {
        self.lease_id
    }

    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppendReceipt {
    pub new_head_seq: Seq,
    pub deduplicated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLogEvent {
    pub envelope: EventEnvelope,
}

impl LogEvent for SessionLogEvent {
    fn session_id(&self) -> &SessionId {
        self.envelope.session_id()
    }

    fn seq(&self) -> Seq {
        self.envelope.seq()
    }

    fn turn_id(&self) -> Option<TurnId> {
        self.envelope.turn_id()
    }

    fn is_turn_ended(&self) -> bool {
        self.envelope.is_turn_ended()
    }
}

pub trait SessionStore: MaybeSend + MaybeSync {
    fn acquire_writer(
        &self,
        session_id: SessionId,
    ) -> BoxFuture<'static, Result<WriterLease, AgentFault>>;

    fn append(
        &self,
        lease: WriterLease,
        batch: AdmittedBatch<SessionLogEvent>,
    ) -> BoxFuture<'static, Result<AppendReceipt, AgentFault>>;

    fn load(
        &self,
        session_id: SessionId,
        after: Seq,
    ) -> BoxFuture<'static, Result<Vec<SessionLogEvent>, AgentFault>>;

    fn fork(
        &self,
        source: SessionId,
        at_seq: Seq,
    ) -> BoxFuture<'static, Result<SessionId, AgentFault>>;

    fn put_blob(
        &self,
        bytes: Vec<u8>,
        mime: Arc<str>,
    ) -> BoxFuture<'static, Result<BlobRef, AgentFault>>;

    fn get_blob(
        &self,
        hash: Blake3Hash,
        offset: u64,
        limit: u64,
    ) -> BoxFuture<'static, Result<Vec<u8>, AgentFault>>;
}
