use std::sync::Arc;

use rx_ir::{
    AgentFault, ApprovalRequestId, CallId, ExecutionPlacement, PermissionMode, SessionId, TurnId,
};

use crate::{
    async_ext::{BoxFuture, MaybeSend, MaybeSync},
    cancel::CancelToken,
    tool::{ApprovalTicket, BoundToolPlan},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionContext {
    pub session_id: SessionId,
    pub turn_id: TurnId,
    pub call_id: CallId,
    pub writer_epoch: u64,
    pub now_mono_ms: u64,
    pub mode: PermissionMode,
    pub placement: ExecutionPlacement,
    pub workspace_root: String,
}

#[derive(Debug)]
pub enum PermissionVerdict {
    Allow(ApprovalTicket),
    Deny {
        reason: String,
    },
    Hold {
        request_id: ApprovalRequestId,
        summary: String,
    },
    /// Fail-Closed verdict when an enforced sandbox or required policy verifier is unavailable.
    Unavailable {
        reason: String,
    },
}

pub trait PermissionGate: MaybeSend + MaybeSync {
    fn admit(
        &self,
        plan: Arc<BoundToolPlan>,
        ctx: PermissionContext,
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>>;
}
