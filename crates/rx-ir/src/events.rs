use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    content::{ContentPart, ToolStatus, Usage},
    ids::{
        AgentId, ApprovalRequestId, CallId, EffectHash, ModelId, Seq, SessionId, StepId, ToolName,
        TurnId,
    },
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolTarget {
    Path(String),
    Command { program: String, cwd: String },
    Pattern { pattern: String, root: String },
    External { server: String, tool: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub seq: Seq,
    pub ts_ms: i64,
    pub session_id: SessionId,
    pub parent_session_id: Option<SessionId>,
    pub turn_id: Option<TurnId>,
    pub step_id: Option<StepId>,
    pub event: AgentEvent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentEvent {
    TurnStarted {
        model: ModelId,
    },
    StepStarted,
    TextDelta {
        delta: String,
    },
    ReasoningDelta {
        delta: String,
    },
    ToolPlanned {
        call_id: CallId,
        tool: ToolName,
        target: ToolTarget,
        effect_hash: EffectHash,
    },
    PermissionRequested {
        request_id: ApprovalRequestId,
        call_id: CallId,
        effect_hash: EffectHash,
        summary: String,
    },
    PermissionDecided {
        request_id: ApprovalRequestId,
        approved: bool,
    },
    ToolStarted {
        call_id: CallId,
        target: ToolTarget,
    },
    ToolOutputChunk {
        call_id: CallId,
        text: String,
        truncated: bool,
    },
    ToolFinished {
        call_id: CallId,
        status: ToolStatus,
        duration_ms: u64,
    },
    RetryScheduled {
        attempt: u32,
        delay_ms: u64,
        reason: String,
    },
    CompactionStarted {
        trigger: String,
    },
    CompactionFinished {
        before_tokens: u64,
        after_tokens: u64,
        lint_warnings: u32,
    },
    UsageReported {
        usage: Usage,
    },
    SubagentSpawned {
        child_id: AgentId,
        isolation: String,
    },
    SubagentFinished {
        child_id: AgentId,
        summary: String,
    },
    Notice {
        message: String,
    },
    ErrorOccurred {
        fault: AgentFault,
    },
    TurnEnded {
        outcome: TurnOutcome,
        usage: Usage,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CancelReason {
    UserAbort,
    Timeout,
    BudgetExhausted,
    ParentCancelled,
    Preempted,
    Shutdown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentCommand {
    Submit {
        parts: Vec<ContentPart>,
    },
    Steer {
        text: String,
    },
    Cancel {
        reason: CancelReason,
        keep_partial: bool,
    },
    RespondApproval {
        request_id: ApprovalRequestId,
        approve: bool,
        remember_session: bool,
    },
    RequestYield,
    Shutdown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TurnOutcome {
    Completed,
    Cancelled(CancelReason),
    Yielded,
    MaxSteps,
    BudgetExhausted,
    Failed(AgentFault),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Error)]
pub enum AgentFault {
    #[error("provider fault (status={status:?}, code={code}, retryable={retryable})")]
    Provider {
        status: Option<u16>,
        code: String,
        retryable: bool,
    },
    #[error("context overflow (estimated={estimated_tokens}, limit={limit})")]
    ContextOverflow { estimated_tokens: u64, limit: u64 },
    #[error("policy denied: {reason}")]
    PolicyDenied { reason: String },
    #[error("sandbox unavailable: {reason}")]
    SandboxUnavailable { reason: String },
    #[error("session store sequence conflict (expected_seq={})", expected_seq.0)]
    StoreConflict { expected_seq: Seq },
    #[error("session store I/O error: {message}")]
    StoreIo { message: String },
    #[error("tool execution error: {message}")]
    ToolExecution { message: String },
    #[error("internal invariant violated: {message}")]
    InternalInvariant { message: String },
}
