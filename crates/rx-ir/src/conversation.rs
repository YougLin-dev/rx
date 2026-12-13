use alloc::{collections::BTreeSet, string::String, vec::Vec};
use thiserror::Error;

use crate::{
    content::{
        ArgIntegrity, AssistantPart, AssistantStep, CompactionBlock, ContentPart, ToolResult,
        ToolStatus, WireTurn,
    },
    ids::{CallId, NonEmptyVec},
};

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum HistoryError {
    #[error("tool arguments exceed maximum size ({len} bytes)")]
    ToolArgsTooLarge { len: usize },
    #[error("provider replay payload exceeds maximum size ({len} bytes)")]
    ProviderReplayTooLarge { len: usize },
    #[error("provider replay JSON nesting depth exceeds maximum ({max_depth})")]
    ProviderReplayNestingTooDeep { max_depth: usize },
    #[error("failed to serialize provider replay payload")]
    ProviderReplayEncodingFailed,
    #[error("invalid JSON payload: {message}")]
    InvalidJson { message: String },
    #[error("duplicate local tool call id in assistant step: {}", .0.as_str())]
    DuplicateToolCallId(CallId),
    #[error("tool results do not match expected local tool call ids 1:1")]
    ToolPairingMismatch,
    #[error("tool results batch cannot be empty")]
    EmptyToolResults,
    #[error("stream-truncated tool call cannot be executed: {}", .0.as_str())]
    TruncatedToolCallCannotExecute(CallId),
}

/// Conversation state where all local tool calls have matching tool results.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Conversation {
    turns: Vec<WireTurn>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PushOutcome {
    Complete(Conversation),
    AwaitTools(PendingTools),
}

/// Typestate proving an assistant step requested one or more local tool calls that MUST be
/// resolved 1:1 before any further user, compaction, or assistant turns can be pushed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingTools {
    conversation: Conversation,
    expected_calls: BTreeSet<CallId>,
}

impl Conversation {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn turns(&self) -> &[WireTurn] {
        &self.turns
    }

    pub fn push_user(mut self, parts: Vec<ContentPart>) -> Self {
        self.turns.push(WireTurn::User { parts });
        self
    }

    pub fn push_compaction(mut self, block: CompactionBlock) -> Self {
        self.turns.push(WireTurn::Compaction(block));
        self
    }

    /// Pushes an assistant step. On validation error, returns `(HistoryError, self)`
    /// without mutating or destroying the conversation history.
    pub fn push_assistant(
        mut self,
        step: AssistantStep,
    ) -> Result<PushOutcome, (HistoryError, Self)> {
        let mut expected = BTreeSet::new();
        for part in &step.parts {
            if let AssistantPart::LocalToolCall(call) = part {
                if call.integrity == ArgIntegrity::StreamTruncated {
                    return Err((
                        HistoryError::TruncatedToolCallCannotExecute(call.id.clone()),
                        self,
                    ));
                }
                if !expected.insert(call.id.clone()) {
                    return Err((HistoryError::DuplicateToolCallId(call.id.clone()), self));
                }
            }
        }
        self.turns.push(WireTurn::Assistant(step));
        if expected.is_empty() {
            Ok(PushOutcome::Complete(self))
        } else {
            Ok(PushOutcome::AwaitTools(PendingTools {
                conversation: self,
                expected_calls: expected,
            }))
        }
    }
}

impl PendingTools {
    pub fn expected_calls(&self) -> &BTreeSet<CallId> {
        &self.expected_calls
    }

    /// Resolves all pending tool calls 1:1. On pairing mismatch, returns `(HistoryError, self)`
    /// so callers can inspect or recover without having pre-cloned the entire conversation.
    pub fn resolve(
        mut self,
        results: NonEmptyVec<ToolResult>,
    ) -> Result<Conversation, (HistoryError, Self)> {
        let got: BTreeSet<CallId> = results
            .as_slice()
            .iter()
            .map(|r| r.call_id.clone())
            .collect();
        if got != self.expected_calls || got.len() != results.len() {
            return Err((HistoryError::ToolPairingMismatch, self));
        }
        self.conversation.turns.push(WireTurn::ToolResults(results));
        Ok(self.conversation)
    }

    pub fn synthesize_unfinished(self, status: ToolStatus, reason: &str) -> Conversation {
        let mut iter = self.expected_calls.into_iter().map(|call_id| ToolResult {
            call_id,
            status,
            content: alloc::vec![ContentPart::Text(String::from(reason))],
            overflow_blob: None,
            review_feedback: None,
        });
        let mut conv = self.conversation;
        if let Some(first) = iter.next() {
            conv.turns
                .push(WireTurn::ToolResults(NonEmptyVec::new(first, iter)));
        }
        conv
    }
}
