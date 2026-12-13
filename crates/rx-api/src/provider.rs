use std::sync::Arc;

use rx_ir::{
    AgentFault, AssistantPart, CachePlan, CompletionState, ModelId, PrefixChain,
    ProviderAuthorityKey, ProviderId, ProviderReplay, Usage, WireTurn,
};

use crate::{
    async_ext::{BoxFuture, BoxStream, MaybeSend, MaybeSync},
    cancel::CancelToken,
    tool::ToolSpec,
    transport::{AttemptEvidence, HttpRequest, TransportFault},
};

#[derive(Clone, Debug)]
pub struct ModelRequest {
    pub authority: ProviderAuthorityKey,
    pub prefix: PrefixChain,
    pub turns: Vec<WireTurn>,
    pub tools: Arc<[ToolSpec]>,
    pub cache_plan: CachePlan,
    pub max_output_tokens: Option<u32>,
    pub allow_tool_calls: bool,
}

#[derive(Clone, Debug)]
pub struct PreparedRequest {
    pub authority: ProviderAuthorityKey,
    pub http: HttpRequest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptContext {
    pub attempt: u32,
    pub model: ModelId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderStreamItem {
    TextDelta(String),
    ReasoningDelta(String),
    PartComplete(AssistantPart),
    Usage(Usage),
    Replay(ProviderReplay),
    Finished {
        completion: CompletionState,
        evidence: AttemptEvidence,
    },
}

pub type ProviderFault = TransportFault;
pub type ProviderItemStream = BoxStream<'static, Result<ProviderStreamItem, ProviderFault>>;

pub trait ModelProvider: MaybeSend + MaybeSync {
    fn provider_id(&self) -> &ProviderId;

    fn build_request(&self, req: &ModelRequest) -> Result<Arc<PreparedRequest>, AgentFault>;

    /// Fully owned `'static` stream usable across tasks, hosts, and WASM without borrowing `self`.
    fn stream(
        &self,
        req: Arc<PreparedRequest>,
        attempt: AttemptContext,
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<ProviderItemStream, ProviderFault>>;
}
