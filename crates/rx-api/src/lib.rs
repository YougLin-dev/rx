pub mod async_ext;
pub mod cancel;
pub mod doctor;
pub mod host;
pub mod permission;
pub mod provider;
pub mod session;
mod sync_prim;
pub mod tool;
pub mod transport;

pub use async_ext::{BoxFuture, BoxStream, MaybeSend, MaybeSync};
pub use cancel::{CancelToken, Cancelled};
pub use doctor::{CheckStatus, DiagnosticCheck, DoctorReport};
pub use host::{
    AgentHandle, Clock, CommandHandle, CommandRequest, CommandSnapshot, CommittedMutation,
    DirIdentity, EnvProfile, EventSink, FsHost, HostRuntime, MutationCleanup, MutationRequest,
    PreparedMutation, ReadSnapshot, ShellBackend, SubagentSpawner, SubagentSpec,
};
#[cfg(feature = "host-staging")]
pub use host::{HostStagingAuthority, StagedMutationInput};
pub use permission::{PermissionContext, PermissionGate, PermissionVerdict};
pub use provider::{
    AttemptContext, ModelProvider, ModelRequest, PreparedRequest, ProviderFault,
    ProviderItemStream, ProviderStreamItem,
};
pub use session::{AppendReceipt, SessionLogEvent, SessionStore, WriterLease};
pub use tool::{
    ApprovalTicket, BoundToolPlan, ConcurrencyClass, MutationPlan, ReadTarget, ShellPlan, Tool,
    ToolCtx, ToolDescriptor, ToolIdentity, ToolPlan, ToolSource, ToolSpec,
};
#[cfg(feature = "ticket-minting")]
pub use tool::{ApprovalTicketIssuer, ApprovalTicketSpec};
pub use transport::{
    AttemptEvidence, DeliveryCertainty, HttpHeader, HttpMethod, HttpRequest, HttpResponse,
    HttpTransport, TransportFault,
};
