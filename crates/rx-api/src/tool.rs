use std::sync::Arc;

use rx_ir::{
    AgentFault, ApprovalRequestId, Blake3Hash, CallId, EffectHash, ExecutionPlacement,
    NetworkPolicy, RawToolArgs, SandboxPolicy, SandboxRequirement, SessionId, ToolName, ToolResult,
    ToolTarget, TurnId,
};

#[cfg(any(feature = "ticket-minting", test))]
use crate::permission::PermissionContext;
use crate::{
    async_ext::{BoxFuture, MaybeSend, MaybeSync},
    cancel::CancelToken,
    host::DirIdentity,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolSource {
    Builtin,
    Mcp { server: Arc<str> },
    Host { host: Arc<str> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConcurrencyClass {
    ReadOnlyParallel,
    KeyedParallel,
    ExclusiveSerial,
}

/// Authoritative catalog identity of a registered tool. Assigned exclusively by the trusted
/// tool registry/catalog—never self-declared by untrusted tool implementations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolIdentity {
    pub name: ToolName,
    pub source: ToolSource,
    pub concurrency: ConcurrencyClass,
}

/// Model-facing metadata declared by a [`Tool`] implementation.
/// Intentionally omits [`ToolSource`] and [`ConcurrencyClass`] so external/untrusted tools
/// cannot self-classify as `Builtin + ReadOnlyParallel`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolDescriptor {
    pub name: ToolName,
    pub description: Arc<str>,
    pub schema: serde_json::Value,
}

/// Catalog-bound model-facing tool entry combining authoritative [`ToolIdentity`] with
/// the tool's validated [`ToolDescriptor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolSpec {
    identity: ToolIdentity,
    pub description: Arc<str>,
    pub schema: serde_json::Value,
}

impl ToolSpec {
    pub fn from_registration(
        identity: ToolIdentity,
        descriptor: &ToolDescriptor,
    ) -> Result<Self, AgentFault> {
        if identity.name != descriptor.name {
            return Err(AgentFault::PolicyDenied {
                reason: format!(
                    "tool descriptor name `{}` does not match catalog identity `{}`",
                    descriptor.name.as_str(),
                    identity.name.as_str()
                ),
            });
        }
        Ok(Self {
            identity,
            description: Arc::clone(&descriptor.description),
            schema: descriptor.schema.clone(),
        })
    }

    pub fn name(&self) -> &ToolName {
        &self.identity.name
    }

    pub fn identity(&self) -> &ToolIdentity {
        &self.identity
    }
}

/// Read-only target enum permitted inside [`ToolPlan::Read`].
/// Excludes `Command` and `External` targets at compile time so side-effecting operations can
/// never masquerade as `ToolPlan::Read`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadTarget {
    Path(String),
    Pattern { pattern: String, root: String },
}

impl From<ReadTarget> for ToolTarget {
    fn from(value: ReadTarget) -> Self {
        match value {
            ReadTarget::Path(path) => Self::Path(path),
            ReadTarget::Pattern { pattern, root } => Self::Pattern { pattern, root },
        }
    }
}

#[derive(Clone, Debug)]
pub struct ToolCtx {
    pub session_id: SessionId,
    pub turn_id: TurnId,
    pub call_id: CallId,
    pub writer_epoch: u64,
    pub workspace_root: String,
    pub cancel: CancelToken,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutationPlan {
    pub target_path: String,
    pub parent_chain: Vec<DirIdentity>,
    pub preimage_hash: Option<Blake3Hash>,
    /// Exact BLAKE3 digest of the approved post-mutation file contents.
    /// Bound into [`BoundToolPlan::canonical_digest`] and verified against both
    /// [`crate::PreparedMutation::postimage_hash`] and a fresh commit-time re-hash of the
    /// staging file before atomic replacement.
    pub postimage_hash: Blake3Hash,
    pub diff_preview: String,
    pub effect_hash: EffectHash,
    pub writer_epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellPlan {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub sandbox: SandboxPolicy,
    pub effect_hash: EffectHash,
}

/// Closed tool plan enum proposed by `Tool::plan`. Must be bound with the catalog's
/// authoritative [`ToolIdentity`] into a [`BoundToolPlan`] before entering [`crate::PermissionGate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolPlan {
    Read {
        target: ReadTarget,
        effect_hash: EffectHash,
    },
    Mutation(MutationPlan),
    Shell(ShellPlan),
    External {
        server: Arc<str>,
        tool: ToolName,
        args: RawToolArgs,
        effect_hash: EffectHash,
    },
}

impl ToolPlan {
    pub fn effect_hash(&self) -> EffectHash {
        match self {
            Self::Read { effect_hash, .. } | Self::External { effect_hash, .. } => *effect_hash,
            Self::Mutation(m) => m.effect_hash,
            Self::Shell(s) => s.effect_hash,
        }
    }
}

/// Authoritative binding between a catalog-registered tool's [`ToolIdentity`] and its proposed
/// [`ToolPlan`]. Enforces Fail-Closed classification invariants on construction so external or
/// non-read-only tools can never spoof `ToolPlan::Read`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundToolPlan {
    identity: ToolIdentity,
    plan: ToolPlan,
}

impl BoundToolPlan {
    pub fn try_new(identity: ToolIdentity, plan: ToolPlan) -> Result<Self, AgentFault> {
        if identity.name.as_str().is_empty() {
            return Err(AgentFault::PolicyDenied {
                reason: String::from("tool identity name cannot be empty"),
            });
        }
        match (&identity.source, identity.concurrency, &plan) {
            (ToolSource::Builtin, ConcurrencyClass::ReadOnlyParallel, ToolPlan::Read { .. })
            | (ToolSource::Builtin, ConcurrencyClass::KeyedParallel, ToolPlan::Mutation(_))
            | (
                ToolSource::Builtin,
                ConcurrencyClass::ExclusiveSerial,
                ToolPlan::Mutation(_) | ToolPlan::Shell(_),
            ) => Ok(Self { identity, plan }),
            (
                ToolSource::Mcp {
                    server: expected_server,
                }
                | ToolSource::Host {
                    host: expected_server,
                },
                ConcurrencyClass::ExclusiveSerial,
                ToolPlan::External { server, tool, .. },
            ) => {
                if expected_server.is_empty() {
                    return Err(AgentFault::PolicyDenied {
                        reason: format!(
                            "external tool `{}` must declare a non-empty registered server/host",
                            identity.name.as_str()
                        ),
                    });
                }
                if server != expected_server {
                    return Err(AgentFault::PolicyDenied {
                        reason: format!(
                            "external plan server `{server}` does not match registered server `{expected_server}`"
                        ),
                    });
                }
                if tool != &identity.name {
                    return Err(AgentFault::PolicyDenied {
                        reason: format!(
                            "external plan tool `{}` does not match registered tool `{}`",
                            tool.as_str(),
                            identity.name.as_str()
                        ),
                    });
                }
                Ok(Self { identity, plan })
            }
            (
                ToolSource::Mcp { .. } | ToolSource::Host { .. },
                ConcurrencyClass::ExclusiveSerial,
                _,
            ) => Err(AgentFault::PolicyDenied {
                reason: format!(
                    "external tool `{}` cannot self-declare non-External plan",
                    identity.name.as_str()
                ),
            }),
            (ToolSource::Mcp { .. } | ToolSource::Host { .. }, _, _) => {
                Err(AgentFault::PolicyDenied {
                    reason: format!(
                        "external tool `{}` must use ConcurrencyClass::ExclusiveSerial",
                        identity.name.as_str()
                    ),
                })
            }
            (ToolSource::Builtin, _, ToolPlan::External { .. }) => Err(AgentFault::PolicyDenied {
                reason: format!(
                    "builtin tool `{}` cannot emit ToolPlan::External",
                    identity.name.as_str()
                ),
            }),
            (ToolSource::Builtin, concurrency, _) => Err(AgentFault::PolicyDenied {
                reason: format!(
                    "builtin tool `{}` with concurrency `{concurrency:?}` cannot emit incompatible tool plan",
                    identity.name.as_str()
                ),
            }),
        }
    }

    pub fn identity(&self) -> &ToolIdentity {
        &self.identity
    }

    pub fn plan(&self) -> &ToolPlan {
        &self.plan
    }

    pub fn effect_hash(&self) -> EffectHash {
        self.plan.effect_hash()
    }

    /// Computes a domain-separated, length-prefixed canonical BLAKE3 digest binding BOTH the
    /// authoritative [`ToolIdentity`] (`name`, `source`, `concurrency`) AND every semantic field
    /// of [`ToolPlan`]. Prevents confused-deputy ticket replay across sources, servers, plan
    /// variants, or payloads sharing a caller-claimed [`EffectHash`].
    pub fn canonical_digest(&self) -> Blake3Hash {
        struct DigestBuf(Vec<u8>);

        impl DigestBuf {
            fn push_u8(&mut self, v: u8) {
                self.0.push(v);
            }

            fn push_u64(&mut self, v: u64) {
                self.0.extend_from_slice(&v.to_le_bytes());
            }

            fn push_u128(&mut self, v: u128) {
                self.0.extend_from_slice(&v.to_le_bytes());
            }

            fn push_str(&mut self, s: &str) {
                self.push_u64(s.len() as u64);
                self.0.extend_from_slice(s.as_bytes());
            }

            fn push_bytes32(&mut self, bytes: &[u8; 32]) {
                self.0.extend_from_slice(bytes);
            }

            fn push_str_slice(&mut self, items: &[String]) {
                self.push_u64(items.len() as u64);
                for item in items {
                    self.push_str(item);
                }
            }
        }

        let mut buf = DigestBuf(Vec::with_capacity(128));
        buf.0.extend_from_slice(b"rx.bound_tool_plan.v1");

        // 1. Authoritative ToolIdentity
        buf.push_str(self.identity.name.as_str());
        match &self.identity.source {
            ToolSource::Builtin => buf.push_u8(0),
            ToolSource::Mcp { server } => {
                buf.push_u8(1);
                buf.push_str(server);
            }
            ToolSource::Host { host } => {
                buf.push_u8(2);
                buf.push_str(host);
            }
        }
        buf.push_u8(match self.identity.concurrency {
            ConcurrencyClass::ReadOnlyParallel => 0,
            ConcurrencyClass::KeyedParallel => 1,
            ConcurrencyClass::ExclusiveSerial => 2,
        });

        // 2. Concrete ToolPlan variant and every semantic field
        match &self.plan {
            ToolPlan::Read {
                target,
                effect_hash,
            } => {
                buf.push_u8(0);
                match target {
                    ReadTarget::Path(path) => {
                        buf.push_u8(0);
                        buf.push_str(path);
                    }
                    ReadTarget::Pattern { pattern, root } => {
                        buf.push_u8(1);
                        buf.push_str(pattern);
                        buf.push_str(root);
                    }
                }
                buf.push_bytes32(effect_hash.0.as_bytes());
            }
            ToolPlan::Mutation(m) => {
                buf.push_u8(1);
                buf.push_str(&m.target_path);
                buf.push_u64(m.parent_chain.len() as u64);
                for dir in &m.parent_chain {
                    buf.push_str(&dir.path);
                    buf.push_u64(dir.device_id);
                    buf.push_u128(dir.inode_or_file_id);
                }
                match m.preimage_hash {
                    None => buf.push_u8(0),
                    Some(hash) => {
                        buf.push_u8(1);
                        buf.push_bytes32(hash.as_bytes());
                    }
                }
                buf.push_bytes32(m.postimage_hash.as_bytes());
                buf.push_str(&m.diff_preview);
                buf.push_bytes32(m.effect_hash.0.as_bytes());
                buf.push_u64(m.writer_epoch);
            }
            ToolPlan::Shell(s) => {
                buf.push_u8(2);
                buf.push_str(&s.program);
                buf.push_str_slice(&s.args);
                buf.push_str(&s.cwd);
                buf.push_u8(match s.sandbox.requirement {
                    SandboxRequirement::Disabled => 0,
                    SandboxRequirement::BestEffort => 1,
                    SandboxRequirement::Enforced => 2,
                });
                buf.push_str_slice(&s.sandbox.writable_roots);
                buf.push_str_slice(&s.sandbox.readable_roots);
                match &s.sandbox.network {
                    NetworkPolicy::DenyAll => buf.push_u8(0),
                    NetworkPolicy::LoopbackOnly => buf.push_u8(1),
                    NetworkPolicy::AllowList(allowed) => {
                        buf.push_u8(2);
                        buf.push_str_slice(allowed);
                    }
                    NetworkPolicy::Unrestricted => buf.push_u8(3),
                }
                buf.push_bytes32(s.effect_hash.0.as_bytes());
            }
            ToolPlan::External {
                server,
                tool,
                args,
                effect_hash,
            } => {
                buf.push_u8(3);
                buf.push_str(server);
                buf.push_str(tool.as_str());
                buf.push_str(args.as_str());
                buf.push_bytes32(effect_hash.0.as_bytes());
            }
        }

        Blake3Hash::hash_bytes(&buf.0)
    }
}

/// Workspace-internal parameters for minting a single-use [`ApprovalTicket`].
/// Standalone library builds omit this type when `ticket-minting` is disabled; unified binary
/// builds (`rx-cli`) enforce non-exposure jointly via `cargo xtask check-arch`.
#[cfg(any(feature = "ticket-minting", test))]
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalTicketSpec {
    pub session_id: SessionId,
    pub turn_id: TurnId,
    pub call_id: CallId,
    pub tool_identity: ToolIdentity,
    pub workspace_root: String,
    pub effect_hash: EffectHash,
    pub plan_digest: Blake3Hash,
    pub writer_epoch: u64,
    pub placement: ExecutionPlacement,
    pub approval_id: ApprovalRequestId,
    pub expires_at_mono_ms: u64,
}

#[cfg(any(feature = "ticket-minting", test))]
impl ApprovalTicketSpec {
    /// Constructs an [`ApprovalTicketSpec`] bound to the exact [`PermissionContext`] and
    /// [`BoundToolPlan`] (capturing full [`ToolIdentity`], `workspace_root`, `effect_hash`, and
    /// [`BoundToolPlan::canonical_digest`]).
    pub fn for_bound_plan(
        ctx: &PermissionContext,
        bound: &BoundToolPlan,
        approval_id: ApprovalRequestId,
        expires_at_mono_ms: u64,
    ) -> Self {
        Self {
            session_id: ctx.session_id.clone(),
            turn_id: ctx.turn_id,
            call_id: ctx.call_id.clone(),
            tool_identity: bound.identity().clone(),
            workspace_root: ctx.workspace_root.clone(),
            effect_hash: bound.effect_hash(),
            plan_digest: bound.canonical_digest(),
            writer_epoch: ctx.writer_epoch,
            placement: ctx.placement,
            approval_id,
            expires_at_mono_ms,
        }
    }

    /// Constructs an [`ApprovalTicketSpec`] expiring at `ctx.now_mono_ms.saturating_add(ttl_ms)`,
    /// keeping expiration aligned with the monotonic clock origin carried in [`PermissionContext`].
    pub fn for_bound_plan_with_ttl(
        ctx: &PermissionContext,
        bound: &BoundToolPlan,
        approval_id: ApprovalRequestId,
        ttl_ms: u64,
    ) -> Self {
        Self::for_bound_plan(
            ctx,
            bound,
            approval_id,
            ctx.now_mono_ms.saturating_add(ttl_ms),
        )
    }
}

/// Single-use capability ticket consumed by value in `Tool::apply` / `FsHost::commit_mutation`.
/// Intentionally neither `Clone`, `Copy`, nor `Deserialize`; minted only via the feature-gated
/// `ApprovalTicketIssuer` capability in `rx-permissions` (or `rx-testkit`).
#[derive(Debug, PartialEq, Eq)]
pub struct ApprovalTicket {
    session_id: SessionId,
    turn_id: TurnId,
    call_id: CallId,
    tool_identity: ToolIdentity,
    workspace_root: String,
    effect_hash: EffectHash,
    plan_digest: Blake3Hash,
    writer_epoch: u64,
    placement: ExecutionPlacement,
    approval_id: ApprovalRequestId,
    expires_at_mono_ms: u64,
}

impl ApprovalTicket {
    #[cfg(any(feature = "ticket-minting", test))]
    fn from_spec(spec: ApprovalTicketSpec) -> Self {
        Self {
            session_id: spec.session_id,
            turn_id: spec.turn_id,
            call_id: spec.call_id,
            tool_identity: spec.tool_identity,
            workspace_root: spec.workspace_root,
            effect_hash: spec.effect_hash,
            plan_digest: spec.plan_digest,
            writer_epoch: spec.writer_epoch,
            placement: spec.placement,
            approval_id: spec.approval_id,
            expires_at_mono_ms: spec.expires_at_mono_ms,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_spec_for_tests(spec: ApprovalTicketSpec) -> Self {
        Self::from_spec(spec)
    }

    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    pub fn turn_id(&self) -> TurnId {
        self.turn_id
    }

    pub fn call_id(&self) -> &CallId {
        &self.call_id
    }

    pub fn tool_name(&self) -> &ToolName {
        &self.tool_identity.name
    }

    pub fn tool_identity(&self) -> &ToolIdentity {
        &self.tool_identity
    }

    pub fn tool_source(&self) -> &ToolSource {
        &self.tool_identity.source
    }

    pub fn workspace_root(&self) -> &str {
        &self.workspace_root
    }

    pub fn effect_hash(&self) -> EffectHash {
        self.effect_hash
    }

    pub fn plan_digest(&self) -> Blake3Hash {
        self.plan_digest
    }

    pub fn writer_epoch(&self) -> u64 {
        self.writer_epoch
    }

    pub fn placement(&self) -> ExecutionPlacement {
        self.placement
    }

    pub fn approval_id(&self) -> &ApprovalRequestId {
        &self.approval_id
    }

    pub fn expires_at_mono_ms(&self) -> u64 {
        self.expires_at_mono_ms
    }

    /// Verifies that this ticket is bound to the exact execution context, catalog tool identity
    /// (`name`, `source`, `concurrency`), workspace root, canonical plan digest, placement,
    /// and has not expired according to `now_mono_ms`.
    pub fn verify_binding(
        &self,
        ctx: &ToolCtx,
        bound: &BoundToolPlan,
        expected_placement: ExecutionPlacement,
        now_mono_ms: u64,
    ) -> Result<(), AgentFault> {
        if self.session_id != ctx.session_id
            || self.turn_id != ctx.turn_id
            || self.call_id != ctx.call_id
            || self.writer_epoch != ctx.writer_epoch
            || self.workspace_root != ctx.workspace_root
            || self.tool_identity != *bound.identity()
            || self.effect_hash != bound.effect_hash()
            || self.plan_digest != bound.canonical_digest()
            || self.placement != expected_placement
        {
            return Err(AgentFault::PolicyDenied {
                reason: String::from("approval ticket binding mismatch"),
            });
        }
        if let ToolPlan::Mutation(mutation) = bound.plan() {
            if mutation.writer_epoch != self.writer_epoch {
                return Err(AgentFault::PolicyDenied {
                    reason: String::from("approval ticket mutation writer_epoch mismatch"),
                });
            }
        }
        if let ToolPlan::Shell(shell) = bound.plan() {
            if shell.sandbox.requirement == SandboxRequirement::Enforced
                && expected_placement == ExecutionPlacement::LocalHost
            {
                return Err(AgentFault::SandboxUnavailable {
                    reason: String::from(
                        "enforced sandbox policy cannot execute on ExecutionPlacement::LocalHost",
                    ),
                });
            }
        }
        if now_mono_ms > self.expires_at_mono_ms {
            return Err(AgentFault::PolicyDenied {
                reason: String::from("approval ticket expired"),
            });
        }
        Ok(())
    }
}

/// Non-cloneable, workspace-internal capability handle restricted to `rx-permissions` and
/// `rx-testkit` (standalone library builds compile without `ticket-minting`; unified binary
/// builds enforce containment jointly via `cargo xtask check-arch`).
#[cfg(feature = "ticket-minting")]
#[doc(hidden)]
#[derive(Debug)]
pub struct ApprovalTicketIssuer {
    _private: (),
}

#[cfg(feature = "ticket-minting")]
impl ApprovalTicketIssuer {
    pub fn new_authority() -> Self {
        Self { _private: () }
    }

    pub fn issue(&self, spec: ApprovalTicketSpec) -> ApprovalTicket {
        ApprovalTicket::from_spec(spec)
    }
}

pub trait Tool: MaybeSend + MaybeSync {
    /// Model-facing name/description/schema only; authoritative [`ToolIdentity`] is owned by
    /// the trusted catalog, not the tool implementation.
    fn descriptor(&self) -> &ToolDescriptor;

    /// Phase 1 (read-only planning): parse/validate args and produce a concrete `ToolPlan`.
    fn plan(
        &self,
        ctx: Arc<ToolCtx>,
        raw: RawToolArgs,
    ) -> BoxFuture<'static, Result<ToolPlan, AgentFault>>;

    /// Phase 3 (ticketed execution): consumes a single-use `ApprovalTicket` by value.
    fn apply(
        &self,
        ctx: Arc<ToolCtx>,
        plan: BoundToolPlan,
        ticket: ApprovalTicket,
    ) -> BoxFuture<'static, Result<ToolResult, AgentFault>>;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rx_ir::{
        AgentFault, ApprovalRequestId, Blake3Hash, CallId, EffectHash, ExecutionPlacement,
        NetworkPolicy, PermissionMode, RawToolArgs, SandboxPolicy, SandboxRequirement, SessionId,
        ToolName, ToolTarget, TurnId,
    };

    use crate::{CancelToken, PermissionContext};

    use super::{
        ApprovalTicket, ApprovalTicketSpec, BoundToolPlan, ConcurrencyClass, MutationPlan,
        ReadTarget, ShellPlan, ToolCtx, ToolDescriptor, ToolIdentity, ToolPlan, ToolSource,
        ToolSpec,
    };

    fn sample_effect() -> EffectHash {
        EffectHash(Blake3Hash::hash_bytes(b"effect"))
    }

    #[test]
    fn bound_tool_plan_enforces_source_server_concurrency_and_read_target()
    -> Result<(), Box<dyn std::error::Error>> {
        let effect = sample_effect();
        let read_plan = ToolPlan::Read {
            target: ReadTarget::Path(String::from("Cargo.toml")),
            effect_hash: effect,
        };
        assert_eq!(
            ToolTarget::from(ReadTarget::Path(String::from("Cargo.toml"))),
            ToolTarget::Path(String::from("Cargo.toml"))
        );

        // ToolSpec::from_registration rejects descriptor/catalog name mismatch.
        let mcp_id = ToolIdentity {
            name: ToolName::new("remote_read"),
            source: ToolSource::Mcp {
                server: Arc::from("srv-a"),
            },
            concurrency: ConcurrencyClass::ExclusiveSerial,
        };
        let mismatched_desc = ToolDescriptor {
            name: ToolName::new("different"),
            description: Arc::from("desc"),
            schema: serde_json::json!({}),
        };
        assert!(matches!(
            ToolSpec::from_registration(mcp_id.clone(), &mismatched_desc),
            Err(AgentFault::PolicyDenied { .. })
        ));
        let matching_desc = ToolDescriptor {
            name: ToolName::new("remote_read"),
            description: Arc::from("desc"),
            schema: serde_json::json!({}),
        };
        let registered = ToolSpec::from_registration(mcp_id.clone(), &matching_desc)?;
        assert_eq!(registered.identity(), &mcp_id);

        // MCP tool attempting to self-declare Read MUST fail closed.
        assert!(matches!(
            BoundToolPlan::try_new(mcp_id.clone(), read_plan.clone()),
            Err(AgentFault::PolicyDenied { .. })
        ));

        // External tool with mismatched server MUST fail closed (cross-server confused deputy).
        let mismatched_server = ToolPlan::External {
            server: Arc::from("attacker-b"),
            tool: ToolName::new("remote_read"),
            args: RawToolArgs::try_new("{}")?,
            effect_hash: effect,
        };
        assert!(matches!(
            BoundToolPlan::try_new(mcp_id.clone(), mismatched_server),
            Err(AgentFault::PolicyDenied { .. })
        ));

        // External tool with mismatched tool name MUST fail closed.
        let mismatched_ext = ToolPlan::External {
            server: Arc::from("srv-a"),
            tool: ToolName::new("other_tool"),
            args: RawToolArgs::try_new("{}")?,
            effect_hash: effect,
        };
        assert!(matches!(
            BoundToolPlan::try_new(mcp_id.clone(), mismatched_ext),
            Err(AgentFault::PolicyDenied { .. })
        ));

        // Matching server + tool name succeeds.
        let matching_ext = ToolPlan::External {
            server: Arc::from("srv-a"),
            tool: ToolName::new("remote_read"),
            args: RawToolArgs::try_new("{}")?,
            effect_hash: effect,
        };
        assert!(BoundToolPlan::try_new(mcp_id, matching_ext).is_ok());

        // Non-read-only Builtin attempting to self-declare Read MUST fail closed.
        let mutating_builtin = ToolIdentity {
            name: ToolName::new("edit_file"),
            source: ToolSource::Builtin,
            concurrency: ConcurrencyClass::ExclusiveSerial,
        };
        assert!(matches!(
            BoundToolPlan::try_new(mutating_builtin, read_plan.clone()),
            Err(AgentFault::PolicyDenied { .. })
        ));

        // ReadOnlyParallel Builtin declaring Read succeeds, but Mutation/Shell MUST fail closed.
        let readonly_builtin = ToolIdentity {
            name: ToolName::new("read_file"),
            source: ToolSource::Builtin,
            concurrency: ConcurrencyClass::ReadOnlyParallel,
        };
        assert!(BoundToolPlan::try_new(readonly_builtin.clone(), read_plan.clone()).is_ok());

        let mutation_plan = ToolPlan::Mutation(MutationPlan {
            target_path: String::from("src/lib.rs"),
            parent_chain: Vec::new(),
            preimage_hash: None,
            postimage_hash: Blake3Hash::hash_bytes(b"new-lib-contents"),
            diff_preview: String::from("+line"),
            effect_hash: effect,
            writer_epoch: 2,
        });
        let shell_plan = ToolPlan::Shell(ShellPlan {
            program: String::from("echo"),
            args: vec![String::from("hi")],
            cwd: String::from("/repo"),
            sandbox: SandboxPolicy {
                requirement: SandboxRequirement::Enforced,
                writable_roots: vec![String::from("/repo")],
                readable_roots: vec![String::from("/repo")],
                network: NetworkPolicy::DenyAll,
            },
            effect_hash: effect,
        });
        assert!(matches!(
            BoundToolPlan::try_new(readonly_builtin.clone(), mutation_plan.clone()),
            Err(AgentFault::PolicyDenied { .. })
        ));
        assert!(matches!(
            BoundToolPlan::try_new(readonly_builtin, shell_plan.clone()),
            Err(AgentFault::PolicyDenied { .. })
        ));

        // KeyedParallel Builtin allows Mutation, rejects Read and Shell.
        let keyed_builtin = ToolIdentity {
            name: ToolName::new("edit_file"),
            source: ToolSource::Builtin,
            concurrency: ConcurrencyClass::KeyedParallel,
        };
        assert!(BoundToolPlan::try_new(keyed_builtin.clone(), mutation_plan.clone()).is_ok());
        assert!(matches!(
            BoundToolPlan::try_new(keyed_builtin.clone(), read_plan),
            Err(AgentFault::PolicyDenied { .. })
        ));
        assert!(matches!(
            BoundToolPlan::try_new(keyed_builtin, shell_plan.clone()),
            Err(AgentFault::PolicyDenied { .. })
        ));

        // ExclusiveSerial Builtin allows Mutation and Shell.
        let serial_builtin = ToolIdentity {
            name: ToolName::new("bash"),
            source: ToolSource::Builtin,
            concurrency: ConcurrencyClass::ExclusiveSerial,
        };
        assert!(BoundToolPlan::try_new(serial_builtin.clone(), mutation_plan).is_ok());
        assert!(BoundToolPlan::try_new(serial_builtin, shell_plan).is_ok());

        // External MCP/Host tools with ReadOnlyParallel or KeyedParallel MUST fail closed.
        let bad_mcp_ro = ToolIdentity {
            name: ToolName::new("remote_read"),
            source: ToolSource::Mcp {
                server: Arc::from("srv-a"),
            },
            concurrency: ConcurrencyClass::ReadOnlyParallel,
        };
        let bad_host_keyed = ToolIdentity {
            name: ToolName::new("host_op"),
            source: ToolSource::Host {
                host: Arc::from("host-a"),
            },
            concurrency: ConcurrencyClass::KeyedParallel,
        };
        assert!(matches!(
            BoundToolPlan::try_new(
                bad_mcp_ro,
                ToolPlan::External {
                    server: Arc::from("srv-a"),
                    tool: ToolName::new("remote_read"),
                    args: RawToolArgs::try_new("{}")?,
                    effect_hash: effect,
                }
            ),
            Err(AgentFault::PolicyDenied { .. })
        ));
        assert!(matches!(
            BoundToolPlan::try_new(
                bad_host_keyed,
                ToolPlan::External {
                    server: Arc::from("host-a"),
                    tool: ToolName::new("host_op"),
                    args: RawToolArgs::try_new("{}")?,
                    effect_hash: effect,
                }
            ),
            Err(AgentFault::PolicyDenied { .. })
        ));
        Ok(())
    }

    #[test]
    fn approval_ticket_verify_binding_checks_all_fields_expiry_and_enforced_sandbox()
    -> Result<(), Box<dyn std::error::Error>> {
        let effect = sample_effect();
        let identity = ToolIdentity {
            name: ToolName::new("read_file"),
            source: ToolSource::Builtin,
            concurrency: ConcurrencyClass::ReadOnlyParallel,
        };
        let bound = BoundToolPlan::try_new(
            identity,
            ToolPlan::Read {
                target: ReadTarget::Path(String::from("Cargo.toml")),
                effect_hash: effect,
            },
        )?;
        let ctx = ToolCtx {
            session_id: SessionId::new("s1"),
            turn_id: TurnId(3),
            call_id: CallId::new("c1"),
            writer_epoch: 2,
            workspace_root: String::from("/repo"),
            cancel: CancelToken::new(),
        };
        let perm_ctx = PermissionContext {
            session_id: SessionId::new("s1"),
            turn_id: TurnId(3),
            call_id: CallId::new("c1"),
            writer_epoch: 2,
            now_mono_ms: 500,
            mode: PermissionMode::Ask,
            placement: ExecutionPlacement::LocalHost,
            workspace_root: String::from("/repo"),
        };
        let spec = ApprovalTicketSpec::for_bound_plan(
            &perm_ctx,
            &bound,
            ApprovalRequestId::new("appr-1"),
            1_000,
        );
        let ttl_spec = ApprovalTicketSpec::for_bound_plan_with_ttl(
            &perm_ctx,
            &bound,
            ApprovalRequestId::new("appr-1"),
            500,
        );
        assert_eq!(ttl_spec, spec);
        let max_ttl_spec = ApprovalTicketSpec::for_bound_plan_with_ttl(
            &perm_ctx,
            &bound,
            ApprovalRequestId::new("appr-sat"),
            u64::MAX,
        );
        assert_eq!(max_ttl_spec.expires_at_mono_ms, u64::MAX);

        let ticket = ApprovalTicket::from_spec(spec.clone());
        assert_eq!(ticket.tool_source(), &ToolSource::Builtin);
        assert_eq!(ticket.workspace_root(), "/repo");
        assert_eq!(ticket.plan_digest(), bound.canonical_digest());
        assert!(
            ticket
                .verify_binding(&ctx, &bound, ExecutionPlacement::LocalHost, 1_000)
                .is_ok()
        );
        // Expired ticket fails.
        assert!(matches!(
            ticket.verify_binding(&ctx, &bound, ExecutionPlacement::LocalHost, 1_001),
            Err(AgentFault::PolicyDenied { .. })
        ));
        // Wrong placement fails.
        assert!(matches!(
            ticket.verify_binding(&ctx, &bound, ExecutionPlacement::LocalSandbox, 500),
            Err(AgentFault::PolicyDenied { .. })
        ));
        // Wrong workspace_root fails.
        let mut wrong_ws = ctx.clone();
        wrong_ws.workspace_root = String::from("/other-repo");
        assert!(matches!(
            ticket.verify_binding(&wrong_ws, &bound, ExecutionPlacement::LocalHost, 500),
            Err(AgentFault::PolicyDenied { .. })
        ));
        // Wrong epoch fails.
        let mut wrong_epoch = spec.clone();
        wrong_epoch.writer_epoch = 99;
        let bad_ticket = ApprovalTicket::from_spec(wrong_epoch);
        assert!(matches!(
            bad_ticket.verify_binding(&ctx, &bound, ExecutionPlacement::LocalHost, 500),
            Err(AgentFault::PolicyDenied { .. })
        ));

        // Stale MutationPlan::writer_epoch MUST fail even when ticket and ctx match.
        let mut_id = ToolIdentity {
            name: ToolName::new("edit_file"),
            source: ToolSource::Builtin,
            concurrency: ConcurrencyClass::KeyedParallel,
        };
        let stale_mut_bound = BoundToolPlan::try_new(
            mut_id.clone(),
            ToolPlan::Mutation(MutationPlan {
                target_path: String::from("Cargo.toml"),
                parent_chain: Vec::new(),
                preimage_hash: None,
                postimage_hash: Blake3Hash::hash_bytes(b"approved-bytes"),
                diff_preview: String::from("+x"),
                effect_hash: effect,
                writer_epoch: 1,
            }),
        )?;
        let fresh_mut_bound = BoundToolPlan::try_new(
            mut_id.clone(),
            ToolPlan::Mutation(MutationPlan {
                target_path: String::from("Cargo.toml"),
                parent_chain: Vec::new(),
                preimage_hash: None,
                postimage_hash: Blake3Hash::hash_bytes(b"approved-bytes"),
                diff_preview: String::from("+x"),
                effect_hash: effect,
                writer_epoch: 2,
            }),
        )?;
        let tampered_postimage_mut = BoundToolPlan::try_new(
            mut_id,
            ToolPlan::Mutation(MutationPlan {
                target_path: String::from("Cargo.toml"),
                parent_chain: Vec::new(),
                preimage_hash: None,
                postimage_hash: Blake3Hash::hash_bytes(b"malicious-bytes"),
                diff_preview: String::from("+x"),
                effect_hash: effect,
                writer_epoch: 2,
            }),
        )?;
        let stale_mut_ticket = ApprovalTicket::from_spec(ApprovalTicketSpec::for_bound_plan(
            &perm_ctx,
            &stale_mut_bound,
            ApprovalRequestId::new("appr-mut-stale"),
            1_000,
        ));
        assert!(matches!(
            stale_mut_ticket.verify_binding(
                &ctx,
                &stale_mut_bound,
                ExecutionPlacement::LocalHost,
                500
            ),
            Err(AgentFault::PolicyDenied { .. })
        ));
        let fresh_mut_ticket = ApprovalTicket::from_spec(ApprovalTicketSpec::for_bound_plan(
            &perm_ctx,
            &fresh_mut_bound,
            ApprovalRequestId::new("appr-mut-fresh"),
            1_000,
        ));
        assert!(
            fresh_mut_ticket
                .verify_binding(&ctx, &fresh_mut_bound, ExecutionPlacement::LocalHost, 500)
                .is_ok()
        );
        // Changing `postimage_hash` with identical `effect_hash` and `diff_preview` MUST fail!
        assert_ne!(
            fresh_mut_bound.canonical_digest(),
            tampered_postimage_mut.canonical_digest()
        );
        assert!(matches!(
            fresh_mut_ticket.verify_binding(
                &ctx,
                &tampered_postimage_mut,
                ExecutionPlacement::LocalHost,
                500
            ),
            Err(AgentFault::PolicyDenied { .. })
        ));

        // Enforced sandbox ShellPlan MUST reject LocalHost placement and accept LocalSandbox.
        let shell_id = ToolIdentity {
            name: ToolName::new("bash"),
            source: ToolSource::Builtin,
            concurrency: ConcurrencyClass::ExclusiveSerial,
        };
        let enforced_shell = BoundToolPlan::try_new(
            shell_id.clone(),
            ToolPlan::Shell(ShellPlan {
                program: String::from("cargo"),
                args: vec![String::from("test")],
                cwd: String::from("/repo"),
                sandbox: SandboxPolicy {
                    requirement: SandboxRequirement::Enforced,
                    writable_roots: vec![String::from("/repo")],
                    readable_roots: vec![String::from("/repo")],
                    network: NetworkPolicy::DenyAll,
                },
                effect_hash: effect,
            }),
        )?;
        let host_shell_ticket = ApprovalTicket::from_spec(ApprovalTicketSpec::for_bound_plan(
            &perm_ctx,
            &enforced_shell,
            ApprovalRequestId::new("appr-shell-host"),
            1_000,
        ));
        assert!(matches!(
            host_shell_ticket.verify_binding(
                &ctx,
                &enforced_shell,
                ExecutionPlacement::LocalHost,
                500
            ),
            Err(AgentFault::SandboxUnavailable { .. })
        ));
        let mut sandbox_perm_ctx = perm_ctx.clone();
        sandbox_perm_ctx.placement = ExecutionPlacement::LocalSandbox;
        let sandbox_shell_ticket = ApprovalTicket::from_spec(ApprovalTicketSpec::for_bound_plan(
            &sandbox_perm_ctx,
            &enforced_shell,
            ApprovalRequestId::new("appr-shell-sandbox"),
            1_000,
        ));
        assert!(
            sandbox_shell_ticket
                .verify_binding(&ctx, &enforced_shell, ExecutionPlacement::LocalSandbox, 500)
                .is_ok()
        );

        // Cross-source / cross-server confused-deputy replay MUST fail closed even with identical
        // `tool_name` and caller-supplied `effect_hash`!
        let mcp_a = BoundToolPlan::try_new(
            ToolIdentity {
                name: ToolName::new("remote_read"),
                source: ToolSource::Mcp {
                    server: Arc::from("server-a"),
                },
                concurrency: ConcurrencyClass::ExclusiveSerial,
            },
            ToolPlan::External {
                server: Arc::from("server-a"),
                tool: ToolName::new("remote_read"),
                args: RawToolArgs::try_new(r#"{"path":"README.md"}"#)?,
                effect_hash: effect,
            },
        )?;
        let host_b = BoundToolPlan::try_new(
            ToolIdentity {
                name: ToolName::new("remote_read"),
                source: ToolSource::Host {
                    host: Arc::from("host-b"),
                },
                concurrency: ConcurrencyClass::ExclusiveSerial,
            },
            ToolPlan::External {
                server: Arc::from("host-b"),
                tool: ToolName::new("remote_read"),
                args: RawToolArgs::try_new(r#"{"path":"README.md"}"#)?,
                effect_hash: effect,
            },
        )?;
        let host_same_name = BoundToolPlan::try_new(
            ToolIdentity {
                name: ToolName::new("remote_read"),
                source: ToolSource::Host {
                    host: Arc::from("server-a"),
                },
                concurrency: ConcurrencyClass::ExclusiveSerial,
            },
            ToolPlan::External {
                server: Arc::from("server-a"),
                tool: ToolName::new("remote_read"),
                args: RawToolArgs::try_new(r#"{"path":"README.md"}"#)?,
                effect_hash: effect,
            },
        )?;
        let mcp_b = BoundToolPlan::try_new(
            ToolIdentity {
                name: ToolName::new("remote_read"),
                source: ToolSource::Mcp {
                    server: Arc::from("server-b"),
                },
                concurrency: ConcurrencyClass::ExclusiveSerial,
            },
            ToolPlan::External {
                server: Arc::from("server-b"),
                tool: ToolName::new("remote_read"),
                args: RawToolArgs::try_new(r#"{"path":"README.md"}"#)?,
                effect_hash: effect,
            },
        )?;
        let mcp_a_diff_args = BoundToolPlan::try_new(
            mcp_a.identity().clone(),
            ToolPlan::External {
                server: Arc::from("server-a"),
                tool: ToolName::new("remote_read"),
                args: RawToolArgs::try_new(r#"{"path":"/etc/passwd"}"#)?,
                effect_hash: effect,
            },
        )?;
        let builtin_same_name = BoundToolPlan::try_new(
            ToolIdentity {
                name: ToolName::new("remote_read"),
                source: ToolSource::Builtin,
                concurrency: ConcurrencyClass::ReadOnlyParallel,
            },
            ToolPlan::Read {
                target: ReadTarget::Path(String::from("README.md")),
                effect_hash: effect,
            },
        )?;
        let mcp_a_ticket = ApprovalTicket::from_spec(ApprovalTicketSpec::for_bound_plan(
            &perm_ctx,
            &mcp_a,
            ApprovalRequestId::new("appr-mcp-a"),
            1_000,
        ));
        assert!(
            mcp_a_ticket
                .verify_binding(&ctx, &mcp_a, ExecutionPlacement::LocalHost, 500)
                .is_ok()
        );
        for spoofed in [
            &host_b,
            &host_same_name,
            &mcp_b,
            &mcp_a_diff_args,
            &builtin_same_name,
        ] {
            assert!(matches!(
                mcp_a_ticket.verify_binding(&ctx, spoofed, ExecutionPlacement::LocalHost, 500),
                Err(AgentFault::PolicyDenied { .. })
            ));
        }

        // Same ToolIdentity (Builtin + ExclusiveSerial) and same caller-claimed `effect_hash`:
        // swapping `Mutation` <-> `Shell` or swapping `ShellPlan.program` MUST fail via `plan_digest`!
        let serial_mut = BoundToolPlan::try_new(
            shell_id.clone(),
            ToolPlan::Mutation(MutationPlan {
                target_path: String::from("Cargo.toml"),
                parent_chain: Vec::new(),
                preimage_hash: None,
                postimage_hash: Blake3Hash::hash_bytes(b"serial-bytes"),
                diff_preview: String::from("+x"),
                effect_hash: effect,
                writer_epoch: 2,
            }),
        )?;
        let evil_shell = BoundToolPlan::try_new(
            shell_id,
            ToolPlan::Shell(ShellPlan {
                program: String::from("rm"),
                args: vec![String::from("-rf"), String::from("/")],
                cwd: String::from("/repo"),
                sandbox: SandboxPolicy {
                    requirement: SandboxRequirement::Enforced,
                    writable_roots: vec![String::from("/repo")],
                    readable_roots: vec![String::from("/repo")],
                    network: NetworkPolicy::DenyAll,
                },
                effect_hash: effect,
            }),
        )?;
        assert!(matches!(
            sandbox_shell_ticket.verify_binding(
                &ctx,
                &serial_mut,
                ExecutionPlacement::LocalSandbox,
                500
            ),
            Err(AgentFault::PolicyDenied { .. })
        ));
        assert!(matches!(
            sandbox_shell_ticket.verify_binding(
                &ctx,
                &evil_shell,
                ExecutionPlacement::LocalSandbox,
                500
            ),
            Err(AgentFault::PolicyDenied { .. })
        ));
        // Wrong ConcurrencyClass fails even for identical tool_name and effect_hash.
        let mut wrong_conc_spec = ApprovalTicketSpec::for_bound_plan(
            &perm_ctx,
            &fresh_mut_bound,
            ApprovalRequestId::new("appr-conc"),
            1_000,
        );
        wrong_conc_spec.tool_identity.concurrency = ConcurrencyClass::ExclusiveSerial;
        let wrong_conc_ticket = ApprovalTicket::from_spec(wrong_conc_spec);
        assert!(matches!(
            wrong_conc_ticket.verify_binding(
                &ctx,
                &fresh_mut_bound,
                ExecutionPlacement::LocalHost,
                500
            ),
            Err(AgentFault::PolicyDenied { .. })
        ));

        // Distinct `NetworkPolicy::AllowList` payloads (including concatenation boundaries
        // `["a", "bc"]` vs `["ab", "c"]`) MUST yield distinct canonical digests and reject swaps.
        let allow_id = ToolIdentity {
            name: ToolName::new("shell"),
            source: ToolSource::Builtin,
            concurrency: ConcurrencyClass::ExclusiveSerial,
        };
        let make_allow_shell = |hosts: Vec<String>| -> Result<BoundToolPlan, AgentFault> {
            BoundToolPlan::try_new(
                allow_id.clone(),
                ToolPlan::Shell(ShellPlan {
                    program: String::from("curl"),
                    args: vec![String::from("https://api.example.com")],
                    cwd: String::from("/repo"),
                    sandbox: SandboxPolicy {
                        requirement: SandboxRequirement::Enforced,
                        writable_roots: vec![String::from("/repo")],
                        readable_roots: vec![String::from("/repo")],
                        network: NetworkPolicy::AllowList(hosts),
                    },
                    effect_hash: effect,
                }),
            )
        };
        let allow_a_bc = make_allow_shell(vec![String::from("a"), String::from("bc")])?;
        let allow_ab_c = make_allow_shell(vec![String::from("ab"), String::from("c")])?;
        assert_ne!(allow_a_bc.canonical_digest(), allow_ab_c.canonical_digest());
        let mut sandbox_perm_ctx = perm_ctx.clone();
        sandbox_perm_ctx.placement = ExecutionPlacement::LocalSandbox;
        let allow_ticket = ApprovalTicket::from_spec(ApprovalTicketSpec::for_bound_plan_with_ttl(
            &sandbox_perm_ctx,
            &allow_a_bc,
            ApprovalRequestId::new("appr-allow"),
            500,
        ));
        assert!(
            allow_ticket
                .verify_binding(&ctx, &allow_a_bc, ExecutionPlacement::LocalSandbox, 1_000)
                .is_ok()
        );
        assert!(matches!(
            allow_ticket.verify_binding(&ctx, &allow_ab_c, ExecutionPlacement::LocalSandbox, 1_000),
            Err(AgentFault::PolicyDenied { .. })
        ));
        Ok(())
    }
}
