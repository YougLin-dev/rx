use core::fmt;
use core::time::Duration;
use std::sync::Arc;

use rx_ir::{
    AgentCommand, AgentFault, AgentId, Blake3Hash, CancelReason, EffectHash, EventEnvelope,
    ExecutionPlacement, SandboxPolicy,
};

use crate::{
    async_ext::{BoxFuture, BoxStream, MaybeSend, MaybeSync},
    cancel::CancelToken,
    tool::{ApprovalTicket, BoundToolPlan, MutationPlan, ToolCtx, ToolPlan},
    transport::HttpTransport,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirIdentity {
    pub path: String,
    pub device_id: u64,
    pub inode_or_file_id: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadSnapshot {
    pub canonical_path: String,
    pub bytes: Vec<u8>,
    pub hash: Blake3Hash,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutationRequest {
    pub target_path: String,
    pub expected_preimage: Option<Blake3Hash>,
    pub new_bytes: Vec<u8>,
    pub effect_hash: EffectHash,
}

impl MutationRequest {
    /// Computes the canonical BLAKE3 digest of `new_bytes` to bind into [`MutationPlan::postimage_hash`].
    pub fn postimage_hash(&self) -> Blake3Hash {
        Blake3Hash::hash_bytes(&self.new_bytes)
    }
}

/// RAII staging cleanup guard held by [`PreparedMutation`]. Dropping an uncommitted
/// `PreparedMutation` removes staging temp files (and newly created empty parent directories);
/// `FsHost::commit_mutation` calls [`MutationCleanup::disarm`] only after atomic replacement succeeds.
pub trait MutationCleanup: MaybeSend + MaybeSync + fmt::Debug {
    fn disarm(&mut self);
}

/// Move-only staged filesystem mutation. Intentionally non-`Clone` with encapsulated fields
/// and a mandatory [`MutationCleanup`] guard so uncommitted staging files are always cleaned
/// up automatically on drop.
///
/// Construction and cleanup disarming are sealed behind [`HostStagingAuthority`] (feature
/// `host-staging`, restricted exclusively to `rx-platform` and `rx-testkit`), so untrusted tools
/// cannot forge staged writes or disarm RAII cleanup.
#[derive(Debug)]
pub struct PreparedMutation {
    target_path: String,
    staging_path: String,
    parent_chain: Vec<DirIdentity>,
    expected_preimage: Option<Blake3Hash>,
    postimage_hash: Blake3Hash,
    effect_hash: EffectHash,
    _cleanup: Box<dyn MutationCleanup>,
}

impl PreparedMutation {
    #[cfg(any(feature = "host-staging", test))]
    fn from_staging(
        target_path: String,
        staging_path: String,
        parent_chain: Vec<DirIdentity>,
        expected_preimage: Option<Blake3Hash>,
        staged_bytes: &[u8],
        effect_hash: EffectHash,
        cleanup: Box<dyn MutationCleanup>,
    ) -> Self {
        Self {
            target_path,
            staging_path,
            parent_chain,
            expected_preimage,
            postimage_hash: Blake3Hash::hash_bytes(staged_bytes),
            effect_hash,
            _cleanup: cleanup,
        }
    }

    pub fn target_path(&self) -> &str {
        &self.target_path
    }

    pub fn staging_path(&self) -> &str {
        &self.staging_path
    }

    pub fn parent_chain(&self) -> &[DirIdentity] {
        &self.parent_chain
    }

    pub fn expected_preimage(&self) -> Option<Blake3Hash> {
        self.expected_preimage
    }

    /// BLAKE3 digest computed directly from the staged payload bytes when staged.
    pub fn postimage_hash(&self) -> Blake3Hash {
        self.postimage_hash
    }

    pub fn effect_hash(&self) -> EffectHash {
        self.effect_hash
    }

    /// Fail-closed verification invoked by [`FsHost::commit_mutation`] immediately prior to
    /// atomic replacement:
    /// 1. Validates the single-use [`ApprovalTicket`] against `ctx`, `bound`, `placement`, and `now_mono_ms`.
    /// 2. Proves that this staged mutation matches the approved [`MutationPlan`] (`target_path`,
    ///    `parent_chain`, `expected_preimage`, `postimage_hash`, and `effect_hash`).
    /// 3. Proves that `observed_staging_hash` (freshly re-hashed from the staging file on disk
    ///    right before atomic rename) matches `self.postimage_hash`, closing prepare-to-commit TOCTOU.
    pub fn verify_commit_binding<'a>(
        &self,
        ctx: &ToolCtx,
        bound: &'a BoundToolPlan,
        ticket: &ApprovalTicket,
        expected_placement: ExecutionPlacement,
        now_mono_ms: u64,
        observed_staging_hash: Blake3Hash,
    ) -> Result<&'a MutationPlan, AgentFault> {
        ticket.verify_binding(ctx, bound, expected_placement, now_mono_ms)?;
        let ToolPlan::Mutation(mutation) = bound.plan() else {
            return Err(AgentFault::PolicyDenied {
                reason: String::from("commit_mutation requires a BoundToolPlan::Mutation"),
            });
        };
        if self.target_path != mutation.target_path
            || self.parent_chain != mutation.parent_chain
            || self.expected_preimage != mutation.preimage_hash
            || self.postimage_hash != mutation.postimage_hash
            || observed_staging_hash != self.postimage_hash
            || self.effect_hash != mutation.effect_hash
        {
            return Err(AgentFault::PolicyDenied {
                reason: String::from(
                    "staged PreparedMutation content or metadata does not match approved MutationPlan binding",
                ),
            });
        }
        Ok(mutation)
    }

    #[cfg(any(feature = "host-staging", test))]
    fn disarm_cleanup_inner(&mut self) {
        self._cleanup.disarm();
    }
}

/// Workspace-internal parameters passed to [`HostStagingAuthority::stage_mutation`] when staging
/// bytes on disk (standalone library builds omit this type without `host-staging`; unified binary
/// builds enforce containment jointly via `cargo xtask check-arch`).
#[cfg(feature = "host-staging")]
#[doc(hidden)]
#[derive(Debug)]
pub struct StagedMutationInput<'a> {
    pub target_path: String,
    pub staging_path: String,
    pub parent_chain: Vec<DirIdentity>,
    pub expected_preimage: Option<Blake3Hash>,
    pub staged_bytes: &'a [u8],
    pub effect_hash: EffectHash,
}

/// Non-cloneable, workspace-internal staging capability restricted to `rx-platform` and
/// `rx-testkit` (standalone library builds compile without `host-staging`; unified binary builds
/// enforce containment jointly via `cargo xtask check-arch`).
#[cfg(feature = "host-staging")]
#[doc(hidden)]
#[derive(Debug)]
pub struct HostStagingAuthority {
    _private: (),
}

#[cfg(feature = "host-staging")]
impl HostStagingAuthority {
    pub fn new_authority() -> Self {
        Self { _private: () }
    }

    pub fn stage_mutation(
        &self,
        input: StagedMutationInput<'_>,
        cleanup: Box<dyn MutationCleanup>,
    ) -> PreparedMutation {
        PreparedMutation::from_staging(
            input.target_path,
            input.staging_path,
            input.parent_chain,
            input.expected_preimage,
            input.staged_bytes,
            input.effect_hash,
            cleanup,
        )
    }

    /// Disarms automatic staging cleanup strictly after atomic replacement has durably succeeded.
    pub fn disarm_cleanup(&self, prepared: &mut PreparedMutation) {
        prepared.disarm_cleanup_inner();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedMutation {
    pub canonical_path: String,
    pub postimage_hash: Blake3Hash,
    pub bytes_written: u64,
}

pub trait FsHost: MaybeSend + MaybeSync {
    fn placement(&self) -> ExecutionPlacement;

    fn read_bounded(
        &self,
        path: String,
        max_bytes: u64,
    ) -> BoxFuture<'static, Result<ReadSnapshot, AgentFault>>;

    fn prepare_mutation(
        &self,
        req: MutationRequest,
    ) -> BoxFuture<'static, Result<PreparedMutation, AgentFault>>;

    /// Atomically commits a staged mutation ONLY after re-hashing the staging file on disk and
    /// verifying `prepared`, `plan`, `ctx`, `ticket`, host placement, monotonic expiry, and
    /// `observed_staging_hash` via [`PreparedMutation::verify_commit_binding`].
    fn commit_mutation(
        &self,
        ctx: Arc<ToolCtx>,
        plan: BoundToolPlan,
        prepared: PreparedMutation,
        ticket: ApprovalTicket,
        now_mono_ms: u64,
    ) -> BoxFuture<'static, Result<CommittedMutation, AgentFault>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvProfile {
    Clean { allow_keys: Vec<String> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandRequest {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub tty: bool,
    pub env: EnvProfile,
    pub sandbox: SandboxPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandHandle {
    pub id: Arc<str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSnapshot {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub exited: bool,
}

pub trait ShellBackend: MaybeSend + MaybeSync {
    fn placement(&self) -> ExecutionPlacement;

    fn run_captured(
        &self,
        req: CommandRequest,
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<CommandHandle, AgentFault>>;

    fn interact(
        &self,
        handle: CommandHandle,
        input: Option<Vec<u8>>,
        wait: Duration,
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<CommandSnapshot, AgentFault>>;

    fn stop(
        &self,
        handle: CommandHandle,
        force: bool,
    ) -> BoxFuture<'static, Result<(), AgentFault>>;
}

pub trait Clock: MaybeSend + MaybeSync {
    fn now_wall_ms(&self) -> i64;

    fn now_monotonic_ms(&self) -> u64;

    /// Returns a future resolving after `dur` elapses (or early with `Err(reason)` if cancelled).
    /// Deadlines anchor eagerly at the moment `sleep()` is called.
    fn sleep(
        &self,
        dur: Duration,
        cancel: CancelToken,
    ) -> BoxFuture<'static, Result<(), CancelReason>>;
}

pub trait EventSink: MaybeSend + MaybeSync {
    /// High-frequency streaming deltas (allowed to coalesce/drop under pressure without stalling core).
    fn emit_delta(&self, env: EventEnvelope);

    /// Lifecycle, approval, and terminal events (backpressure-guaranteed delivery).
    fn emit_critical(&self, env: EventEnvelope) -> BoxFuture<'static, Result<(), AgentFault>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubagentSpec {
    pub role: String,
    pub prompt: String,
    pub read_only: bool,
}

pub trait SubagentSpawner: MaybeSend + MaybeSync {
    fn spawn(&self, spec: SubagentSpec) -> BoxFuture<'static, Result<AgentId, AgentFault>>;
}

pub trait HostRuntime: MaybeSend + MaybeSync {
    fn fs(&self) -> Arc<dyn FsHost>;
    fn shell(&self) -> Arc<dyn ShellBackend>;
    fn clock(&self) -> Arc<dyn Clock>;
    fn events(&self) -> Arc<dyn EventSink>;
    fn http(&self) -> Arc<dyn HttpTransport>;
    fn spawn(&self, fut: BoxFuture<'static, ()>);
}

pub trait AgentHandle: MaybeSend + MaybeSync {
    fn submit(&self, cmd: AgentCommand) -> BoxFuture<'static, Result<(), AgentFault>>;
    fn events(&self) -> BoxStream<'static, EventEnvelope>;
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use rx_ir::{
        AgentFault, ApprovalRequestId, Blake3Hash, CallId, EffectHash, ExecutionPlacement,
        PermissionMode, SessionId, ToolName, TurnId,
    };

    use crate::{
        CancelToken, PermissionContext,
        tool::{
            ApprovalTicket, ApprovalTicketSpec, BoundToolPlan, ConcurrencyClass, MutationPlan,
            ReadTarget, ToolCtx, ToolIdentity, ToolPlan, ToolSource,
        },
    };

    use super::{MutationCleanup, MutationRequest, PreparedMutation};

    #[derive(Debug)]
    struct TestCleanup {
        armed: bool,
        cleaned: Arc<AtomicBool>,
    }

    impl MutationCleanup for TestCleanup {
        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for TestCleanup {
        fn drop(&mut self) {
            if self.armed {
                self.cleaned.store(true, Ordering::SeqCst);
            }
        }
    }

    #[test]
    fn prepared_mutation_cleans_up_on_drop_unless_disarmed_and_verifies_commit_binding()
    -> Result<(), Box<dyn std::error::Error>> {
        let cleaned_drop = Arc::new(AtomicBool::new(false));
        {
            let _uncommitted = PreparedMutation::from_staging(
                String::from("a.rs"),
                String::from(".rx-tmp-1"),
                Vec::new(),
                None,
                b"uncommitted-bytes",
                EffectHash(Blake3Hash::hash_bytes(b"e1")),
                Box::new(TestCleanup {
                    armed: true,
                    cleaned: Arc::clone(&cleaned_drop),
                }),
            );
        }
        assert!(cleaned_drop.load(Ordering::SeqCst));

        let effect = EffectHash(Blake3Hash::hash_bytes(b"e2"));
        let preimage = Some(Blake3Hash::hash_bytes(b"old"));
        let approved_bytes = b"approved-new-contents";
        let req = MutationRequest {
            target_path: String::from("a.rs"),
            expected_preimage: preimage,
            new_bytes: approved_bytes.to_vec(),
            effect_hash: effect,
        };
        let approved_postimage = req.postimage_hash();
        let ctx = ToolCtx {
            session_id: SessionId::new("s1"),
            turn_id: TurnId(1),
            call_id: CallId::new("c1"),
            writer_epoch: 3,
            workspace_root: String::from("/repo"),
            cancel: CancelToken::new(),
        };
        let mut_id = ToolIdentity {
            name: ToolName::new("edit_file"),
            source: ToolSource::Builtin,
            concurrency: ConcurrencyClass::KeyedParallel,
        };
        let approved_plan = BoundToolPlan::try_new(
            mut_id,
            ToolPlan::Mutation(MutationPlan {
                target_path: String::from("a.rs"),
                parent_chain: Vec::new(),
                preimage_hash: preimage,
                postimage_hash: approved_postimage,
                diff_preview: String::from("+new"),
                effect_hash: effect,
                writer_epoch: 3,
            }),
        )?;
        let perm_ctx = PermissionContext {
            session_id: SessionId::new("s1"),
            turn_id: TurnId(1),
            call_id: CallId::new("c1"),
            writer_epoch: 3,
            now_mono_ms: 400,
            mode: PermissionMode::Ask,
            placement: ExecutionPlacement::LocalHost,
            workspace_root: String::from("/repo"),
        };
        let ticket = ApprovalTicket::from_spec_for_tests(ApprovalTicketSpec::for_bound_plan(
            &perm_ctx,
            &approved_plan,
            ApprovalRequestId::new("appr-1"),
            500,
        ));

        // Redirected target_path with identical effect_hash MUST fail closed.
        let redirected = PreparedMutation::from_staging(
            String::from("secrets.txt"),
            String::from(".rx-tmp-bad"),
            Vec::new(),
            preimage,
            approved_bytes,
            effect,
            Box::new(TestCleanup {
                armed: true,
                cleaned: Arc::new(AtomicBool::new(false)),
            }),
        );
        assert!(matches!(
            redirected.verify_commit_binding(
                &ctx,
                &approved_plan,
                &ticket,
                ExecutionPlacement::LocalHost,
                400,
                approved_postimage,
            ),
            Err(AgentFault::PolicyDenied { .. })
        ));

        // Staging DIFFERENT bytes with identical metadata & effect_hash MUST fail closed!
        let swapped_bytes = b"attacker-swapped-contents";
        let swapped = PreparedMutation::from_staging(
            String::from("a.rs"),
            String::from(".rx-tmp-swap"),
            Vec::new(),
            preimage,
            swapped_bytes,
            effect,
            Box::new(TestCleanup {
                armed: true,
                cleaned: Arc::new(AtomicBool::new(false)),
            }),
        );
        assert_ne!(swapped.postimage_hash(), approved_postimage);
        assert!(matches!(
            swapped.verify_commit_binding(
                &ctx,
                &approved_plan,
                &ticket,
                ExecutionPlacement::LocalHost,
                400,
                swapped.postimage_hash(),
            ),
            Err(AgentFault::PolicyDenied { .. })
        ));

        // Non-Mutation plan MUST fail closed.
        let read_plan = BoundToolPlan::try_new(
            ToolIdentity {
                name: ToolName::new("edit_file"),
                source: ToolSource::Builtin,
                concurrency: ConcurrencyClass::ReadOnlyParallel,
            },
            ToolPlan::Read {
                target: ReadTarget::Path(String::from("a.rs")),
                effect_hash: effect,
            },
        )?;

        let cleaned_commit = Arc::new(AtomicBool::new(false));
        {
            let mut committed = PreparedMutation::from_staging(
                String::from("a.rs"),
                String::from(".rx-tmp-2"),
                Vec::new(),
                preimage,
                approved_bytes,
                effect,
                Box::new(TestCleanup {
                    armed: true,
                    cleaned: Arc::clone(&cleaned_commit),
                }),
            );
            assert_eq!(committed.postimage_hash(), approved_postimage);
            assert!(matches!(
                committed.verify_commit_binding(
                    &ctx,
                    &read_plan,
                    &ticket,
                    ExecutionPlacement::LocalHost,
                    400,
                    approved_postimage,
                ),
                Err(AgentFault::PolicyDenied { .. })
            ));
            // Post-staging disk tamper (observed_staging_hash mismatch) MUST fail closed!
            assert!(matches!(
                committed.verify_commit_binding(
                    &ctx,
                    &approved_plan,
                    &ticket,
                    ExecutionPlacement::LocalHost,
                    400,
                    Blake3Hash::hash_bytes(b"tampered-on-disk-before-rename"),
                ),
                Err(AgentFault::PolicyDenied { .. })
            ));
            // Expired ticket fails even for exact staged match.
            assert!(matches!(
                committed.verify_commit_binding(
                    &ctx,
                    &approved_plan,
                    &ticket,
                    ExecutionPlacement::LocalHost,
                    501,
                    approved_postimage,
                ),
                Err(AgentFault::PolicyDenied { .. })
            ));
            // Exact match succeeds and disarm prevents drop cleanup.
            assert!(
                committed
                    .verify_commit_binding(
                        &ctx,
                        &approved_plan,
                        &ticket,
                        ExecutionPlacement::LocalHost,
                        500,
                        approved_postimage,
                    )
                    .is_ok()
            );
            committed.disarm_cleanup_inner();
        }
        assert!(!cleaned_commit.load(Ordering::SeqCst));
        Ok(())
    }
}
