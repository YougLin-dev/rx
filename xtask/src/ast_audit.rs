use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use proc_macro2::{Delimiter, Spacing, Span, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{
    Arm, AttrStyle, Attribute, Block, Expr, ExprAssign, ExprAsync, ExprAwait, ExprClosure,
    ExprField, ExprIf, ExprLet, ExprMacro, ExprMethodCall, ExprPath, ExprStruct, ExprUnsafe,
    ExprWhile, Field, FieldValue, Fields, File, ForeignItem, ForeignItemFn, ForeignItemMacro,
    ForeignItemStatic, ForeignItemType, Ident, ImplItem, ImplItemConst, ImplItemFn, ImplItemMacro,
    ImplItemType, Item, ItemConst, ItemEnum, ItemExternCrate, ItemFn, ItemForeignMod, ItemImpl,
    ItemMacro, ItemMod, ItemStatic, ItemStruct, ItemTrait, ItemTraitAlias, ItemType, ItemUnion,
    ItemUse, LitStr, Local, Meta, Pat, PatStruct, Safety, Signature, StmtMacro, TraitItem,
    TraitItemConst, TraitItemFn, TraitItemMacro, TraitItemType, Type, TypeArray, TypeFnPtr,
    TypeMacro, TypeParamBound, UseTree, Variant, Visibility,
};

use crate::metadata::{CargoMetadata, NO_STD_CRATES, PURE_CORE_CRATES, SleepExternNames};

const UNSAFE_ALLOWED_CRATE: &str = "rx-platform";
const UNSAFE_ALLOWED_SRC_PREFIX: &str = "crates/rx-platform/src/";
const TOKIO_CLOCK_FILE: &str = "crates/rx-platform/src/clock.rs";
const LOOM_TEST_FILE: &str = "crates/rx-api/tests/cancel_loom.rs";
const RX_API_LIB_FILE: &str = "crates/rx-api/src/lib.rs";
const RX_API_TOOL_FILE: &str = "crates/rx-api/src/tool.rs";
const RX_API_HOST_FILE: &str = "crates/rx-api/src/host.rs";
const RX_API_CANCEL_FILE: &str = "crates/rx-api/src/cancel.rs";
const RX_TESTKIT_CLOCK_FILE: &str = "crates/rx-testkit/src/clock.rs";
const MIN_EXPECTED_LOOM_TESTS: usize = 10;
const SLEEP_ALLOWLIST: &[&str] = &[];

/// Channel/carrier types forbidden inside non-test `static` items of sealed-capability consumer
/// crates (prevents cross-call side-channel smuggling via `static` + implicit trait/drop hooks).
const FORBIDDEN_STATIC_CHANNEL_TYPES: &[&str] = &[
    "Any",
    "JoinHandle",
    "ScopedJoinHandle",
    "AbortHandle",
    "JoinSet",
    "Sender",
    "SyncSender",
    "Receiver",
    "UnboundedSender",
    "UnboundedReceiver",
    "WeakSender",
    "WeakUnboundedSender",
    "LocalKey",
    "Waker",
    "RawWaker",
    "RawWakerVTable",
    "Error",
];

/// Universal pure macros permitted workspace-wide (bare or `core::`/`std::`/`alloc::`;
/// pure-core prod still forbids `std::*` via `check_pure_core_std_segments`).
const UNIVERSAL_PURE_MACROS: &[&str] = &[
    "format",
    "format_args",
    "write",
    "writeln",
    "vec",
    "matches",
    "cfg",
    "concat",
    "stringify",
    "line",
    "column",
    "file",
    "module_path",
    "compile_error",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
];

const SAFE_TRACING_MACROS: &[&str] = &[
    "trace",
    "debug",
    "info",
    "warn",
    "error",
    "event",
    "span",
    "trace_span",
    "debug_span",
    "info_span",
    "warn_span",
    "error_span",
];

const TOKIO_ASYNC_MACROS: &[&str] = &["select", "pin", "join", "try_join"];
const STDIO_MACROS: &[&str] = &["print", "println", "eprint", "eprintln"];
const COMPILE_ENV_MACROS: &[&str] = &["env", "option_env"];
const ANYHOW_MACROS: &[&str] = &["bail", "anyhow", "ensure"];
const PROPTEST_EXPR_MACROS: &[&str] = &[
    "prop_assert",
    "prop_assert_eq",
    "prop_assert_ne",
    "prop_oneof",
    "prop_assume",
];
const INSTA_MACROS: &[&str] = &[
    "assert_snapshot",
    "assert_json_snapshot",
    "assert_debug_snapshot",
];

/// Crate/module namespaces trusted by the closed-world macro allowlist that must never be
/// shadowed by local `mod`, `extern crate ... as ...`, or `use ... as ...` declarations.
const RESERVED_MACRO_NAMESPACES: &[&str] = &[
    "core",
    "std",
    "alloc",
    "tracing",
    "tokio",
    "serde_json",
    "proptest",
    "anyhow",
    "syn",
    "insta",
];

/// Host stdio / debug macros forbidden inside pure-core production macro bodies & invocations.
const PURE_CORE_FORBIDDEN_STDIO_MACROS: &[&str] =
    &["print", "println", "eprint", "eprintln", "dbg"];

/// Pre-seeded opaque, type-erased, async-boxed, and callback/trait types that cannot be used
/// to exfiltrate sealed capabilities or products across public APIs in consumer crates.
const PRE_SEEDED_OPAQUE_OR_CALLABLE_TYPES: &[&str] = &[
    "Any",
    "BoxFuture",
    "BoxStream",
    "Tool",
    "FsHost",
    "PermissionGate",
    "HostRuntime",
    "ShellBackend",
    "SessionStore",
    "ModelProvider",
    "HttpTransport",
    "EventSink",
    "SubagentSpawner",
    "AgentHandle",
    "MutationCleanup",
    "Fn",
    "FnMut",
    "FnOnce",
    "Future",
    "Stream",
];

/// Syntactic site of a macro invocation enforced by the closed-world macro policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MacroSite {
    Item,
    ImplItem,
    TraitItem,
    ForeignItem,
    Type,
    Pat,
    ExprOrStmt,
    Nested,
}

struct SealedCapabilitySpec {
    ident: &'static str,
    sealed_idents: &'static [&'static str],
    product_idents: &'static [&'static str],
    canonical_trait: &'static str,
    canonical_trait_methods: &'static [&'static str],
    prod_consumer_crate: &'static str,
    allowed_crates: &'static [&'static str],
    consumer_crates: &'static [&'static str],
    forbidden_submod: &'static str,
}

const SEALED_CAPABILITIES: &[SealedCapabilitySpec] = &[
    SealedCapabilitySpec {
        ident: "ApprovalTicketIssuer",
        sealed_idents: &["ApprovalTicketIssuer", "ApprovalTicketSpec"],
        product_idents: &["ApprovalTicket", "PermissionVerdict"],
        canonical_trait: "PermissionGate",
        canonical_trait_methods: &["admit"],
        prod_consumer_crate: "rx-permissions",
        allowed_crates: &["rx-api", "rx-permissions", "rx-testkit"],
        consumer_crates: &["rx-permissions", "rx-testkit"],
        forbidden_submod: "tool",
    },
    SealedCapabilitySpec {
        ident: "HostStagingAuthority",
        sealed_idents: &["HostStagingAuthority", "StagedMutationInput"],
        product_idents: &["PreparedMutation"],
        canonical_trait: "FsHost",
        canonical_trait_methods: &[
            "placement",
            "read_bounded",
            "prepare_mutation",
            "commit_mutation",
        ],
        prod_consumer_crate: "rx-platform",
        allowed_crates: &["rx-api", "rx-platform", "rx-testkit"],
        consumer_crates: &["rx-platform", "rx-testkit"],
        forbidden_submod: "host",
    },
];

/// Pure `std::*` modules allowed in non-test production code of pure-core crates.
/// `std::sync` excludes global state (`Once`, `OnceLock`, `LazyLock`, `*`) and bare module aliasing;
/// `std::panic` is restricted strictly to `PURE_STD_ALLOWED_PANIC_ITEMS` (for unwind-safe waker drain).
const PURE_STD_ALLOWED_MODULES: &[&str] = &[
    "sync",
    "panic",
    "collections",
    "fmt",
    "error",
    "future",
    "task",
    "pin",
    "marker",
    "mem",
    "ops",
    "cmp",
    "hash",
    "convert",
    "borrow",
    "boxed",
    "vec",
    "string",
    "str",
    "slice",
    "iter",
    "option",
    "result",
    "num",
    "cell",
    "rc",
    "any",
    "hint",
    "ptr",
];

/// Positive allowlist for `std::sync::*` items in pure-core production code
/// (excludes process-global `Once`/`OnceLock`/`LazyLock`, blocking `Condvar`/`Barrier`/`mpsc`,
/// bare module aliasing `self`, and glob `*`).
const PURE_STD_ALLOWED_SYNC_ITEMS: &[&str] = &[
    "Arc",
    "Weak",
    "Mutex",
    "MutexGuard",
    "RwLock",
    "RwLockReadGuard",
    "RwLockWriteGuard",
    "PoisonError",
    "TryLockError",
    "LockResult",
    "TryLockResult",
    "atomic",
];
const PURE_STD_ALLOWED_PANIC_ITEMS: &[&str] =
    &["catch_unwind", "resume_unwind", "AssertUnwindSafe"];

#[derive(Clone, Debug)]
pub(crate) struct SourceUnit {
    pub(crate) crate_name: String,
    pub(crate) crate_root_dir: PathBuf,
    pub(crate) rel_path: String,
    pub(crate) abs_path: PathBuf,
    pub(crate) mod_dir: PathBuf,
    pub(crate) is_lib_root: bool,
    pub(crate) in_test_scope: bool,
    pub(crate) strictly_test_only: bool,
}

#[derive(Clone, Debug, Default)]
struct CapabilityTaint {
    tainted_types: BTreeSet<String>,
    tainted_product_types: BTreeSet<String>,
    tainted_authority_holders: BTreeSet<String>,
    tainted_free_items: BTreeSet<String>,
    tainted_traits: BTreeSet<String>,
    opaque_or_callable_types: BTreeSet<String>,
    clock_only_aliases: BTreeSet<String>,
    tainted_crate_roots: BTreeSet<String>,
    tainted_submods: BTreeSet<String>,
    tainted_local_mods: BTreeSet<String>,
    canonical_trait_imported: bool,
    canonical_clock_imported: bool,
}

#[derive(Clone, Debug, Default)]
struct SleepAliasTaint {
    std_roots: BTreeSet<String>,
    tokio_roots: BTreeSet<String>,
    async_std_roots: BTreeSet<String>,
    smol_roots: BTreeSet<String>,
    thread_mods: BTreeSet<String>,
    tokio_time_mods: BTreeSet<String>,
    async_std_task_mods: BTreeSet<String>,
    tainted_local_mods: BTreeSet<String>,
    sleep_items: BTreeSet<String>,
}

#[derive(Clone, Debug, Default)]
struct UnwindChannelAliasTaint {
    std_or_core_roots: BTreeSet<String>,
    panic_mods: BTreeSet<String>,
    resume_unwind_items: BTreeSet<String>,
    other_panic_channel_items: BTreeSet<String>,
    any_aliases: BTreeSet<String>,
    tainted_local_mods: BTreeSet<String>,
}

#[derive(Clone, Debug, Default)]
struct CrateAuditContext {
    capability_taints: Vec<CapabilityTaint>,
    sleep_taint: SleepAliasTaint,
    unwind_taint: UnwindChannelAliasTaint,
    static_channel_types: BTreeSet<String>,
    sealed_struct_aliases: BTreeMap<String, &'static str>,
    resolved_local_type_names: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, Default)]
struct SurgicalUnwindFileInfo {
    has_unique_target_struct: bool,
    has_canonical_arg_import: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct TokioClockFileInfo {
    has_canonical_clock_import: bool,
    has_unique_tokio_clock_struct: bool,
    canonical_impl_count: usize,
}

#[derive(Clone, Copy, Debug, Default)]
struct RxApiCanonicalPresence {
    lib_audited: bool,
    tool_audited: bool,
    host_audited: bool,
    lib_reexport_ticket_issuer: bool,
    lib_reexport_ticket_spec: bool,
    lib_reexport_staging_auth: bool,
    lib_reexport_staging_input: bool,
    tool_struct_ticket_issuer: bool,
    tool_struct_ticket_spec: bool,
    tool_struct_ticket: bool,
    tool_fn_ticket_from_spec: bool,
    tool_fn_issuer_new_authority: bool,
    tool_fn_issuer_issue: bool,
    host_struct_staging_auth: bool,
    host_struct_staging_input: bool,
    host_struct_prepared_mutation: bool,
    host_fn_mutation_from_staging: bool,
    host_fn_mutation_disarm_inner: bool,
    host_fn_staging_new_authority: bool,
    host_fn_staging_stage_mutation: bool,
    host_fn_staging_disarm_cleanup: bool,
}

impl RxApiCanonicalPresence {
    fn merge(&mut self, other: Self) {
        self.lib_audited |= other.lib_audited;
        self.tool_audited |= other.tool_audited;
        self.host_audited |= other.host_audited;
        self.lib_reexport_ticket_issuer |= other.lib_reexport_ticket_issuer;
        self.lib_reexport_ticket_spec |= other.lib_reexport_ticket_spec;
        self.lib_reexport_staging_auth |= other.lib_reexport_staging_auth;
        self.lib_reexport_staging_input |= other.lib_reexport_staging_input;
        self.tool_struct_ticket_issuer |= other.tool_struct_ticket_issuer;
        self.tool_struct_ticket_spec |= other.tool_struct_ticket_spec;
        self.tool_struct_ticket |= other.tool_struct_ticket;
        self.tool_fn_ticket_from_spec |= other.tool_fn_ticket_from_spec;
        self.tool_fn_issuer_new_authority |= other.tool_fn_issuer_new_authority;
        self.tool_fn_issuer_issue |= other.tool_fn_issuer_issue;
        self.host_struct_staging_auth |= other.host_struct_staging_auth;
        self.host_struct_staging_input |= other.host_struct_staging_input;
        self.host_struct_prepared_mutation |= other.host_struct_prepared_mutation;
        self.host_fn_mutation_from_staging |= other.host_fn_mutation_from_staging;
        self.host_fn_mutation_disarm_inner |= other.host_fn_mutation_disarm_inner;
        self.host_fn_staging_new_authority |= other.host_fn_staging_new_authority;
        self.host_fn_staging_stage_mutation |= other.host_fn_staging_stage_mutation;
        self.host_fn_staging_disarm_cleanup |= other.host_fn_staging_disarm_cleanup;
    }

    fn verify_complete(&self, violations: &mut Vec<String>) {
        let checks = [
            (self.lib_audited, RX_API_LIB_FILE, "lib.rs source unit"),
            (self.tool_audited, RX_API_TOOL_FILE, "tool.rs source unit"),
            (self.host_audited, RX_API_HOST_FILE, "host.rs source unit"),
            (
                self.lib_reexport_ticket_issuer,
                RX_API_LIB_FILE,
                "`#[cfg(feature = \"ticket-minting\")] pub use tool::ApprovalTicketIssuer`",
            ),
            (
                self.lib_reexport_ticket_spec,
                RX_API_LIB_FILE,
                "`#[cfg(feature = \"ticket-minting\")] pub use tool::ApprovalTicketSpec`",
            ),
            (
                self.lib_reexport_staging_auth,
                RX_API_LIB_FILE,
                "`#[cfg(feature = \"host-staging\")] pub use host::HostStagingAuthority`",
            ),
            (
                self.lib_reexport_staging_input,
                RX_API_LIB_FILE,
                "`#[cfg(feature = \"host-staging\")] pub use host::StagedMutationInput`",
            ),
            (
                self.tool_struct_ticket_issuer,
                RX_API_TOOL_FILE,
                "canonical `#[cfg(feature = \"ticket-minting\")] pub struct ApprovalTicketIssuer`",
            ),
            (
                self.tool_struct_ticket_spec,
                RX_API_TOOL_FILE,
                "canonical feature-gated `pub struct ApprovalTicketSpec`",
            ),
            (
                self.tool_struct_ticket,
                RX_API_TOOL_FILE,
                "canonical `pub struct ApprovalTicket`",
            ),
            (
                self.tool_fn_ticket_from_spec,
                RX_API_TOOL_FILE,
                "canonical private feature-gated `ApprovalTicket::from_spec`",
            ),
            (
                self.tool_fn_issuer_new_authority,
                RX_API_TOOL_FILE,
                "canonical `ApprovalTicketIssuer::new_authority`",
            ),
            (
                self.tool_fn_issuer_issue,
                RX_API_TOOL_FILE,
                "canonical `ApprovalTicketIssuer::issue`",
            ),
            (
                self.host_struct_staging_auth,
                RX_API_HOST_FILE,
                "canonical `#[cfg(feature = \"host-staging\")] pub struct HostStagingAuthority`",
            ),
            (
                self.host_struct_staging_input,
                RX_API_HOST_FILE,
                "canonical `#[cfg(feature = \"host-staging\")] pub struct StagedMutationInput`",
            ),
            (
                self.host_struct_prepared_mutation,
                RX_API_HOST_FILE,
                "canonical `pub struct PreparedMutation`",
            ),
            (
                self.host_fn_mutation_from_staging,
                RX_API_HOST_FILE,
                "canonical private feature-gated `PreparedMutation::from_staging`",
            ),
            (
                self.host_fn_mutation_disarm_inner,
                RX_API_HOST_FILE,
                "canonical private feature-gated `PreparedMutation::disarm_cleanup_inner`",
            ),
            (
                self.host_fn_staging_new_authority,
                RX_API_HOST_FILE,
                "canonical `HostStagingAuthority::new_authority`",
            ),
            (
                self.host_fn_staging_stage_mutation,
                RX_API_HOST_FILE,
                "canonical `HostStagingAuthority::stage_mutation`",
            ),
            (
                self.host_fn_staging_disarm_cleanup,
                RX_API_HOST_FILE,
                "canonical `HostStagingAuthority::disarm_cleanup`",
            ),
        ];
        for (ok, file, desc) in checks {
            if !ok {
                violations.push(format!(
                    "{file}: missing required canonical sealed-capability declaration: {desc}"
                ));
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnsafeSyntaxKind {
    /// Item declarations where `[Visibility] [const] [async]` may precede `unsafe` on the same line.
    ItemModifier,
    /// Expressions (`unsafe {}`), `#[unsafe(...)]` attributes, `unsafe fn` pointers, and macro tokens:
    /// requires ONLY whitespace (and masked outer attributes) before `unsafe` on the same line.
    StrictLineStart,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct OuterAttrSpan {
    start_line: usize,
    start_col: usize,
    end_line: usize,
    end_col: usize,
}

/// Pure lexical path normalizer collapsing `.` and `..` without touching the filesystem.
pub(crate) fn clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let can_pop = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if can_pop {
                    out.pop();
                } else if !out.has_root() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

pub(crate) fn normalize_rel_path(workspace_root: &Path, path: &Path) -> String {
    let clean_root = clean_path(workspace_root);
    let clean_target = clean_path(path);
    let rel = clean_target
        .strip_prefix(&clean_root)
        .unwrap_or(&clean_target);
    rel.to_string_lossy().replace('\\', "/")
}

fn normalize_ident(ident: &Ident) -> String {
    let s = ident.to_string();
    match s.strip_prefix("r#") {
        Some(stripped) => stripped.to_owned(),
        None => s,
    }
}

fn is_keyword_unsafe(ident: &Ident) -> bool {
    // Raw identifier `r#unsafe` compares unequal to `"unsafe"` in proc-macro2.
    ident == "unsafe"
}

fn line_of(span: Span) -> usize {
    span.start().line
}

fn path_segments_normalized(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|s| normalize_ident(&s.ident))
        .collect()
}

fn meta_path_string(path: &syn::Path) -> String {
    path_segments_normalized(path).join("::")
}

/// Discovers all compiled source units from `cargo metadata` target roots, recursively follows
/// static `mod` / `#[path]` / `#[cfg_attr(..., path = ...)]` / `include!`, reconciles against
/// every `.rs` file on disk (rejecting orphan/macro-hidden source files), computes crate-wide
/// fixed-point capability alias taint, audits `rx-api`'s sealed surface & `cancel_loom.rs`, and
/// runs the full `syn` AST audit.
///
/// Returns `(violations, verified_loom_tests)`.
pub(crate) fn discover_and_audit_workspace(
    workspace_root: &Path,
    metadata: &CargoMetadata,
    rx_api_extern_names: &BTreeSet<String>,
    sleep_extern_names: &SleepExternNames,
) -> (Vec<String>, BTreeSet<String>) {
    let mut violations = Vec::new();
    let mut verified_loom_tests = BTreeSet::new();
    let canonical_root = match fs::canonicalize(workspace_root) {
        Ok(p) => p,
        Err(err) => {
            violations.push(format!(
                "failed to canonicalize workspace root `{}`: {err}",
                workspace_root.display()
            ));
            return (violations, verified_loom_tests);
        }
    };

    let workspace_set: BTreeSet<&str> = metadata
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();

    let mut crate_dirs: Vec<(String, PathBuf)> = Vec::new();
    let mut queue: Vec<SourceUnit> = Vec::new();

    for pkg in &metadata.packages {
        if !workspace_set.contains(pkg.id.as_str()) {
            continue;
        }
        let manifest_path = Path::new(&pkg.manifest_path);
        let crate_root_dir = manifest_path
            .parent()
            .map(clean_path)
            .unwrap_or_else(|| canonical_root.clone());
        let canonical_crate_dir =
            fs::canonicalize(&crate_root_dir).unwrap_or_else(|_| crate_root_dir.clone());
        crate_dirs.push((pkg.name.clone(), canonical_crate_dir));

        for target in &pkg.targets {
            let abs_path = clean_path(Path::new(&target.src_path));
            let rel_path = normalize_rel_path(workspace_root, &abs_path);
            let mod_dir = abs_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| crate_root_dir.clone());
            let is_lib_root = target.kind.iter().any(|k| k == "lib" || k == "rlib");
            let is_strict_test_target = target.kind.iter().any(|k| k == "test" || k == "bench")
                || rel_path.contains("/tests/")
                || rel_path.starts_with("tests/");
            let is_test_scope = pkg.name == "rx-testkit" || is_strict_test_target;

            queue.push(SourceUnit {
                crate_name: pkg.name.clone(),
                crate_root_dir: crate_root_dir.clone(),
                rel_path,
                abs_path,
                mod_dir,
                is_lib_root,
                in_test_scope: is_test_scope,
                strictly_test_only: is_strict_test_target,
            });
        }
    }

    // Phase 1: Discover and parse every statically reachable source unit.
    let mut visited_states: BTreeSet<(PathBuf, bool, bool)> = BTreeSet::new();
    let mut visited_canonical_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut loaded_units: Vec<(SourceUnit, String, File)> = Vec::new();

    while let Some(mut unit) = queue.pop() {
        let canonical = match fs::canonicalize(&unit.abs_path) {
            Ok(p) => p,
            Err(err) => {
                violations.push(format!("failed to read `{}`: {err}", unit.rel_path));
                continue;
            }
        };

        if !canonical.starts_with(&canonical_root) {
            violations.push(format!(
                "source path `{}` resolves outside workspace root (`{}`)",
                unit.rel_path,
                canonical.display()
            ));
            continue;
        }

        if let Ok(canonical_crate_root) = fs::canonicalize(&unit.crate_root_dir) {
            if !canonical.starts_with(&canonical_crate_root) {
                violations.push(format!(
                    "source path `{}` in crate `{}` resolves outside its crate directory (`{}`)",
                    unit.rel_path,
                    unit.crate_name,
                    canonical.display()
                ));
                continue;
            }
        }

        unit.rel_path = normalize_rel_path(&canonical_root, &canonical);
        visited_canonical_files.insert(canonical.clone());

        if !visited_states.insert((
            canonical.clone(),
            unit.in_test_scope,
            unit.strictly_test_only,
        )) {
            continue;
        }

        let src = match fs::read_to_string(&canonical) {
            Ok(s) => s,
            Err(err) => {
                violations.push(format!("failed to read `{}`: {err}", unit.rel_path));
                continue;
            }
        };

        let file = match syn::parse_file(&src) {
            Ok(f) => f,
            Err(err) => {
                violations.push(format!(
                    "{}: failed to parse Rust source with syn: {err}",
                    unit.rel_path
                ));
                continue;
            }
        };

        let (disc_errs, discovered) = discover_child_units(workspace_root, &unit, &file);
        violations.extend(disc_errs);
        queue.extend(discovered);
        loaded_units.push((unit, src, file));
    }

    // Phase 2: Closed-world disk `.rs` inventory reconciliation.
    // Any `.rs` file on disk not reached from Cargo targets + static mod/include! graph is
    // rejected (closes macro-generated `mod`/`include!` bypasses) AND still audited.
    let mut disk_rs_files = Vec::new();
    collect_disk_rs_files(
        &canonical_root,
        &canonical_root,
        &mut disk_rs_files,
        &mut violations,
    );
    for disk_file in disk_rs_files {
        let canonical = fs::canonicalize(&disk_file).unwrap_or(disk_file);
        if visited_canonical_files.contains(&canonical) {
            continue;
        }
        let rel = normalize_rel_path(&canonical_root, &canonical);
        violations.push(format!(
            "untracked or macro-hidden Rust source file `{rel}` was not reached via Cargo targets or static mod/include! graph"
        ));

        let (crate_name, crate_root_dir) = crate_dirs
            .iter()
            .filter(|(_, dir)| canonical.starts_with(dir))
            .max_by_key(|(_, dir)| dir.as_os_str().len())
            .map(|(n, d)| (n.clone(), d.clone()))
            .unwrap_or_else(|| (String::from("<workspace>"), canonical_root.clone()));

        let is_tests_path = rel.contains("/tests/")
            || rel.starts_with("tests/")
            || rel.contains("/benches/")
            || rel.starts_with("benches/");
        let mod_dir = canonical
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| crate_root_dir.clone());
        let unit = SourceUnit {
            in_test_scope: crate_name == "rx-testkit" || is_tests_path,
            strictly_test_only: is_tests_path,
            crate_name,
            crate_root_dir,
            rel_path: rel,
            abs_path: canonical.clone(),
            mod_dir,
            is_lib_root: false,
        };
        if let Ok(src) = fs::read_to_string(&canonical) {
            if let Ok(file) = syn::parse_file(&src) {
                loaded_units.push((unit, src, file));
            }
        }
    }

    // Phase 3: Compute crate-wide fixed-point capability & sleep alias taint across all files per crate
    // (runs for EVERY crate so cross-module / post-order aliases and opaque exfiltration are closed).
    let mut files_by_crate: BTreeMap<&str, Vec<(&SourceUnit, &File)>> = BTreeMap::new();
    for (unit, _, file) in &loaded_units {
        files_by_crate
            .entry(unit.crate_name.as_str())
            .or_default()
            .push((unit, file));
    }
    let mut ctx_by_crate: BTreeMap<String, CrateAuditContext> = BTreeMap::new();
    for (crate_name, files) in files_by_crate {
        let ctx = compute_crate_audit_context(
            crate_name,
            &files,
            rx_api_extern_names,
            sleep_extern_names,
        );
        ctx_by_crate.insert(crate_name.to_owned(), ctx);
    }

    // Phase 4: Audit every parsed source unit with full crate-wide taint context,
    // verify `rx-api` canonical sealed surface presence, and statically audit `cancel_loom.rs`.
    let mut rx_api_presence = RxApiCanonicalPresence::default();
    let mut loom_suite_audited = false;
    for (unit, src, file) in &loaded_units {
        let ctx = ctx_by_crate
            .get(&unit.crate_name)
            .cloned()
            .unwrap_or_else(|| {
                compute_crate_audit_context(
                    &unit.crate_name,
                    &[(unit, file)],
                    rx_api_extern_names,
                    sleep_extern_names,
                )
            });
        let (unit_errs, unit_presence) =
            audit_parsed_unit_with_presence(workspace_root, unit, src, file, &ctx);
        violations.extend(unit_errs);
        rx_api_presence.merge(unit_presence);

        if unit.rel_path == LOOM_TEST_FILE {
            loom_suite_audited = true;
            let (loom_errs, loom_tests) = audit_loom_test_suite(&unit.rel_path, file);
            violations.extend(loom_errs);
            verified_loom_tests.extend(loom_tests);
        }
    }

    rx_api_presence.verify_complete(&mut violations);
    if !loom_suite_audited {
        violations.push(format!(
            "missing required loom concurrency test suite `{LOOM_TEST_FILE}`"
        ));
    }

    (violations, verified_loom_tests)
}

#[cfg(test)]
pub(crate) fn find_unvisited_rs_files_in_dir(
    workspace_root: &Path,
    visited_rel_paths: &BTreeSet<String>,
) -> Vec<String> {
    let mut disk_files = Vec::new();
    let mut errs = Vec::new();
    collect_disk_rs_files(workspace_root, workspace_root, &mut disk_files, &mut errs);
    let mut orphans = Vec::new();
    for path in disk_files {
        let rel = normalize_rel_path(workspace_root, &path);
        if !visited_rel_paths.contains(&rel) {
            orphans.push(rel);
        }
    }
    orphans.sort();
    orphans
}

fn collect_disk_rs_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<PathBuf>,
    violations: &mut Vec<String>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            violations.push(format!(
                "failed to scan `{}` for Rust source files: {err}",
                dir.display()
            ));
            return;
        }
    };

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                violations.push(format!(
                    "failed to read entry under `{}`: {err}",
                    dir.display()
                ));
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) => {
                violations.push(format!("failed to inspect `{}`: {err}", path.display()));
                continue;
            }
        };

        if file_type.is_symlink() {
            violations.push(format!(
                "symlink `{}` is forbidden inside workspace source tree",
                path.display()
            ));
            continue;
        }
        if file_type.is_dir() {
            if dir == root
                && matches!(
                    name_str.as_ref(),
                    ".git" | "target" | "docs" | "node_modules" | ".agents" | ".claude"
                )
            {
                continue;
            }
            collect_disk_rs_files(root, &path, out, violations);
        } else if name_str.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// Single-file convenience entrypoint (used by adversarial unit tests).
#[cfg(test)]
pub(crate) fn audit_source_unit(
    workspace_root: &Path,
    unit: &SourceUnit,
    src: &str,
) -> (Vec<String>, Vec<SourceUnit>) {
    let mut rx_api_names = BTreeSet::new();
    rx_api_names.insert(String::from("rx_api"));
    audit_source_unit_with_names(
        workspace_root,
        unit,
        src,
        &rx_api_names,
        &SleepExternNames::default(),
    )
}

#[cfg(test)]
pub(crate) fn audit_source_unit_with_rx_api_names(
    workspace_root: &Path,
    unit: &SourceUnit,
    src: &str,
    rx_api_extern_names: &BTreeSet<String>,
) -> (Vec<String>, Vec<SourceUnit>) {
    audit_source_unit_with_names(
        workspace_root,
        unit,
        src,
        rx_api_extern_names,
        &SleepExternNames::default(),
    )
}

#[cfg(test)]
pub(crate) fn audit_source_unit_with_names(
    workspace_root: &Path,
    unit: &SourceUnit,
    src: &str,
    rx_api_extern_names: &BTreeSet<String>,
    sleep_extern_names: &SleepExternNames,
) -> (Vec<String>, Vec<SourceUnit>) {
    let file = match syn::parse_file(src) {
        Ok(f) => f,
        Err(err) => {
            return (
                vec![format!(
                    "{}: failed to parse Rust source with syn: {err}",
                    unit.rel_path
                )],
                Vec::new(),
            );
        }
    };

    let (mut violations, discovered) = discover_child_units(workspace_root, unit, &file);
    let ctx = compute_crate_audit_context(
        &unit.crate_name,
        &[(unit, &file)],
        rx_api_extern_names,
        sleep_extern_names,
    );
    violations.extend(audit_parsed_unit(workspace_root, unit, src, &file, &ctx));
    (violations, discovered)
}

#[cfg(test)]
pub(crate) fn audit_multi_file_crate(
    workspace_root: &Path,
    crate_name: &str,
    files: &[(&str, bool, &str)],
) -> Vec<String> {
    let mut rx_api_names = BTreeSet::new();
    rx_api_names.insert(String::from("rx_api"));
    let sleep_names = SleepExternNames::default();

    let mut violations = Vec::new();
    let mut parsed: Vec<(SourceUnit, &str, File)> = Vec::new();
    let crate_root_dir = workspace_root.join("crates").join(crate_name);
    for &(rel_path, is_lib_root, src) in files {
        let abs_path = workspace_root.join(rel_path);
        let mod_dir = abs_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| crate_root_dir.clone());
        let unit = SourceUnit {
            crate_name: crate_name.to_owned(),
            crate_root_dir: crate_root_dir.clone(),
            rel_path: rel_path.to_owned(),
            abs_path,
            mod_dir,
            is_lib_root,
            in_test_scope: crate_name == "rx-testkit",
            strictly_test_only: false,
        };
        match syn::parse_file(src) {
            Ok(file) => parsed.push((unit, src, file)),
            Err(err) => violations.push(format!("{rel_path}: failed to parse: {err}")),
        }
    }

    let refs: Vec<(&SourceUnit, &File)> = parsed.iter().map(|(u, _, f)| (u, f)).collect();
    let ctx = compute_crate_audit_context(crate_name, &refs, &rx_api_names, &sleep_names);
    for (unit, src, file) in &parsed {
        violations.extend(audit_parsed_unit(workspace_root, unit, src, file, &ctx));
    }
    violations
}

fn discover_child_units(
    workspace_root: &Path,
    unit: &SourceUnit,
    file: &File,
) -> (Vec<String>, Vec<SourceUnit>) {
    let mut violations = Vec::new();
    let mut discovered = Vec::new();
    let mut walker = ChildUnitDiscovery {
        workspace_root,
        unit,
        in_test_scope: unit.in_test_scope,
        strictly_test_only: unit.strictly_test_only,
        mod_dir_stack: vec![clean_path(&unit.mod_dir)],
        violations: &mut violations,
        discovered: &mut discovered,
    };
    walker.visit_file(file);
    (violations, discovered)
}

struct ChildUnitDiscovery<'a> {
    workspace_root: &'a Path,
    unit: &'a SourceUnit,
    in_test_scope: bool,
    strictly_test_only: bool,
    mod_dir_stack: Vec<PathBuf>,
    violations: &'a mut Vec<String>,
    discovered: &'a mut Vec<SourceUnit>,
}

impl ChildUnitDiscovery<'_> {
    fn with_attr_scope<F>(&mut self, attrs: &[Attribute], f: F)
    where
        F: FnOnce(&mut Self),
    {
        let prev_in_test = self.in_test_scope;
        let prev_strict = self.strictly_test_only;
        self.in_test_scope = item_test_scope(prev_in_test, attrs);
        self.strictly_test_only = prev_strict || is_strictly_test_only_non_fn(attrs);
        f(self);
        self.in_test_scope = prev_in_test;
        self.strictly_test_only = prev_strict;
    }

    fn with_fn_attr_scope<F>(&mut self, attrs: &[Attribute], f: F)
    where
        F: FnOnce(&mut Self),
    {
        let prev_in_test = self.in_test_scope;
        let prev_strict = self.strictly_test_only;
        self.in_test_scope = item_test_scope(prev_in_test, attrs);
        self.strictly_test_only = prev_strict || is_strictly_test_only_fn(attrs);
        f(self);
        self.in_test_scope = prev_in_test;
        self.strictly_test_only = prev_strict;
    }

    fn current_mod_dir(&self) -> &Path {
        self.mod_dir_stack
            .last()
            .map(PathBuf::as_path)
            .unwrap_or_else(|| self.unit.mod_dir.as_path())
    }

    fn enqueue_discovered_path(
        &mut self,
        candidate: PathBuf,
        child_mod_dir: PathBuf,
        in_test_scope: bool,
        strictly_test_only: bool,
        line: usize,
        origin: &str,
    ) {
        let clean_cand = clean_path(&candidate);
        let clean_root = clean_path(self.workspace_root);
        let clean_crate_root = clean_path(&self.unit.crate_root_dir);

        if !clean_cand.starts_with(&clean_root) {
            self.violations.push(format!(
                "{}:{}: {origin} path `{}` escapes workspace root",
                self.unit.rel_path,
                line,
                clean_cand.display()
            ));
            return;
        }
        if !clean_cand.starts_with(&clean_crate_root) {
            self.violations.push(format!(
                "{}:{}: {origin} path `{}` escapes crate `{}` directory",
                self.unit.rel_path,
                line,
                clean_cand.display(),
                self.unit.crate_name
            ));
            return;
        }

        let rel = normalize_rel_path(&clean_root, &clean_cand);
        self.discovered.push(SourceUnit {
            crate_name: self.unit.crate_name.clone(),
            crate_root_dir: clean_crate_root,
            rel_path: rel,
            abs_path: clean_cand,
            mod_dir: clean_path(&child_mod_dir),
            is_lib_root: false,
            in_test_scope,
            strictly_test_only,
        });
    }

    fn resolve_out_of_line_mod(&mut self, item: &ItemMod) {
        let mod_line = line_of(item.ident.span());
        let search_base = self.current_mod_dir().to_path_buf();
        let extracted = extract_path_attrs(&item.attrs);
        for err in extracted.errors {
            self.violations
                .push(format!("{}:{}: {err}", self.unit.rel_path, mod_line));
        }

        for explicit in &extracted.paths {
            let candidate = clean_path(&search_base.join(explicit));
            let child_mod_dir = candidate
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| search_base.clone());
            self.enqueue_discovered_path(
                candidate,
                child_mod_dir,
                self.in_test_scope,
                self.strictly_test_only,
                mod_line,
                "#[path]",
            );
        }

        if !extracted.has_unconditional_path {
            let mod_name = normalize_ident(&item.ident);
            let file_cand = clean_path(&search_base.join(format!("{mod_name}.rs")));
            let dir_cand = clean_path(&search_base.join(&mod_name).join("mod.rs"));
            let candidate = if file_cand.exists() {
                file_cand
            } else if dir_cand.exists() {
                dir_cand
            } else if extracted.paths.is_empty() {
                file_cand
            } else {
                return;
            };
            let child_mod_dir = clean_path(&search_base.join(&mod_name));
            self.enqueue_discovered_path(
                candidate,
                child_mod_dir,
                self.in_test_scope,
                self.strictly_test_only,
                mod_line,
                "mod",
            );
        }
    }

    fn check_include_macro(&mut self, mac: &syn::Macro) {
        let Some(last) = mac.path.segments.last() else {
            return;
        };
        if normalize_ident(&last.ident) != "include" {
            return;
        }
        let line = line_of(last.ident.span());
        let Ok(lit) = syn::parse2::<LitStr>(mac.tokens.clone()) else {
            self.violations.push(format!(
                "{}:{}: dynamic `include!(...)` cannot be statically verified",
                self.unit.rel_path, line
            ));
            return;
        };
        let Some(parent_dir) = self.unit.abs_path.parent() else {
            return;
        };
        let target = clean_path(&parent_dir.join(lit.value()));
        let child_mod_dir = target
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.current_mod_dir().to_path_buf());
        self.enqueue_discovered_path(
            target,
            child_mod_dir,
            self.in_test_scope,
            self.strictly_test_only,
            line,
            "include!",
        );
    }
}

impl<'ast> Visit<'ast> for ChildUnitDiscovery<'_> {
    fn visit_file(&mut self, node: &'ast File) {
        self.with_attr_scope(&node.attrs, |this| {
            visit::visit_file(this, node);
        });
    }

    fn visit_item(&mut self, node: &'ast Item) {
        if let Item::Verbatim(ts) = node {
            if !ts.is_empty() {
                let line = first_token_line(ts);
                self.violations.push(format!(
                    "{}:{}: unparsed `syn::Item::Verbatim` syntax cannot be statically discovered",
                    self.unit.rel_path, line
                ));
            }
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        self.with_attr_scope(expr_attrs(node), |this| {
            visit::visit_expr(this, node);
        });
    }

    fn visit_stmt_macro(&mut self, node: &'ast StmtMacro) {
        self.with_attr_scope(&node.attrs, |this| {
            visit::visit_stmt_macro(this, node);
        });
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        self.with_attr_scope(&node.attrs, |this| {
            if node.content.is_none() {
                this.resolve_out_of_line_mod(node);
            } else {
                let extracted = extract_path_attrs(&node.attrs);
                let line = line_of(node.ident.span());
                for err in extracted.errors {
                    this.violations
                        .push(format!("{}:{}: {err}", this.unit.rel_path, line));
                }
                if !extracted.paths.is_empty() && !extracted.has_unconditional_path {
                    this.violations.push(format!(
                        "{}:{}: conditional `#[cfg_attr(..., path = ...)]` on inline `mod` is forbidden",
                        this.unit.rel_path, line
                    ));
                }
                let next_dir = if let Some(explicit) = extracted.paths.first() {
                    clean_path(&this.current_mod_dir().join(explicit))
                } else {
                    clean_path(&this.current_mod_dir().join(normalize_ident(&node.ident)))
                };
                this.mod_dir_stack.push(next_dir);
                visit::visit_item_mod(this, node);
                this.mod_dir_stack.pop();
            }
        });
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.with_fn_attr_scope(&node.attrs, |this| {
            visit::visit_item_fn(this, node);
        });
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        self.with_attr_scope(&node.attrs, |this| {
            visit::visit_item_impl(this, node);
        });
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        self.with_attr_scope(&node.attrs, |this| {
            visit::visit_item_macro(this, node);
        });
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.check_include_macro(node);
        visit::visit_macro(self, node);
    }
}

fn file_initial_module_name(unit: &SourceUnit) -> Option<String> {
    if unit.is_lib_root {
        return None;
    }
    let file_name = unit.abs_path.file_name()?.to_str()?;
    if file_name == "lib.rs" || file_name == "main.rs" {
        return None;
    }
    if file_name == "mod.rs" {
        return unit
            .abs_path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(String::from);
    }
    unit.abs_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(String::from)
}

struct UseFact {
    enclosing_mod: Option<String>,
    non_private: bool,
    has_cfg: bool,
    strictly_test_only: bool,
    entry: FlattenedUse,
}

#[derive(Clone, Debug, Default)]
struct DirectOpaqueSummary {
    /// `true` if `Type::ImplTrait`, `Type::FnPtr`, or any `Type::TraitObject` with non-Clock/non-marker bounds.
    has_non_clock_opaque: bool,
    /// Normalized path segments of `Clock` bounds in any `Type::TraitObject` whose ONLY non-marker
    /// bound is `Clock` (e.g. `[["rx_api", "Clock"]]` or `[["Clock"]]`).
    clock_trait_object_paths: Vec<Vec<String>>,
}

impl DirectOpaqueSummary {
    fn is_opaque(&self, rx_api_roots: &BTreeSet<String>, canonical_clock_imported: bool) -> bool {
        if self.has_non_clock_opaque {
            return true;
        }
        self.clock_trait_object_paths
            .iter()
            .any(|segs| !is_canonical_clock_path_segs(segs, rx_api_roots, canonical_clock_imported))
    }

    fn merge(&mut self, other: Self) {
        self.has_non_clock_opaque |= other.has_non_clock_opaque;
        self.clock_trait_object_paths
            .extend(other.clock_trait_object_paths);
    }
}

fn is_canonical_clock_path_segs(
    segs: &[String],
    rx_api_roots: &BTreeSet<String>,
    canonical_clock_imported: bool,
) -> bool {
    let stripped = strip_nav_prefix(segs);
    (stripped.len() == 2 && rx_api_roots.contains(&stripped[0]) && stripped[1] == "Clock")
        || (stripped.len() == 3
            && rx_api_roots.contains(&stripped[0])
            && stripped[1] == "host"
            && stripped[2] == "Clock")
        || (stripped.len() == 1 && stripped[0] == "Clock" && canonical_clock_imported)
}

fn extract_clock_only_trait_object_path(t: &syn::TypeTraitObject) -> Option<Vec<String>> {
    let mut clock_path: Option<Vec<String>> = None;
    for bound in &t.bounds {
        match bound {
            TypeParamBound::Lifetime(_) => {}
            TypeParamBound::Trait(tb) => {
                if tb.paren_token.is_some()
                    || tb.maybe.is_some()
                    || tb.modifiers.require_empty().is_err()
                    || tb.lifetimes.is_some()
                    || !tb.path.segments.iter().all(|s| s.arguments.is_none())
                {
                    return None;
                }
                let segs = path_segments_normalized(&tb.path);
                let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                let is_safe_marker = matches!(
                    refs.as_slice(),
                    ["Send" | "Sync" | "Unpin" | "RefUnwindSafe" | "UnwindSafe"]
                        | ["core" | "std", "marker", "Send" | "Sync" | "Unpin"]
                        | ["core" | "std", "panic", "RefUnwindSafe" | "UnwindSafe"]
                );
                if is_safe_marker {
                    continue;
                }
                if refs.last().copied() == Some("Clock") {
                    if clock_path.is_some() {
                        return None;
                    }
                    clock_path = Some(segs);
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }
    clock_path
}

fn collect_direct_opaque_summary(ty: &Type) -> DirectOpaqueSummary {
    struct Collector {
        summary: DirectOpaqueSummary,
    }
    impl<'ast> Visit<'ast> for Collector {
        fn visit_type(&mut self, node: &'ast Type) {
            match node {
                Type::ImplTrait(_) | Type::FnPtr(_) => {
                    self.summary.has_non_clock_opaque = true;
                    return;
                }
                Type::TraitObject(t) => {
                    if let Some(clock_path) = extract_clock_only_trait_object_path(t) {
                        self.summary.clock_trait_object_paths.push(clock_path);
                    } else {
                        self.summary.has_non_clock_opaque = true;
                    }
                    return;
                }
                _ => {}
            }
            visit::visit_type(self, node);
        }
    }
    let mut collector = Collector {
        summary: DirectOpaqueSummary::default(),
    };
    collector.visit_type(ty);
    collector.summary
}

fn impl_self_ty_head_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Paren(p) => impl_self_ty_head_ident(&p.elem),
        Type::Group(g) => impl_self_ty_head_ident(&g.elem),
        Type::Reference(r) => impl_self_ty_head_ident(&r.elem),
        Type::Ptr(p) => impl_self_ty_head_ident(&p.elem),
        Type::Path(tp) => {
            if tp.qself.is_some() {
                return None;
            }
            let last = tp.path.segments.last()?;
            let leaf = normalize_ident(&last.ident);
            if matches!(
                leaf.as_str(),
                "Box" | "Arc" | "Rc" | "Pin" | "Mutex" | "RwLock"
            ) {
                if let syn::PathArguments::AngleBracketed(ab) = &last.arguments {
                    for arg in &ab.args {
                        if let syn::GenericArgument::Type(inner_ty) = arg {
                            return impl_self_ty_head_ident(inner_ty);
                        }
                    }
                }
            }
            Some(leaf)
        }
        _ => None,
    }
}

fn generic_type_param_names(generics: &syn::Generics) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for param in &generics.params {
        if let syn::GenericParam::Type(tp) = param {
            out.insert(normalize_ident(&tp.ident));
        }
    }
    out
}

fn impl_self_ty_trait_object_leaves(ty: &Type) -> Vec<String> {
    match ty {
        Type::Paren(p) => impl_self_ty_trait_object_leaves(&p.elem),
        Type::Group(g) => impl_self_ty_trait_object_leaves(&g.elem),
        Type::Reference(r) => impl_self_ty_trait_object_leaves(&r.elem),
        Type::Ptr(p) => impl_self_ty_trait_object_leaves(&p.elem),
        Type::Path(tp) => {
            if tp.qself.is_some() {
                return Vec::new();
            }
            let Some(last) = tp.path.segments.last() else {
                return Vec::new();
            };
            let leaf = normalize_ident(&last.ident);
            if matches!(
                leaf.as_str(),
                "Box" | "Arc" | "Rc" | "Pin" | "Mutex" | "RwLock"
            ) {
                if let syn::PathArguments::AngleBracketed(ab) = &last.arguments {
                    for arg in &ab.args {
                        if let syn::GenericArgument::Type(inner_ty) = arg {
                            return impl_self_ty_trait_object_leaves(inner_ty);
                        }
                    }
                }
            }
            Vec::new()
        }
        Type::TraitObject(to) => {
            let mut leaves = Vec::new();
            for bound in &to.bounds {
                if let TypeParamBound::Trait(tb) = bound {
                    if let Some(last) = tb.path.segments.last() {
                        let leaf = normalize_ident(&last.ident);
                        if !matches!(leaf.as_str(), "Send" | "Sync" | "Unpin" | "Sized") {
                            leaves.push(leaf);
                        }
                    }
                }
            }
            leaves
        }
        _ => Vec::new(),
    }
}

fn impl_self_ty_is_nominal_local(
    node: &ItemImpl,
    resolved_local_type_names: &BTreeSet<String>,
) -> bool {
    let tp_names = generic_type_param_names(&node.generics);
    impl_self_ty_head_ident(&node.self_ty)
        .is_some_and(|h| !tp_names.contains(&h) && resolved_local_type_names.contains(&h))
}

struct TypeAliasFact {
    enclosing_mod: Option<String>,
    non_private: bool,
    strictly_test_only: bool,
    is_assoc_type: bool,
    alias_name: String,
    rhs_head: Option<String>,
    rhs_trait_object_leaves: Vec<String>,
    rhs_idents: BTreeSet<String>,
}

struct StructLikeFact {
    name: String,
    all_field_and_generic_idents: BTreeSet<String>,
    direct_opaque: DirectOpaqueSummary,
}

#[derive(Clone, Debug)]
enum ItemBodyKind {
    FreeItem,
    ImplMember {
        self_ty_head: Option<String>,
        self_ty_trait_objects: Vec<String>,
        trait_leaf: Option<String>,
    },
    TraitDefault {
        trait_name: String,
    },
}

struct ItemBodyFact {
    name: String,
    kind: ItemBodyKind,
    idents: BTreeSet<String>,
    called_methods: BTreeSet<String>,
    contains_static: bool,
    is_canonical_manual_clock_advance: bool,
}

struct ImplContextEntry {
    self_ty_head: Option<String>,
    self_ty_trait_objects: Vec<String>,
    trait_leaf: Option<String>,
    self_idents: BTreeSet<String>,
}

struct AliasFactCollector {
    current_rel_path: String,
    manual_clock_info: SurgicalUnwindFileInfo,
    mod_stack: Vec<String>,
    strictly_test_only: bool,
    impl_context_stack: Vec<ImplContextEntry>,
    trait_name_stack: Vec<String>,
    contains_inline_static_stack: Vec<bool>,
    extern_renames: Vec<(Option<String>, bool, String, String)>,
    uses: Vec<UseFact>,
    type_aliases: Vec<TypeAliasFact>,
    type_alias_opaque: Vec<(String, DirectOpaqueSummary, BTreeSet<String>)>,
    trait_aliases: Vec<(String, BTreeSet<String>)>,
    trait_supertraits: Vec<(String, BTreeSet<String>)>,
    struct_like_defs: Vec<StructLikeFact>,
    item_bodies: Vec<ItemBodyFact>,
    static_names: BTreeSet<String>,
    nominal_local_types: BTreeSet<String>,
    local_trait_defs: BTreeSet<String>,
}

impl AliasFactCollector {
    fn current_mod(&self) -> Option<String> {
        self.mod_stack.last().cloned()
    }

    fn with_strict_test<F: FnOnce(&mut Self)>(&mut self, attrs: &[Attribute], f: F) {
        let prev = self.strictly_test_only;
        self.strictly_test_only = prev || is_strictly_test_only_non_fn(attrs);
        f(self);
        self.strictly_test_only = prev;
    }

    fn with_strict_test_fn<F: FnOnce(&mut Self)>(&mut self, attrs: &[Attribute], f: F) {
        let prev = self.strictly_test_only;
        self.strictly_test_only = prev || is_strictly_test_only_fn(attrs);
        f(self);
        self.strictly_test_only = prev;
    }

    fn push_body_scope(&mut self) {
        self.contains_inline_static_stack.push(false);
    }

    fn pop_body_scope(&mut self) -> bool {
        let has_static = self.contains_inline_static_stack.pop().unwrap_or(false);
        if has_static {
            if let Some(parent) = self.contains_inline_static_stack.last_mut() {
                *parent = true;
            }
        }
        has_static
    }
}

impl<'ast> Visit<'ast> for AliasFactCollector {
    fn visit_file(&mut self, node: &'ast File) {
        self.with_strict_test(&node.attrs, |this| {
            visit::visit_file(this, node);
        });
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        self.with_strict_test(&node.attrs, |this| {
            let pushed = node.content.is_some();
            if pushed {
                this.mod_stack.push(normalize_ident(&node.ident));
            }
            visit::visit_item_mod(this, node);
            if pushed {
                this.mod_stack.pop();
            }
        });
    }

    fn visit_item_extern_crate(&mut self, node: &'ast ItemExternCrate) {
        let orig = normalize_ident(&node.ident);
        let alias = node
            .rename
            .as_ref()
            .map(|(_, id)| normalize_ident(id))
            .unwrap_or_else(|| orig.clone());
        let non_private = !matches!(node.vis, Visibility::Inherited);
        self.extern_renames
            .push((self.current_mod(), non_private, orig, alias));
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        let mut entries = Vec::new();
        flatten_use_tree(&node.tree, Vec::new(), &mut entries);
        let non_private = !matches!(node.vis, Visibility::Inherited);
        let has_cfg = has_cfg_attr(&node.attrs);
        let strictly_test_only =
            self.strictly_test_only || is_strictly_test_only_non_fn(&node.attrs);
        let cur_mod = self.current_mod();
        for entry in entries {
            self.uses.push(UseFact {
                enclosing_mod: cur_mod.clone(),
                non_private,
                has_cfg,
                strictly_test_only,
                entry,
            });
        }
        visit::visit_item_use(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        self.with_strict_test(&node.attrs, |this| {
            let name = normalize_ident(&node.ident);
            let mut idents = BTreeSet::new();
            collect_all_idents_in_type(&node.ty, &mut idents);
            collect_all_idents_in_generics(&node.generics, &mut idents);
            let non_private = !matches!(node.vis, Visibility::Inherited);
            let tp_names = generic_type_param_names(&node.generics);
            let rhs_head = impl_self_ty_head_ident(&node.ty).filter(|h| !tp_names.contains(h));
            let rhs_trait_object_leaves = impl_self_ty_trait_object_leaves(&node.ty);
            this.type_aliases.push(TypeAliasFact {
                enclosing_mod: this.current_mod(),
                non_private,
                strictly_test_only: this.strictly_test_only,
                is_assoc_type: false,
                alias_name: name.clone(),
                rhs_head,
                rhs_trait_object_leaves,
                rhs_idents: idents.clone(),
            });
            if !this.strictly_test_only {
                this.type_alias_opaque.push((
                    name,
                    collect_direct_opaque_summary(&node.ty),
                    idents,
                ));
            }
            visit::visit_item_type(this, node);
        });
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        self.with_strict_test(&node.attrs, |this| {
            let name = normalize_ident(&node.ident);
            if !this.strictly_test_only {
                this.local_trait_defs.insert(name.clone());
                let mut super_idents = BTreeSet::new();
                for bound in &node.supertraits {
                    collect_all_idents_in_bound(bound, &mut super_idents);
                }
                if !super_idents.is_empty() {
                    this.trait_supertraits.push((name.clone(), super_idents));
                }
            }
            this.trait_name_stack.push(name);
            visit::visit_item_trait(this, node);
            this.trait_name_stack.pop();
        });
    }

    fn visit_item_trait_alias(&mut self, node: &'ast ItemTraitAlias) {
        self.with_strict_test(&node.attrs, |this| {
            if !this.strictly_test_only {
                let name = normalize_ident(&node.ident);
                this.local_trait_defs.insert(name.clone());
                let mut idents = BTreeSet::new();
                collect_all_idents_in_generics(&node.generics, &mut idents);
                for bound in &node.bounds {
                    collect_all_idents_in_bound(bound, &mut idents);
                }
                this.trait_aliases.push((name, idents));
            }
            visit::visit_item_trait_alias(this, node);
        });
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        self.with_strict_test(&node.attrs, |this| {
            if !this.strictly_test_only {
                let name = normalize_ident(&node.ident);
                this.nominal_local_types.insert(name.clone());
                let mut all_idents = BTreeSet::new();
                let mut direct_opaque = DirectOpaqueSummary::default();
                collect_all_idents_in_generics(&node.generics, &mut all_idents);
                for field in &node.fields {
                    collect_all_idents_in_type(&field.ty, &mut all_idents);
                    direct_opaque.merge(collect_direct_opaque_summary(&field.ty));
                }
                this.struct_like_defs.push(StructLikeFact {
                    name,
                    all_field_and_generic_idents: all_idents,
                    direct_opaque,
                });
            }
            visit::visit_item_struct(this, node);
        });
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        self.with_strict_test(&node.attrs, |this| {
            if !this.strictly_test_only {
                let name = normalize_ident(&node.ident);
                this.nominal_local_types.insert(name.clone());
                let mut all_idents = BTreeSet::new();
                let mut direct_opaque = DirectOpaqueSummary::default();
                collect_all_idents_in_generics(&node.generics, &mut all_idents);
                for variant in &node.variants {
                    for field in &variant.fields {
                        collect_all_idents_in_type(&field.ty, &mut all_idents);
                        direct_opaque.merge(collect_direct_opaque_summary(&field.ty));
                    }
                }
                this.struct_like_defs.push(StructLikeFact {
                    name,
                    all_field_and_generic_idents: all_idents,
                    direct_opaque,
                });
            }
            visit::visit_item_enum(this, node);
        });
    }

    fn visit_item_union(&mut self, node: &'ast ItemUnion) {
        self.with_strict_test(&node.attrs, |this| {
            if !this.strictly_test_only {
                let name = normalize_ident(&node.ident);
                this.nominal_local_types.insert(name.clone());
                let mut all_idents = BTreeSet::new();
                let mut direct_opaque = DirectOpaqueSummary::default();
                collect_all_idents_in_generics(&node.generics, &mut all_idents);
                for field in &node.fields.named {
                    collect_all_idents_in_type(&field.ty, &mut all_idents);
                    direct_opaque.merge(collect_direct_opaque_summary(&field.ty));
                }
                this.struct_like_defs.push(StructLikeFact {
                    name,
                    all_field_and_generic_idents: all_idents,
                    direct_opaque,
                });
            }
            visit::visit_item_union(this, node);
        });
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.with_strict_test_fn(&node.attrs, |this| {
            this.push_body_scope();
            visit::visit_item_fn(this, node);
            let contains_static = this.pop_body_scope();
            if !this.strictly_test_only {
                let mut idents = BTreeSet::new();
                collect_all_idents_in_item_fn(node, &mut idents);
                let mut called_methods = BTreeSet::new();
                MethodCallCollector {
                    out: &mut called_methods,
                }
                .visit_item_fn(node);
                this.item_bodies.push(ItemBodyFact {
                    name: normalize_ident(&node.sig.ident),
                    kind: ItemBodyKind::FreeItem,
                    idents,
                    called_methods,
                    contains_static,
                    is_canonical_manual_clock_advance: false,
                });
            }
        });
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        self.with_strict_test(&node.attrs, |this| {
            this.push_body_scope();
            visit::visit_item_const(this, node);
            let contains_static = this.pop_body_scope();
            if !this.strictly_test_only {
                let mut idents = BTreeSet::new();
                collect_all_idents_in_item_const(node, &mut idents);
                let mut called_methods = BTreeSet::new();
                MethodCallCollector {
                    out: &mut called_methods,
                }
                .visit_item_const(node);
                this.item_bodies.push(ItemBodyFact {
                    name: normalize_ident(&node.ident),
                    kind: ItemBodyKind::FreeItem,
                    idents,
                    called_methods,
                    contains_static,
                    is_canonical_manual_clock_advance: false,
                });
            }
        });
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        self.with_strict_test(&node.attrs, |this| {
            if !this.strictly_test_only {
                if let Some(top) = this.contains_inline_static_stack.last_mut() {
                    *top = true;
                }
                let name = normalize_ident(&node.ident);
                this.static_names.insert(name.clone());
                let mut idents = BTreeSet::new();
                collect_all_idents_in_item_static(node, &mut idents);
                let mut called_methods = BTreeSet::new();
                MethodCallCollector {
                    out: &mut called_methods,
                }
                .visit_item_static(node);
                this.item_bodies.push(ItemBodyFact {
                    name,
                    kind: ItemBodyKind::FreeItem,
                    idents,
                    called_methods,
                    contains_static: true,
                    is_canonical_manual_clock_advance: false,
                });
            }
            visit::visit_item_static(this, node);
        });
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        self.with_strict_test(&node.attrs, |this| {
            let mut self_idents = BTreeSet::new();
            let trait_leaf = if let Some((trait_path, _)) = &node.trait_ {
                collect_all_idents_in_path(trait_path, &mut self_idents);
                trait_path
                    .segments
                    .last()
                    .map(|s| normalize_ident(&s.ident))
            } else {
                None
            };
            collect_all_idents_in_type(&node.self_ty, &mut self_idents);
            collect_all_idents_in_generics(&node.generics, &mut self_idents);
            let impl_tp_names = generic_type_param_names(&node.generics);
            let self_ty_head =
                impl_self_ty_head_ident(&node.self_ty).filter(|h| !impl_tp_names.contains(h));
            let self_ty_trait_objects = impl_self_ty_trait_object_leaves(&node.self_ty);
            if !this.strictly_test_only {
                // Synthetic impl-header fact so empty default-trait impls (e.g.
                // `impl PrivDefault for CleanGate {}`) still link `trait_leaf` <-> `self_ty`.
                this.item_bodies.push(ItemBodyFact {
                    name: String::new(),
                    kind: ItemBodyKind::ImplMember {
                        self_ty_head: self_ty_head.clone(),
                        self_ty_trait_objects: self_ty_trait_objects.clone(),
                        trait_leaf: trait_leaf.clone(),
                    },
                    idents: self_idents.clone(),
                    called_methods: BTreeSet::new(),
                    contains_static: false,
                    is_canonical_manual_clock_advance: false,
                });
            }
            this.impl_context_stack.push(ImplContextEntry {
                self_ty_head,
                self_ty_trait_objects,
                trait_leaf,
                self_idents,
            });
            visit::visit_item_impl(this, node);
            this.impl_context_stack.pop();
        });
    }

    fn visit_impl_item_type(&mut self, node: &'ast ImplItemType) {
        self.with_strict_test(&node.attrs, |this| {
            let name = normalize_ident(&node.ident);
            let mut idents = BTreeSet::new();
            collect_all_idents_in_type(&node.ty, &mut idents);
            collect_all_idents_in_generics(&node.generics, &mut idents);
            this.type_aliases.push(TypeAliasFact {
                enclosing_mod: this.current_mod(),
                non_private: true,
                strictly_test_only: this.strictly_test_only,
                is_assoc_type: true,
                alias_name: name.clone(),
                rhs_head: None,
                rhs_trait_object_leaves: Vec::new(),
                rhs_idents: idents.clone(),
            });
            if !this.strictly_test_only {
                this.type_alias_opaque.push((
                    name,
                    collect_direct_opaque_summary(&node.ty),
                    idents,
                ));
            }
            visit::visit_impl_item_type(this, node);
        });
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        self.with_strict_test(&node.attrs, |this| {
            this.push_body_scope();
            visit::visit_impl_item_fn(this, node);
            let contains_static = this.pop_body_scope();
            if !this.strictly_test_only {
                let mut idents = BTreeSet::new();
                collect_all_idents_in_impl_item_fn(node, &mut idents);
                let mut called_methods = BTreeSet::new();
                MethodCallCollector {
                    out: &mut called_methods,
                }
                .visit_impl_item_fn(node);
                let (self_ty_head, self_ty_trait_objects, trait_leaf) =
                    if let Some(ctx) = this.impl_context_stack.last() {
                        idents.extend(ctx.self_idents.iter().cloned());
                        (
                            ctx.self_ty_head.clone(),
                            ctx.self_ty_trait_objects.clone(),
                            ctx.trait_leaf.clone(),
                        )
                    } else {
                        (None, Vec::new(), None)
                    };
                let is_canonical_manual_clock_advance = this.current_rel_path
                    == RX_TESTKIT_CLOCK_FILE
                    && this.manual_clock_info.has_unique_target_struct
                    && trait_leaf.is_none()
                    && self_ty_head.as_deref() == Some("ManualClock")
                    && is_canonical_surgical_unwind_method(
                        node,
                        "advance",
                        "Duration",
                        &[&["core", "time", "Duration"], &["std", "time", "Duration"]],
                        this.manual_clock_info.has_canonical_arg_import,
                    );
                this.item_bodies.push(ItemBodyFact {
                    name: normalize_ident(&node.sig.ident),
                    kind: ItemBodyKind::ImplMember {
                        self_ty_head,
                        self_ty_trait_objects,
                        trait_leaf,
                    },
                    idents,
                    called_methods,
                    contains_static,
                    is_canonical_manual_clock_advance,
                });
            }
        });
    }

    fn visit_impl_item_const(&mut self, node: &'ast ImplItemConst) {
        self.with_strict_test(&node.attrs, |this| {
            this.push_body_scope();
            visit::visit_impl_item_const(this, node);
            let contains_static = this.pop_body_scope();
            if !this.strictly_test_only {
                let mut idents = BTreeSet::new();
                collect_all_idents_in_impl_item_const(node, &mut idents);
                let mut called_methods = BTreeSet::new();
                MethodCallCollector {
                    out: &mut called_methods,
                }
                .visit_impl_item_const(node);
                let (self_ty_head, self_ty_trait_objects, trait_leaf) =
                    if let Some(ctx) = this.impl_context_stack.last() {
                        idents.extend(ctx.self_idents.iter().cloned());
                        (
                            ctx.self_ty_head.clone(),
                            ctx.self_ty_trait_objects.clone(),
                            ctx.trait_leaf.clone(),
                        )
                    } else {
                        (None, Vec::new(), None)
                    };
                this.item_bodies.push(ItemBodyFact {
                    name: normalize_ident(&node.ident),
                    kind: ItemBodyKind::ImplMember {
                        self_ty_head,
                        self_ty_trait_objects,
                        trait_leaf,
                    },
                    idents,
                    called_methods,
                    contains_static,
                    is_canonical_manual_clock_advance: false,
                });
            }
        });
    }

    fn visit_trait_item_type(&mut self, node: &'ast TraitItemType) {
        self.with_strict_test(&node.attrs, |this| {
            if !this.strictly_test_only && (node.default.is_some() || !node.bounds.is_empty()) {
                let name = normalize_ident(&node.ident);
                let mut idents = BTreeSet::new();
                collect_all_idents_in_generics(&node.generics, &mut idents);
                for bound in &node.bounds {
                    collect_all_idents_in_bound(bound, &mut idents);
                }
                let mut direct_opaque = DirectOpaqueSummary::default();
                if let Some((_, default_ty)) = &node.default {
                    collect_all_idents_in_type(default_ty, &mut idents);
                    direct_opaque.merge(collect_direct_opaque_summary(default_ty));
                }
                this.type_aliases.push(TypeAliasFact {
                    enclosing_mod: this.current_mod(),
                    non_private: true,
                    strictly_test_only: this.strictly_test_only,
                    is_assoc_type: true,
                    alias_name: name.clone(),
                    rhs_head: None,
                    rhs_trait_object_leaves: Vec::new(),
                    rhs_idents: idents.clone(),
                });
                this.type_alias_opaque.push((name, direct_opaque, idents));
            }
            visit::visit_trait_item_type(this, node);
        });
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        self.with_strict_test(&node.attrs, |this| {
            this.push_body_scope();
            visit::visit_trait_item_fn(this, node);
            let contains_static = this.pop_body_scope();
            if !this.strictly_test_only && node.default.is_some() {
                let mut idents = BTreeSet::new();
                collect_all_idents_in_trait_item_fn(node, &mut idents);
                let mut called_methods = BTreeSet::new();
                MethodCallCollector {
                    out: &mut called_methods,
                }
                .visit_trait_item_fn(node);
                let trait_name = this.trait_name_stack.last().cloned().unwrap_or_default();
                this.item_bodies.push(ItemBodyFact {
                    name: normalize_ident(&node.sig.ident),
                    kind: ItemBodyKind::TraitDefault { trait_name },
                    idents,
                    called_methods,
                    contains_static,
                    is_canonical_manual_clock_advance: false,
                });
            }
        });
    }

    fn visit_trait_item_const(&mut self, node: &'ast TraitItemConst) {
        self.with_strict_test(&node.attrs, |this| {
            this.push_body_scope();
            visit::visit_trait_item_const(this, node);
            let contains_static = this.pop_body_scope();
            if !this.strictly_test_only && node.default.is_some() {
                let mut idents = BTreeSet::new();
                collect_all_idents_in_trait_item_const(node, &mut idents);
                let mut called_methods = BTreeSet::new();
                MethodCallCollector {
                    out: &mut called_methods,
                }
                .visit_trait_item_const(node);
                let trait_name = this.trait_name_stack.last().cloned().unwrap_or_default();
                this.item_bodies.push(ItemBodyFact {
                    name: normalize_ident(&node.ident),
                    kind: ItemBodyKind::TraitDefault { trait_name },
                    idents,
                    called_methods,
                    contains_static,
                    is_canonical_manual_clock_advance: false,
                });
            }
        });
    }
}

fn strip_nav_prefix(segments: &[String]) -> &[String] {
    let mut start = 0usize;
    while start < segments.len() && matches!(segments[start].as_str(), "self" | "super" | "crate") {
        start += 1;
    }
    &segments[start..]
}

fn compute_sleep_alias_taint(
    facts: &AliasFactCollector,
    sleep_extern_names: &SleepExternNames,
) -> SleepAliasTaint {
    let mut taint = SleepAliasTaint::default();
    taint.std_roots.insert(String::from("std"));
    taint.tokio_roots.insert(String::from("tokio"));
    taint.async_std_roots.insert(String::from("async_std"));
    taint.smol_roots.insert(String::from("smol"));
    taint
        .tokio_roots
        .extend(sleep_extern_names.tokio.iter().cloned());
    taint
        .async_std_roots
        .extend(sleep_extern_names.async_std.iter().cloned());
    taint
        .smol_roots
        .extend(sleep_extern_names.smol.iter().cloned());

    let mut changed = true;
    while changed {
        changed = false;
        for (enclosing_mod, non_private, orig, alias) in &facts.extern_renames {
            let mut matched = false;
            if taint.std_roots.contains(orig) {
                matched = true;
                if taint.std_roots.insert(alias.clone()) {
                    changed = true;
                }
            }
            if taint.tokio_roots.contains(orig) {
                matched = true;
                if taint.tokio_roots.insert(alias.clone()) {
                    changed = true;
                }
            }
            if taint.async_std_roots.contains(orig) {
                matched = true;
                if taint.async_std_roots.insert(alias.clone()) {
                    changed = true;
                }
            }
            if taint.smol_roots.contains(orig) {
                matched = true;
                if taint.smol_roots.insert(alias.clone()) {
                    changed = true;
                }
            }
            if matched && *non_private {
                if let Some(m) = enclosing_mod {
                    if taint.tainted_local_mods.insert(m.clone()) {
                        changed = true;
                    }
                }
            }
        }

        for use_fact in &facts.uses {
            let enclosing_mod = &use_fact.enclosing_mod;
            let non_private = use_fact.non_private;
            let u = &use_fact.entry;
            let segs = strip_nav_prefix(&u.segments);
            let len = segs.len();
            if len == 0 {
                continue;
            }
            let last = &segs[len - 1];
            let prev = if len >= 2 { Some(&segs[len - 2]) } else { None };
            let prev2 = if len >= 3 { Some(&segs[len - 3]) } else { None };

            let is_std_root = taint.std_roots.contains(last);
            let is_tokio_root = taint.tokio_roots.contains(last);
            let is_async_std_root = taint.async_std_roots.contains(last);
            let is_smol_root = taint.smol_roots.contains(last);

            let is_thread_mod = taint.thread_mods.contains(last)
                || (last == "thread"
                    && prev.is_some_and(|p| {
                        taint.std_roots.contains(p) || taint.tainted_local_mods.contains(p)
                    }));
            let is_tokio_time_mod = taint.tokio_time_mods.contains(last)
                || (last == "time"
                    && prev.is_some_and(|p| {
                        taint.tokio_roots.contains(p) || taint.tainted_local_mods.contains(p)
                    }));
            let is_async_std_task_mod = taint.async_std_task_mods.contains(last)
                || (last == "task"
                    && prev.is_some_and(|p| {
                        taint.async_std_roots.contains(p) || taint.tainted_local_mods.contains(p)
                    }));
            let is_sleep_item = taint.sleep_items.contains(last)
                || (is_std_sleep_fn(last)
                    && ((prev.is_some_and(|p| taint.thread_mods.contains(p)))
                        || (prev.map(String::as_str) == Some("thread")
                            && prev2.is_some_and(|p2| taint.std_roots.contains(p2)))))
                || (is_tokio_sleep_fn(last)
                    && ((prev.is_some_and(|p| taint.tokio_time_mods.contains(p)))
                        || (prev.map(String::as_str) == Some("time")
                            && prev2.is_some_and(|p2| taint.tokio_roots.contains(p2)))))
                || (last == "sleep"
                    && ((prev.is_some_and(|p| taint.async_std_task_mods.contains(p)))
                        || (prev.map(String::as_str) == Some("task")
                            && prev2.is_some_and(|p2| taint.async_std_roots.contains(p2)))))
                || (last == "Timer" && prev.is_some_and(|p| taint.smol_roots.contains(p)));

            if let Some(binding) = u.local_binding.as_ref() {
                if is_std_root && taint.std_roots.insert(binding.clone()) {
                    changed = true;
                }
                if is_tokio_root && taint.tokio_roots.insert(binding.clone()) {
                    changed = true;
                }
                if is_async_std_root && taint.async_std_roots.insert(binding.clone()) {
                    changed = true;
                }
                if is_smol_root && taint.smol_roots.insert(binding.clone()) {
                    changed = true;
                }
                if is_thread_mod && taint.thread_mods.insert(binding.clone()) {
                    changed = true;
                }
                if is_tokio_time_mod && taint.tokio_time_mods.insert(binding.clone()) {
                    changed = true;
                }
                if is_async_std_task_mod && taint.async_std_task_mods.insert(binding.clone()) {
                    changed = true;
                }
                if is_sleep_item && taint.sleep_items.insert(binding.clone()) {
                    changed = true;
                }
            }

            if non_private
                && (is_std_root
                    || is_tokio_root
                    || is_async_std_root
                    || is_smol_root
                    || is_thread_mod
                    || is_tokio_time_mod
                    || is_async_std_task_mod
                    || is_sleep_item)
            {
                if let Some(m) = enclosing_mod {
                    if taint.tainted_local_mods.insert(m.clone()) {
                        changed = true;
                    }
                }
            }
        }
    }

    taint
}

fn is_other_panic_channel_fn(name: &str) -> bool {
    matches!(name, "panic_any" | "set_hook" | "take_hook" | "update_hook")
}

fn compute_unwind_alias_taint(facts: &AliasFactCollector) -> UnwindChannelAliasTaint {
    let mut taint = UnwindChannelAliasTaint::default();
    taint.std_or_core_roots.insert(String::from("std"));
    taint.std_or_core_roots.insert(String::from("core"));
    taint.any_aliases.insert(String::from("Any"));

    let mut changed = true;
    while changed {
        changed = false;
        for (enclosing_mod, non_private, orig, alias) in &facts.extern_renames {
            if taint.std_or_core_roots.contains(orig) {
                if taint.std_or_core_roots.insert(alias.clone()) {
                    changed = true;
                }
                if *non_private {
                    if let Some(m) = enclosing_mod {
                        if taint.tainted_local_mods.insert(m.clone()) {
                            changed = true;
                        }
                    }
                }
            }
        }

        for use_fact in &facts.uses {
            if use_fact.strictly_test_only {
                continue;
            }
            let enclosing_mod = &use_fact.enclosing_mod;
            let non_private = use_fact.non_private;
            let u = &use_fact.entry;
            let segs = strip_nav_prefix(&u.segments);
            let len = segs.len();
            if len == 0 {
                continue;
            }
            let last = &segs[len - 1];
            let prev = if len >= 2 { Some(&segs[len - 2]) } else { None };
            let prev2 = if len >= 3 { Some(&segs[len - 3]) } else { None };

            let is_std_root = taint.std_or_core_roots.contains(last);
            let is_panic_mod = taint.panic_mods.contains(last)
                || (last == "panic"
                    && prev.is_some_and(|p| {
                        taint.std_or_core_roots.contains(p) || taint.tainted_local_mods.contains(p)
                    }));
            let prev_is_panic = prev.is_some_and(|p| taint.panic_mods.contains(p))
                || (prev.map(String::as_str) == Some("panic")
                    && prev2.is_some_and(|p2| {
                        taint.std_or_core_roots.contains(p2)
                            || taint.tainted_local_mods.contains(p2)
                    }));
            let is_resume_unwind = taint.resume_unwind_items.contains(last)
                || (last == "resume_unwind" && prev_is_panic);
            let is_other_panic = taint.other_panic_channel_items.contains(last)
                || (is_other_panic_channel_fn(last) && prev_is_panic);
            let is_any_alias = u.segments.iter().any(|s| taint.any_aliases.contains(s));

            if let Some(binding) = u.local_binding.as_ref() {
                if is_std_root && taint.std_or_core_roots.insert(binding.clone()) {
                    changed = true;
                }
                if is_panic_mod && taint.panic_mods.insert(binding.clone()) {
                    changed = true;
                }
                if is_resume_unwind && taint.resume_unwind_items.insert(binding.clone()) {
                    changed = true;
                }
                if is_other_panic && taint.other_panic_channel_items.insert(binding.clone()) {
                    changed = true;
                }
                if is_any_alias && taint.any_aliases.insert(binding.clone()) {
                    changed = true;
                }
            }

            if non_private
                && (is_std_root
                    || is_panic_mod
                    || is_resume_unwind
                    || is_other_panic
                    || is_any_alias)
            {
                if let Some(m) = enclosing_mod {
                    if taint.tainted_local_mods.insert(m.clone()) {
                        changed = true;
                    }
                }
            }
        }

        for ta in &facts.type_aliases {
            if ta.strictly_test_only {
                continue;
            }
            if ta
                .rhs_idents
                .iter()
                .any(|id| taint.any_aliases.contains(id))
                && taint.any_aliases.insert(ta.alias_name.clone())
            {
                changed = true;
            }
        }
        for (alias_name, bound_idents) in &facts.trait_aliases {
            if bound_idents.iter().any(|id| taint.any_aliases.contains(id))
                && taint.any_aliases.insert(alias_name.clone())
            {
                changed = true;
            }
        }
        for (trait_name, super_idents) in &facts.trait_supertraits {
            if super_idents.iter().any(|id| taint.any_aliases.contains(id))
                && taint.any_aliases.insert(trait_name.clone())
            {
                changed = true;
            }
        }
    }

    taint
}

fn compute_sealed_struct_aliases(
    crate_name: &str,
    facts: &AliasFactCollector,
) -> BTreeMap<String, &'static str> {
    let mut aliases: BTreeMap<String, &'static str> = BTreeMap::new();
    if crate_name != "rx-api" {
        return aliases;
    }
    for &core_struct in &[
        "ApprovalTicket",
        "ApprovalTicketIssuer",
        "PreparedMutation",
        "HostStagingAuthority",
    ] {
        aliases.insert(String::from(core_struct), core_struct);
    }

    let mut changed = true;
    while changed {
        changed = false;
        for use_fact in &facts.uses {
            if use_fact.strictly_test_only {
                continue;
            }
            let Some(binding) = use_fact.entry.local_binding.as_ref() else {
                continue;
            };
            if let Some(canon) = use_fact
                .entry
                .segments
                .last()
                .and_then(|s| aliases.get(s).copied())
            {
                if !aliases.contains_key(binding) {
                    aliases.insert(binding.clone(), canon);
                    changed = true;
                }
            }
        }
        for ta in &facts.type_aliases {
            if aliases.contains_key(&ta.alias_name) {
                continue;
            }
            if let Some(canon) = ta.rhs_idents.iter().find_map(|id| aliases.get(id).copied()) {
                aliases.insert(ta.alias_name.clone(), canon);
                changed = true;
            }
        }
    }

    aliases
}

fn direct_use_alias_edge(u: &UseFact) -> Option<(&str, &str)> {
    if u.strictly_test_only {
        return None;
    }
    let binding = u.entry.local_binding.as_deref()?;
    let orig = u.entry.segments.last().map(String::as_str)?;
    if binding == "_"
        || orig == "*"
        || orig == binding
        || matches!(orig, "self" | "super" | "crate")
        || matches!(binding, "self" | "super" | "crate")
    {
        return None;
    }
    Some((orig, binding))
}

fn compute_crate_audit_context(
    crate_name: &str,
    files: &[(&SourceUnit, &File)],
    rx_api_extern_names: &BTreeSet<String>,
    sleep_extern_names: &SleepExternNames,
) -> CrateAuditContext {
    let mut facts = AliasFactCollector {
        current_rel_path: String::new(),
        manual_clock_info: SurgicalUnwindFileInfo::default(),
        mod_stack: Vec::new(),
        strictly_test_only: false,
        impl_context_stack: Vec::new(),
        trait_name_stack: Vec::new(),
        contains_inline_static_stack: Vec::new(),
        extern_renames: Vec::new(),
        uses: Vec::new(),
        type_aliases: Vec::new(),
        type_alias_opaque: Vec::new(),
        trait_aliases: Vec::new(),
        trait_supertraits: Vec::new(),
        struct_like_defs: Vec::new(),
        item_bodies: Vec::new(),
        static_names: BTreeSet::new(),
        nominal_local_types: BTreeSet::new(),
        local_trait_defs: BTreeSet::new(),
    };
    for (unit, file) in files {
        facts.current_rel_path = unit.rel_path.clone();
        facts.manual_clock_info = if unit.rel_path == RX_TESTKIT_CLOCK_FILE {
            compute_surgical_unwind_file_info(
                file,
                "ManualClock",
                "Duration",
                &[&["core", "time", "Duration"], &["std", "time", "Duration"]],
            )
        } else {
            SurgicalUnwindFileInfo::default()
        };
        facts.mod_stack.clear();
        facts.impl_context_stack.clear();
        facts.trait_name_stack.clear();
        facts.contains_inline_static_stack.clear();
        facts.strictly_test_only = unit.strictly_test_only;
        if let Some(m) = file_initial_module_name(unit) {
            facts.mod_stack.push(m);
        }
        facts.visit_file(file);
    }

    let sleep_taint = compute_sleep_alias_taint(&facts, sleep_extern_names);
    let unwind_taint = compute_unwind_alias_taint(&facts);
    let sealed_struct_aliases = compute_sealed_struct_aliases(crate_name, &facts);

    // Compute propagated `static_channel_types` closure for sealed-capability consumer crates
    // across `use ... as ...`, `type` aliases (including assoc types), and struct/enum/union
    // wrappers so aliased or wrapped channels (`Sender`, `JoinHandle`, `Error`, `Waker`, etc.)
    // cannot bypass `check_consumer_static_containment`.
    let mut static_channel_types: BTreeSet<String> = BTreeSet::new();
    let is_any_consumer = SEALED_CAPABILITIES
        .iter()
        .any(|cap| cap.consumer_crates.contains(&crate_name));
    if is_any_consumer {
        for &ty in FORBIDDEN_STATIC_CHANNEL_TYPES {
            static_channel_types.insert(String::from(ty));
        }
        let mut chan_changed = true;
        while chan_changed {
            chan_changed = false;
            for use_fact in &facts.uses {
                if use_fact.strictly_test_only {
                    continue;
                }
                if let Some(binding) = use_fact.entry.local_binding.as_ref() {
                    if use_fact
                        .entry
                        .segments
                        .iter()
                        .any(|s| static_channel_types.contains(s))
                        && static_channel_types.insert(binding.clone())
                    {
                        chan_changed = true;
                    }
                }
            }
            for ta in &facts.type_aliases {
                if ta.strictly_test_only {
                    continue;
                }
                if ta
                    .rhs_idents
                    .iter()
                    .any(|id| static_channel_types.contains(id))
                    && static_channel_types.insert(ta.alias_name.clone())
                {
                    chan_changed = true;
                }
            }
            for def in &facts.struct_like_defs {
                if def
                    .all_field_and_generic_idents
                    .iter()
                    .any(|id| static_channel_types.contains(id))
                    && static_channel_types.insert(def.name.clone())
                {
                    chan_changed = true;
                }
            }
        }
    }

    // Compute resolved nominal local type names (strictly seeded from `struct`/`enum`/`union`
    // and expanded forward-only through `use ... as ...` and non-assoc `type` aliases whose
    // concrete non-generic `rhs_head` is already a resolved local type). Foreign/primitive/unit/
    // trait-object aliases (`type UnitAlias = ()`, `type BoxUnit = Box<()>`, `type DynAlias = dyn T`,
    // `type Id<T> = T`, `type GateResult = Result<PolicyGate, Error>`) NEVER enter this set.
    let mut resolved_local_type_names: BTreeSet<String> = facts.nominal_local_types.clone();
    let mut resolved_local_trait_names: BTreeSet<String> = facts.local_trait_defs.clone();
    let mut resolved_changed = true;
    while resolved_changed {
        resolved_changed = false;
        for use_fact in &facts.uses {
            if let Some((orig, binding)) = direct_use_alias_edge(use_fact) {
                if resolved_local_type_names.contains(orig)
                    && resolved_local_type_names.insert(binding.to_owned())
                {
                    resolved_changed = true;
                }
                if resolved_local_trait_names.contains(orig)
                    && resolved_local_trait_names.insert(binding.to_owned())
                {
                    resolved_changed = true;
                }
            }
        }
        for ta in &facts.type_aliases {
            if ta.strictly_test_only || ta.is_assoc_type {
                continue;
            }
            if ta
                .rhs_head
                .as_deref()
                .is_some_and(|h| resolved_local_type_names.contains(h))
                && resolved_local_type_names.insert(ta.alias_name.clone())
            {
                resolved_changed = true;
            }
            if ta
                .rhs_trait_object_leaves
                .iter()
                .any(|tr| resolved_local_trait_names.contains(tr))
                && resolved_local_trait_names.insert(ta.alias_name.clone())
            {
                resolved_changed = true;
            }
            if ta
                .rhs_head
                .as_deref()
                .is_some_and(|h| resolved_local_trait_names.contains(h))
                && resolved_local_trait_names.insert(ta.alias_name.clone())
            {
                resolved_changed = true;
            }
        }
        for (alias_name, bound_idents) in &facts.trait_aliases {
            if bound_idents
                .iter()
                .any(|id| resolved_local_trait_names.contains(id))
                && resolved_local_trait_names.insert(alias_name.clone())
            {
                resolved_changed = true;
            }
        }
    }

    // Kind-qualified N-hop `static` reachability closure with bidirectional alias equivalence
    // across `use ... as ...`, head-only local `type` aliases, trait aliases, trait-object
    // aliases, supertraits, struct composition, and local-trait dot-call methods.
    let mut static_reaching_free_items: BTreeSet<String> = facts.static_names.clone();
    let mut static_reaching_types: BTreeSet<String> = BTreeSet::new();
    let mut static_reaching_traits: BTreeSet<String> = BTreeSet::new();
    let mut static_reaching_trait_methods: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for item in &facts.item_bodies {
        let is_unwind_or_any_sink = !item.is_canonical_manual_clock_advance
            && idents_have_any_or_unwind(&item.idents, &unwind_taint);
        if item.contains_static || is_unwind_or_any_sink {
            match &item.kind {
                ItemBodyKind::FreeItem => {
                    static_reaching_free_items.insert(item.name.clone());
                }
                ItemBodyKind::ImplMember {
                    self_ty_head,
                    self_ty_trait_objects,
                    trait_leaf,
                } => {
                    if let Some(head) = self_ty_head {
                        if resolved_local_type_names.contains(head) {
                            static_reaching_types.insert(head.clone());
                        }
                        if resolved_local_trait_names.contains(head) {
                            static_reaching_traits.insert(head.clone());
                        }
                    }
                    for to_leaf in self_ty_trait_objects {
                        if resolved_local_trait_names.contains(to_leaf) {
                            static_reaching_traits.insert(to_leaf.clone());
                        }
                    }
                    if let Some(tr) = trait_leaf {
                        if resolved_local_trait_names.contains(tr) {
                            static_reaching_traits.insert(tr.clone());
                            if !item.name.is_empty() {
                                static_reaching_trait_methods
                                    .entry(item.name.clone())
                                    .or_default()
                                    .insert(tr.clone());
                            }
                        }
                    }
                }
                ItemBodyKind::TraitDefault { trait_name } => {
                    if !trait_name.is_empty() {
                        static_reaching_traits.insert(trait_name.clone());
                        if !item.name.is_empty() {
                            static_reaching_trait_methods
                                .entry(item.name.clone())
                                .or_default()
                                .insert(trait_name.clone());
                        }
                    }
                }
            }
        }
    }
    let mut static_changed = true;
    while static_changed {
        static_changed = false;
        for use_fact in &facts.uses {
            if use_fact.strictly_test_only {
                continue;
            }
            if let Some(binding) = use_fact.entry.local_binding.as_ref() {
                if use_fact
                    .entry
                    .segments
                    .iter()
                    .any(|s| static_reaching_free_items.contains(s))
                    && static_reaching_free_items.insert(binding.clone())
                {
                    static_changed = true;
                }
                if use_fact
                    .entry
                    .segments
                    .iter()
                    .any(|s| static_reaching_types.contains(s))
                    && static_reaching_types.insert(binding.clone())
                {
                    static_changed = true;
                }
                if use_fact
                    .entry
                    .segments
                    .iter()
                    .any(|s| static_reaching_traits.contains(s))
                    && static_reaching_traits.insert(binding.clone())
                {
                    static_changed = true;
                }
            }
            if let Some((orig, binding)) = direct_use_alias_edge(use_fact) {
                if static_reaching_free_items.contains(binding)
                    && static_reaching_free_items.insert(orig.to_owned())
                {
                    static_changed = true;
                }
                if static_reaching_types.contains(binding)
                    && resolved_local_type_names.contains(orig)
                    && static_reaching_types.insert(orig.to_owned())
                {
                    static_changed = true;
                }
                if static_reaching_traits.contains(binding)
                    && resolved_local_trait_names.contains(orig)
                    && static_reaching_traits.insert(orig.to_owned())
                {
                    static_changed = true;
                }
            }
        }
        for ta in &facts.type_aliases {
            if ta.strictly_test_only {
                continue;
            }
            if ta
                .rhs_idents
                .iter()
                .any(|id| static_reaching_types.contains(id))
                && static_reaching_types.insert(ta.alias_name.clone())
            {
                static_changed = true;
            }
            if !ta.is_assoc_type {
                if static_reaching_types.contains(&ta.alias_name) {
                    if let Some(head) = &ta.rhs_head {
                        if resolved_local_type_names.contains(head)
                            && static_reaching_types.insert(head.clone())
                        {
                            static_changed = true;
                        }
                    }
                }
                if let Some(head) = &ta.rhs_head {
                    if resolved_local_trait_names.contains(head) {
                        if static_reaching_traits.contains(head)
                            && static_reaching_traits.insert(ta.alias_name.clone())
                        {
                            static_changed = true;
                        }
                        if static_reaching_traits.contains(&ta.alias_name)
                            && static_reaching_traits.insert(head.clone())
                        {
                            static_changed = true;
                        }
                    }
                }
                for tr in &ta.rhs_trait_object_leaves {
                    if resolved_local_trait_names.contains(tr) {
                        if static_reaching_traits.contains(tr)
                            && static_reaching_traits.insert(ta.alias_name.clone())
                        {
                            static_changed = true;
                        }
                        if static_reaching_traits.contains(&ta.alias_name)
                            && static_reaching_traits.insert(tr.clone())
                        {
                            static_changed = true;
                        }
                    }
                }
            }
        }
        for (alias_name, bound_idents) in &facts.trait_aliases {
            if bound_idents
                .iter()
                .any(|id| static_reaching_traits.contains(id))
                && static_reaching_traits.insert(alias_name.clone())
            {
                static_changed = true;
            }
            if static_reaching_traits.contains(alias_name) {
                for id in bound_idents {
                    if resolved_local_trait_names.contains(id)
                        && static_reaching_traits.insert(id.clone())
                    {
                        static_changed = true;
                    }
                }
            }
        }
        for (subtrait, super_idents) in &facts.trait_supertraits {
            if super_idents
                .iter()
                .any(|id| static_reaching_traits.contains(id))
                && static_reaching_traits.insert(subtrait.clone())
            {
                static_changed = true;
            }
        }
        for def in &facts.struct_like_defs {
            if def
                .all_field_and_generic_idents
                .iter()
                .any(|id| static_reaching_types.contains(id))
                && static_reaching_types.insert(def.name.clone())
            {
                static_changed = true;
            }
        }
        for item in &facts.item_bodies {
            let reaches = item.idents.iter().any(|id| {
                static_reaching_free_items.contains(id)
                    || static_reaching_types.contains(id)
                    || static_reaching_traits.contains(id)
            }) || item
                .called_methods
                .iter()
                .any(|m| static_reaching_trait_methods.contains_key(m));
            if reaches {
                match &item.kind {
                    ItemBodyKind::FreeItem => {
                        if static_reaching_free_items.insert(item.name.clone()) {
                            static_changed = true;
                        }
                    }
                    ItemBodyKind::ImplMember {
                        self_ty_head,
                        self_ty_trait_objects,
                        trait_leaf,
                    } => {
                        if let Some(head) = self_ty_head {
                            if resolved_local_type_names.contains(head)
                                && static_reaching_types.insert(head.clone())
                            {
                                static_changed = true;
                            }
                            if resolved_local_trait_names.contains(head)
                                && static_reaching_traits.insert(head.clone())
                            {
                                static_changed = true;
                            }
                        }
                        for to_leaf in self_ty_trait_objects {
                            if resolved_local_trait_names.contains(to_leaf)
                                && static_reaching_traits.insert(to_leaf.clone())
                            {
                                static_changed = true;
                            }
                        }
                        if let Some(tr) = trait_leaf {
                            if resolved_local_trait_names.contains(tr) {
                                if static_reaching_traits.insert(tr.clone()) {
                                    static_changed = true;
                                }
                                if !item.name.is_empty()
                                    && static_reaching_trait_methods
                                        .entry(item.name.clone())
                                        .or_default()
                                        .insert(tr.clone())
                                {
                                    static_changed = true;
                                }
                            }
                        }
                    }
                    ItemBodyKind::TraitDefault { trait_name } => {
                        if !trait_name.is_empty() {
                            if static_reaching_traits.insert(trait_name.clone()) {
                                static_changed = true;
                            }
                            if !item.name.is_empty()
                                && static_reaching_trait_methods
                                    .entry(item.name.clone())
                                    .or_default()
                                    .insert(trait_name.clone())
                            {
                                static_changed = true;
                            }
                        }
                    }
                }
            }
        }
    }

    let capability_taints = SEALED_CAPABILITIES
        .iter()
        .map(|cap| {
            let mut taint = CapabilityTaint::default();
            for &sealed_id in cap.sealed_idents {
                taint.tainted_types.insert(String::from(sealed_id));
            }
            for &prod_id in cap.product_idents {
                taint.tainted_product_types.insert(String::from(prod_id));
            }
            taint.tainted_crate_roots.insert(String::from("rx_api"));
            for ext in rx_api_extern_names {
                taint.tainted_crate_roots.insert(ext.clone());
            }

            // Pre-settle `tainted_crate_roots` so `canonical_trait_imported` and
            // `canonical_clock_imported` are exact before evaluating `DirectOpaqueSummary`.
            let mut root_changed = true;
            while root_changed {
                root_changed = false;
                for (_, _, orig, alias) in &facts.extern_renames {
                    if taint.tainted_crate_roots.contains(orig)
                        && taint.tainted_crate_roots.insert(alias.clone())
                    {
                        root_changed = true;
                    }
                }
                for use_fact in &facts.uses {
                    if let Some(binding) = use_fact.entry.local_binding.as_ref() {
                        if use_fact
                            .entry
                            .segments
                            .last()
                            .is_some_and(|s| taint.tainted_crate_roots.contains(s))
                            && taint.tainted_crate_roots.insert(binding.clone())
                        {
                            root_changed = true;
                        }
                    }
                }
            }

            let is_consumer = cap.consumer_crates.contains(&crate_name);
            if is_consumer {
                for &ty in PRE_SEEDED_OPAQUE_OR_CALLABLE_TYPES {
                    taint.opaque_or_callable_types.insert(String::from(ty));
                }

                let shadowed_locally = facts.local_trait_defs.contains(cap.canonical_trait);
                let mut has_canonical_import = false;
                let mut has_non_canonical_import = false;

                let clock_shadowed = facts.local_trait_defs.contains("Clock")
                    || resolved_local_type_names.contains("Clock")
                    || facts.type_aliases.iter().any(|ta| {
                        !ta.strictly_test_only && !ta.is_assoc_type && ta.alias_name == "Clock"
                    });
                let mut has_canon_clock = false;
                let mut has_non_canon_clock = false;

                for use_fact in &facts.uses {
                    if use_fact.strictly_test_only {
                        continue;
                    }
                    let u = &use_fact.entry;
                    if u.local_binding.as_deref() == Some(cap.canonical_trait) {
                        let segs = strip_nav_prefix(&u.segments);
                        let is_canonical_path = (segs.len() == 2
                            && taint.tainted_crate_roots.contains(&segs[0])
                            && segs[1] == cap.canonical_trait)
                            || (segs.len() == 3
                                && taint.tainted_crate_roots.contains(&segs[0])
                                && matches!(segs[1].as_str(), "permission" | "host")
                                && segs[2] == cap.canonical_trait);
                        if !use_fact.has_cfg && is_canonical_path {
                            has_canonical_import = true;
                        } else {
                            has_non_canonical_import = true;
                        }
                    }
                    if u.local_binding.as_deref() == Some("Clock") {
                        let segs = strip_nav_prefix(&u.segments);
                        let is_canon_clock = (segs.len() == 2
                            && taint.tainted_crate_roots.contains(&segs[0])
                            && segs[1] == "Clock")
                            || (segs.len() == 3
                                && taint.tainted_crate_roots.contains(&segs[0])
                                && segs[1] == "host"
                                && segs[2] == "Clock");
                        if !use_fact.has_cfg && is_canon_clock {
                            has_canon_clock = true;
                        } else {
                            has_non_canon_clock = true;
                        }
                    }
                }
                taint.canonical_trait_imported =
                    has_canonical_import && !shadowed_locally && !has_non_canonical_import;
                taint.canonical_clock_imported =
                    has_canon_clock && !clock_shadowed && !has_non_canon_clock;
            }

            let mut changed = true;
            while changed {
                changed = false;
                for (enclosing_mod, non_private, orig, alias) in &facts.extern_renames {
                    if taint.tainted_crate_roots.contains(orig) {
                        if taint.tainted_crate_roots.insert(alias.clone()) {
                            changed = true;
                        }
                        if *non_private {
                            if let Some(m) = enclosing_mod {
                                if taint.tainted_local_mods.insert(m.clone()) {
                                    changed = true;
                                }
                            }
                        }
                    }
                }
                for use_fact in &facts.uses {
                    let enclosing_mod = &use_fact.enclosing_mod;
                    let non_private = use_fact.non_private;
                    let u = &use_fact.entry;
                    let len = u.segments.len();
                    let touches_type = u.segments.iter().any(|s| taint.tainted_types.contains(s));
                    let touches_product = u
                        .segments
                        .iter()
                        .any(|s| taint.tainted_product_types.contains(s));
                    let touches_holder = u
                        .segments
                        .iter()
                        .any(|s| taint.tainted_authority_holders.contains(s));
                    let touches_free_item = is_consumer
                        && !use_fact.strictly_test_only
                        && u.segments
                            .iter()
                            .any(|s| taint.tainted_free_items.contains(s));
                    let touches_trait = is_consumer
                        && !use_fact.strictly_test_only
                        && u.segments.iter().any(|s| taint.tainted_traits.contains(s));
                    let touches_opaque = is_consumer
                        && !use_fact.strictly_test_only
                        && u.segments
                            .iter()
                            .any(|s| taint.opaque_or_callable_types.contains(s));
                    let touches_clock_alias = is_consumer
                        && !use_fact.strictly_test_only
                        && u.segments
                            .iter()
                            .any(|s| taint.clock_only_aliases.contains(s));
                    let last_is_root = u
                        .segments
                        .last()
                        .is_some_and(|s| taint.tainted_crate_roots.contains(s));
                    let last_is_submod = u
                        .segments
                        .last()
                        .is_some_and(|s| taint.tainted_submods.contains(s));
                    let last_is_local_mod = u
                        .segments
                        .last()
                        .is_some_and(|s| taint.tainted_local_mods.contains(s));
                    let ends_with_root_submod = len >= 2
                        && (taint.tainted_crate_roots.contains(&u.segments[len - 2])
                            || taint.tainted_local_mods.contains(&u.segments[len - 2]))
                        && u.segments[len - 1] == cap.forbidden_submod;
                    let is_tainted_glob = u.segments.last().map(String::as_str) == Some("*")
                        && ((len >= 2
                            && (taint.tainted_crate_roots.contains(&u.segments[len - 2])
                                || taint.tainted_submods.contains(&u.segments[len - 2])
                                || taint.tainted_local_mods.contains(&u.segments[len - 2])))
                            || (len >= 3
                                && (taint.tainted_crate_roots.contains(&u.segments[len - 3])
                                    || taint.tainted_local_mods.contains(&u.segments[len - 3]))
                                && u.segments[len - 2] == cap.forbidden_submod));

                    if let Some(binding) = u.local_binding.as_ref() {
                        if touches_type && taint.tainted_types.insert(binding.clone()) {
                            changed = true;
                        }
                        if touches_product && taint.tainted_product_types.insert(binding.clone()) {
                            changed = true;
                        }
                        if touches_holder && taint.tainted_authority_holders.insert(binding.clone())
                        {
                            changed = true;
                        }
                        if touches_free_item && taint.tainted_free_items.insert(binding.clone()) {
                            changed = true;
                        }
                        if touches_trait && taint.tainted_traits.insert(binding.clone()) {
                            changed = true;
                        }
                        if touches_opaque && taint.opaque_or_callable_types.insert(binding.clone())
                        {
                            changed = true;
                        }
                        if touches_clock_alias && taint.clock_only_aliases.insert(binding.clone()) {
                            changed = true;
                        }
                        if last_is_root && taint.tainted_crate_roots.insert(binding.clone()) {
                            changed = true;
                        }
                        if (last_is_submod || ends_with_root_submod)
                            && taint.tainted_submods.insert(binding.clone())
                        {
                            changed = true;
                        }
                        if last_is_local_mod && taint.tainted_local_mods.insert(binding.clone()) {
                            changed = true;
                        }
                    }

                    if is_consumer {
                        if let Some((orig, binding)) = direct_use_alias_edge(use_fact) {
                            if orig != cap.canonical_trait
                                && orig != "Clock"
                                && taint.tainted_free_items.contains(binding)
                                && taint.tainted_free_items.insert(orig.to_owned())
                            {
                                changed = true;
                            }
                            if resolved_local_type_names.contains(orig) {
                                if taint.tainted_authority_holders.contains(binding)
                                    && taint.tainted_authority_holders.insert(orig.to_owned())
                                {
                                    changed = true;
                                }
                                if taint.tainted_product_types.contains(binding)
                                    && taint.tainted_product_types.insert(orig.to_owned())
                                {
                                    changed = true;
                                }
                                if taint.tainted_types.contains(binding)
                                    && taint.tainted_types.insert(orig.to_owned())
                                {
                                    changed = true;
                                }
                            }
                            if orig != cap.canonical_trait
                                && resolved_local_trait_names.contains(orig)
                                && taint.tainted_traits.contains(binding)
                                && taint.tainted_traits.insert(orig.to_owned())
                            {
                                changed = true;
                            }
                        }
                    }

                    if non_private
                        && (touches_type
                            || last_is_root
                            || last_is_submod
                            || last_is_local_mod
                            || ends_with_root_submod
                            || is_tainted_glob)
                    {
                        if let Some(m) = enclosing_mod {
                            if taint.tainted_local_mods.insert(m.clone()) {
                                changed = true;
                            }
                        }
                    }
                }
                for ta in &facts.type_aliases {
                    if ta
                        .rhs_idents
                        .iter()
                        .any(|id| taint.tainted_types.contains(id))
                    {
                        if taint.tainted_types.insert(ta.alias_name.clone()) {
                            changed = true;
                        }
                        if ta.non_private {
                            if let Some(m) = &ta.enclosing_mod {
                                if taint.tainted_local_mods.insert(m.clone()) {
                                    changed = true;
                                }
                            }
                        }
                    }
                    if ta
                        .rhs_idents
                        .iter()
                        .any(|id| taint.tainted_product_types.contains(id))
                        && taint.tainted_product_types.insert(ta.alias_name.clone())
                    {
                        changed = true;
                    }
                    if ta
                        .rhs_idents
                        .iter()
                        .any(|id| taint.tainted_authority_holders.contains(id))
                        && taint
                            .tainted_authority_holders
                            .insert(ta.alias_name.clone())
                    {
                        changed = true;
                    }
                    if is_consumer && !ta.strictly_test_only && !ta.is_assoc_type {
                        if let Some(head) = &ta.rhs_head {
                            if resolved_local_type_names.contains(head) {
                                if taint.tainted_authority_holders.contains(&ta.alias_name)
                                    && taint.tainted_authority_holders.insert(head.clone())
                                {
                                    changed = true;
                                }
                                if taint.tainted_product_types.contains(&ta.alias_name)
                                    && taint.tainted_product_types.insert(head.clone())
                                {
                                    changed = true;
                                }
                                if taint.tainted_types.contains(&ta.alias_name)
                                    && taint.tainted_types.insert(head.clone())
                                {
                                    changed = true;
                                }
                            }
                            if head != cap.canonical_trait
                                && resolved_local_trait_names.contains(head)
                            {
                                if taint.tainted_traits.contains(head)
                                    && taint.tainted_traits.insert(ta.alias_name.clone())
                                {
                                    changed = true;
                                }
                                if taint.tainted_traits.contains(&ta.alias_name)
                                    && taint.tainted_traits.insert(head.clone())
                                {
                                    changed = true;
                                }
                            }
                        }
                        for tr in &ta.rhs_trait_object_leaves {
                            if tr != cap.canonical_trait && resolved_local_trait_names.contains(tr)
                            {
                                if taint.tainted_traits.contains(tr)
                                    && taint.tainted_traits.insert(ta.alias_name.clone())
                                {
                                    changed = true;
                                }
                                if taint.tainted_traits.contains(&ta.alias_name)
                                    && taint.tainted_traits.insert(tr.clone())
                                {
                                    changed = true;
                                }
                            }
                        }
                    }
                }

                if is_consumer {
                    for (alias_name, bound_idents) in &facts.trait_aliases {
                        if bound_idents
                            .iter()
                            .any(|id| taint.tainted_traits.contains(id))
                            && taint.tainted_traits.insert(alias_name.clone())
                        {
                            changed = true;
                        }
                        if taint.tainted_traits.contains(alias_name) {
                            for id in bound_idents {
                                if id != cap.canonical_trait
                                    && resolved_local_trait_names.contains(id)
                                    && taint.tainted_traits.insert(id.clone())
                                {
                                    changed = true;
                                }
                            }
                        }
                    }
                    for (subtrait, super_idents) in &facts.trait_supertraits {
                        if super_idents
                            .iter()
                            .any(|id| taint.tainted_traits.contains(id))
                            && taint.tainted_traits.insert(subtrait.clone())
                        {
                            changed = true;
                        }
                    }
                    for (name, summary, rhs_idents) in &facts.type_alias_opaque {
                        if summary
                            .is_opaque(&taint.tainted_crate_roots, taint.canonical_clock_imported)
                            || rhs_idents
                                .iter()
                                .any(|id| taint.opaque_or_callable_types.contains(id))
                        {
                            if taint.opaque_or_callable_types.insert(name.clone()) {
                                changed = true;
                            }
                        } else if (!summary.clock_trait_object_paths.is_empty()
                            || rhs_idents
                                .iter()
                                .any(|id| taint.clock_only_aliases.contains(id)))
                            && taint.clock_only_aliases.insert(name.clone())
                        {
                            changed = true;
                        }
                    }
                    for def in &facts.struct_like_defs {
                        if def.all_field_and_generic_idents.iter().any(|id| {
                            taint.tainted_types.contains(id)
                                || taint.tainted_authority_holders.contains(id)
                        }) && taint.tainted_authority_holders.insert(def.name.clone())
                        {
                            changed = true;
                        }
                        if def
                            .all_field_and_generic_idents
                            .iter()
                            .any(|id| taint.tainted_product_types.contains(id))
                        {
                            if taint.tainted_product_types.insert(def.name.clone()) {
                                changed = true;
                            }
                            if taint.tainted_authority_holders.insert(def.name.clone()) {
                                changed = true;
                            }
                        }
                        if (def
                            .direct_opaque
                            .is_opaque(&taint.tainted_crate_roots, taint.canonical_clock_imported)
                            || def
                                .all_field_and_generic_idents
                                .iter()
                                .any(|id| taint.opaque_or_callable_types.contains(id)))
                            && taint.opaque_or_callable_types.insert(def.name.clone())
                        {
                            changed = true;
                        }
                    }
                    for item in &facts.item_bodies {
                        let is_tainted = match &item.kind {
                            ItemBodyKind::FreeItem => taint.tainted_free_items.contains(&item.name),
                            ItemBodyKind::ImplMember {
                                self_ty_head,
                                self_ty_trait_objects,
                                trait_leaf,
                            } => {
                                self_ty_head.as_ref().is_some_and(|h| {
                                    taint.tainted_authority_holders.contains(h)
                                        || (h != cap.canonical_trait
                                            && taint.tainted_traits.contains(h))
                                }) || self_ty_trait_objects.iter().any(|t| {
                                    t != cap.canonical_trait && taint.tainted_traits.contains(t)
                                }) || trait_leaf.as_ref().is_some_and(|t| {
                                    t != cap.canonical_trait && taint.tainted_traits.contains(t)
                                })
                            }
                            ItemBodyKind::TraitDefault { trait_name } => {
                                taint.tainted_traits.contains(trait_name)
                            }
                        } || idents_touch_taint(&item.idents, &taint);
                        if is_tainted {
                            match &item.kind {
                                ItemBodyKind::FreeItem => {
                                    if taint.tainted_free_items.insert(item.name.clone()) {
                                        changed = true;
                                    }
                                }
                                ItemBodyKind::ImplMember {
                                    self_ty_head,
                                    self_ty_trait_objects,
                                    trait_leaf,
                                } => {
                                    if let Some(head) = self_ty_head {
                                        if resolved_local_type_names.contains(head)
                                            && taint.tainted_authority_holders.insert(head.clone())
                                        {
                                            changed = true;
                                        }
                                        if head != cap.canonical_trait
                                            && resolved_local_trait_names.contains(head)
                                            && taint.tainted_traits.insert(head.clone())
                                        {
                                            changed = true;
                                        }
                                    }
                                    for tr in self_ty_trait_objects {
                                        if tr != cap.canonical_trait
                                            && resolved_local_trait_names.contains(tr)
                                            && taint.tainted_traits.insert(tr.clone())
                                        {
                                            changed = true;
                                        }
                                    }
                                    if let Some(tr) = trait_leaf {
                                        if tr != cap.canonical_trait
                                            && resolved_local_trait_names.contains(tr)
                                            && taint.tainted_traits.insert(tr.clone())
                                        {
                                            changed = true;
                                        }
                                    }
                                }
                                ItemBodyKind::TraitDefault { trait_name } => {
                                    if !trait_name.is_empty()
                                        && taint.tainted_traits.insert(trait_name.clone())
                                    {
                                        changed = true;
                                    }
                                }
                            }
                            // Bidirectional taint across the kind-qualified N-hop `static` reachability closure.
                            for id in &item.idents {
                                if static_reaching_free_items.contains(id)
                                    && taint.tainted_free_items.insert(id.clone())
                                {
                                    changed = true;
                                }
                                if static_reaching_types.contains(id)
                                    && taint.tainted_authority_holders.insert(id.clone())
                                {
                                    changed = true;
                                }
                                if static_reaching_traits.contains(id)
                                    && id != cap.canonical_trait
                                    && taint.tainted_traits.insert(id.clone())
                                {
                                    changed = true;
                                }
                            }
                            for method in &item.called_methods {
                                if let Some(traits) = static_reaching_trait_methods.get(method) {
                                    for tr in traits {
                                        if tr != cap.canonical_trait
                                            && taint.tainted_traits.insert(tr.clone())
                                        {
                                            changed = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            taint
        })
        .collect();

    CrateAuditContext {
        capability_taints,
        sleep_taint,
        unwind_taint,
        static_channel_types,
        sealed_struct_aliases,
        resolved_local_type_names,
    }
}

fn idents_touch_taint(idents: &BTreeSet<String>, taint: &CapabilityTaint) -> bool {
    idents.iter().any(|id| {
        taint.tainted_types.contains(id)
            || taint.tainted_authority_holders.contains(id)
            || taint.tainted_product_types.contains(id)
            || taint.tainted_free_items.contains(id)
            || taint.tainted_traits.contains(id)
            || taint.tainted_submods.contains(id)
            || taint.tainted_local_mods.contains(id)
    })
}

fn idents_have_any_or_unwind(
    idents: &BTreeSet<String>,
    unwind_taint: &UnwindChannelAliasTaint,
) -> bool {
    idents.iter().any(|id| {
        matches!(
            id.as_str(),
            "Any"
                | "downcast"
                | "downcast_ref"
                | "downcast_mut"
                | "downcast_unchecked"
                | "resume_unwind"
                | "panic_any"
                | "set_hook"
                | "take_hook"
                | "update_hook"
        ) || unwind_taint.any_aliases.contains(id)
            || unwind_taint.resume_unwind_items.contains(id)
            || unwind_taint.other_panic_channel_items.contains(id)
    })
}

fn compute_surgical_unwind_file_info(
    file: &File,
    struct_name: &str,
    arg_type_name: &str,
    allowed_arg_imports: &[&[&str]],
) -> SurgicalUnwindFileInfo {
    let mut pub_struct_count = 0usize;
    let mut shadowing_struct_decl = false;
    let mut has_canonical_arg_import = false;
    let mut shadowing_arg_decl = false;

    for item in &file.items {
        match item {
            Item::Struct(s) => {
                let name = normalize_ident(&s.ident);
                if name == struct_name {
                    if matches!(s.vis, Visibility::Public(_))
                        && !has_cfg_attr(&s.attrs)
                        && s.generics.params.is_empty()
                        && s.generics.where_clause.is_none()
                    {
                        pub_struct_count += 1;
                    } else {
                        shadowing_struct_decl = true;
                    }
                } else if name == arg_type_name {
                    shadowing_arg_decl = true;
                }
            }
            Item::Enum(e) => {
                let name = normalize_ident(&e.ident);
                if name == struct_name {
                    shadowing_struct_decl = true;
                } else if name == arg_type_name {
                    shadowing_arg_decl = true;
                }
            }
            Item::Union(u) => {
                let name = normalize_ident(&u.ident);
                if name == struct_name {
                    shadowing_struct_decl = true;
                } else if name == arg_type_name {
                    shadowing_arg_decl = true;
                }
            }
            Item::Type(t) => {
                let name = normalize_ident(&t.ident);
                if name == struct_name {
                    shadowing_struct_decl = true;
                } else if name == arg_type_name {
                    shadowing_arg_decl = true;
                }
            }
            Item::Trait(t) => {
                let name = normalize_ident(&t.ident);
                if name == struct_name {
                    shadowing_struct_decl = true;
                } else if name == arg_type_name {
                    shadowing_arg_decl = true;
                }
            }
            Item::Use(u) => {
                let mut entries = Vec::new();
                flatten_use_tree(&u.tree, Vec::new(), &mut entries);
                for entry in entries {
                    if entry.local_binding.as_deref() == Some(struct_name) {
                        shadowing_struct_decl = true;
                    }
                    if entry.local_binding.as_deref() == Some(arg_type_name) {
                        let segs = strip_nav_prefix(&entry.segments);
                        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                        if !has_cfg_attr(&u.attrs) && allowed_arg_imports.contains(&refs.as_slice())
                        {
                            has_canonical_arg_import = true;
                        } else {
                            shadowing_arg_decl = true;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    SurgicalUnwindFileInfo {
        has_unique_target_struct: pub_struct_count == 1 && !shadowing_struct_decl,
        has_canonical_arg_import: has_canonical_arg_import && !shadowing_arg_decl,
    }
}

fn is_canonical_inherent_struct_impl(
    node: &ItemImpl,
    struct_name: &str,
    has_unique_struct: bool,
) -> bool {
    if !has_unique_struct
        || node.trait_.is_some()
        || !node.generics.params.is_empty()
        || node.generics.where_clause.is_some()
        || node.unsafety.is_some()
        || has_cfg_attr(&node.attrs)
    {
        return false;
    }
    let Type::Path(tp) = &*node.self_ty else {
        return false;
    };
    if tp.qself.is_some()
        || tp.path.leading_colon.is_some()
        || !tp.path.segments.iter().all(|seg| seg.arguments.is_none())
    {
        return false;
    }
    let segs = path_segments_normalized(&tp.path);
    segs.len() == 1 && segs[0] == struct_name
}

fn is_canonical_surgical_unwind_method(
    node: &ImplItemFn,
    method_name: &str,
    arg_type_name: &str,
    allowed_qual_arg_paths: &[&[&str]],
    has_canonical_arg_import: bool,
) -> bool {
    if !matches!(node.vis, Visibility::Public(_))
        || normalize_ident(&node.sig.ident) != method_name
        || has_cfg_attr(&node.attrs)
        || node.sig.asyncness.is_some()
        || node.sig.constness.is_some()
        || !matches!(node.sig.safety, Safety::Default)
        || node.sig.abi.is_some()
        || !node.sig.generics.params.is_empty()
        || node.sig.generics.where_clause.is_some()
        || !matches!(node.sig.output, syn::ReturnType::Default)
        || node.sig.inputs.len() != 2
    {
        return false;
    }
    let Some(syn::FnArg::Receiver(recv)) = node.sig.inputs.first() else {
        return false;
    };
    if !matches!(recv.kind, syn::ReceiverKind::Reference(_, _, None)) {
        return false;
    }
    let Some(syn::FnArg::Typed(arg_pat_ty)) = node.sig.inputs.get(1) else {
        return false;
    };
    let Type::Path(tp) = &*arg_pat_ty.ty else {
        return false;
    };
    if tp.qself.is_some() || !tp.path.segments.iter().all(|seg| seg.arguments.is_none()) {
        return false;
    }
    let arg_segs = path_segments_normalized(&tp.path);
    let arg_refs: Vec<&str> = arg_segs.iter().map(String::as_str).collect();
    let arg_ok = if arg_refs.as_slice() == [arg_type_name] {
        has_canonical_arg_import
    } else {
        allowed_qual_arg_paths.contains(&arg_refs.as_slice())
    };
    if !arg_ok {
        return false;
    }
    let mut body_idents = BTreeSet::new();
    collect_all_idents_in_impl_item_fn(node, &mut body_idents);
    !body_idents.iter().any(|id| {
        matches!(
            id.as_str(),
            "Box" | "Any" | "downcast" | "downcast_ref" | "downcast_mut" | "downcast_unchecked"
        )
    })
}

fn is_surgical_resume_unwind_call(call: &syn::ExprCall) -> bool {
    if !call.attrs.is_empty() || call.args.len() != 1 {
        return false;
    }
    let Expr::Path(ep) = &*call.func else {
        return false;
    };
    if !ep.attrs.is_empty()
        || ep.qself.is_some()
        || !ep.path.segments.iter().all(|s| s.arguments.is_none())
    {
        return false;
    }
    let segs = path_segments_normalized(&ep.path);
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    if refs.as_slice() != ["std", "panic", "resume_unwind"] {
        return false;
    }
    let Some(Expr::Path(arg_ep)) = call.args.first() else {
        return false;
    };
    arg_ep.attrs.is_empty()
        && arg_ep.qself.is_none()
        && arg_ep.path.leading_colon.is_none()
        && arg_ep.path.segments.len() == 1
        && arg_ep.path.segments[0].arguments.is_none()
}

fn is_canonical_tokio_clock_impl(
    node: &ItemImpl,
    has_canonical_clock_import: bool,
    has_unique_tokio_clock_struct: bool,
) -> bool {
    if !has_unique_tokio_clock_struct
        || !node.generics.params.is_empty()
        || node.generics.where_clause.is_some()
        || node.unsafety.is_some()
        || has_cfg_attr(&node.attrs)
    {
        return false;
    }
    let Some((trait_path, _)) = &node.trait_ else {
        return false;
    };
    if !trait_path
        .segments
        .iter()
        .all(|seg| seg.arguments.is_none())
    {
        return false;
    }
    let trait_segs = path_segments_normalized(trait_path);
    let trait_refs: Vec<&str> = trait_segs.iter().map(String::as_str).collect();
    let trait_ok = match trait_refs.as_slice() {
        ["rx_api", "Clock"] | ["rx_api", "host", "Clock"] => true,
        ["Clock"] => has_canonical_clock_import,
        _ => false,
    };
    if !trait_ok {
        return false;
    }

    let Type::Path(tp) = &*node.self_ty else {
        return false;
    };
    if tp.qself.is_some()
        || tp.path.leading_colon.is_some()
        || !tp.path.segments.iter().all(|seg| seg.arguments.is_none())
    {
        return false;
    }
    let self_segs = path_segments_normalized(&tp.path);
    let self_refs: Vec<&str> = self_segs.iter().map(String::as_str).collect();
    matches!(
        self_refs.as_slice(),
        ["TokioClock"] | ["self", "TokioClock"] | ["crate", "clock", "TokioClock"]
    )
}

fn compute_tokio_clock_file_info(file: &File) -> TokioClockFileInfo {
    let mut has_canonical_clock_import = false;
    let mut has_shadowing_clock_decl = false;
    let mut pub_tokio_clock_struct_count = 0usize;
    let mut other_tokio_clock_decl = false;

    for item in &file.items {
        match item {
            Item::Use(item_use) => {
                if is_strictly_test_only_non_fn(&item_use.attrs) {
                    continue;
                }
                let mut entries = Vec::new();
                flatten_use_tree(&item_use.tree, Vec::new(), &mut entries);
                let unconditional = !has_cfg_attr(&item_use.attrs);
                for entry in entries {
                    if entry.local_binding.as_deref() == Some("Clock") {
                        let refs: Vec<&str> = entry.segments.iter().map(String::as_str).collect();
                        if unconditional
                            && matches!(
                                refs.as_slice(),
                                ["rx_api", "Clock"] | ["rx_api", "host", "Clock"]
                            )
                        {
                            has_canonical_clock_import = true;
                        } else {
                            has_shadowing_clock_decl = true;
                        }
                    }
                    if entry.local_binding.as_deref() == Some("TokioClock") {
                        other_tokio_clock_decl = true;
                    }
                }
            }
            Item::Trait(t)
                if !is_strictly_test_only_non_fn(&t.attrs)
                    && normalize_ident(&t.ident) == "Clock" =>
            {
                has_shadowing_clock_decl = true;
            }
            Item::TraitAlias(t)
                if !is_strictly_test_only_non_fn(&t.attrs)
                    && normalize_ident(&t.ident) == "Clock" =>
            {
                has_shadowing_clock_decl = true;
            }
            Item::Type(t) if !is_strictly_test_only_non_fn(&t.attrs) => {
                let name = normalize_ident(&t.ident);
                if name == "Clock" {
                    has_shadowing_clock_decl = true;
                } else if name == "TokioClock" {
                    other_tokio_clock_decl = true;
                }
            }
            Item::Struct(s)
                if !is_strictly_test_only_non_fn(&s.attrs)
                    && normalize_ident(&s.ident) == "TokioClock" =>
            {
                if matches!(s.vis, Visibility::Public(_)) && !has_cfg_attr(&s.attrs) {
                    pub_tokio_clock_struct_count += 1;
                } else {
                    other_tokio_clock_decl = true;
                }
            }
            Item::Enum(e)
                if !is_strictly_test_only_non_fn(&e.attrs)
                    && normalize_ident(&e.ident) == "TokioClock" =>
            {
                other_tokio_clock_decl = true;
            }
            Item::Union(u)
                if !is_strictly_test_only_non_fn(&u.attrs)
                    && normalize_ident(&u.ident) == "TokioClock" =>
            {
                other_tokio_clock_decl = true;
            }
            _ => {}
        }
    }

    let clock_import_ok = has_canonical_clock_import && !has_shadowing_clock_decl;
    let unique_struct_ok = pub_tokio_clock_struct_count == 1 && !other_tokio_clock_decl;
    let canonical_impl_count = file
        .items
        .iter()
        .filter(|item| match item {
            Item::Impl(imp) => {
                is_canonical_tokio_clock_impl(imp, clock_import_ok, unique_struct_ok)
            }
            _ => false,
        })
        .count();

    TokioClockFileInfo {
        has_canonical_clock_import: clock_import_ok,
        has_unique_tokio_clock_struct: unique_struct_ok,
        canonical_impl_count,
    }
}

struct OuterAttrCollector {
    spans: Vec<OuterAttrSpan>,
}

impl<'ast> Visit<'ast> for OuterAttrCollector {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if matches!(attr.style, AttrStyle::Outer) {
            let start = attr.pound_token.span.start();
            let end = attr.bracket_token.span.close().end();
            if start.line > 0
                && (end.line > start.line || (end.line == start.line && end.column > start.column))
            {
                self.spans.push(OuterAttrSpan {
                    start_line: start.line,
                    start_col: start.column,
                    end_line: end.line,
                    end_col: end.column,
                });
            }
        }
        visit::visit_attribute(self, attr);
    }
}

#[cfg(test)]
fn audit_parsed_unit(
    workspace_root: &Path,
    unit: &SourceUnit,
    src: &str,
    file: &File,
    crate_ctx: &CrateAuditContext,
) -> Vec<String> {
    audit_parsed_unit_with_presence(workspace_root, unit, src, file, crate_ctx).0
}

fn audit_parsed_unit_with_presence(
    _workspace_root: &Path,
    unit: &SourceUnit,
    src: &str,
    file: &File,
    crate_ctx: &CrateAuditContext,
) -> (Vec<String>, RxApiCanonicalPresence) {
    let mut violations = Vec::new();
    let mut rx_api_presence = RxApiCanonicalPresence::default();

    // 1. Crate-root `#![no_std]` + `extern crate alloc;` for `rx-ir` and `rx-state`.
    if unit.is_lib_root && NO_STD_CRATES.contains(&unit.crate_name.as_str()) {
        violations.extend(check_crate_root_no_std_and_alloc(&unit.rel_path, file));
    }

    // 1b. Closed-world sealed-surface lockdown for `rx-api`.
    if unit.crate_name == "rx-api" && !unit.strictly_test_only {
        let (api_errs, presence) = audit_rx_api_sealed_surface(unit, file, crate_ctx);
        violations.extend(api_errs);
        rx_api_presence.merge(presence);
    }

    // 2. Collect AST-verified outer attribute spans (line + column) for sound `// SAFETY:` scanning.
    let mut attr_collector = OuterAttrCollector { spans: Vec::new() };
    attr_collector.visit_file(file);

    let tokio_clock_info = if unit.rel_path == TOKIO_CLOCK_FILE {
        compute_tokio_clock_file_info(file)
    } else {
        TokioClockFileInfo::default()
    };
    let surgical_unwind_info = if unit.rel_path == RX_TESTKIT_CLOCK_FILE {
        compute_surgical_unwind_file_info(
            file,
            "ManualClock",
            "Duration",
            &[&["core", "time", "Duration"], &["std", "time", "Duration"]],
        )
    } else if unit.rel_path == RX_API_CANCEL_FILE {
        compute_surgical_unwind_file_info(
            file,
            "CancelToken",
            "CancelReason",
            &[&["rx_ir", "CancelReason"]],
        )
    } else {
        SurgicalUnwindFileInfo::default()
    };

    // 3. Run universal AST auditor.
    let lexed = LexedSource::lex(src);
    let mut visitor = FileAuditor {
        unit,
        lexed: &lexed,
        outer_attr_spans: &attr_collector.spans,
        capability_taints: &crate_ctx.capability_taints,
        sleep_taint: &crate_ctx.sleep_taint,
        unwind_taint: &crate_ctx.unwind_taint,
        static_channel_types: &crate_ctx.static_channel_types,
        resolved_local_type_names: &crate_ctx.resolved_local_type_names,
        tokio_clock_info,
        surgical_unwind_info,
        in_test_scope: unit.in_test_scope,
        strictly_test_only: unit.strictly_test_only,
        allow_direct_expr_let: false,
        auditing_unsafe_allowable_item_attrs: false,
        item_nesting_depth: 0,
        in_tokio_clock_impl: false,
        in_tokio_clock_sleep_fn: false,
        in_surgical_unwind_impl: false,
        in_surgical_unwind_fn: false,
        allow_disallowed_methods_attr_here: false,
        exempt_tokio_sleep_callee: false,
        exempt_tokio_sleep_count: 0,
        exempt_resume_unwind_callee: false,
        exempt_resume_unwind_count: 0,
        enclosing_impl_stack: Vec::new(),
        enclosing_trait_stack: Vec::new(),
        violations: &mut violations,
    };
    visitor.visit_file(file);

    (violations, rx_api_presence)
}

pub(crate) fn check_crate_root_no_std_and_alloc(rel_path: &str, file: &File) -> Vec<String> {
    let mut violations = Vec::new();

    let has_unconditional_no_std = file
        .attrs
        .iter()
        .any(|attr| matches!(attr.style, AttrStyle::Inner(_)) && attr.path().is_ident("no_std"));
    if !has_unconditional_no_std {
        violations.push(format!(
            "{rel_path}: crate root must declare unconditional `#![no_std]`"
        ));
    }

    let has_unconditional_alloc = file.items.iter().any(|item| match item {
        Item::ExternCrate(ec) => normalize_ident(&ec.ident) == "alloc" && !has_cfg_attr(&ec.attrs),
        _ => false,
    });
    if !has_unconditional_alloc {
        violations.push(format!(
            "{rel_path}: `#![no_std]` crate root must declare unconditional `extern crate alloc;`"
        ));
    }

    violations
}

fn has_cfg_attr(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
}

struct FileAuditor<'a> {
    unit: &'a SourceUnit,
    lexed: &'a LexedSource<'a>,
    outer_attr_spans: &'a [OuterAttrSpan],
    capability_taints: &'a [CapabilityTaint],
    sleep_taint: &'a SleepAliasTaint,
    unwind_taint: &'a UnwindChannelAliasTaint,
    static_channel_types: &'a BTreeSet<String>,
    resolved_local_type_names: &'a BTreeSet<String>,
    tokio_clock_info: TokioClockFileInfo,
    surgical_unwind_info: SurgicalUnwindFileInfo,
    in_test_scope: bool,
    strictly_test_only: bool,
    allow_direct_expr_let: bool,
    auditing_unsafe_allowable_item_attrs: bool,
    item_nesting_depth: usize,
    in_tokio_clock_impl: bool,
    in_tokio_clock_sleep_fn: bool,
    in_surgical_unwind_impl: bool,
    in_surgical_unwind_fn: bool,
    allow_disallowed_methods_attr_here: bool,
    exempt_tokio_sleep_callee: bool,
    exempt_tokio_sleep_count: usize,
    exempt_resume_unwind_callee: bool,
    exempt_resume_unwind_count: usize,
    enclosing_impl_stack: Vec<(BTreeSet<String>, Option<String>)>,
    enclosing_trait_stack: Vec<String>,
    violations: &'a mut Vec<String>,
}

impl FileAuditor<'_> {
    fn visit_unsafe_allowable_item_attrs(&mut self, attrs: &[Attribute]) {
        let prev = self.auditing_unsafe_allowable_item_attrs;
        self.auditing_unsafe_allowable_item_attrs = true;
        for attr in attrs {
            self.visit_attribute(attr);
        }
        self.auditing_unsafe_allowable_item_attrs = prev;
    }

    fn is_in_allowed_unsafe_dir(&self) -> bool {
        self.unit.crate_name == UNSAFE_ALLOWED_CRATE
            && self.unit.rel_path.starts_with(UNSAFE_ALLOWED_SRC_PREFIX)
            && !self.unit.rel_path.contains("..")
    }

    fn check_unsafe_at(&mut self, span: Span, kind: UnsafeSyntaxKind) {
        let pos = span.start();
        if !self.is_in_allowed_unsafe_dir() {
            self.violations.push(format!(
                "{}:{}: `unsafe` is forbidden outside `{UNSAFE_ALLOWED_SRC_PREFIX}` (crate `{UNSAFE_ALLOWED_CRATE}`)",
                self.unit.rel_path, pos.line
            ));
        } else if !has_strict_preceding_safety_comment(
            self.lexed,
            pos.line,
            pos.column,
            self.outer_attr_spans,
            kind,
        ) {
            self.violations.push(format!(
                "{}:{}: `unsafe` in rx-platform must be immediately preceded by a non-empty `// SAFETY: ...` line comment",
                self.unit.rel_path, pos.line
            ));
        }
    }

    fn check_verbatim(&mut self, kind: &str, tokens: &TokenStream) {
        if tokens.is_empty() {
            return;
        }
        let line = first_token_line(tokens);
        self.violations.push(format!(
            "{}:{}: unparsed `syn::{kind}::Verbatim` syntax cannot be statically audited (rewrite using standard Rust 1.85 syntax)",
            self.unit.rel_path, line
        ));
    }

    fn check_ident_for_sealed_capabilities(&mut self, ident: &Ident) {
        let norm = normalize_ident(ident);
        for cap in SEALED_CAPABILITIES {
            if cap.sealed_idents.contains(&norm.as_str())
                && !cap.allowed_crates.contains(&self.unit.crate_name.as_str())
            {
                self.violations.push(format!(
                    "{}:{}: crate `{}` must never reference sealed capability `{norm}` (`{}`)",
                    self.unit.rel_path,
                    line_of(ident.span()),
                    self.unit.crate_name,
                    cap.ident
                ));
            }
        }
    }

    fn check_public_capability_leak_in<F>(&mut self, context: &str, find_in: F)
    where
        F: Fn(&BTreeSet<String>) -> Option<Span>,
    {
        for (idx, cap) in SEALED_CAPABILITIES.iter().enumerate() {
            if !cap.consumer_crates.contains(&self.unit.crate_name.as_str()) {
                continue;
            }
            if let Some(taint) = self.capability_taints.get(idx) {
                if let Some(span) = find_in(&taint.tainted_types) {
                    self.violations.push(format!(
                        "{}:{}: crate `{}` must never expose `{}` (or its spec/alias) in public API ({context})",
                        self.unit.rel_path,
                        line_of(span),
                        self.unit.crate_name,
                        cap.ident
                    ));
                }
            }
        }
    }

    /// Enforces Rule C2-b: production consumer crates (`rx-permissions`, `rx-platform`) may expose
    /// sealed capability products (`ApprovalTicket`/`PermissionVerdict`, `PreparedMutation`) ONLY
    /// inside a verified canonical `impl rx_api::PermissionGate` / `impl rx_api::FsHost` method signature.
    fn check_public_product_leak_in<F>(&mut self, context: &str, find_in: F)
    where
        F: Fn(&BTreeSet<String>) -> Option<Span>,
    {
        self.check_public_product_leak_in_with_exempt(None, context, find_in);
    }

    fn check_public_product_leak_in_with_exempt<F>(
        &mut self,
        exempt_canonical_idx: Option<usize>,
        context: &str,
        find_in: F,
    ) where
        F: Fn(&BTreeSet<String>) -> Option<Span>,
    {
        if self.strictly_test_only {
            return;
        }
        for (idx, cap) in SEALED_CAPABILITIES.iter().enumerate() {
            if self.unit.crate_name != cap.prod_consumer_crate {
                continue;
            }
            if exempt_canonical_idx == Some(idx) {
                continue;
            }
            if let Some(taint) = self.capability_taints.get(idx) {
                if let Some(span) = find_in(&taint.tainted_product_types) {
                    self.violations.push(format!(
                        "{}:{}: crate `{}` must not expose sealed capability product `{:?}` outside canonical `impl rx_api::{}` ({context})",
                        self.unit.rel_path,
                        line_of(span),
                        self.unit.crate_name,
                        cap.product_idents,
                        cap.canonical_trait
                    ));
                }
            }
        }
    }

    /// Enforces Rule C2-a: any public function/method/const/static in a capability consumer crate
    /// whose body or transitive call graph touches a sealed authority/spec/holder/product MUST NOT
    /// expose generic type parameters, opaque/callable types (`impl Trait`, `dyn Trait`, `fn(...)`,
    /// `Any`, `BoxFuture`, `Tool`, etc., including via private-field wrappers or `impl.self_ty`),
    /// or `Any::downcast*`/unwind exfiltration outside canonical `impl rx_api::PermissionGate` / `FsHost`.
    fn check_public_opaque_exfiltration<T, F>(
        &mut self,
        exempt_canonical_idx: Option<usize>,
        item_span: Span,
        body_idents: &BTreeSet<String>,
        context: &str,
        tainted_by_kind: T,
        find_opaque_or_generic: F,
    ) where
        T: Fn(&CapabilityTaint) -> bool,
        F: Fn(&CapabilityTaint) -> Option<Span>,
    {
        if self.strictly_test_only {
            return;
        }
        for (idx, cap) in SEALED_CAPABILITIES.iter().enumerate() {
            if !cap.consumer_crates.contains(&self.unit.crate_name.as_str()) {
                continue;
            }
            if exempt_canonical_idx == Some(idx) {
                continue;
            }
            let Some(taint) = self.capability_taints.get(idx) else {
                continue;
            };
            let item_is_tainted = tainted_by_kind(taint) || idents_touch_taint(body_idents, taint);
            if !item_is_tainted {
                continue;
            }
            if let Some(span) = find_opaque_or_generic(taint) {
                self.violations.push(format!(
                    "{}:{}: crate `{}` must not exfiltrate sealed capability `{}` via generic/opaque/callable public API ({context})",
                    self.unit.rel_path,
                    line_of(span),
                    self.unit.crate_name,
                    cap.ident
                ));
            } else if idents_have_any_or_unwind(body_idents, self.unwind_taint) {
                self.violations.push(format!(
                    "{}:{}: crate `{}` must not use `Any`/downcast or panic/unwind channels in capability-tainted public item ({context})",
                    self.unit.rel_path,
                    line_of(item_span),
                    self.unit.crate_name
                ));
            }
        }
    }

    fn check_tainted_private_any_or_unwind<T>(
        &mut self,
        item_span: Span,
        body_idents: &BTreeSet<String>,
        context: &str,
        tainted_by_kind: T,
    ) where
        T: Fn(&CapabilityTaint) -> bool,
    {
        if self.strictly_test_only || !idents_have_any_or_unwind(body_idents, self.unwind_taint) {
            return;
        }
        for (idx, cap) in SEALED_CAPABILITIES.iter().enumerate() {
            if !cap.consumer_crates.contains(&self.unit.crate_name.as_str()) {
                continue;
            }
            let Some(taint) = self.capability_taints.get(idx) else {
                continue;
            };
            if tainted_by_kind(taint) || idents_touch_taint(body_idents, taint) {
                self.violations.push(format!(
                    "{}:{}: crate `{}` must not use `Any`/downcast or panic/unwind channels in capability-tainted item ({context})",
                    self.unit.rel_path,
                    line_of(item_span),
                    self.unit.crate_name
                ));
            }
        }
    }

    fn check_consumer_static_containment(
        &mut self,
        ident: &Ident,
        ty: &Type,
        all_idents: &BTreeSet<String>,
    ) {
        if self.strictly_test_only {
            return;
        }
        let mut ty_idents = BTreeSet::new();
        collect_all_idents_in_type(ty, &mut ty_idents);
        for (idx, cap) in SEALED_CAPABILITIES.iter().enumerate() {
            if !cap.consumer_crates.contains(&self.unit.crate_name.as_str()) {
                continue;
            }
            let Some(taint) = self.capability_taints.get(idx) else {
                continue;
            };
            let holds_cap = ty_idents.iter().any(|id| {
                taint.tainted_types.contains(id)
                    || taint.tainted_authority_holders.contains(id)
                    || (self.unit.crate_name == cap.prod_consumer_crate
                        && taint.tainted_product_types.contains(id))
            });
            let holds_opaque = find_opaque_or_callable_in_type(ty, taint, false).is_some()
                || ty_idents
                    .iter()
                    .any(|id| self.static_channel_types.contains(id))
                || idents_have_any_or_unwind(all_idents, self.unwind_taint);
            if holds_cap || holds_opaque {
                self.violations.push(format!(
                    "{}:{}: crate `{}` must not declare `static` `{}` holding sealed capability, opaque/callable type, or channel carrier (prevents global exfiltration side-channel for `{}`)",
                    self.unit.rel_path,
                    line_of(ident.span()),
                    self.unit.crate_name,
                    normalize_ident(ident),
                    cap.ident
                ));
            }
        }
    }

    fn with_attr_scope<F>(&mut self, attrs: &[Attribute], f: F)
    where
        F: FnOnce(&mut Self),
    {
        let prev_in_test = self.in_test_scope;
        let prev_strict = self.strictly_test_only;
        self.in_test_scope = item_test_scope(prev_in_test, attrs);
        self.strictly_test_only = prev_strict || is_strictly_test_only_non_fn(attrs);
        f(self);
        self.in_test_scope = prev_in_test;
        self.strictly_test_only = prev_strict;
    }

    fn with_fn_attr_scope<F>(&mut self, attrs: &[Attribute], f: F)
    where
        F: FnOnce(&mut Self),
    {
        let prev_in_test = self.in_test_scope;
        let prev_strict = self.strictly_test_only;
        self.in_test_scope = item_test_scope(prev_in_test, attrs);
        self.strictly_test_only = prev_strict || is_strictly_test_only_fn(attrs);
        f(self);
        self.in_test_scope = prev_in_test;
        self.strictly_test_only = prev_strict;
    }

    fn audit_meta(&mut self, style: AttrStyle, meta: &Meta, attr_in_test: bool, in_macro: bool) {
        let path_segs = path_segments_normalized(meta.path());
        let path_str = path_segs.join("::");
        let span = meta
            .path()
            .segments
            .first()
            .map(|s| s.ident.span())
            .unwrap_or_else(Span::call_site);

        if in_macro && path_str == "path" {
            self.violations.push(format!(
                "{}:{}: `#[path = ...]` inside macro tokens is forbidden (cannot be statically reconciled)",
                self.unit.rel_path,
                line_of(span)
            ));
            return;
        }

        let last_seg = path_segs.last().map(String::as_str).unwrap_or("");
        if last_seg == "macro_export" {
            self.violations.push(format!(
                "{}:{}: `#[{path_str}]` is unconditionally forbidden workspace-wide under closed-world macro policy",
                self.unit.rel_path,
                line_of(span)
            ));
            return;
        }

        if last_seg == "macro_use" {
            self.violations.push(format!(
                "{}:{}: `#[{path_str}]` is unconditionally forbidden workspace-wide under closed-world macro policy",
                self.unit.rel_path,
                line_of(span)
            ));
            return;
        }

        if matches!(last_seg, "no_mangle" | "export_name" | "link_section") {
            self.violations.push(format!(
                "{}:{}: symbol-export / linker-section attribute `#[{path_str}]` is forbidden",
                self.unit.rel_path,
                line_of(span)
            ));
            return;
        }

        if path_str == "feature" {
            self.violations.push(format!(
                "{}:{}: unstable `#[feature(...)]` attribute is forbidden under stable MSRV 1.85",
                self.unit.rel_path,
                line_of(span)
            ));
            return;
        }

        if path_segs
            .first()
            .is_some_and(|seg| seg.starts_with("rustc_"))
        {
            self.violations.push(format!(
                "{}:{}: internal compiler attribute `#[{path_str}]` is forbidden",
                self.unit.rel_path,
                line_of(span)
            ));
            return;
        }

        // 1. Recursively unwrap `cfg_attr(cond, attr1, attr2, ...)` preserving AttrStyle.
        if path_str == "cfg_attr" {
            let Meta::List(list) = meta else {
                self.violations.push(format!(
                    "{}:{}: malformed `cfg_attr` attribute cannot be verified",
                    self.unit.rel_path,
                    line_of(span)
                ));
                return;
            };
            let parts = split_top_level_commas(&list.tokens);
            if parts.len() < 2 {
                self.violations.push(format!(
                    "{}:{}: unparseable `cfg_attr(...)` cannot be verified",
                    self.unit.rel_path,
                    line_of(span)
                ));
                return;
            }
            let cond_tokens = &parts[0];
            self.check_cfg_bool_literals(cond_tokens);

            let cond_implies_test = match syn::parse2::<Meta>(cond_tokens.clone()) {
                Ok(cond_meta) => {
                    eval_cfg(&cond_meta, true) != Tri::False && cfg_mentions_test(&cond_meta)
                }
                Err(_) => false,
            };
            let child_in_test = attr_in_test || cond_implies_test;

            for applied_tokens in &parts[1..] {
                match syn::parse2::<Meta>(applied_tokens.clone()) {
                    Ok(nested) => self.audit_meta(style, &nested, child_in_test, in_macro),
                    Err(_) => {
                        self.violations.push(format!(
                            "{}:{}: unparseable nested attribute inside `cfg_attr(...)` cannot be verified",
                            self.unit.rel_path,
                            line_of(span)
                        ));
                    }
                }
            }
            return;
        }

        // 2. Check `cfg(...)` for Rust 1.88 `cfg(true)` / `cfg(false)` literals under MSRV 1.85.
        if path_str == "cfg" {
            if let Meta::List(list) = meta {
                self.check_cfg_bool_literals(&list.tokens);
            }
            return;
        }

        // 3. Forbid `#[clippy::msrv = "..."]` override anywhere.
        if path_str == "clippy::msrv" {
            self.violations.push(format!(
                "{}:{}: `clippy::msrv` attribute override is forbidden (must use workspace MSRV 1.85)",
                self.unit.rel_path,
                line_of(span)
            ));
            return;
        }

        // 4. Rust 2024 unsafe attributes: `#[unsafe(no_mangle)]`, `#[unsafe(export_name = ...)]`, etc.
        if let Some(last) = meta.path().segments.last() {
            if is_keyword_unsafe(&last.ident) {
                self.check_unsafe_at(last.ident.span(), UnsafeSyntaxKind::StrictLineStart);
                if let Meta::List(list) = meta {
                    let parser =
                        syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated;
                    match syn::parse::Parser::parse2(parser, list.tokens.clone()) {
                        Ok(inner_metas) => {
                            for inner in inner_metas {
                                let inner_path = meta_path_string(inner.path());
                                let inner_last = inner_path
                                    .rsplit("::")
                                    .next()
                                    .unwrap_or(inner_path.as_str());
                                if inner_path == "naked" {
                                    self.violations.push(format!(
                                        "{}:{}: `#[unsafe(naked)]` stabilized in Rust 1.88 is forbidden under MSRV 1.85",
                                        self.unit.rel_path,
                                        line_of(last.ident.span())
                                    ));
                                } else if matches!(
                                    inner_last,
                                    "no_mangle" | "export_name" | "link_section"
                                ) {
                                    self.violations.push(format!(
                                        "{}:{}: symbol-export / linker-section attribute `#[unsafe({inner_path})]` is forbidden",
                                        self.unit.rel_path,
                                        line_of(last.ident.span())
                                    ));
                                }
                            }
                        }
                        Err(_) => {
                            self.violations.push(format!(
                                "{}:{}: unparseable `#[unsafe(...)]` attribute list cannot be verified",
                                self.unit.rel_path,
                                line_of(last.ident.span())
                            ));
                        }
                    }
                }
                return;
            }
        }

        // 5. Inspect `allow(...)` and `expect(...)` lint suppressions (fail-closed on unparseable lists).
        let attr_name = path_segs.last().map(String::as_str).unwrap_or("");
        if attr_name != "allow" && attr_name != "expect" {
            return;
        }
        let Meta::List(list) = meta else {
            self.violations.push(format!(
                "{}:{}: malformed `{attr_name}` lint attribute cannot be verified",
                self.unit.rel_path,
                line_of(span)
            ));
            return;
        };

        let lints = match parse_lint_names(&list.tokens) {
            Ok(parsed) => parsed,
            Err(()) => {
                self.violations.push(format!(
                    "{}:{}: unparseable `{attr_name}(...)` lint list cannot be verified",
                    self.unit.rel_path,
                    line_of(span)
                ));
                return;
            }
        };

        if lints.is_empty() {
            self.violations.push(format!(
                "{}:{}: empty `{attr_name}(...)` lint suppression is forbidden",
                self.unit.rel_path,
                line_of(span)
            ));
            return;
        }

        for (lint_name, lint_span) in lints {
            let norm_lint = lint_name.replace('-', "_");
            if norm_lint == "unsafe_code" {
                let allowed = path_str == "allow"
                    && lint_name == "unsafe_code"
                    && !in_macro
                    && matches!(style, AttrStyle::Outer)
                    && self.auditing_unsafe_allowable_item_attrs
                    && self.is_in_allowed_unsafe_dir();
                if !allowed {
                    self.violations.push(format!(
                        "{}:{}: `{attr_name}({lint_name})` is forbidden; ONLY item-local outer `#[allow(unsafe_code)]` on a non-module item (never `#[expect(...)]`, modules, statements, expressions, or in macros) inside `{UNSAFE_ALLOWED_SRC_PREFIX}` is permitted",
                        self.unit.rel_path,
                        line_of(lint_span)
                    ));
                }
                continue;
            }

            if norm_lint == "clippy::disallowed_methods" {
                let allowed = path_str == "allow"
                    && lint_name == "clippy::disallowed_methods"
                    && !in_macro
                    && matches!(style, AttrStyle::Outer)
                    && !attr_in_test
                    && !self.strictly_test_only
                    && self.allow_disallowed_methods_attr_here;
                if !allowed {
                    self.violations.push(format!(
                        "{}:{}: unauthorized lint suppression `{attr_name}({lint_name})`",
                        self.unit.rel_path,
                        line_of(lint_span)
                    ));
                }
                continue;
            }

            // Default-deny policy: every other `#[allow(...)]` / `#[expect(...)]` lint suppression
            // is unconditionally forbidden so `-D warnings` and `clippy::all` cannot be neutralized.
            self.violations.push(format!(
                "{}:{}: unauthorized lint suppression `{attr_name}({lint_name})` (workspace enforces default-deny lint hygiene)",
                self.unit.rel_path,
                line_of(lint_span)
            ));
        }
    }

    fn check_cfg_bool_literals(&mut self, tokens: &TokenStream) {
        for tt in tokens.clone() {
            match tt {
                TokenTree::Ident(ident) if ident == "true" || ident == "false" => {
                    self.violations.push(format!(
                        "{}:{}: Rust 1.88 boolean literal `cfg({ident})` is forbidden under MSRV 1.85 (use `all()` / `any()`)",
                        self.unit.rel_path,
                        line_of(ident.span())
                    ));
                }
                TokenTree::Group(group) => {
                    self.check_cfg_bool_literals(&group.stream());
                }
                _ => {}
            }
        }
    }

    fn check_pure_core_std_segments(&mut self, segments: &[String], span: Span) {
        if self.strictly_test_only || !PURE_CORE_CRATES.contains(&self.unit.crate_name.as_str()) {
            return;
        }
        if segments.first().map(String::as_str) != Some("std") {
            return;
        }
        let Some(second) = segments.get(1).map(String::as_str) else {
            self.violations.push(format!(
                "{}:{}: pure core crate `{}` must not import bare `std` root",
                self.unit.rel_path,
                line_of(span),
                self.unit.crate_name
            ));
            return;
        };
        if !PURE_STD_ALLOWED_MODULES.contains(&second) {
            self.violations.push(format!(
                "{}:{}: pure core crate `{}` cannot access host `std::{second}` in non-test code",
                self.unit.rel_path,
                line_of(span),
                self.unit.crate_name
            ));
            return;
        }
        if second == "sync" {
            let Some(third) = segments.get(2).map(String::as_str) else {
                self.violations.push(format!(
                    "{}:{}: pure core crate `{}` must import specific `std::sync::*` items rather than aliasing `std::sync`",
                    self.unit.rel_path,
                    line_of(span),
                    self.unit.crate_name
                ));
                return;
            };
            if !PURE_STD_ALLOWED_SYNC_ITEMS.contains(&third) {
                self.violations.push(format!(
                    "{}:{}: pure core crate `{}` may only access `{PURE_STD_ALLOWED_SYNC_ITEMS:?}` from `std::sync` in non-test code (found `std::sync::{third}`)",
                    self.unit.rel_path,
                    line_of(span),
                    self.unit.crate_name
                ));
            }
        } else if second == "panic" {
            let allowed = segments
                .get(2)
                .map(String::as_str)
                .is_some_and(|item| PURE_STD_ALLOWED_PANIC_ITEMS.contains(&item));
            if !allowed {
                self.violations.push(format!(
                    "{}:{}: pure core crate `{}` may only access `{PURE_STD_ALLOWED_PANIC_ITEMS:?}` from `std::panic` in non-test code",
                    self.unit.rel_path,
                    line_of(span),
                    self.unit.crate_name
                ));
            }
        }
    }

    /// Single closed-world validator for ALL macro invocations (top-level AST nodes AND
    /// recursively discovered nested `<path> ! <Group>` invocations inside macro tokens).
    /// Returns `true` iff the invocation is in the closed allowlist.
    fn validate_macro_invocation(&mut self, segs: &[String], span: Span, site: MacroSite) -> bool {
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        if refs.as_slice() == ["macro_rules"] || refs.last().copied() == Some("macro_rules") {
            self.violations.push(format!(
                "{}:{}: `macro_rules!` definitions are unconditionally forbidden workspace-wide under closed-world macro policy",
                self.unit.rel_path,
                line_of(span)
            ));
            return false;
        }

        let is_pure_prod =
            !self.strictly_test_only && PURE_CORE_CRATES.contains(&self.unit.crate_name.as_str());
        let is_cli_or_xtask = matches!(self.unit.crate_name.as_str(), "rx-cli" | "xtask");
        let is_tokio_owner = matches!(self.unit.crate_name.as_str(), "rx-cli" | "rx-platform");

        let allowed = match site {
            MacroSite::ImplItem
            | MacroSite::TraitItem
            | MacroSite::ForeignItem
            | MacroSite::Pat => false,
            MacroSite::Item => {
                self.strictly_test_only
                    && matches!(refs.as_slice(), ["proptest"] | ["proptest", "proptest"])
            }
            MacroSite::Type => {
                self.unit.crate_name == "xtask" && matches!(refs.as_slice(), ["syn", "Token"])
            }
            MacroSite::ExprOrStmt | MacroSite::Nested => match refs.as_slice() {
                [name] if UNIVERSAL_PURE_MACROS.contains(name) => true,
                ["core" | "std" | "alloc", name] if UNIVERSAL_PURE_MACROS.contains(name) => true,
                ["pin"] | ["core" | "std", "pin", "pin"] => true,
                ["serde_json", "json"] => true,
                ["tracing", name] if SAFE_TRACING_MACROS.contains(name) => !is_pure_prod,
                ["tokio", name] if TOKIO_ASYNC_MACROS.contains(name) => is_tokio_owner,
                [name] | ["std", name] if STDIO_MACROS.contains(name) => {
                    is_cli_or_xtask || self.strictly_test_only
                }
                [name] | ["core" | "std", name] if COMPILE_ENV_MACROS.contains(name) => {
                    is_cli_or_xtask || self.strictly_test_only
                }
                [name] | ["anyhow", name] if ANYHOW_MACROS.contains(name) => is_cli_or_xtask,
                [name] | ["proptest", name] | ["proptest", "prelude", name]
                    if PROPTEST_EXPR_MACROS.contains(name) =>
                {
                    self.strictly_test_only
                }
                ["insta", name] if INSTA_MACROS.contains(name) => self.strictly_test_only,
                ["syn", "Token"] => self.unit.crate_name == "xtask",
                _ => false,
            },
        };

        if !allowed {
            self.violations.push(format!(
                "{}:{}: unallowlisted macro invocation `{}!` in crate `{}` (closed-world macro policy)",
                self.unit.rel_path,
                line_of(span),
                segs.join("::"),
                self.unit.crate_name
            ));
        }
        allowed
    }

    fn audit_macro_with_site(&mut self, mac: &syn::Macro, site: MacroSite) {
        let segs = path_segments_normalized(&mac.path);
        let span = mac
            .path
            .segments
            .first()
            .map(|s| s.ident.span())
            .unwrap_or_else(Span::call_site);
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();

        // Check MSRV 1.88 `cfg!(true)` / `cfg!(false)` macro everywhere.
        if matches!(refs.as_slice(), ["cfg"] | ["core" | "std", "cfg"]) {
            self.check_cfg_bool_literals(&mac.tokens);
        }

        let is_allowlisted = self.validate_macro_invocation(&segs, span, site);
        let allow_safe_rx_api_path =
            is_allowlisted && matches!(site, MacroSite::ExprOrStmt | MacroSite::Nested);
        let is_stringify = matches!(
            refs.as_slice(),
            ["stringify"] | ["core" | "std", "stringify"]
        );
        let is_proptest_item = site == MacroSite::Item
            && self.strictly_test_only
            && matches!(refs.as_slice(), ["proptest"] | ["proptest", "proptest"]);
        let is_syn_token =
            self.unit.crate_name == "xtask" && matches!(refs.as_slice(), ["syn", "Token"]);
        let forbid_items_in_macro = !(is_stringify || is_proptest_item || is_syn_token);

        self.audit_macro_tokens(
            mac.tokens.clone(),
            allow_safe_rx_api_path,
            forbid_items_in_macro,
        );
        if forbid_items_in_macro {
            self.audit_macro_msrv_ast(&mac.tokens);
        }
        visit::visit_macro(self, mac);
    }

    fn audit_macro_msrv_ast(&mut self, tokens: &TokenStream) {
        let mut msrv_visitor = MsrvSyntaxVisitor {
            rel_path: &self.unit.rel_path,
            allow_direct_expr_let: false,
            violations: self.violations,
        };
        msrv_visitor.audit_tokens(tokens);
    }

    fn check_macro_ident_capability_exposure(
        &mut self,
        tts: &[TokenTree],
        idx: usize,
        ident: &Ident,
        norm: &str,
        allow_safe_rx_api_path: bool,
    ) {
        if self.unit.crate_name == "rx-api" || self.strictly_test_only {
            return;
        }
        for (cap_idx, cap) in SEALED_CAPABILITIES.iter().enumerate() {
            let Some(taint) = self.capability_taints.get(cap_idx) else {
                continue;
            };
            let is_tainted_type = taint.tainted_types.contains(norm);
            let is_tainted_root = taint.tainted_crate_roots.contains(norm);
            let is_tainted_submod = taint.tainted_submods.contains(norm);
            let is_tainted_local = taint.tainted_local_mods.contains(norm);
            if !(is_tainted_type || is_tainted_root || is_tainted_submod || is_tainted_local) {
                continue;
            }

            if is_tainted_type || is_tainted_submod || is_tainted_local {
                self.violations.push(format!(
                    "{}:{}: macro invocation in crate `{}` must not pass sealed capability `{}` or tainted alias `{norm}`",
                    self.unit.rel_path,
                    line_of(ident.span()),
                    self.unit.crate_name,
                    cap.ident
                ));
            } else if is_tainted_root
                && !(allow_safe_rx_api_path && is_safe_rx_api_macro_path(tts, idx, cap, taint))
            {
                self.violations.push(format!(
                    "{}:{}: macro invocation in crate `{}` must not pass `{norm}` or its sealed `{}` module (`{}`)",
                    self.unit.rel_path,
                    line_of(ident.span()),
                    self.unit.crate_name,
                    cap.forbidden_submod,
                    cap.ident
                ));
            }
        }
    }

    fn audit_macro_path_chains(&mut self, tts: &[TokenTree], start_idx: usize, first: &Ident) {
        // Skip true mid-path segments `<path_segment_ident> :: <this>`, NEVER leading `::`
        // (e.g. `use ::std::...`) AND NEVER segments immediately following a metavariable
        // `$ident :: <this>` (so `$s::thread::sleep` is always inspected!).
        let preceded_by_metavar_sep = start_idx >= 4
            && matches!(tts.get(start_idx - 4), Some(TokenTree::Punct(p)) if p.as_char() == '$')
            && matches!(tts.get(start_idx - 3), Some(TokenTree::Ident(_)))
            && is_path_sep_at(tts, start_idx - 2);
        if !preceded_by_metavar_sep
            && start_idx >= 3
            && matches!(tts.get(start_idx - 3), Some(TokenTree::Ident(prev)) if is_path_segment_ident(prev))
            && is_path_sep_at(tts, start_idx - 2)
        {
            return;
        }
        let preceded_by_use = is_preceded_by_use_keyword(tts, start_idx);
        let (chains, end_idx) = extract_macro_path_chains(tts, start_idx, first);
        let followed_by_as = matches!(tts.get(end_idx), Some(TokenTree::Ident(kw)) if kw == "as");

        for chain in chains {
            if !SLEEP_ALLOWLIST.contains(&self.unit.rel_path.as_str()) {
                if is_forbidden_sleep_path(&chain, self.sleep_taint)
                    || is_forbidden_sleep_use(&chain, self.sleep_taint)
                {
                    self.violations.push(format!(
                        "{}:{}: forbidden bare sleep path `{}` inside macro tokens (inject `ManualClock` / `Clock` instead)",
                        self.unit.rel_path,
                        line_of(first.span()),
                        chain.join("::")
                    ));
                } else if (preceded_by_use || followed_by_as)
                    && is_sleep_capable_module(&chain, self.sleep_taint)
                {
                    self.violations.push(format!(
                        "{}:{}: importing or aliasing sleep-capable module `{}` inside macro tokens is forbidden",
                        self.unit.rel_path,
                        line_of(first.span()),
                        chain.join("::")
                    ));
                }
            }
            self.check_pure_core_std_segments(&chain, first.span());
            self.check_unwind_channel_segments(&chain, first.span(), true);
        }
    }

    fn audit_macro_tokens(
        &mut self,
        tokens: TokenStream,
        allow_safe_rx_api_path: bool,
        forbid_items_in_macro: bool,
    ) {
        let tts: Vec<TokenTree> = tokens.into_iter().collect();
        let is_pure_prod =
            !self.strictly_test_only && PURE_CORE_CRATES.contains(&self.unit.crate_name.as_str());
        let mut next_group_safe_override: Option<bool> = None;
        let mut next_group_forbid_items_override: Option<bool> = None;
        let mut idx = 0usize;
        while idx < tts.len() {
            // Fail closed on EVERY `#` token inside macro bodies:
            // ONLY `# [valid syn::Meta]` and `#! [valid syn::Meta]` are permitted.
            if let TokenTree::Punct(p) = &tts[idx] {
                if p.as_char() == '#' {
                    let (style, group_idx) = match tts.get(idx + 1) {
                        Some(TokenTree::Punct(bang)) if bang.as_char() == '!' => (
                            AttrStyle::Inner(syn::token::Not {
                                spans: [bang.span()],
                            }),
                            idx + 2,
                        ),
                        _ => (AttrStyle::Outer, idx + 1),
                    };
                    match tts.get(group_idx) {
                        Some(TokenTree::Group(group))
                            if group.delimiter() == Delimiter::Bracket =>
                        {
                            match syn::parse2::<Meta>(group.stream()) {
                                Ok(meta) => self.audit_meta(style, &meta, self.in_test_scope, true),
                                Err(_) => {
                                    self.violations.push(format!(
                                        "{}:{}: unparseable or dynamic `# [...]` attribute inside macro tokens cannot be verified",
                                        self.unit.rel_path,
                                        line_of(group.span())
                                    ));
                                }
                            }
                        }
                        _ => {
                            self.violations.push(format!(
                                "{}:{}: standalone or dynamic `#` token inside macro tokens is forbidden (prevents attribute synthesis)",
                                self.unit.rel_path,
                                line_of(p.span())
                            ));
                        }
                    }
                } else if p.as_char() == '!'
                    && matches!(tts.get(idx + 1), Some(TokenTree::Group(_)))
                    && idx >= 1
                {
                    // Recursively validate EVERY nested `<path> ! <Group>` macro invocation
                    // (closes `vec![extract_std!(std::sync::Arc)]` and nested stdio/sleep calls).
                    if let Some(TokenTree::Ident(leaf)) = tts.get(idx - 1) {
                        if is_path_segment_ident(leaf) {
                            let mut rev_segs = vec![normalize_ident(leaf)];
                            let mut cur = idx - 1;
                            while cur >= 3
                                && is_path_sep_at(&tts, cur - 2)
                                && matches!(tts.get(cur - 3), Some(TokenTree::Ident(prev)) if is_path_segment_ident(prev))
                            {
                                if let Some(TokenTree::Ident(prev)) = tts.get(cur - 3) {
                                    rev_segs.push(normalize_ident(prev));
                                }
                                cur -= 3;
                            }
                            rev_segs.reverse();
                            let nested_ok = self.validate_macro_invocation(
                                &rev_segs,
                                leaf.span(),
                                MacroSite::Nested,
                            );
                            self.check_pure_core_std_segments(&rev_segs, leaf.span());
                            next_group_safe_override = Some(allow_safe_rx_api_path && nested_ok);
                            let nested_refs: Vec<&str> =
                                rev_segs.iter().map(String::as_str).collect();
                            let nested_exempt = matches!(
                                nested_refs.as_slice(),
                                ["stringify"] | ["core" | "std", "stringify"]
                            ) || (self.unit.crate_name == "xtask"
                                && matches!(nested_refs.as_slice(), ["syn", "Token"]));
                            next_group_forbid_items_override =
                                Some(forbid_items_in_macro && !nested_exempt);
                        }
                    }
                }
            }

            match &tts[idx] {
                TokenTree::Ident(ident) => {
                    next_group_safe_override = None;
                    next_group_forbid_items_override = None;
                    if is_keyword_unsafe(ident) {
                        self.check_unsafe_at(ident.span(), UnsafeSyntaxKind::StrictLineStart);
                    }
                    self.check_ident_for_sealed_capabilities(ident);

                    // Universal item-declaration lockdown inside non-exempt macros
                    // (raw identifiers like `r#type` compare unequal to `"type"`).
                    if forbid_items_in_macro {
                        let is_always_forbidden_item_kw = ident == "impl"
                            || ident == "trait"
                            || ident == "struct"
                            || ident == "enum"
                            || ident == "union"
                            || ident == "mod"
                            || ident == "use"
                            || ident == "extern"
                            || ident == "static"
                            || ident == "type";
                        let is_prod_forbidden_item_kw = (!self.strictly_test_only
                            || self.unit.rel_path == LOOM_TEST_FILE)
                            && (ident == "fn" || ident == "const");
                        if is_always_forbidden_item_kw || is_prod_forbidden_item_kw {
                            self.violations.push(format!(
                                "{}:{}: item keyword `{ident}` inside macro tokens is forbidden (prevents hiding items inside allowlisted macros)",
                                self.unit.rel_path,
                                line_of(ident.span())
                            ));
                        }
                    }

                    let norm = normalize_ident(ident);
                    self.check_macro_ident_capability_exposure(
                        &tts,
                        idx,
                        ident,
                        &norm,
                        allow_safe_rx_api_path,
                    );
                    self.audit_macro_path_chains(&tts, idx, ident);

                    // Unconditionally forbid nested `macro_rules` inside macro tokens.
                    if ident == "macro_rules" {
                        self.violations.push(format!(
                            "{}:{}: `macro_rules!` inside macro tokens is unconditionally forbidden",
                            self.unit.rel_path,
                            line_of(ident.span())
                        ));
                    }

                    // Forbid aliasing any token to an allowlisted macro or reserved namespace inside macros.
                    if ident == "as" {
                        if let Some(TokenTree::Ident(alias_id)) = tts.get(idx + 1) {
                            let alias_norm = normalize_ident(alias_id);
                            if UNIVERSAL_PURE_MACROS.contains(&alias_norm.as_str())
                                || SAFE_TRACING_MACROS.contains(&alias_norm.as_str())
                                || RESERVED_MACRO_NAMESPACES.contains(&alias_norm.as_str())
                                || STDIO_MACROS.contains(&alias_norm.as_str())
                                || COMPILE_ENV_MACROS.contains(&alias_norm.as_str())
                                || ANYHOW_MACROS.contains(&alias_norm.as_str())
                                || PROPTEST_EXPR_MACROS.contains(&alias_norm.as_str())
                                || alias_norm == "pin"
                                || alias_norm == "proptest"
                                || alias_norm == "test"
                                || alias_norm == "derive"
                            {
                                self.violations.push(format!(
                                    "{}:{}: macro tokens must not alias an item/module to reserved macro or namespace `{alias_norm}`",
                                    self.unit.rel_path,
                                    line_of(alias_id.span())
                                ));
                            }
                        }
                    }

                    // Forbid macro-generated `mod` or `include` (prevents hiding source files from discovery).
                    if ident == "mod" {
                        self.violations.push(format!(
                            "{}:{}: `mod` declaration inside macro tokens is forbidden (prevents static module discovery)",
                            self.unit.rel_path,
                            line_of(ident.span())
                        ));
                    } else if norm == "include" {
                        self.violations.push(format!(
                            "{}:{}: `include` inside macro tokens is forbidden (prevents static source containment)",
                            self.unit.rel_path,
                            line_of(ident.span())
                        ));
                    } else if norm == "cfg" {
                        // Catch `cfg!(true)` / `cfg!(false)` nested inside macro tokens.
                        if let Some(TokenTree::Punct(bang)) = tts.get(idx + 1) {
                            if bang.as_char() == '!' {
                                if let Some(TokenTree::Group(g)) = tts.get(idx + 2) {
                                    self.check_cfg_bool_literals(&g.stream());
                                }
                            }
                        }
                    }

                    if is_pure_prod {
                        // Forbid passing `std` into non-allowlisted macro invocations in pure-core prod.
                        if norm == "std" && !allow_safe_rx_api_path {
                            self.violations.push(format!(
                                "{}:{}: pure core crate `{}` must not pass `std` into non-allowlisted macro tokens (prevents macro path destructuring)",
                                self.unit.rel_path,
                                line_of(ident.span()),
                                self.unit.crate_name
                            ));
                        }
                        if norm == "thread_local" {
                            self.violations.push(format!(
                                "{}:{}: pure core crate `{}` cannot invoke `thread_local!` inside macro tokens",
                                self.unit.rel_path,
                                line_of(ident.span()),
                                self.unit.crate_name
                            ));
                        } else if PURE_CORE_FORBIDDEN_STDIO_MACROS.contains(&norm.as_str())
                            && matches!(
                                tts.get(idx + 1),
                                Some(TokenTree::Punct(bang)) if bang.as_char() == '!'
                            )
                        {
                            self.violations.push(format!(
                                "{}:{}: pure core crate `{}` cannot invoke host stdio/debug macro `{norm}!` inside macro tokens",
                                self.unit.rel_path,
                                line_of(ident.span()),
                                self.unit.crate_name
                            ));
                        } else if ident == "static" {
                            self.violations.push(format!(
                                "{}:{}: pure core crate `{}` cannot declare `static` items inside macro tokens",
                                self.unit.rel_path,
                                line_of(ident.span()),
                                self.unit.crate_name
                            ));
                        } else if ident == "extern" {
                            if let Some(TokenTree::Ident(next)) = tts.get(idx + 1) {
                                if next == "crate" {
                                    self.violations.push(format!(
                                        "{}:{}: pure core crate `{}` cannot declare `extern crate` inside macro tokens",
                                        self.unit.rel_path,
                                        line_of(ident.span()),
                                        self.unit.crate_name
                                    ));
                                }
                            }
                        }
                    }
                }
                TokenTree::Group(group) => {
                    let child_safe = next_group_safe_override
                        .take()
                        .unwrap_or(allow_safe_rx_api_path);
                    let child_forbid_items = next_group_forbid_items_override
                        .take()
                        .unwrap_or(forbid_items_in_macro);
                    self.audit_macro_tokens(group.stream(), child_safe, child_forbid_items);
                }
                TokenTree::Punct(p) => {
                    if p.as_char() != '!' {
                        next_group_safe_override = None;
                        next_group_forbid_items_override = None;
                    }
                }
                TokenTree::Literal(_) => {
                    next_group_safe_override = None;
                    next_group_forbid_items_override = None;
                }
            }
            idx += 1;
        }
    }

    fn audit_use_item(&mut self, item_use: &ItemUse) {
        let mut entries = Vec::new();
        flatten_use_tree(&item_use.tree, Vec::new(), &mut entries);

        let is_pub = matches!(item_use.vis, Visibility::Public(_));

        for entry in entries {
            // 0. Forbid importing/aliasing `include`, `cfg`, or `derive` macros (prevents
            //    aliased `include!`/`cfg!`/`#[derive(...)]`).
            let refs: Vec<&str> = entry.segments.iter().map(String::as_str).collect();
            if entry.segments.last().map(String::as_str) == Some("include") {
                self.violations.push(format!(
                    "{}:{}: importing or aliasing `include` macro (`{}`) is forbidden",
                    self.unit.rel_path,
                    line_of(entry.span),
                    entry.segments.join("::")
                ));
            }
            if entry.segments.last().map(String::as_str) == Some("derive") {
                self.violations.push(format!(
                    "{}:{}: importing or aliasing `derive` attribute macro (`{}`) is forbidden",
                    self.unit.rel_path,
                    line_of(entry.span),
                    entry.segments.join("::")
                ));
            }
            if matches!(
                refs.as_slice(),
                ["cfg"] | ["core" | "std", "cfg"] | ["core" | "std", "prelude", _, "cfg"]
            ) {
                self.violations.push(format!(
                    "{}:{}: importing or aliasing `cfg` macro (`{}`) is forbidden",
                    self.unit.rel_path,
                    line_of(entry.span),
                    entry.segments.join("::")
                ));
            }

            // 0b. Prevent shadowing any allowlisted bare macro, prelude attribute macro (`derive`/`test`),
            //     or reserved macro namespace via `use`.
            if let Some(binding) = entry.local_binding.as_deref() {
                if binding == "derive" {
                    self.violations.push(format!(
                        "{}:{}: `use {}` must not bind or shadow built-in `derive` attribute macro",
                        self.unit.rel_path,
                        line_of(entry.span),
                        entry.segments.join("::")
                    ));
                } else if binding == "test" {
                    if !is_canonical_prelude_test_path(&refs) {
                        self.violations.push(format!(
                            "{}:{}: `use {}` must not bind or shadow `test` attribute macro",
                            self.unit.rel_path,
                            line_of(entry.span),
                            entry.segments.join("::")
                        ));
                    }
                } else if UNIVERSAL_PURE_MACROS.contains(&binding) {
                    let is_canonical = matches!(
                        refs.as_slice(),
                        ["core" | "std" | "alloc", name] if *name == binding
                    );
                    if !is_canonical {
                        self.violations.push(format!(
                            "{}:{}: `use {}` must not shadow allowlisted standard macro `{binding}!`",
                            self.unit.rel_path,
                            line_of(entry.span),
                            entry.segments.join("::")
                        ));
                    }
                } else if binding == "pin" {
                    let is_canonical = matches!(refs.as_slice(), ["core" | "std", "pin", "pin"]);
                    if !is_canonical {
                        self.violations.push(format!(
                            "{}:{}: `use {}` must not shadow allowlisted `core::pin::pin!` macro",
                            self.unit.rel_path,
                            line_of(entry.span),
                            entry.segments.join("::")
                        ));
                    }
                } else if STDIO_MACROS.contains(&binding) {
                    let is_canonical = matches!(refs.as_slice(), ["std", name] if *name == binding);
                    if !is_canonical {
                        self.violations.push(format!(
                            "{}:{}: `use {}` must not shadow allowlisted stdio macro `{binding}!`",
                            self.unit.rel_path,
                            line_of(entry.span),
                            entry.segments.join("::")
                        ));
                    }
                } else if COMPILE_ENV_MACROS.contains(&binding) {
                    let is_canonical =
                        matches!(refs.as_slice(), ["core" | "std", name] if *name == binding);
                    if !is_canonical {
                        self.violations.push(format!(
                            "{}:{}: `use {}` must not shadow allowlisted env macro `{binding}!`",
                            self.unit.rel_path,
                            line_of(entry.span),
                            entry.segments.join("::")
                        ));
                    }
                } else if ANYHOW_MACROS.contains(&binding) {
                    let is_canonical =
                        matches!(refs.as_slice(), ["anyhow", name] if *name == binding);
                    if !is_canonical {
                        self.violations.push(format!(
                            "{}:{}: `use {}` must not shadow allowlisted `anyhow::{binding}!` macro",
                            self.unit.rel_path,
                            line_of(entry.span),
                            entry.segments.join("::")
                        ));
                    }
                } else if PROPTEST_EXPR_MACROS.contains(&binding) || binding == "proptest" {
                    let is_canonical = matches!(
                        refs.as_slice(),
                        ["proptest", name] | ["proptest", "prelude", name] if *name == binding
                    );
                    if !is_canonical {
                        self.violations.push(format!(
                            "{}:{}: `use {}` must not shadow allowlisted `proptest` macro `{binding}!`",
                            self.unit.rel_path,
                            line_of(entry.span),
                            entry.segments.join("::")
                        ));
                    }
                } else if SAFE_TRACING_MACROS.contains(&binding) {
                    let is_canonical =
                        matches!(refs.as_slice(), ["tracing", name] if *name == binding);
                    if !is_canonical {
                        self.violations.push(format!(
                            "{}:{}: `use {}` must not shadow allowlisted tracing macro `{binding}!`",
                            self.unit.rel_path,
                            line_of(entry.span),
                            entry.segments.join("::")
                        ));
                    }
                } else if RESERVED_MACRO_NAMESPACES.contains(&binding) {
                    let is_canonical = refs.as_slice() == [binding];
                    if !is_canonical {
                        self.violations.push(format!(
                            "{}:{}: `use {}` must not shadow reserved macro namespace `{binding}`",
                            self.unit.rel_path,
                            line_of(entry.span),
                            entry.segments.join("::")
                        ));
                    }
                }
            }

            // 1. Pure-core production `std::*` allowlist.
            self.check_pure_core_std_segments(&entry.segments, entry.span);

            // 2. Prevent ANY non-`rx-api` crate from glob-importing or publicly re-exporting
            //    sealed capabilities, `rx_api`, or their owning modules (`tool`/`host`),
            //    and enforce canonical trait anti-shadowing & sealed-product non-reexport.
            if self.unit.crate_name != "rx-api" {
                let len = entry.segments.len();
                let is_glob = entry.segments.last().map(String::as_str) == Some("*");
                for (idx, cap) in SEALED_CAPABILITIES.iter().enumerate() {
                    let Some(taint) = self.capability_taints.get(idx) else {
                        continue;
                    };

                    if !self.strictly_test_only
                        && cap.consumer_crates.contains(&self.unit.crate_name.as_str())
                        && entry.local_binding.as_deref() == Some(cap.canonical_trait)
                    {
                        let stripped = strip_nav_prefix(&entry.segments);
                        let is_canonical = (stripped.len() == 2
                            && taint.tainted_crate_roots.contains(&stripped[0])
                            && stripped[1] == cap.canonical_trait)
                            || (stripped.len() == 3
                                && taint.tainted_crate_roots.contains(&stripped[0])
                                && matches!(stripped[1].as_str(), "permission" | "host")
                                && stripped[2] == cap.canonical_trait);
                        if !is_canonical {
                            self.violations.push(format!(
                                "{}:{}: crate `{}` must not shadow canonical trait `{}` via `use {}`",
                                self.unit.rel_path,
                                line_of(entry.span),
                                self.unit.crate_name,
                                cap.canonical_trait,
                                entry.segments.join("::")
                            ));
                        }
                    }

                    // Ban glob imports of `rx_api` or sealed submodules at ANY visibility
                    // (closes `mod secret { pub(super) use rx_api::*; } pub use secret::tool;`).
                    let forbidden_glob = is_glob
                        && ((len >= 2
                            && (taint.tainted_crate_roots.contains(&entry.segments[len - 2])
                                || taint.tainted_submods.contains(&entry.segments[len - 2])))
                            || (len >= 3
                                && (taint.tainted_crate_roots.contains(&entry.segments[len - 3])
                                    || taint
                                        .tainted_local_mods
                                        .contains(&entry.segments[len - 3]))
                                && entry.segments[len - 2] == cap.forbidden_submod));
                    if forbidden_glob {
                        self.violations.push(format!(
                            "{}:{}: crate `{}` must not glob-import `{}` or its sealed `{}` module (`{}`)",
                            self.unit.rel_path,
                            line_of(entry.span),
                            self.unit.crate_name,
                            cap.ident,
                            cap.forbidden_submod,
                            entry.segments.join("::")
                        ));
                    }

                    if is_pub {
                        let leaks_type = entry
                            .segments
                            .iter()
                            .any(|s| taint.tainted_types.contains(s));
                        let leaks_mod = entry.segments.last().is_some_and(|s| {
                            taint.tainted_crate_roots.contains(s)
                                || taint.tainted_submods.contains(s)
                        }) || (is_glob
                            && len >= 2
                            && (taint.tainted_crate_roots.contains(&entry.segments[len - 2])
                                || taint.tainted_submods.contains(&entry.segments[len - 2])
                                || taint.tainted_local_mods.contains(&entry.segments[len - 2])))
                            || (len >= 2
                                && (taint.tainted_crate_roots.contains(&entry.segments[len - 2])
                                    || taint
                                        .tainted_local_mods
                                        .contains(&entry.segments[len - 2]))
                                && entry.segments[len - 1] == cap.forbidden_submod)
                            || (len >= 3
                                && (taint.tainted_crate_roots.contains(&entry.segments[len - 3])
                                    || taint
                                        .tainted_local_mods
                                        .contains(&entry.segments[len - 3]))
                                && entry.segments[len - 2] == cap.forbidden_submod
                                && entry.segments[len - 1] == "*");
                        if leaks_type || leaks_mod {
                            self.violations.push(format!(
                                "{}:{}: crate `{}` must never publicly re-export `{}` or its owning `rx_api` module (`{}`)",
                                self.unit.rel_path,
                                line_of(entry.span),
                                self.unit.crate_name,
                                cap.ident,
                                entry.segments.join("::")
                            ));
                        }
                        if !self.strictly_test_only
                            && self.unit.crate_name == cap.prod_consumer_crate
                            && entry
                                .segments
                                .iter()
                                .any(|s| taint.tainted_product_types.contains(s))
                        {
                            self.violations.push(format!(
                                "{}:{}: crate `{}` must not publicly re-export sealed capability product (`{}`)",
                                self.unit.rel_path,
                                line_of(entry.span),
                                self.unit.crate_name,
                                entry.segments.join("::")
                            ));
                        }
                    }
                }
            }

            // 3. Unconditional bare sleep import check using crate-wide fixed-point `sleep_taint`.
            if !SLEEP_ALLOWLIST.contains(&self.unit.rel_path.as_str())
                && is_forbidden_sleep_use(&entry.segments, self.sleep_taint)
            {
                self.violations.push(format!(
                    "{}:{}: forbidden bare sleep import `{}` (inject `ManualClock` / `Clock` instead)",
                    self.unit.rel_path,
                    line_of(entry.span),
                    entry.segments.join("::")
                ));
            }

            // 4. Alias-aware panic/unwind channel lockdown in non-test code.
            self.check_unwind_channel_segments(&entry.segments, entry.span, true);
        }
    }

    fn check_unwind_channel_segments(
        &mut self,
        segments: &[String],
        span: Span,
        is_use_or_macro: bool,
    ) {
        if self.strictly_test_only {
            return;
        }
        let kind = if is_use_or_macro {
            classify_unwind_channel_use(segments, self.unwind_taint)
        } else {
            classify_unwind_channel_path(segments, self.unwind_taint)
        };
        let Some(kind) = kind else {
            return;
        };
        let forbidden = match (self.unit.crate_name.as_str(), kind) {
            ("rx-permissions" | "rx-platform", _) => true,
            ("rx-api" | "rx-testkit", UnwindChannelKind::ResumeUnwind) => {
                is_use_or_macro || !self.exempt_resume_unwind_callee
            }
            ("rx-api" | "rx-testkit", UnwindChannelKind::OtherPanicChannel) => true,
            _ => false,
        };
        if forbidden {
            self.violations.push(format!(
                "{}:{}: crate `{}` must not use panic/unwind side-channel `{}` in non-test code",
                self.unit.rel_path,
                line_of(span),
                self.unit.crate_name,
                segments.join("::")
            ));
        }
    }

    fn check_sleep_path(&mut self, path: &ExprPath) {
        if self.exempt_tokio_sleep_callee || SLEEP_ALLOWLIST.contains(&self.unit.rel_path.as_str())
        {
            return;
        }
        let segments = path_segments_normalized(&path.path);
        if is_forbidden_sleep_path(&segments, self.sleep_taint) {
            let line = path
                .path
                .segments
                .first()
                .map(|s| line_of(s.ident.span()))
                .unwrap_or(1);
            self.violations.push(format!(
                "{}:{}: forbidden bare sleep call `{}` (inject `ManualClock` / `Clock` instead)",
                self.unit.rel_path,
                line,
                segments.join("::")
            ));
        }
    }

    fn is_exempt_tokio_sleep_local(&self, node: &Local) -> bool {
        if self.unit.rel_path != TOKIO_CLOCK_FILE
            || self.in_test_scope
            || self.strictly_test_only
            || !self.in_tokio_clock_sleep_fn
            || self.exempt_tokio_sleep_count > 0
        {
            return false;
        }
        let Pat::Ident(pat_ident) = &node.pat else {
            return false;
        };
        if !pat_ident.attrs.is_empty() || pat_ident.subpat.is_some() {
            return false;
        }
        let Some(init) = &node.init else {
            return false;
        };
        if init.diverge.is_some() {
            return false;
        }
        let Expr::Call(call) = &*init.expr else {
            return false;
        };
        if !call.attrs.is_empty() || call.args.len() != 1 {
            return false;
        }
        let Expr::Path(func_ep) = &*call.func else {
            return false;
        };
        if !func_ep.attrs.is_empty()
            || func_ep.qself.is_some()
            || !func_ep
                .path
                .segments
                .iter()
                .all(|seg| seg.arguments.is_none())
        {
            return false;
        }
        let func_segs = path_segments_normalized(&func_ep.path);
        let func_refs: Vec<&str> = func_segs.iter().map(String::as_str).collect();
        if func_refs.as_slice() != ["tokio", "time", "sleep"] {
            return false;
        }
        let Some(Expr::Path(arg_ep)) = call.args.first() else {
            return false;
        };
        arg_ep.attrs.is_empty()
            && arg_ep.qself.is_none()
            && arg_ep.path.leading_colon.is_none()
            && arg_ep.path.segments.len() == 1
            && arg_ep.path.segments[0].arguments.is_none()
    }
}

impl<'ast> Visit<'ast> for FileAuditor<'_> {
    fn visit_file(&mut self, node: &'ast File) {
        self.with_attr_scope(&node.attrs, |this| {
            visit::visit_file(this, node);
        });
    }

    fn visit_item(&mut self, node: &'ast Item) {
        if let Item::Verbatim(ts) = node {
            self.check_verbatim("Item", ts);
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if let Expr::Verbatim(ts) = node {
            self.check_verbatim("Expr", ts);
            return;
        }
        self.with_attr_scope(expr_attrs(node), |this| {
            visit::visit_expr(this, node);
        });
    }

    fn visit_stmt_macro(&mut self, node: &'ast StmtMacro) {
        self.with_attr_scope(&node.attrs, |this| {
            for attr in &node.attrs {
                this.visit_attribute(attr);
            }
            this.audit_macro_with_site(&node.mac, MacroSite::ExprOrStmt);
        });
    }

    fn visit_arm(&mut self, node: &'ast Arm) {
        self.with_attr_scope(&node.attrs, |this| {
            visit::visit_arm(this, node);
        });
    }

    fn visit_field_value(&mut self, node: &'ast FieldValue) {
        self.with_attr_scope(&node.attrs, |this| {
            visit::visit_field_value(this, node);
        });
    }

    fn visit_field(&mut self, node: &'ast Field) {
        self.with_attr_scope(&node.attrs, |this| {
            visit::visit_field(this, node);
        });
    }

    fn visit_variant(&mut self, node: &'ast Variant) {
        self.with_attr_scope(&node.attrs, |this| {
            visit::visit_variant(this, node);
        });
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        self.audit_meta(attr.style, &attr.meta, self.in_test_scope, false);
        visit::visit_attribute(self, attr);
    }

    fn visit_block(&mut self, node: &'ast Block) {
        self.item_nesting_depth += 1;
        visit::visit_block(self, node);
        self.item_nesting_depth -= 1;
    }

    fn visit_local(&mut self, node: &'ast Local) {
        self.with_attr_scope(&node.attrs, |this| {
            if this.is_exempt_tokio_sleep_local(node) {
                this.exempt_tokio_sleep_count += 1;
                let prev_attr = this.allow_disallowed_methods_attr_here;
                this.allow_disallowed_methods_attr_here = true;
                for attr in &node.attrs {
                    this.visit_attribute(attr);
                }
                this.allow_disallowed_methods_attr_here = prev_attr;
                this.visit_pat(&node.pat);
                if let Some(init) = &node.init {
                    if let Expr::Call(call) = &*init.expr {
                        let prev_callee = this.exempt_tokio_sleep_callee;
                        this.exempt_tokio_sleep_callee = true;
                        this.visit_expr(&call.func);
                        this.exempt_tokio_sleep_callee = prev_callee;
                        for arg in &call.args {
                            this.visit_expr(arg);
                        }
                        return;
                    }
                }
            }
            visit::visit_local(this, node);
        });
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        self.with_attr_scope(&node.attrs, |this| {
            let mod_name = normalize_ident(&node.ident);
            if RESERVED_MACRO_NAMESPACES.contains(&mod_name.as_str()) {
                this.violations.push(format!(
                    "{}:{}: `mod {mod_name}` must not shadow reserved macro namespace `{mod_name}`",
                    this.unit.rel_path,
                    line_of(node.ident.span())
                ));
            }
            for attr in &node.attrs {
                this.visit_attribute(attr);
            }

            if let Some(tok) = node.unsafety {
                this.check_unsafe_at(tok.span, UnsafeSyntaxKind::ItemModifier);
            }
            let prev_impl = this.in_tokio_clock_impl;
            let prev_fn = this.in_tokio_clock_sleep_fn;
            let prev_unwind_impl = this.in_surgical_unwind_impl;
            let prev_unwind_fn = this.in_surgical_unwind_fn;
            this.in_tokio_clock_impl = false;
            this.in_tokio_clock_sleep_fn = false;
            this.in_surgical_unwind_impl = false;
            this.in_surgical_unwind_fn = false;
            this.visit_visibility(&node.vis);
            this.visit_ident(&node.ident);
            if let Some((_, items)) = &node.content {
                this.item_nesting_depth += 1;
                for item in items {
                    this.visit_item(item);
                }
                this.item_nesting_depth -= 1;
            }
            this.in_tokio_clock_impl = prev_impl;
            this.in_tokio_clock_sleep_fn = prev_fn;
            this.in_surgical_unwind_impl = prev_unwind_impl;
            this.in_surgical_unwind_fn = prev_unwind_fn;
        });
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.with_fn_attr_scope(&node.attrs, |this| {
            let mut body_idents = BTreeSet::new();
            collect_all_idents_in_item_fn(node, &mut body_idents);
            let fn_name = normalize_ident(&node.sig.ident);
            if matches!(node.vis, Visibility::Public(_)) {
                this.check_public_capability_leak_in("pub fn signature", |tainted| {
                    find_any_ident_in_signature(&node.sig, tainted)
                });
                this.check_public_product_leak_in("pub fn signature", |tainted| {
                    find_any_ident_in_signature(&node.sig, tainted)
                });
                this.check_public_opaque_exfiltration(
                    None,
                    node.sig.ident.span(),
                    &body_idents,
                    "pub fn signature",
                    |taint| taint.tainted_free_items.contains(&fn_name),
                    |taint| {
                        first_type_param_span(&node.sig.generics).or_else(|| {
                            find_opaque_or_callable_in_signature(&node.sig, taint, true)
                        })
                    },
                );
            } else {
                this.check_tainted_private_any_or_unwind(
                    node.sig.ident.span(),
                    &body_idents,
                    "fn",
                    |taint| taint.tainted_free_items.contains(&fn_name),
                );
            }
            this.visit_unsafe_allowable_item_attrs(&node.attrs);
            let prev_impl = this.in_tokio_clock_impl;
            let prev_fn = this.in_tokio_clock_sleep_fn;
            let prev_unwind_impl = this.in_surgical_unwind_impl;
            let prev_unwind_fn = this.in_surgical_unwind_fn;
            this.in_tokio_clock_impl = false;
            this.in_tokio_clock_sleep_fn = false;
            this.in_surgical_unwind_impl = false;
            this.in_surgical_unwind_fn = false;
            this.item_nesting_depth += 1;
            this.visit_visibility(&node.vis);
            this.visit_signature(&node.sig);
            this.visit_block(&node.block);
            this.item_nesting_depth -= 1;
            this.in_tokio_clock_impl = prev_impl;
            this.in_tokio_clock_sleep_fn = prev_fn;
            this.in_surgical_unwind_impl = prev_unwind_impl;
            this.in_surgical_unwind_fn = prev_unwind_fn;
        });
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        if let ImplItem::Verbatim(ts) = node {
            self.check_verbatim("ImplItem", ts);
            return;
        }
        visit::visit_impl_item(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        self.with_attr_scope(&node.attrs, |this| {
            if !matches!(node.vis, Visibility::Public(_)) {
                let mut body_idents = BTreeSet::new();
                collect_all_idents_in_impl_item_fn(node, &mut body_idents);
                let enclosing = this.enclosing_impl_stack.last().cloned();
                this.check_tainted_private_any_or_unwind(
                    node.sig.ident.span(),
                    &body_idents,
                    "impl fn",
                    |taint| {
                        enclosing.as_ref().is_some_and(|(impl_idents, tr)| {
                            idents_touch_taint(impl_idents, taint)
                                || tr
                                    .as_deref()
                                    .is_some_and(|t| taint.tainted_traits.contains(t))
                        })
                    },
                );
            }
            this.visit_unsafe_allowable_item_attrs(&node.attrs);
            let prev_fn = this.in_tokio_clock_sleep_fn;
            let prev_unwind_fn = this.in_surgical_unwind_fn;
            this.in_tokio_clock_sleep_fn = this.in_tokio_clock_impl
                && normalize_ident(&node.sig.ident) == "sleep"
                && !has_cfg_attr(&node.attrs)
                && node.sig.asyncness.is_none()
                && matches!(node.sig.safety, Safety::Default)
                && node.sig.inputs.len() == 3
                && matches!(node.sig.output, syn::ReturnType::Type(..));
            this.in_surgical_unwind_fn = this.in_surgical_unwind_impl
                && ((this.unit.rel_path == RX_TESTKIT_CLOCK_FILE
                    && is_canonical_surgical_unwind_method(
                        node,
                        "advance",
                        "Duration",
                        &[&["core", "time", "Duration"], &["std", "time", "Duration"]],
                        this.surgical_unwind_info.has_canonical_arg_import,
                    ))
                    || (this.unit.rel_path == RX_API_CANCEL_FILE
                        && is_canonical_surgical_unwind_method(
                            node,
                            "cancel",
                            "CancelReason",
                            &[&["rx_ir", "CancelReason"]],
                            this.surgical_unwind_info.has_canonical_arg_import,
                        )));
            this.item_nesting_depth += 1;
            this.visit_visibility(&node.vis);
            this.visit_signature(&node.sig);
            this.visit_block(&node.block);
            this.item_nesting_depth -= 1;
            this.in_tokio_clock_sleep_fn = prev_fn;
            this.in_surgical_unwind_fn = prev_unwind_fn;
        });
    }

    fn visit_impl_item_const(&mut self, node: &'ast ImplItemConst) {
        self.with_attr_scope(&node.attrs, |this| {
            if !matches!(node.vis, Visibility::Public(_)) {
                let mut body_idents = BTreeSet::new();
                collect_all_idents_in_impl_item_const(node, &mut body_idents);
                let enclosing = this.enclosing_impl_stack.last().cloned();
                this.check_tainted_private_any_or_unwind(
                    node.ident.span(),
                    &body_idents,
                    "impl const",
                    |taint| {
                        enclosing.as_ref().is_some_and(|(impl_idents, tr)| {
                            idents_touch_taint(impl_idents, taint)
                                || tr
                                    .as_deref()
                                    .is_some_and(|t| taint.tainted_traits.contains(t))
                        })
                    },
                );
            }
            this.visit_unsafe_allowable_item_attrs(&node.attrs);
            this.visit_visibility(&node.vis);
            this.visit_ident(&node.ident);
            this.visit_generics(&node.generics);
            this.visit_type(&node.ty);
            this.visit_expr(&node.expr);
        });
    }

    fn visit_impl_item_type(&mut self, node: &'ast ImplItemType) {
        self.with_attr_scope(&node.attrs, |this| {
            visit::visit_impl_item_type(this, node);
        });
    }

    fn visit_impl_item_macro(&mut self, node: &'ast ImplItemMacro) {
        self.with_attr_scope(&node.attrs, |this| {
            for attr in &node.attrs {
                this.visit_attribute(attr);
            }
            this.audit_macro_with_site(&node.mac, MacroSite::ImplItem);
        });
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        if let TraitItem::Verbatim(ts) = node {
            self.check_verbatim("TraitItem", ts);
            return;
        }
        visit::visit_trait_item(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        self.with_attr_scope(&node.attrs, |this| {
            if node.default.is_some() {
                let mut body_idents = BTreeSet::new();
                collect_all_idents_in_trait_item_fn(node, &mut body_idents);
                let enclosing_trait = this.enclosing_trait_stack.last().cloned();
                this.check_tainted_private_any_or_unwind(
                    node.sig.ident.span(),
                    &body_idents,
                    "trait default fn",
                    |taint| {
                        enclosing_trait
                            .as_deref()
                            .is_some_and(|tr| taint.tainted_traits.contains(tr))
                    },
                );
            }
            visit::visit_trait_item_fn(this, node);
        });
    }

    fn visit_trait_item_const(&mut self, node: &'ast TraitItemConst) {
        self.with_attr_scope(&node.attrs, |this| {
            if node.default.is_some() {
                let mut body_idents = BTreeSet::new();
                collect_all_idents_in_trait_item_const(node, &mut body_idents);
                let enclosing_trait = this.enclosing_trait_stack.last().cloned();
                this.check_tainted_private_any_or_unwind(
                    node.ident.span(),
                    &body_idents,
                    "trait default const",
                    |taint| {
                        enclosing_trait
                            .as_deref()
                            .is_some_and(|tr| taint.tainted_traits.contains(tr))
                    },
                );
            }
            visit::visit_trait_item_const(this, node);
        });
    }

    fn visit_trait_item_type(&mut self, node: &'ast TraitItemType) {
        self.with_attr_scope(&node.attrs, |this| {
            visit::visit_trait_item_type(this, node);
        });
    }

    fn visit_trait_item_macro(&mut self, node: &'ast TraitItemMacro) {
        self.with_attr_scope(&node.attrs, |this| {
            for attr in &node.attrs {
                this.visit_attribute(attr);
            }
            this.audit_macro_with_site(&node.mac, MacroSite::TraitItem);
        });
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        self.with_attr_scope(&node.attrs, |this| {
            this.audit_use_item(node);
            visit::visit_item_use(this, node);
        });
    }

    fn visit_item_extern_crate(&mut self, node: &'ast ItemExternCrate) {
        self.with_attr_scope(&node.attrs, |this| {
            let ident_name = normalize_ident(&node.ident);
            if let Some((_, rename_id)) = &node.rename {
                let alias_name = normalize_ident(rename_id);
                if alias_name != ident_name
                    && RESERVED_MACRO_NAMESPACES.contains(&alias_name.as_str())
                {
                    this.violations.push(format!(
                        "{}:{}: `extern crate {ident_name} as {alias_name}` must not shadow reserved macro namespace `{alias_name}`",
                        this.unit.rel_path,
                        line_of(rename_id.span())
                    ));
                }
            }
            // Forbid `extern crate std` (including renames `extern crate std as host;`) across ALL
            // pure-core crates outside strictly test-only code.
            if !this.strictly_test_only
                && PURE_CORE_CRATES.contains(&this.unit.crate_name.as_str())
                && ident_name == "std"
            {
                this.violations.push(format!(
                    "{}:{}: pure core crate `{}` must not declare `extern crate std` outside strictly test-only code",
                    this.unit.rel_path,
                    line_of(node.ident.span()),
                    this.unit.crate_name
                ));
            }
            // Forbid `pub extern crate rx_api` (or any renamed `rx-api` extern root) in ALL
            // crates other than `rx-api` itself.
            if matches!(node.vis, Visibility::Public(_)) && this.unit.crate_name != "rx-api" {
                for (idx, cap) in SEALED_CAPABILITIES.iter().enumerate() {
                    if this
                        .capability_taints
                        .get(idx)
                        .is_some_and(|t| t.tainted_crate_roots.contains(&ident_name))
                    {
                        this.violations.push(format!(
                            "{}:{}: crate `{}` must never declare `pub extern crate {ident_name}` (would expose `{}`)",
                            this.unit.rel_path,
                            line_of(node.ident.span()),
                            this.unit.crate_name,
                            cap.ident
                        ));
                    }
                }
            }
            visit::visit_item_extern_crate(this, node);
        });
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        self.with_attr_scope(&node.attrs, |this| {
            if matches!(node.vis, Visibility::Public(_)) {
                this.check_public_capability_leak_in("pub type alias", |tainted| {
                    find_any_ident_in_type(&node.ty, tainted)
                        .or_else(|| find_any_ident_in_generics(&node.generics, tainted))
                });
                this.check_public_product_leak_in("pub type alias", |tainted| {
                    find_any_ident_in_type(&node.ty, tainted)
                        .or_else(|| find_any_ident_in_generics(&node.generics, tainted))
                });
            }
            visit::visit_item_type(this, node);
        });
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        self.with_attr_scope(&node.attrs, |this| {
            // Pure-core production code must not hold process-global `static` state (use `const`).
            if !this.strictly_test_only
                && PURE_CORE_CRATES.contains(&this.unit.crate_name.as_str())
            {
                this.violations.push(format!(
                    "{}:{}: pure core crate `{}` must not declare `static` items in non-test code (use `const` or injected state)",
                    this.unit.rel_path,
                    line_of(node.ident.span()),
                    this.unit.crate_name
                ));
            }
            let mut body_idents = BTreeSet::new();
            collect_all_idents_in_item_static(node, &mut body_idents);
            this.check_consumer_static_containment(&node.ident, &node.ty, &body_idents);
            if matches!(node.vis, Visibility::Public(_)) {
                this.check_public_capability_leak_in("pub static", |tainted| {
                    find_any_ident_in_type(&node.ty, tainted)
                });
                this.check_public_product_leak_in("pub static", |tainted| {
                    find_any_ident_in_type(&node.ty, tainted)
                });
                let name = normalize_ident(&node.ident);
                this.check_public_opaque_exfiltration(
                    None,
                    node.ident.span(),
                    &body_idents,
                    "pub static",
                    |taint| taint.tainted_free_items.contains(&name),
                    |taint| find_opaque_or_callable_in_type(&node.ty, taint, false),
                );
            }
            this.visit_unsafe_allowable_item_attrs(&node.attrs);
            this.item_nesting_depth += 1;
            this.visit_visibility(&node.vis);
            this.visit_ident(&node.ident);
            this.visit_type(&node.ty);
            this.visit_expr(&node.expr);
            this.item_nesting_depth -= 1;
        });
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        self.with_attr_scope(&node.attrs, |this| {
            let mut body_idents = BTreeSet::new();
            collect_all_idents_in_item_const(node, &mut body_idents);
            let name = normalize_ident(&node.ident);
            if matches!(node.vis, Visibility::Public(_)) {
                this.check_public_capability_leak_in("pub const", |tainted| {
                    find_any_ident_in_type(&node.ty, tainted)
                        .or_else(|| find_any_ident_in_generics(&node.generics, tainted))
                });
                this.check_public_product_leak_in("pub const", |tainted| {
                    find_any_ident_in_type(&node.ty, tainted)
                        .or_else(|| find_any_ident_in_generics(&node.generics, tainted))
                });
                this.check_public_opaque_exfiltration(
                    None,
                    node.ident.span(),
                    &body_idents,
                    "pub const",
                    |taint| taint.tainted_free_items.contains(&name),
                    |taint| {
                        first_type_param_span(&node.generics)
                            .or_else(|| find_opaque_or_callable_in_type(&node.ty, taint, false))
                            .or_else(|| {
                                find_opaque_or_callable_in_generics(&node.generics, taint, false)
                            })
                    },
                );
            } else {
                this.check_tainted_private_any_or_unwind(
                    node.ident.span(),
                    &body_idents,
                    "const",
                    |taint| taint.tainted_free_items.contains(&name),
                );
            }
            this.visit_unsafe_allowable_item_attrs(&node.attrs);
            this.item_nesting_depth += 1;
            this.visit_visibility(&node.vis);
            this.visit_ident(&node.ident);
            this.visit_generics(&node.generics);
            this.visit_type(&node.ty);
            this.visit_expr(&node.expr);
            this.item_nesting_depth -= 1;
        });
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        self.with_attr_scope(&node.attrs, |this| {
            if matches!(node.vis, Visibility::Public(_)) {
                this.check_public_capability_leak_in("pub struct generics", |tainted| {
                    find_any_ident_in_generics(&node.generics, tainted)
                });
                this.check_public_product_leak_in("pub struct generics", |tainted| {
                    find_any_ident_in_generics(&node.generics, tainted)
                });
                for field in &node.fields {
                    if matches!(field.vis, Visibility::Public(_)) {
                        this.check_public_capability_leak_in("pub struct field", |tainted| {
                            find_any_ident_in_type(&field.ty, tainted)
                        });
                        this.check_public_product_leak_in("pub struct field", |tainted| {
                            find_any_ident_in_type(&field.ty, tainted)
                        });
                    }
                }
            }
            visit::visit_item_struct(this, node);
        });
    }

    fn visit_item_union(&mut self, node: &'ast ItemUnion) {
        self.with_attr_scope(&node.attrs, |this| {
            if matches!(node.vis, Visibility::Public(_)) {
                this.check_public_capability_leak_in("pub union generics", |tainted| {
                    find_any_ident_in_generics(&node.generics, tainted)
                });
                this.check_public_product_leak_in("pub union generics", |tainted| {
                    find_any_ident_in_generics(&node.generics, tainted)
                });
                for field in &node.fields.named {
                    if matches!(field.vis, Visibility::Public(_)) {
                        this.check_public_capability_leak_in("pub union field", |tainted| {
                            find_any_ident_in_type(&field.ty, tainted)
                        });
                        this.check_public_product_leak_in("pub union field", |tainted| {
                            find_any_ident_in_type(&field.ty, tainted)
                        });
                    }
                }
            }
            visit::visit_item_union(this, node);
        });
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        self.with_attr_scope(&node.attrs, |this| {
            if matches!(node.vis, Visibility::Public(_)) {
                this.check_public_capability_leak_in("pub enum generics", |tainted| {
                    find_any_ident_in_generics(&node.generics, tainted)
                });
                this.check_public_product_leak_in("pub enum generics", |tainted| {
                    find_any_ident_in_generics(&node.generics, tainted)
                });
                for variant in &node.variants {
                    for field in &variant.fields {
                        this.check_public_capability_leak_in("pub enum variant field", |tainted| {
                            find_any_ident_in_type(&field.ty, tainted)
                        });
                        this.check_public_product_leak_in("pub enum variant field", |tainted| {
                            find_any_ident_in_type(&field.ty, tainted)
                        });
                    }
                }
            }
            visit::visit_item_enum(this, node);
        });
    }

    fn visit_item_trait_alias(&mut self, node: &'ast ItemTraitAlias) {
        self.with_attr_scope(&node.attrs, |this| {
            if matches!(node.vis, Visibility::Public(_)) {
                this.check_public_capability_leak_in("pub trait alias", |tainted| {
                    find_any_ident_in_trait_alias(node, tainted)
                });
                this.check_public_product_leak_in("pub trait alias", |tainted| {
                    find_any_ident_in_trait_alias(node, tainted)
                });
            }
            visit::visit_item_trait_alias(this, node);
        });
    }

    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        self.check_unsafe_at(node.unsafe_token.span, UnsafeSyntaxKind::StrictLineStart);
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_signature(&mut self, node: &'ast Signature) {
        if let Safety::Unsafe(tok) = node.safety {
            self.check_unsafe_at(tok.span, UnsafeSyntaxKind::ItemModifier);
        }
        visit::visit_signature(self, node);
    }

    fn visit_foreign_item(&mut self, node: &'ast ForeignItem) {
        if let ForeignItem::Verbatim(ts) = node {
            self.check_verbatim("ForeignItem", ts);
            return;
        }
        visit::visit_foreign_item(self, node);
    }

    fn visit_foreign_item_fn(&mut self, node: &'ast ForeignItemFn) {
        self.with_attr_scope(&node.attrs, |this| {
            if matches!(node.vis, Visibility::Public(_)) {
                this.check_public_capability_leak_in("pub extern fn", |tainted| {
                    find_any_ident_in_signature(&node.sig, tainted)
                });
                this.check_public_product_leak_in("pub extern fn", |tainted| {
                    find_any_ident_in_signature(&node.sig, tainted)
                });
            }
            this.visit_unsafe_allowable_item_attrs(&node.attrs);
            this.visit_visibility(&node.vis);
            this.visit_signature(&node.sig);
        });
    }

    fn visit_foreign_item_static(&mut self, node: &'ast ForeignItemStatic) {
        self.with_attr_scope(&node.attrs, |this| {
            if let Safety::Unsafe(tok) = node.safety {
                this.check_unsafe_at(tok.span, UnsafeSyntaxKind::ItemModifier);
            }
            let mut ty_idents = BTreeSet::new();
            collect_all_idents_in_type(&node.ty, &mut ty_idents);
            this.check_consumer_static_containment(&node.ident, &node.ty, &ty_idents);
            if matches!(node.vis, Visibility::Public(_)) {
                this.check_public_capability_leak_in("pub extern static", |tainted| {
                    find_any_ident_in_type(&node.ty, tainted)
                });
                this.check_public_product_leak_in("pub extern static", |tainted| {
                    find_any_ident_in_type(&node.ty, tainted)
                });
            }
            this.visit_unsafe_allowable_item_attrs(&node.attrs);
            this.visit_visibility(&node.vis);
            this.visit_ident(&node.ident);
            this.visit_type(&node.ty);
        });
    }

    fn visit_foreign_item_type(&mut self, node: &'ast ForeignItemType) {
        self.with_attr_scope(&node.attrs, |this| {
            visit::visit_foreign_item_type(this, node);
        });
    }

    fn visit_foreign_item_macro(&mut self, node: &'ast ForeignItemMacro) {
        self.with_attr_scope(&node.attrs, |this| {
            for attr in &node.attrs {
                this.visit_attribute(attr);
            }
            this.audit_macro_with_site(&node.mac, MacroSite::ForeignItem);
        });
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        self.with_attr_scope(&node.attrs, |this| {
            if let Some(tok) = node.unsafety {
                this.check_unsafe_at(tok.span, UnsafeSyntaxKind::ItemModifier);
            }
            let trait_name = normalize_ident(&node.ident);
            if !this.strictly_test_only {
                for cap in SEALED_CAPABILITIES {
                    if cap.consumer_crates.contains(&this.unit.crate_name.as_str())
                        && trait_name == cap.canonical_trait
                    {
                        this.violations.push(format!(
                            "{}:{}: crate `{}` must not declare local `trait {}` shadowing canonical `rx_api::{}`",
                            this.unit.rel_path,
                            line_of(node.ident.span()),
                            this.unit.crate_name,
                            cap.canonical_trait,
                            cap.canonical_trait
                        ));
                    }
                }
            }
            if matches!(node.vis, Visibility::Public(_)) {
                this.check_public_capability_leak_in("pub trait", |tainted| {
                    find_any_ident_in_trait(node, tainted)
                });
                this.check_public_product_leak_in("pub trait", |tainted| {
                    find_any_ident_in_trait(node, tainted)
                });
                if !this.strictly_test_only {
                    let mut trait_header_idents = BTreeSet::new();
                    collect_all_idents_in_generics(&node.generics, &mut trait_header_idents);
                    for bound in &node.supertraits {
                        collect_all_idents_in_bound(bound, &mut trait_header_idents);
                    }
                    for item in &node.items {
                        if let TraitItem::Type(ty_item) = item {
                            if !is_strictly_test_only_non_fn(&ty_item.attrs) {
                                collect_all_idents_in_generics(
                                    &ty_item.generics,
                                    &mut trait_header_idents,
                                );
                                for bound in &ty_item.bounds {
                                    collect_all_idents_in_bound(bound, &mut trait_header_idents);
                                }
                                if let Some((_, default_ty)) = &ty_item.default {
                                    collect_all_idents_in_type(default_ty, &mut trait_header_idents);
                                }
                            }
                        }
                    }
                    let find_trait_header_opaque = |taint: &CapabilityTaint| {
                        first_type_param_span(&node.generics)
                            .or_else(|| {
                                find_opaque_or_callable_in_generics(&node.generics, taint, false)
                            })
                            .or_else(|| {
                                node.supertraits
                                    .iter()
                                    .find_map(|b| find_opaque_or_callable_in_bound(b, taint, false))
                            })
                            .or_else(|| {
                                node.items.iter().find_map(|it| match it {
                                    TraitItem::Type(t) if !is_strictly_test_only_non_fn(&t.attrs) => {
                                        first_type_param_span(&t.generics)
                                            .or_else(|| {
                                                find_opaque_or_callable_in_generics(
                                                    &t.generics,
                                                    taint,
                                                    false,
                                                )
                                            })
                                            .or_else(|| {
                                                t.bounds.iter().find_map(|b| {
                                                    find_opaque_or_callable_in_bound(
                                                        b, taint, false,
                                                    )
                                                })
                                            })
                                            .or_else(|| {
                                                t.default.as_ref().and_then(|(_, d)| {
                                                    find_opaque_or_callable_in_type(d, taint, false)
                                                })
                                            })
                                    }
                                    _ => None,
                                })
                            })
                    };
                    for item in &node.items {
                        match item {
                            TraitItem::Fn(fn_item)
                                if fn_item.default.is_some()
                                    && !is_strictly_test_only_non_fn(&fn_item.attrs) =>
                            {
                                let mut body_idents = trait_header_idents.clone();
                                collect_all_idents_in_trait_item_fn(fn_item, &mut body_idents);
                                this.check_public_opaque_exfiltration(
                                    None,
                                    fn_item.sig.ident.span(),
                                    &body_idents,
                                    "pub trait default method",
                                    |taint| taint.tainted_traits.contains(&trait_name),
                                    |taint| {
                                        find_trait_header_opaque(taint)
                                            .or_else(|| {
                                                first_type_param_span(&fn_item.sig.generics)
                                            })
                                            .or_else(|| {
                                                find_opaque_or_callable_in_signature(
                                                    &fn_item.sig,
                                                    taint,
                                                    true,
                                                )
                                            })
                                    },
                                );
                            }
                            TraitItem::Const(const_item)
                                if const_item.default.is_some()
                                    && !is_strictly_test_only_non_fn(&const_item.attrs) =>
                            {
                                let mut body_idents = trait_header_idents.clone();
                                collect_all_idents_in_trait_item_const(
                                    const_item,
                                    &mut body_idents,
                                );
                                this.check_public_opaque_exfiltration(
                                    None,
                                    const_item.ident.span(),
                                    &body_idents,
                                    "pub trait default const",
                                    |taint| taint.tainted_traits.contains(&trait_name),
                                    |taint| {
                                        find_trait_header_opaque(taint)
                                            .or_else(|| first_type_param_span(&const_item.generics))
                                            .or_else(|| {
                                                find_opaque_or_callable_in_type(
                                                    &const_item.ty,
                                                    taint,
                                                    false,
                                                )
                                            })
                                            .or_else(|| {
                                                find_opaque_or_callable_in_generics(
                                                    &const_item.generics,
                                                    taint,
                                                    false,
                                                )
                                            })
                                    },
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
            this.visit_unsafe_allowable_item_attrs(&node.attrs);
            this.visit_visibility(&node.vis);
            this.visit_ident(&node.ident);
            this.visit_generics(&node.generics);
            for bound in &node.supertraits {
                this.visit_type_param_bound(bound);
            }
            this.enclosing_trait_stack.push(trait_name);
            for item in &node.items {
                this.visit_trait_item(item);
            }
            this.enclosing_trait_stack.pop();
        });
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        self.with_attr_scope(&node.attrs, |this| {
            if let Some(tok) = node.unsafety {
                this.check_unsafe_at(tok.span, UnsafeSyntaxKind::ItemModifier);
            }
            let is_tokio_clock = this.unit.rel_path == TOKIO_CLOCK_FILE
                && !this.in_test_scope
                && !this.strictly_test_only
                && this.item_nesting_depth == 0
                && this.tokio_clock_info.canonical_impl_count == 1
                && is_canonical_tokio_clock_impl(
                    node,
                    this.tokio_clock_info.has_canonical_clock_import,
                    this.tokio_clock_info.has_unique_tokio_clock_struct,
                );
            let is_surgical_unwind = !this.strictly_test_only
                && this.item_nesting_depth == 0
                && ((this.unit.rel_path == RX_TESTKIT_CLOCK_FILE
                    && is_canonical_inherent_struct_impl(
                        node,
                        "ManualClock",
                        this.surgical_unwind_info.has_unique_target_struct,
                    ))
                    || (this.unit.rel_path == RX_API_CANCEL_FILE
                        && is_canonical_inherent_struct_impl(
                            node,
                            "CancelToken",
                            this.surgical_unwind_info.has_unique_target_struct,
                        )));
            let prev_impl = this.in_tokio_clock_impl;
            let prev_fn = this.in_tokio_clock_sleep_fn;
            let prev_unwind_impl = this.in_surgical_unwind_impl;
            let prev_unwind_fn = this.in_surgical_unwind_fn;
            this.in_tokio_clock_impl = is_tokio_clock;
            this.in_tokio_clock_sleep_fn = false;
            this.in_surgical_unwind_impl = is_surgical_unwind;
            this.in_surgical_unwind_fn = false;

            let canonical_cap_impl = node.trait_.as_ref().and_then(|(trait_path, _)| {
                if this.strictly_test_only
                    || has_cfg_attr(&node.attrs)
                    || !trait_path
                        .segments
                        .iter()
                        .all(|seg| seg.arguments.is_none())
                {
                    return None;
                }
                let segs = path_segments_normalized(trait_path);
                let stripped = strip_nav_prefix(&segs);
                for (idx, cap) in SEALED_CAPABILITIES.iter().enumerate() {
                    if !cap.consumer_crates.contains(&this.unit.crate_name.as_str()) {
                        continue;
                    }
                    let Some(taint) = this.capability_taints.get(idx) else {
                        continue;
                    };
                    let is_match = (stripped.len() == 2
                        && taint.tainted_crate_roots.contains(&stripped[0])
                        && stripped[1] == cap.canonical_trait)
                        || (stripped.len() == 3
                            && taint.tainted_crate_roots.contains(&stripped[0])
                            && matches!(stripped[1].as_str(), "permission" | "host")
                            && stripped[2] == cap.canonical_trait)
                        || (stripped.len() == 1
                            && stripped[0] == cap.canonical_trait
                            && taint.canonical_trait_imported);
                    if is_match {
                        return Some(idx);
                    }
                }
                None
            });
            // Aggregate all identifiers across the entire `impl` block (trait path, self_ty,
            // generics, and every non-test associated type/const/method) so associated types
            // like `type Item = Box<dyn Any>` and sibling methods share full impl-wide taint.
            let mut impl_all_idents = BTreeSet::new();
            if let Some((trait_path, _)) = &node.trait_ {
                collect_all_idents_in_path(trait_path, &mut impl_all_idents);
            }
            collect_all_idents_in_type(&node.self_ty, &mut impl_all_idents);
            collect_all_idents_in_generics(&node.generics, &mut impl_all_idents);
            for item in &node.items {
                match item {
                    ImplItem::Type(t) if !is_strictly_test_only_non_fn(&t.attrs) => {
                        collect_all_idents_in_type(&t.ty, &mut impl_all_idents);
                        collect_all_idents_in_generics(&t.generics, &mut impl_all_idents);
                    }
                    ImplItem::Const(c) if !is_strictly_test_only_non_fn(&c.attrs) => {
                        collect_all_idents_in_impl_item_const(c, &mut impl_all_idents);
                    }
                    ImplItem::Fn(f) if !is_strictly_test_only_non_fn(&f.attrs) => {
                        collect_all_idents_in_impl_item_fn(f, &mut impl_all_idents);
                    }
                    _ => {}
                }
            }

            let find_impl_assoc_type_opaque = |taint: &CapabilityTaint| {
                node.items.iter().find_map(|item| match item {
                    ImplItem::Type(t) if !is_strictly_test_only_non_fn(&t.attrs) => {
                        first_type_param_span(&t.generics)
                            .or_else(|| find_opaque_or_callable_in_type(&t.ty, taint, false))
                            .or_else(|| {
                                find_opaque_or_callable_in_generics(&t.generics, taint, false)
                            })
                    }
                    _ => None,
                })
            };

            // Audit trait impls unconditionally (trait impl associated types & methods are
            // accessible to downstream crates even with `Visibility::Inherited`).
            if let Some((trait_path, _)) = &node.trait_ {
                this.check_public_capability_leak_in("trait impl path", |tainted| {
                    find_any_ident_in_path(trait_path, tainted)
                });
                this.check_public_capability_leak_in("trait impl self type", |tainted| {
                    find_any_ident_in_type(&node.self_ty, tainted)
                });
                this.check_public_capability_leak_in("trait impl generics", |tainted| {
                    find_any_ident_in_generics(&node.generics, tainted)
                });
                // NEVER exempt impl header `trait_path`/`self_ty`/`generics` from product-leak checks:
                // legitimate `PolicyPermissionGate { issuer }` / `LocalFsHost { staging }` hold the
                // sealed authority, NOT a leaked product (`ApprovalTicket`/`PreparedMutation`).
                this.check_public_product_leak_in("trait impl path", |tainted| {
                    find_any_ident_in_path(trait_path, tainted)
                });
                this.check_public_product_leak_in("trait impl self type", |tainted| {
                    find_any_ident_in_type(&node.self_ty, tainted)
                });
                this.check_public_product_leak_in("trait impl generics", |tainted| {
                    find_any_ident_in_generics(&node.generics, tainted)
                });
                let trait_impl_span = trait_path
                    .segments
                    .first()
                    .map(|s| s.ident.span())
                    .unwrap_or(node.impl_token.span);
                let trait_impl_name = trait_path
                    .segments
                    .last()
                    .map(|s| normalize_ident(&s.ident))
                    .unwrap_or_default();

                if let Some(cap_idx) = canonical_cap_impl {
                    let cap = &SEALED_CAPABILITIES[cap_idx];
                    // Strict canonical impl header & body containment (never exempted!):
                    // rejects generic `impl<F> PermissionGate for Backdoor<F>`, opaque `self_ty`
                    // like `SneakyGate { stash: Box<dyn Any> }` or `Backdoor { cb: fn(...) }`,
                    // `where` clause exfiltration, and `Any`/downcast/unwind inside canonical impls.
                    if let Some(span) = first_type_param_span(&node.generics) {
                        this.violations.push(format!(
                            "{}:{}: crate `{}` canonical `impl rx_api::{}` must not declare generic type parameters (prevents exfiltrating `{}`)",
                            this.unit.rel_path,
                            line_of(span),
                            this.unit.crate_name,
                            cap.canonical_trait,
                            cap.ident
                        ));
                    }
                    if let Some(taint) = this.capability_taints.get(cap_idx) {
                        if let Some(span) =
                            find_opaque_or_callable_in_type(&node.self_ty, taint, false).or_else(
                                || {
                                    find_opaque_or_callable_in_generics(
                                        &node.generics,
                                        taint,
                                        false,
                                    )
                                },
                            )
                        {
                            this.violations.push(format!(
                                "{}:{}: crate `{}` canonical `impl rx_api::{}` must not use opaque/callable self type or generics (prevents exfiltrating `{}`)",
                                this.unit.rel_path,
                                line_of(span),
                                this.unit.crate_name,
                                cap.canonical_trait,
                                cap.ident
                            ));
                        }
                    }
                    if idents_have_any_or_unwind(&impl_all_idents, this.unwind_taint) {
                        this.violations.push(format!(
                            "{}:{}: crate `{}` canonical `impl rx_api::{}` must not use `Any`/downcast or panic/unwind channels",
                            this.unit.rel_path,
                            line_of(trait_impl_span),
                            this.unit.crate_name,
                            cap.canonical_trait
                        ));
                    }
                    // Still audit OTHER capabilities (`other_idx != cap_idx`) on the impl header.
                    this.check_public_opaque_exfiltration(
                        Some(cap_idx),
                        trait_impl_span,
                        &impl_all_idents,
                        "canonical trait impl header / cross-capability",
                        |taint| taint.tainted_traits.contains(&trait_impl_name),
                        |taint| {
                            first_type_param_span(&node.generics)
                                .or_else(|| {
                                    find_opaque_or_callable_in_path(trait_path, taint, false)
                                })
                                .or_else(|| {
                                    find_opaque_or_callable_in_type(&node.self_ty, taint, false)
                                })
                                .or_else(|| {
                                    find_opaque_or_callable_in_generics(
                                        &node.generics,
                                        taint,
                                        false,
                                    )
                                })
                                .or_else(|| find_impl_assoc_type_opaque(taint))
                        },
                    );
                    for item in &node.items {
                        match item {
                            ImplItem::Fn(fn_item) if !is_strictly_test_only_non_fn(&fn_item.attrs) => {
                                let fname = normalize_ident(&fn_item.sig.ident);
                                if !cap.canonical_trait_methods.contains(&fname.as_str()) {
                                    this.violations.push(format!(
                                        "{}:{}: canonical `impl rx_api::{}` contains unauthorized method `{fname}` (allowed: {:?})",
                                        this.unit.rel_path,
                                        line_of(fn_item.sig.ident.span()),
                                        cap.canonical_trait,
                                        cap.canonical_trait_methods
                                    ));
                                }
                                if let Some(span) = first_type_param_span(&fn_item.sig.generics) {
                                    this.violations.push(format!(
                                        "{}:{}: canonical `impl rx_api::{}` method `{fname}` must not declare generic type parameters",
                                        this.unit.rel_path,
                                        line_of(span),
                                        cap.canonical_trait
                                    ));
                                }
                                this.check_public_capability_leak_in(
                                    "canonical trait impl method signature",
                                    |tainted| find_any_ident_in_signature(&fn_item.sig, tainted),
                                );
                                this.check_public_product_leak_in_with_exempt(
                                    Some(cap_idx),
                                    "canonical trait impl method signature",
                                    |tainted| find_any_ident_in_signature(&fn_item.sig, tainted),
                                );
                                this.check_public_opaque_exfiltration(
                                    Some(cap_idx),
                                    fn_item.sig.ident.span(),
                                    &impl_all_idents,
                                    "canonical trait impl method signature",
                                    |_| false,
                                    |taint| {
                                        first_type_param_span(&fn_item.sig.generics)
                                            .or_else(|| first_type_param_span(&node.generics))
                                            .or_else(|| {
                                                find_opaque_or_callable_in_signature(
                                                    &fn_item.sig,
                                                    taint,
                                                    true,
                                                )
                                            })
                                            .or_else(|| {
                                                find_opaque_or_callable_in_type(
                                                    &node.self_ty,
                                                    taint,
                                                    false,
                                                )
                                            })
                                            .or_else(|| {
                                                find_opaque_or_callable_in_generics(
                                                    &node.generics,
                                                    taint,
                                                    false,
                                                )
                                            })
                                    },
                                );
                            }
                            ImplItem::Fn(_) => {}
                            _ => {
                                this.violations.push(format!(
                                    "{}:{}: canonical `impl rx_api::{}` must contain only canonical trait methods {:?}",
                                    this.unit.rel_path,
                                    line_of(node.impl_token.span),
                                    cap.canonical_trait,
                                    cap.canonical_trait_methods
                                ));
                            }
                        }
                    }
                } else {
                    // Non-canonical trait impl: reject tainted impls on non-nominal/primitive/
                    // foreign/generic-param/trait-object types (e.g. `impl PrivExt for ()`,
                    // `type UnitAlias = (); impl PrivExt for UnitAlias`, `impl<T> PrivExt for T`).
                    if !this.strictly_test_only
                        && !impl_self_ty_is_nominal_local(node, this.resolved_local_type_names)
                    {
                        for (idx, cap) in SEALED_CAPABILITIES.iter().enumerate() {
                            if !cap.consumer_crates.contains(&this.unit.crate_name.as_str()) {
                                continue;
                            }
                            if let Some(taint) = this.capability_taints.get(idx) {
                                if taint.tainted_traits.contains(&trait_impl_name)
                                    || idents_touch_taint(&impl_all_idents, taint)
                                {
                                    this.violations.push(format!(
                                        "{}:{}: crate `{}` must not implement non-canonical trait `{trait_impl_name}` for non-local type while touching sealed capability `{}`",
                                        this.unit.rel_path,
                                        line_of(trait_impl_span),
                                        this.unit.crate_name,
                                        cap.ident
                                    ));
                                }
                            }
                        }
                    }

                    this.check_public_opaque_exfiltration(
                        None,
                        trait_impl_span,
                        &impl_all_idents,
                        "trait impl header / associated types",
                        |taint| taint.tainted_traits.contains(&trait_impl_name),
                        |taint| {
                            first_type_param_span(&node.generics)
                                .or_else(|| {
                                    find_opaque_or_callable_in_path(trait_path, taint, false)
                                })
                                .or_else(|| {
                                    find_opaque_or_callable_in_type(&node.self_ty, taint, false)
                                })
                                .or_else(|| {
                                    find_opaque_or_callable_in_generics(
                                        &node.generics,
                                        taint,
                                        false,
                                    )
                                })
                                .or_else(|| find_impl_assoc_type_opaque(taint))
                        },
                    );
                    for item in &node.items {
                        match item {
                            ImplItem::Type(ty_item) if !is_strictly_test_only_non_fn(&ty_item.attrs) => {
                                this.check_public_capability_leak_in(
                                    "trait impl associated type",
                                    |tainted| {
                                        find_any_ident_in_type(&ty_item.ty, tainted).or_else(|| {
                                            find_any_ident_in_generics(&ty_item.generics, tainted)
                                        })
                                    },
                                );
                                this.check_public_product_leak_in(
                                    "trait impl associated type",
                                    |tainted| {
                                        find_any_ident_in_type(&ty_item.ty, tainted).or_else(|| {
                                            find_any_ident_in_generics(&ty_item.generics, tainted)
                                        })
                                    },
                                );
                                this.check_public_opaque_exfiltration(
                                    None,
                                    ty_item.ident.span(),
                                    &impl_all_idents,
                                    "trait impl associated type",
                                    |taint| taint.tainted_traits.contains(&trait_impl_name),
                                    |taint| {
                                        first_type_param_span(&ty_item.generics)
                                            .or_else(|| first_type_param_span(&node.generics))
                                            .or_else(|| {
                                                find_opaque_or_callable_in_type(
                                                    &ty_item.ty,
                                                    taint,
                                                    false,
                                                )
                                            })
                                            .or_else(|| {
                                                find_opaque_or_callable_in_generics(
                                                    &ty_item.generics,
                                                    taint,
                                                    false,
                                                )
                                            })
                                    },
                                );
                            }
                            ImplItem::Const(const_item)
                                if !is_strictly_test_only_non_fn(&const_item.attrs) =>
                            {
                                this.check_public_capability_leak_in(
                                    "trait impl associated const",
                                    |tainted| {
                                        find_any_ident_in_type(&const_item.ty, tainted).or_else(
                                            || {
                                                find_any_ident_in_generics(
                                                    &const_item.generics,
                                                    tainted,
                                                )
                                            },
                                        )
                                    },
                                );
                                this.check_public_product_leak_in(
                                    "trait impl associated const",
                                    |tainted| {
                                        find_any_ident_in_type(&const_item.ty, tainted).or_else(
                                            || {
                                                find_any_ident_in_generics(
                                                    &const_item.generics,
                                                    tainted,
                                                )
                                            },
                                        )
                                    },
                                );
                                this.check_public_opaque_exfiltration(
                                    None,
                                    const_item.ident.span(),
                                    &impl_all_idents,
                                    "trait impl associated const",
                                    |taint| taint.tainted_traits.contains(&trait_impl_name),
                                    |taint| {
                                        first_type_param_span(&const_item.generics)
                                            .or_else(|| first_type_param_span(&node.generics))
                                            .or_else(|| {
                                                find_opaque_or_callable_in_type(
                                                    &const_item.ty,
                                                    taint,
                                                    false,
                                                )
                                            })
                                            .or_else(|| {
                                                find_opaque_or_callable_in_path(
                                                    trait_path, taint, false,
                                                )
                                            })
                                            .or_else(|| {
                                                find_opaque_or_callable_in_type(
                                                    &node.self_ty,
                                                    taint,
                                                    false,
                                                )
                                            })
                                            .or_else(|| {
                                                find_opaque_or_callable_in_generics(
                                                    &node.generics,
                                                    taint,
                                                    false,
                                                )
                                            })
                                            .or_else(|| find_impl_assoc_type_opaque(taint))
                                    },
                                );
                            }
                            ImplItem::Fn(fn_item) if !is_strictly_test_only_non_fn(&fn_item.attrs) => {
                                this.check_public_capability_leak_in(
                                    "trait impl method signature",
                                    |tainted| find_any_ident_in_signature(&fn_item.sig, tainted),
                                );
                                this.check_public_product_leak_in(
                                    "trait impl method signature",
                                    |tainted| find_any_ident_in_signature(&fn_item.sig, tainted),
                                );
                                this.check_public_opaque_exfiltration(
                                    None,
                                    fn_item.sig.ident.span(),
                                    &impl_all_idents,
                                    "trait impl method signature",
                                    |taint| taint.tainted_traits.contains(&trait_impl_name),
                                    |taint| {
                                        first_type_param_span(&fn_item.sig.generics)
                                            .or_else(|| first_type_param_span(&node.generics))
                                            .or_else(|| {
                                                find_opaque_or_callable_in_signature(
                                                    &fn_item.sig,
                                                    taint,
                                                    true,
                                                )
                                            })
                                            .or_else(|| {
                                                find_opaque_or_callable_in_path(
                                                    trait_path, taint, false,
                                                )
                                            })
                                            .or_else(|| {
                                                find_opaque_or_callable_in_type(
                                                    &node.self_ty,
                                                    taint,
                                                    false,
                                                )
                                            })
                                            .or_else(|| {
                                                find_opaque_or_callable_in_generics(
                                                    &node.generics,
                                                    taint,
                                                    false,
                                                )
                                            })
                                            .or_else(|| find_impl_assoc_type_opaque(taint))
                                    },
                                );
                            }
                            _ => {}
                        }
                    }
                }
            } else {
                // Inherent impl: reject tainted inherent impls on non-nominal/trait-object types
                // (e.g. `impl dyn SecretMint`, `type DynMint = dyn SecretMint; impl DynMint`).
                if !this.strictly_test_only
                    && !impl_self_ty_is_nominal_local(node, this.resolved_local_type_names)
                {
                    let self_head = impl_self_ty_head_ident(&node.self_ty);
                    let self_to_leaves = impl_self_ty_trait_object_leaves(&node.self_ty);
                    for (idx, cap) in SEALED_CAPABILITIES.iter().enumerate() {
                        if !cap.consumer_crates.contains(&this.unit.crate_name.as_str()) {
                            continue;
                        }
                        if let Some(taint) = this.capability_taints.get(idx) {
                            let touches_trait_obj = self_to_leaves
                                .iter()
                                .any(|t| taint.tainted_traits.contains(t))
                                || self_head
                                    .as_ref()
                                    .is_some_and(|h| taint.tainted_traits.contains(h));
                            if touches_trait_obj || idents_touch_taint(&impl_all_idents, taint) {
                                this.violations.push(format!(
                                    "{}:{}: crate `{}` must not declare inherent `impl` on non-nominal/trait-object type while touching sealed capability `{}`",
                                    this.unit.rel_path,
                                    line_of(node.impl_token.span),
                                    this.unit.crate_name,
                                    cap.ident
                                ));
                            }
                        }
                    }
                }
                // Inherent impl: if ANY member is public (or macro/verbatim), audit `self_ty` and
                // `generics` as well (closes `pub struct Holder<T>(pub T); impl Holder<Issuer> { pub fn forge() -> Self }`).
                let exposes_public_member = node.items.iter().any(|item| match item {
                    ImplItem::Fn(f) => {
                        matches!(f.vis, Visibility::Public(_)) && !is_strictly_test_only_non_fn(&f.attrs)
                    }
                    ImplItem::Type(t) => {
                        matches!(t.vis, Visibility::Public(_)) && !is_strictly_test_only_non_fn(&t.attrs)
                    }
                    ImplItem::Const(c) => {
                        matches!(c.vis, Visibility::Public(_)) && !is_strictly_test_only_non_fn(&c.attrs)
                    }
                    ImplItem::Macro(_) | ImplItem::Verbatim(_) => true,
                    _ => false,
                });
                if exposes_public_member {
                    this.check_public_capability_leak_in(
                        "pub inherent impl self type",
                        |tainted| find_any_ident_in_type(&node.self_ty, tainted),
                    );
                    this.check_public_capability_leak_in("pub inherent impl generics", |tainted| {
                        find_any_ident_in_generics(&node.generics, tainted)
                    });
                    this.check_public_product_leak_in("pub inherent impl self type", |tainted| {
                        find_any_ident_in_type(&node.self_ty, tainted)
                    });
                    this.check_public_product_leak_in("pub inherent impl generics", |tainted| {
                        find_any_ident_in_generics(&node.generics, tainted)
                    });
                }
                let self_head = impl_self_ty_head_ident(&node.self_ty);
                let self_to_leaves = impl_self_ty_trait_object_leaves(&node.self_ty);
                let inherent_impl_tainted = |taint: &CapabilityTaint| {
                    self_head.as_ref().is_some_and(|h| {
                        taint.tainted_authority_holders.contains(h)
                            || taint.tainted_types.contains(h)
                            || taint.tainted_product_types.contains(h)
                            || taint.tainted_traits.contains(h)
                    }) || self_to_leaves
                        .iter()
                        .any(|t| taint.tainted_traits.contains(t))
                };
                for item in &node.items {
                    match item {
                        ImplItem::Type(ty_item)
                            if matches!(ty_item.vis, Visibility::Public(_))
                                && !is_strictly_test_only_non_fn(&ty_item.attrs) =>
                        {
                            this.check_public_capability_leak_in(
                                "pub inherent associated type",
                                |tainted| {
                                    find_any_ident_in_type(&ty_item.ty, tainted).or_else(|| {
                                        find_any_ident_in_generics(&ty_item.generics, tainted)
                                    })
                                },
                            );
                            this.check_public_product_leak_in(
                                "pub inherent associated type",
                                |tainted| {
                                    find_any_ident_in_type(&ty_item.ty, tainted).or_else(|| {
                                        find_any_ident_in_generics(&ty_item.generics, tainted)
                                    })
                                },
                            );
                            this.check_public_opaque_exfiltration(
                                None,
                                ty_item.ident.span(),
                                &impl_all_idents,
                                "pub inherent associated type",
                                inherent_impl_tainted,
                                |taint| {
                                    first_type_param_span(&ty_item.generics)
                                        .or_else(|| first_type_param_span(&node.generics))
                                        .or_else(|| {
                                            find_opaque_or_callable_in_type(
                                                &ty_item.ty,
                                                taint,
                                                false,
                                            )
                                        })
                                        .or_else(|| {
                                            find_opaque_or_callable_in_generics(
                                                &ty_item.generics,
                                                taint,
                                                false,
                                            )
                                        })
                                },
                            );
                        }
                        ImplItem::Const(const_item)
                            if matches!(const_item.vis, Visibility::Public(_))
                                && !is_strictly_test_only_non_fn(&const_item.attrs) =>
                        {
                            this.check_public_capability_leak_in(
                                "pub inherent associated const",
                                |tainted| {
                                    find_any_ident_in_type(&const_item.ty, tainted).or_else(|| {
                                        find_any_ident_in_generics(&const_item.generics, tainted)
                                    })
                                },
                            );
                            this.check_public_product_leak_in(
                                "pub inherent associated const",
                                |tainted| {
                                    find_any_ident_in_type(&const_item.ty, tainted).or_else(|| {
                                        find_any_ident_in_generics(&const_item.generics, tainted)
                                    })
                                },
                            );
                            this.check_public_opaque_exfiltration(
                                None,
                                const_item.ident.span(),
                                &impl_all_idents,
                                "pub inherent associated const",
                                inherent_impl_tainted,
                                |taint| {
                                    first_type_param_span(&const_item.generics)
                                        .or_else(|| first_type_param_span(&node.generics))
                                        .or_else(|| {
                                            find_opaque_or_callable_in_type(
                                                &const_item.ty,
                                                taint,
                                                false,
                                            )
                                        })
                                        .or_else(|| {
                                            find_opaque_or_callable_in_type(
                                                &node.self_ty,
                                                taint,
                                                false,
                                            )
                                        })
                                        .or_else(|| {
                                            find_opaque_or_callable_in_generics(
                                                &node.generics,
                                                taint,
                                                false,
                                            )
                                        })
                                        .or_else(|| find_impl_assoc_type_opaque(taint))
                                },
                            );
                        }
                        ImplItem::Fn(fn_item)
                            if matches!(fn_item.vis, Visibility::Public(_))
                                && !is_strictly_test_only_non_fn(&fn_item.attrs) =>
                        {
                            this.check_public_capability_leak_in(
                                "pub method signature",
                                |tainted| find_any_ident_in_signature(&fn_item.sig, tainted),
                            );
                            this.check_public_product_leak_in("pub method signature", |tainted| {
                                find_any_ident_in_signature(&fn_item.sig, tainted)
                            });
                            this.check_public_opaque_exfiltration(
                                None,
                                fn_item.sig.ident.span(),
                                &impl_all_idents,
                                "pub method signature",
                                inherent_impl_tainted,
                                |taint| {
                                    first_type_param_span(&fn_item.sig.generics)
                                        .or_else(|| first_type_param_span(&node.generics))
                                        .or_else(|| {
                                            find_opaque_or_callable_in_signature(
                                                &fn_item.sig,
                                                taint,
                                                true,
                                            )
                                        })
                                        .or_else(|| {
                                            find_opaque_or_callable_in_type(
                                                &node.self_ty,
                                                taint,
                                                false,
                                            )
                                        })
                                        .or_else(|| {
                                            find_opaque_or_callable_in_generics(
                                                &node.generics,
                                                taint,
                                                false,
                                            )
                                        })
                                        .or_else(|| find_impl_assoc_type_opaque(taint))
                                },
                            );
                        }
                        _ => {}
                    }
                }
            }

            let impl_trait_leaf = node
                .trait_
                .as_ref()
                .and_then(|(tp, _)| tp.segments.last().map(|s| normalize_ident(&s.ident)));
            this.visit_unsafe_allowable_item_attrs(&node.attrs);
            this.item_nesting_depth += 1;
            this.visit_generics(&node.generics);
            if let Some((trait_path, _)) = &node.trait_ {
                this.visit_path(trait_path);
            }
            this.visit_type(&node.self_ty);
            this.enclosing_impl_stack
                .push((impl_all_idents, impl_trait_leaf));
            for item in &node.items {
                this.visit_impl_item(item);
            }
            this.enclosing_impl_stack.pop();
            this.item_nesting_depth -= 1;
            this.in_tokio_clock_impl = prev_impl;
            this.in_tokio_clock_sleep_fn = prev_fn;
            this.in_surgical_unwind_impl = prev_unwind_impl;
            this.in_surgical_unwind_fn = prev_unwind_fn;
        });
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast ItemForeignMod) {
        self.with_attr_scope(&node.attrs, |this| {
            if let Some(tok) = node.unsafety {
                this.check_unsafe_at(tok.span, UnsafeSyntaxKind::ItemModifier);
            }
            this.visit_unsafe_allowable_item_attrs(&node.attrs);
            this.visit_abi(&node.abi);
            for item in &node.items {
                this.visit_foreign_item(item);
            }
        });
    }

    fn visit_type(&mut self, node: &'ast Type) {
        if let Type::Verbatim(ts) = node {
            self.check_verbatim("Type", ts);
            return;
        }
        visit::visit_type(self, node);
    }

    fn visit_type_macro(&mut self, node: &'ast TypeMacro) {
        self.audit_macro_with_site(&node.mac, MacroSite::Type);
    }

    fn visit_pat(&mut self, node: &'ast Pat) {
        match node {
            Pat::Verbatim(ts) => {
                self.check_verbatim("Pat", ts);
                return;
            }
            Pat::Macro(pat_mac) => {
                self.with_attr_scope(&pat_mac.attrs, |this| {
                    for attr in &pat_mac.attrs {
                        this.visit_attribute(attr);
                    }
                    this.audit_macro_with_site(&pat_mac.mac, MacroSite::Pat);
                });
                return;
            }
            _ => {}
        }
        visit::visit_pat(self, node);
    }

    fn visit_type_param_bound(&mut self, node: &'ast TypeParamBound) {
        if let TypeParamBound::Verbatim(ts) = node {
            self.check_verbatim("TypeParamBound", ts);
            return;
        }
        visit::visit_type_param_bound(self, node);
    }

    fn visit_type_fn_ptr(&mut self, node: &'ast TypeFnPtr) {
        if let Some(tok) = node.unsafety {
            self.check_unsafe_at(tok.span, UnsafeSyntaxKind::StrictLineStart);
        }
        visit::visit_type_fn_ptr(self, node);
    }

    fn visit_type_array(&mut self, node: &'ast TypeArray) {
        if let Expr::Infer(infer) = &node.len {
            self.violations.push(format!(
                "{}:{}: Rust 1.89 inferred array length `[T; _]` is forbidden under MSRV 1.85",
                self.unit.rel_path,
                line_of(infer.underscore_token.span)
            ));
        }
        visit::visit_type_array(self, node);
    }

    /// Universal `syn::Path` pure-core `std::*` check covering `TypePath`, `ExprPath`,
    /// `TraitBound`, `ItemImpl::trait_`, `ExprStruct`, `PatStruct`, `PatTupleStruct`, `Macro::path`.
    fn visit_path(&mut self, node: &'ast syn::Path) {
        let segs = path_segments_normalized(node);
        let span = node
            .segments
            .first()
            .map(|s| s.ident.span())
            .unwrap_or_else(Span::call_site);
        self.check_pure_core_std_segments(&segs, span);
        visit::visit_path(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        self.with_attr_scope(&node.attrs, |this| {
            for attr in &node.attrs {
                this.visit_attribute(attr);
            }
            if let Some(ident) = &node.ident {
                this.visit_ident(ident);
            }
            this.audit_macro_with_site(&node.mac, MacroSite::Item);
        });
    }

    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        for attr in &node.attrs {
            self.visit_attribute(attr);
        }
        self.audit_macro_with_site(&node.mac, MacroSite::ExprOrStmt);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.audit_macro_with_site(node, MacroSite::Item);
    }

    fn visit_ident(&mut self, node: &'ast Ident) {
        self.check_ident_for_sealed_capabilities(node);
        visit::visit_ident(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        for attr in &node.attrs {
            self.visit_attribute(attr);
        }
        let prev_allow = self.allow_direct_expr_let;
        self.allow_direct_expr_let = matches!(&*node.cond, Expr::Let(_));
        self.visit_expr(&node.cond);
        self.allow_direct_expr_let = false;
        self.visit_block(&node.then_branch);
        if let Some((_, else_branch)) = &node.else_branch {
            self.visit_expr(else_branch);
        }
        self.allow_direct_expr_let = prev_allow;
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        for attr in &node.attrs {
            self.visit_attribute(attr);
        }
        if let Some(label) = &node.label {
            self.visit_label(label);
        }
        let prev_allow = self.allow_direct_expr_let;
        self.allow_direct_expr_let = matches!(&*node.cond, Expr::Let(_));
        self.visit_expr(&node.cond);
        self.allow_direct_expr_let = false;
        self.visit_block(&node.body);
        self.allow_direct_expr_let = prev_allow;
    }

    fn visit_expr_let(&mut self, node: &'ast ExprLet) {
        if self.allow_direct_expr_let {
            self.allow_direct_expr_let = false;
        } else {
            self.violations.push(format!(
                "{}:{}: Rust 1.88+ `let_chains` / `if let` match guard syntax is forbidden under declared MSRV 1.85; use nested `if let` or `match`",
                self.unit.rel_path,
                line_of(node.let_token.span)
            ));
        }
        visit::visit_expr_let(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast ExprClosure) {
        let prev_unwind_impl = self.in_surgical_unwind_impl;
        let prev_unwind_fn = self.in_surgical_unwind_fn;
        self.in_surgical_unwind_impl = false;
        self.in_surgical_unwind_fn = false;
        visit::visit_expr_closure(self, node);
        self.in_surgical_unwind_impl = prev_unwind_impl;
        self.in_surgical_unwind_fn = prev_unwind_fn;
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if self.in_surgical_unwind_fn
            && !self.strictly_test_only
            && self.exempt_resume_unwind_count == 0
            && is_surgical_resume_unwind_call(node)
        {
            self.exempt_resume_unwind_count += 1;
            let prev_callee = self.exempt_resume_unwind_callee;
            self.exempt_resume_unwind_callee = true;
            self.visit_expr(&node.func);
            self.exempt_resume_unwind_callee = prev_callee;
            for arg in &node.args {
                self.visit_expr(arg);
            }
            return;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        self.check_sleep_path(node);
        let segs = path_segments_normalized(&node.path);
        let span = node
            .path
            .segments
            .first()
            .map(|s| s.ident.span())
            .unwrap_or_else(Span::call_site);
        self.check_unwind_channel_segments(&segs, span, false);
        visit::visit_expr_path(self, node);
    }
}

struct MultiIdentFinder<'a> {
    targets: &'a BTreeSet<String>,
    found: Option<Span>,
}

impl<'ast> Visit<'ast> for MultiIdentFinder<'_> {
    fn visit_ident(&mut self, ident: &'ast Ident) {
        if self.found.is_none() && self.targets.contains(&normalize_ident(ident)) {
            self.found = Some(ident.span());
        }
    }
}

struct MsrvSyntaxVisitor<'a> {
    rel_path: &'a str,
    allow_direct_expr_let: bool,
    violations: &'a mut Vec<String>,
}

impl MsrvSyntaxVisitor<'_> {
    fn audit_tokens(&mut self, tokens: &TokenStream) {
        let mut visited_brace_only = false;
        let parts = split_top_level_commas(tokens);
        for part in &parts {
            let part_tts: Vec<TokenTree> = part.clone().into_iter().collect();
            if part_tts.len() == 1 {
                if let TokenTree::Group(g) = &part_tts[0] {
                    if g.delimiter() == Delimiter::Brace {
                        if let Ok(block) = syn::parse2::<Block>(part.clone()) {
                            self.visit_block(&block);
                            visited_brace_only = true;
                            continue;
                        }
                    }
                }
            }
            if let Ok(expr) = syn::parse2::<Expr>(part.clone()) {
                self.visit_expr(&expr);
                continue;
            }
            self.scan_groups(part);
        }
        if !visited_brace_only && parts.is_empty() {
            self.scan_groups(tokens);
        }
    }

    fn scan_groups(&mut self, tokens: &TokenStream) {
        for tt in tokens.clone() {
            if let TokenTree::Group(g) = tt {
                if g.delimiter() == Delimiter::Brace {
                    if let Ok(block) =
                        syn::parse2::<Block>(TokenStream::from(TokenTree::Group(g.clone())))
                    {
                        self.visit_block(&block);
                        continue;
                    }
                }
                self.audit_tokens(&g.stream());
            }
        }
    }
}

impl<'ast> Visit<'ast> for MsrvSyntaxVisitor<'_> {
    fn visit_type_array(&mut self, node: &'ast TypeArray) {
        if let Expr::Infer(infer) = &node.len {
            self.violations.push(format!(
                "{}:{}: Rust 1.89 inferred array length `[T; _]` inside macro tokens is forbidden under MSRV 1.85",
                self.rel_path,
                line_of(infer.underscore_token.span)
            ));
        }
        visit::visit_type_array(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        let prev = self.allow_direct_expr_let;
        self.allow_direct_expr_let = matches!(&*node.cond, Expr::Let(_));
        self.visit_expr(&node.cond);
        self.allow_direct_expr_let = false;
        self.visit_block(&node.then_branch);
        if let Some((_, else_branch)) = &node.else_branch {
            self.visit_expr(else_branch);
        }
        self.allow_direct_expr_let = prev;
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        let prev = self.allow_direct_expr_let;
        self.allow_direct_expr_let = matches!(&*node.cond, Expr::Let(_));
        self.visit_expr(&node.cond);
        self.allow_direct_expr_let = false;
        self.visit_block(&node.body);
        self.allow_direct_expr_let = prev;
    }

    fn visit_expr_let(&mut self, node: &'ast ExprLet) {
        if self.allow_direct_expr_let {
            self.allow_direct_expr_let = false;
        } else {
            self.violations.push(format!(
                "{}:{}: Rust 1.88+ `let_chains` / `if let` match guard syntax inside macro tokens is forbidden under declared MSRV 1.85",
                self.rel_path,
                line_of(node.let_token.span)
            ));
        }
        visit::visit_expr_let(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let segs = path_segments_normalized(&node.path);
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        if !matches!(
            refs.as_slice(),
            ["stringify"] | ["core" | "std", "stringify"]
        ) {
            self.audit_tokens(&node.tokens);
        }
        visit::visit_macro(self, node);
    }
}

fn collect_token_stream_idents(tokens: &TokenStream, out: &mut BTreeSet<String>) {
    for tt in tokens.clone() {
        match tt {
            TokenTree::Ident(id) => {
                out.insert(normalize_ident(&id));
            }
            TokenTree::Group(g) => collect_token_stream_idents(&g.stream(), out),
            _ => {}
        }
    }
}

struct AllIdentCollector<'a> {
    out: &'a mut BTreeSet<String>,
}

impl<'ast> Visit<'ast> for AllIdentCollector<'_> {
    fn visit_ident(&mut self, ident: &'ast Ident) {
        self.out.insert(normalize_ident(ident));
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        collect_token_stream_idents(&mac.tokens, self.out);
        visit::visit_macro(self, mac);
    }
}

struct MethodCallCollector<'a> {
    out: &'a mut BTreeSet<String>,
}

impl MethodCallCollector<'_> {
    fn scan_macro_tokens(&mut self, tokens: &TokenStream) {
        let tts: Vec<TokenTree> = tokens.clone().into_iter().collect();
        for idx in 0..tts.len() {
            match &tts[idx] {
                TokenTree::Punct(p) if p.as_char() == '.' => {
                    if let Some(TokenTree::Ident(method)) = tts.get(idx + 1) {
                        let is_call = matches!(
                            tts.get(idx + 2),
                            Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                        ) || (is_path_sep_at(&tts, idx + 2)
                            && matches!(
                                tts.get(idx + 4),
                                Some(TokenTree::Punct(lt)) if lt.as_char() == '<'
                            ));
                        if is_call {
                            self.out.insert(normalize_ident(method));
                        }
                    }
                }
                TokenTree::Group(g) => self.scan_macro_tokens(&g.stream()),
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for MethodCallCollector<'_> {
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        self.out.insert(normalize_ident(&node.method));
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.scan_macro_tokens(&mac.tokens);
        visit::visit_macro(self, mac);
    }
}

fn collect_all_idents_in_item_fn(item: &ItemFn, out: &mut BTreeSet<String>) {
    let mut collector = AllIdentCollector { out };
    collector.visit_item_fn(item);
}

fn collect_all_idents_in_impl_item_fn(item: &ImplItemFn, out: &mut BTreeSet<String>) {
    let mut collector = AllIdentCollector { out };
    collector.visit_impl_item_fn(item);
}

fn collect_all_idents_in_item_const(item: &ItemConst, out: &mut BTreeSet<String>) {
    let mut collector = AllIdentCollector { out };
    collector.visit_item_const(item);
}

fn collect_all_idents_in_impl_item_const(item: &ImplItemConst, out: &mut BTreeSet<String>) {
    let mut collector = AllIdentCollector { out };
    collector.visit_impl_item_const(item);
}

fn collect_all_idents_in_item_static(item: &ItemStatic, out: &mut BTreeSet<String>) {
    let mut collector = AllIdentCollector { out };
    collector.visit_item_static(item);
}

fn collect_all_idents_in_trait_item_fn(item: &TraitItemFn, out: &mut BTreeSet<String>) {
    let mut collector = AllIdentCollector { out };
    collector.visit_trait_item_fn(item);
}

fn collect_all_idents_in_trait_item_const(item: &TraitItemConst, out: &mut BTreeSet<String>) {
    let mut collector = AllIdentCollector { out };
    collector.visit_trait_item_const(item);
}

fn collect_all_idents_in_path(path: &syn::Path, out: &mut BTreeSet<String>) {
    let mut collector = AllIdentCollector { out };
    collector.visit_path(path);
}

fn collect_all_idents_in_bound(bound: &TypeParamBound, out: &mut BTreeSet<String>) {
    let mut collector = AllIdentCollector { out };
    collector.visit_type_param_bound(bound);
}

struct OpaqueOrCallableFinder<'a> {
    opaque_types: Option<&'a BTreeSet<String>>,
    clock_only_aliases: Option<&'a BTreeSet<String>>,
    clock_exemption: Option<(&'a BTreeSet<String>, bool)>,
    found: Option<Span>,
}

impl<'ast> Visit<'ast> for OpaqueOrCallableFinder<'_> {
    fn visit_type(&mut self, node: &'ast Type) {
        if self.found.is_some() {
            return;
        }
        match node {
            Type::ImplTrait(t) => {
                self.found = Some(t.impl_token.span);
                return;
            }
            Type::TraitObject(t) => {
                if let Some((roots, canon_clock)) = self.clock_exemption {
                    if extract_clock_only_trait_object_path(t)
                        .is_some_and(|p| is_canonical_clock_path_segs(&p, roots, canon_clock))
                    {
                        return;
                    }
                }
                self.found = Some(t.dyn_token.map(|d| d.span).unwrap_or_else(Span::call_site));
                return;
            }
            Type::FnPtr(t) => {
                self.found = Some(t.fn_token.span);
                return;
            }
            _ => {}
        }
        visit::visit_type(self, node);
    }

    fn visit_ident(&mut self, ident: &'ast Ident) {
        if self.found.is_none() {
            let norm = normalize_ident(ident);
            if let Some(opaque_types) = self.opaque_types {
                if opaque_types.contains(&norm) {
                    self.found = Some(ident.span());
                    return;
                }
            }
            if self.clock_exemption.is_none() {
                if let Some(clock_aliases) = self.clock_only_aliases {
                    if clock_aliases.contains(&norm) {
                        self.found = Some(ident.span());
                    }
                }
            }
        }
    }
}

fn make_opaque_finder(taint: &CapabilityTaint, allow_clock: bool) -> OpaqueOrCallableFinder<'_> {
    OpaqueOrCallableFinder {
        opaque_types: Some(&taint.opaque_or_callable_types),
        clock_only_aliases: Some(&taint.clock_only_aliases),
        clock_exemption: if allow_clock {
            Some((&taint.tainted_crate_roots, taint.canonical_clock_imported))
        } else {
            None
        },
        found: None,
    }
}

fn find_opaque_or_callable_in_type(
    ty: &Type,
    taint: &CapabilityTaint,
    allow_clock: bool,
) -> Option<Span> {
    let mut finder = make_opaque_finder(taint, allow_clock);
    finder.visit_type(ty);
    finder.found
}

fn first_type_param_span(generics: &syn::Generics) -> Option<Span> {
    generics.type_params().next().map(|tp| tp.ident.span())
}

fn find_opaque_or_callable_in_generics(
    generics: &syn::Generics,
    taint: &CapabilityTaint,
    allow_clock: bool,
) -> Option<Span> {
    let mut finder = make_opaque_finder(taint, allow_clock);
    finder.visit_generics(generics);
    finder.found
}

fn find_opaque_or_callable_in_signature(
    sig: &Signature,
    taint: &CapabilityTaint,
    allow_clock_in_inputs: bool,
) -> Option<Span> {
    if let Some(span) = find_opaque_or_callable_in_generics(&sig.generics, taint, false) {
        return Some(span);
    }
    for input in &sig.inputs {
        if let syn::FnArg::Typed(pt) = input {
            if let Some(span) =
                find_opaque_or_callable_in_type(&pt.ty, taint, allow_clock_in_inputs)
            {
                return Some(span);
            }
        }
    }
    if let syn::ReturnType::Type(_, ret_ty) = &sig.output {
        if let Some(span) = find_opaque_or_callable_in_type(ret_ty, taint, false) {
            return Some(span);
        }
    }
    None
}

fn find_opaque_or_callable_in_path(
    path: &syn::Path,
    taint: &CapabilityTaint,
    allow_clock: bool,
) -> Option<Span> {
    let mut finder = make_opaque_finder(taint, allow_clock);
    finder.visit_path(path);
    finder.found
}

fn find_opaque_or_callable_in_bound(
    bound: &TypeParamBound,
    taint: &CapabilityTaint,
    allow_clock: bool,
) -> Option<Span> {
    let mut finder = make_opaque_finder(taint, allow_clock);
    finder.visit_type_param_bound(bound);
    finder.found
}

fn collect_all_idents_in_type(ty: &Type, out: &mut BTreeSet<String>) {
    let mut collector = AllIdentCollector { out };
    collector.visit_type(ty);
}

fn collect_all_idents_in_generics(generics: &syn::Generics, out: &mut BTreeSet<String>) {
    let mut collector = AllIdentCollector { out };
    collector.visit_generics(generics);
}

fn find_any_ident_in_signature(sig: &Signature, targets: &BTreeSet<String>) -> Option<Span> {
    let mut finder = MultiIdentFinder {
        targets,
        found: None,
    };
    finder.visit_signature(sig);
    finder.found
}

fn find_any_ident_in_type(ty: &Type, targets: &BTreeSet<String>) -> Option<Span> {
    let mut finder = MultiIdentFinder {
        targets,
        found: None,
    };
    finder.visit_type(ty);
    finder.found
}

fn find_any_ident_in_path(path: &syn::Path, targets: &BTreeSet<String>) -> Option<Span> {
    let mut finder = MultiIdentFinder {
        targets,
        found: None,
    };
    finder.visit_path(path);
    finder.found
}

fn find_any_ident_in_generics(
    generics: &syn::Generics,
    targets: &BTreeSet<String>,
) -> Option<Span> {
    let mut finder = MultiIdentFinder {
        targets,
        found: None,
    };
    finder.visit_generics(generics);
    finder.found
}

fn find_any_ident_in_trait(item: &ItemTrait, targets: &BTreeSet<String>) -> Option<Span> {
    let mut finder = MultiIdentFinder {
        targets,
        found: None,
    };
    finder.visit_item_trait(item);
    finder.found
}

fn find_any_ident_in_trait_alias(
    item: &ItemTraitAlias,
    targets: &BTreeSet<String>,
) -> Option<Span> {
    let mut finder = MultiIdentFinder {
        targets,
        found: None,
    };
    finder.visit_item_trait_alias(item);
    finder.found
}

fn first_token_line(tokens: &TokenStream) -> usize {
    tokens
        .clone()
        .into_iter()
        .next()
        .map(|tt| line_of(tt.span()))
        .unwrap_or(1)
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Array(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
        Expr::Await(e) => &e.attrs,
        Expr::Binary(e) => &e.attrs,
        Expr::Block(e) => &e.attrs,
        Expr::Break(e) => &e.attrs,
        Expr::Call(e) => &e.attrs,
        Expr::Cast(e) => &e.attrs,
        Expr::Closure(e) => &e.attrs,
        Expr::Const(e) => &e.attrs,
        Expr::Continue(e) => &e.attrs,
        Expr::Field(e) => &e.attrs,
        Expr::ForLoop(e) => &e.attrs,
        Expr::Group(e) => &e.attrs,
        Expr::If(e) => &e.attrs,
        Expr::Index(e) => &e.attrs,
        Expr::Infer(e) => &e.attrs,
        Expr::Let(e) => &e.attrs,
        Expr::Lit(e) => &e.attrs,
        Expr::Loop(e) => &e.attrs,
        Expr::Macro(e) => &e.attrs,
        Expr::Match(e) => &e.attrs,
        Expr::MethodCall(e) => &e.attrs,
        Expr::Paren(e) => &e.attrs,
        Expr::Path(e) => &e.attrs,
        Expr::Range(e) => &e.attrs,
        Expr::RawAddr(e) => &e.attrs,
        Expr::Reference(e) => &e.attrs,
        Expr::Repeat(e) => &e.attrs,
        Expr::Return(e) => &e.attrs,
        Expr::Struct(e) => &e.attrs,
        Expr::Try(e) => &e.attrs,
        Expr::TryBlock(e) => &e.attrs,
        Expr::Tuple(e) => &e.attrs,
        Expr::Unary(e) => &e.attrs,
        Expr::Unsafe(e) => &e.attrs,
        Expr::While(e) => &e.attrs,
        Expr::Yield(e) => &e.attrs,
        Expr::Verbatim(_) | _ => &[],
    }
}

fn is_path_sep_at(tts: &[TokenTree], pos: usize) -> bool {
    matches!(
        (tts.get(pos), tts.get(pos + 1)),
        (Some(TokenTree::Punct(p1)), Some(TokenTree::Punct(p2)))
            if p1.as_char() == ':' && p1.spacing() == Spacing::Joint && p2.as_char() == ':'
    )
}

/// Returns `true` iff `ident` can legally appear as a path segment immediately preceding `::`
/// (excluding non-path Rust keywords like `use`, `return`, `as`, `if`, `impl`, where `kw ::foo`
/// introduces a global leading-`::` path rather than a continuation!).
fn is_path_segment_ident(ident: &Ident) -> bool {
    let raw = ident.to_string();
    if raw.starts_with("r#") {
        return true;
    }
    !matches!(
        raw.as_str(),
        "as" | "async"
            | "await"
            | "box"
            | "break"
            | "const"
            | "continue"
            | "do"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "gen"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "macro"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "static"
            | "struct"
            | "trait"
            | "true"
            | "try"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "yield"
    )
}

fn is_preceded_by_use_keyword(tts: &[TokenTree], start_idx: usize) -> bool {
    if start_idx >= 1 && matches!(tts.get(start_idx - 1), Some(TokenTree::Ident(kw)) if kw == "use")
    {
        return true;
    }
    start_idx >= 3
        && is_path_sep_at(tts, start_idx - 2)
        && matches!(tts.get(start_idx - 3), Some(TokenTree::Ident(kw)) if kw == "use")
}

/// Checks whether a `tainted_crate_root` token at `tts[idx]` inside an allowlisted expression macro
/// invocation is explicitly qualified to a non-sealed item (e.g., `rx_api::ToolPlan::Shell(_)`),
/// NOT bare `rx_api`, `rx_api::*`, `rx_api::tool`, `rx_api::tool::*`, or `rx_api::ApprovalTicketIssuer`.
fn is_safe_rx_api_macro_path(
    tts: &[TokenTree],
    idx: usize,
    cap: &SealedCapabilitySpec,
    taint: &CapabilityTaint,
) -> bool {
    if !is_path_sep_at(tts, idx + 1) {
        return false;
    }
    let Some(TokenTree::Ident(next_id)) = tts.get(idx + 3) else {
        return false;
    };
    let next = normalize_ident(next_id);
    if taint.tainted_types.contains(&next)
        || taint.tainted_submods.contains(&next)
        || taint.tainted_local_mods.contains(&next)
    {
        return false;
    }
    if next == cap.forbidden_submod {
        if !is_path_sep_at(tts, idx + 4) {
            return false;
        }
        let Some(TokenTree::Ident(leaf_id)) = tts.get(idx + 6) else {
            return false;
        };
        let leaf = normalize_ident(leaf_id);
        return !taint.tainted_types.contains(&leaf);
    }
    true
}

fn extract_macro_path_chains(
    tts: &[TokenTree],
    start_idx: usize,
    first: &Ident,
) -> (Vec<Vec<String>>, usize) {
    let mut prefix = vec![normalize_ident(first)];
    let mut cur = start_idx + 1;
    while is_path_sep_at(tts, cur) {
        match tts.get(cur + 2) {
            Some(TokenTree::Ident(seg)) => {
                prefix.push(normalize_ident(seg));
                cur += 3;
            }
            Some(TokenTree::Punct(star)) if star.as_char() == '*' => {
                prefix.push(String::from("*"));
                return (vec![prefix], cur + 3);
            }
            Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => {
                let mut out = Vec::new();
                for part in split_top_level_commas(&group.stream()) {
                    let sub_tts: Vec<TokenTree> = part.into_iter().collect();
                    match sub_tts.first() {
                        Some(TokenTree::Ident(seg)) => {
                            // Strip bare `self` (including `self as alias`) just like `flatten_use_tree`,
                            // so `use std::sync::{self as s};` resolves to `["std", "sync"]`!
                            if normalize_ident(seg) == "self" && !is_path_sep_at(&sub_tts, 1) {
                                out.push(prefix.clone());
                            } else {
                                let (sub_chains, _) = extract_macro_path_chains(&sub_tts, 0, seg);
                                for mut sub_chain in sub_chains {
                                    let mut full = prefix.clone();
                                    full.append(&mut sub_chain);
                                    out.push(full);
                                }
                            }
                        }
                        Some(TokenTree::Punct(star)) if star.as_char() == '*' => {
                            let mut full = prefix.clone();
                            full.push(String::from("*"));
                            out.push(full);
                        }
                        _ => {}
                    }
                }
                if !out.is_empty() {
                    return (out, cur + 3);
                }
                break;
            }
            _ => break,
        }
    }
    (vec![prefix], cur)
}

fn split_top_level_commas(tokens: &TokenStream) -> Vec<TokenStream> {
    let mut parts = Vec::new();
    let mut current: Vec<TokenTree> = Vec::new();
    for tt in tokens.clone() {
        if let TokenTree::Punct(p) = &tt {
            if p.as_char() == ',' {
                parts.push(current.into_iter().collect());
                current = Vec::new();
                continue;
            }
        }
        current.push(tt);
    }
    if !current.is_empty() {
        parts.push(current.into_iter().collect());
    }
    parts
}

struct ExtractedPathAttrs {
    paths: Vec<String>,
    has_unconditional_path: bool,
    errors: Vec<String>,
}

fn extract_path_attrs(attrs: &[Attribute]) -> ExtractedPathAttrs {
    let mut out = ExtractedPathAttrs {
        paths: Vec::new(),
        has_unconditional_path: false,
        errors: Vec::new(),
    };
    for attr in attrs {
        collect_path_from_meta(&attr.meta, false, &mut out);
    }
    out
}

fn collect_path_from_meta(meta: &Meta, conditional: bool, out: &mut ExtractedPathAttrs) {
    let path_str = meta_path_string(meta.path());
    if path_str == "path" {
        if let Meta::NameValue(nv) = meta {
            if let Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
            {
                out.paths.push(s.value());
                if !conditional {
                    out.has_unconditional_path = true;
                }
                return;
            }
        }
        out.errors.push(String::from(
            "non-literal `#[path = ...]` attribute cannot be statically verified",
        ));
    } else if path_str == "cfg_attr" {
        if let Meta::List(list) = meta {
            let parts = split_top_level_commas(&list.tokens);
            for applied_tokens in parts.iter().skip(1) {
                if let Ok(nested) = syn::parse2::<Meta>(applied_tokens.clone()) {
                    collect_path_from_meta(&nested, true, out);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LexCharKind {
    Whitespace,
    Code,
    StringLiteral,
    BlockComment,
    LineComment,
    DocLineComment,
}

pub(crate) struct LexedLine<'a> {
    raw: &'a str,
    /// `true` iff lexer state at column 0 was Normal (not inside a multiline string or block comment).
    starts_normal: bool,
    /// Exact per-char lexical classification indexed by 0-based Unicode scalar column
    /// (matching `proc_macro2::Span` columns).
    kinds: Vec<LexCharKind>,
}

pub(crate) struct LexedSource<'a> {
    lines: Vec<LexedLine<'a>>,
}

/// Rust-spec lookahead for character/byte literals (`'a'`, `'\''`, `'\x7f'`, `'\u{1F600}'`) vs
/// lifetimes/labels (`'a`, `'static`, `'_`, `'r#async`). `rest` starts immediately AFTER the
/// opening `'`. Returns the byte length through the closing `'` iff valid char/byte literal.
fn try_lex_char_literal(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == b'\\' {
        if bytes.len() < 3 {
            return None;
        }
        match bytes[1] {
            b'\'' | b'"' | b'\\' | b'n' | b'r' | b't' | b'0' => {
                if bytes[2] == b'\'' {
                    Some(3)
                } else {
                    None
                }
            }
            b'x' => {
                if bytes.len() >= 5
                    && bytes[2].is_ascii_hexdigit()
                    && bytes[3].is_ascii_hexdigit()
                    && bytes[4] == b'\''
                {
                    Some(5)
                } else {
                    None
                }
            }
            b'u' => {
                if bytes.get(2) != Some(&b'{') {
                    return None;
                }
                let mut idx = 3;
                let mut hex_digits = 0usize;
                while idx < bytes.len() {
                    let b = bytes[idx];
                    if b == b'}' {
                        if (1..=6).contains(&hex_digits) && bytes.get(idx + 1) == Some(&b'\'') {
                            return Some(idx + 2);
                        }
                        return None;
                    }
                    if b.is_ascii_hexdigit() {
                        hex_digits += 1;
                    } else if b != b'_' {
                        return None;
                    }
                    idx += 1;
                }
                None
            }
            _ => None,
        }
    } else {
        let mut chars = rest.chars();
        let ch = chars.next()?;
        if ch == '\'' || ch == '\\' || ch == '\n' || ch == '\r' {
            return None;
        }
        if chars.next() == Some('\'') {
            Some(ch.len_utf8() + 1)
        } else {
            None
        }
    }
}

/// Checks whether `rest` (at identifier start in `Normal` state) opens a raw string literal
/// (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`). Returns `Some((opening_bytes, hash_count))`.
fn try_lex_raw_string_start(rest: &str) -> Option<(usize, usize)> {
    let bytes = rest.as_bytes();
    let prefix_len = if bytes.starts_with(b"br") || bytes.starts_with(b"cr") {
        2
    } else if bytes.first() == Some(&b'r') {
        1
    } else {
        return None;
    };
    let mut idx = prefix_len;
    while idx < bytes.len() && bytes[idx] == b'#' {
        idx += 1;
    }
    if bytes.get(idx) == Some(&b'"') {
        let hashes = idx - prefix_len;
        Some((idx + 1, hashes))
    } else {
        None
    }
}

impl<'a> LexedSource<'a> {
    pub(crate) fn lex(src: &'a str) -> Self {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum LexState {
            Normal,
            NormalString,
            RawString { hashes: usize },
            BlockComment { depth: usize },
        }

        // Strip optional UTF-8 BOM at byte 0 (matches `rustc` / `proc_macro2`).
        let src = src.strip_prefix('\u{feff}').unwrap_or(src);
        let bytes = src.as_bytes();
        let len = bytes.len();

        let mut lines: Vec<LexedLine<'a>> = Vec::new();
        let mut state = LexState::Normal;
        let mut pos = 0usize;
        let mut line_start = 0usize;
        let mut line_starts_normal = true;
        let mut kinds: Vec<LexCharKind> = Vec::new();

        while pos < len {
            let b = bytes[pos];
            // Normalize CRLF line ending without emitting a char kind for the trailing `\r`
            // so `kinds.len() == raw.chars().count()` matches `proc_macro2` columns.
            if b == b'\r' && bytes.get(pos + 1) == Some(&b'\n') {
                let raw = &src[line_start..pos];
                lines.push(LexedLine {
                    raw,
                    starts_normal: line_starts_normal,
                    kinds: std::mem::take(&mut kinds),
                });
                pos += 2;
                line_start = pos;
                line_starts_normal = state == LexState::Normal;
                continue;
            }
            if b == b'\n' {
                let raw = &src[line_start..pos];
                lines.push(LexedLine {
                    raw,
                    starts_normal: line_starts_normal,
                    kinds: std::mem::take(&mut kinds),
                });
                pos += 1;
                line_start = pos;
                line_starts_normal = state == LexState::Normal;
                continue;
            }

            let rest = &src[pos..];
            match state {
                LexState::BlockComment { depth } => {
                    if rest.starts_with("/*") {
                        kinds.push(LexCharKind::BlockComment);
                        kinds.push(LexCharKind::BlockComment);
                        pos += 2;
                        state = LexState::BlockComment {
                            depth: depth.saturating_add(1),
                        };
                    } else if rest.starts_with("*/") {
                        kinds.push(LexCharKind::BlockComment);
                        kinds.push(LexCharKind::BlockComment);
                        pos += 2;
                        state = if depth <= 1 {
                            LexState::Normal
                        } else {
                            LexState::BlockComment { depth: depth - 1 }
                        };
                    } else if let Some(ch) = rest.chars().next() {
                        kinds.push(LexCharKind::BlockComment);
                        pos += ch.len_utf8();
                    }
                }
                LexState::NormalString => {
                    if b == b'\\' {
                        kinds.push(LexCharKind::StringLiteral);
                        pos += 1;
                        if pos < len {
                            // Leave `\r\n` or `\n` string line continuations for the next loop
                            // iteration so the line boundary is recorded cleanly.
                            let next_b = bytes[pos];
                            if next_b != b'\n'
                                && !(next_b == b'\r' && bytes.get(pos + 1) == Some(&b'\n'))
                            {
                                if let Some(esc_ch) = src[pos..].chars().next() {
                                    kinds.push(LexCharKind::StringLiteral);
                                    pos += esc_ch.len_utf8();
                                }
                            }
                        }
                    } else if b == b'"' {
                        kinds.push(LexCharKind::StringLiteral);
                        pos += 1;
                        state = LexState::Normal;
                    } else if let Some(ch) = rest.chars().next() {
                        kinds.push(LexCharKind::StringLiteral);
                        pos += ch.len_utf8();
                    }
                }
                LexState::RawString { hashes } => {
                    if b == b'"'
                        && pos + 1 + hashes <= len
                        && bytes[pos + 1..pos + 1 + hashes]
                            .iter()
                            .all(|&hb| hb == b'#')
                    {
                        for _ in 0..(1 + hashes) {
                            kinds.push(LexCharKind::StringLiteral);
                        }
                        pos += 1 + hashes;
                        state = LexState::Normal;
                    } else if let Some(ch) = rest.chars().next() {
                        kinds.push(LexCharKind::StringLiteral);
                        pos += ch.len_utf8();
                    }
                }
                LexState::Normal => {
                    if rest.starts_with("//") {
                        let is_doc = (rest.starts_with("///") && !rest.starts_with("////"))
                            || rest.starts_with("//!");
                        let kind = if is_doc {
                            LexCharKind::DocLineComment
                        } else {
                            LexCharKind::LineComment
                        };
                        while pos < len {
                            let cur_b = bytes[pos];
                            if cur_b == b'\n'
                                || (cur_b == b'\r' && bytes.get(pos + 1) == Some(&b'\n'))
                            {
                                break;
                            }
                            if let Some(ch) = src[pos..].chars().next() {
                                kinds.push(kind);
                                pos += ch.len_utf8();
                            }
                        }
                    } else if rest.starts_with("/*") {
                        kinds.push(LexCharKind::BlockComment);
                        kinds.push(LexCharKind::BlockComment);
                        pos += 2;
                        state = LexState::BlockComment { depth: 1 };
                    } else if b == b'"' {
                        kinds.push(LexCharKind::StringLiteral);
                        pos += 1;
                        state = LexState::NormalString;
                    } else if b == b'\'' {
                        if let Some(lit_len) = try_lex_char_literal(&rest[1..]) {
                            kinds.push(LexCharKind::Code);
                            for _ in rest[1..1 + lit_len].chars() {
                                kinds.push(LexCharKind::Code);
                            }
                            pos += 1 + lit_len;
                        } else {
                            kinds.push(LexCharKind::Code);
                            pos += 1;
                        }
                    } else if let Some(ch) = rest.chars().next() {
                        if ch.is_alphabetic() || ch == '_' {
                            if let Some((open_len, hashes)) = try_lex_raw_string_start(rest) {
                                for _ in 0..open_len {
                                    kinds.push(LexCharKind::StringLiteral);
                                }
                                pos += open_len;
                                state = LexState::RawString { hashes };
                            } else if rest.starts_with("b\"") || rest.starts_with("c\"") {
                                kinds.push(LexCharKind::StringLiteral);
                                kinds.push(LexCharKind::StringLiteral);
                                pos += 2;
                                state = LexState::NormalString;
                            } else if let Some(after_b_quote) = rest.strip_prefix("b'") {
                                if let Some(lit_len) = try_lex_char_literal(after_b_quote) {
                                    kinds.push(LexCharKind::Code);
                                    kinds.push(LexCharKind::Code);
                                    for _ in after_b_quote[..lit_len].chars() {
                                        kinds.push(LexCharKind::Code);
                                    }
                                    pos += 2 + lit_len;
                                } else {
                                    kinds.push(LexCharKind::Code);
                                    pos += 1;
                                }
                            } else if rest.strip_prefix("r#").is_some_and(|after_r_hash| {
                                after_r_hash
                                    .chars()
                                    .next()
                                    .is_some_and(|c| c.is_alphabetic() || c == '_')
                            }) {
                                kinds.push(LexCharKind::Code);
                                kinds.push(LexCharKind::Code);
                                pos += 2;
                                while pos < len {
                                    if let Some(ic) = src[pos..].chars().next() {
                                        if ic.is_alphanumeric() || ic == '_' {
                                            kinds.push(LexCharKind::Code);
                                            pos += ic.len_utf8();
                                            continue;
                                        }
                                    }
                                    break;
                                }
                            } else {
                                while pos < len {
                                    if let Some(ic) = src[pos..].chars().next() {
                                        if ic.is_alphanumeric() || ic == '_' {
                                            kinds.push(LexCharKind::Code);
                                            pos += ic.len_utf8();
                                            continue;
                                        }
                                    }
                                    break;
                                }
                            }
                        } else if ch.is_whitespace() {
                            kinds.push(LexCharKind::Whitespace);
                            pos += ch.len_utf8();
                        } else {
                            kinds.push(LexCharKind::Code);
                            pos += ch.len_utf8();
                        }
                    }
                }
            }
        }

        if line_start < len || lines.is_empty() {
            let raw = &src[line_start..len];
            lines.push(LexedLine {
                raw,
                starts_normal: line_starts_normal,
                kinds,
            });
        }

        Self { lines }
    }
}

fn col_covered_by_outer_attrs(
    line_1based: usize,
    col: usize,
    outer_attrs: &[OuterAttrSpan],
) -> bool {
    outer_attrs.iter().any(|span| {
        span.start_line <= line_1based
            && line_1based <= span.end_line
            && (line_1based > span.start_line || col >= span.start_col)
            && (line_1based < span.end_line || col < span.end_col)
    })
}

fn line_overlaps_any_outer_attr(line_1based: usize, outer_attrs: &[OuterAttrSpan]) -> bool {
    outer_attrs
        .iter()
        .any(|span| span.start_line <= line_1based && line_1based <= span.end_line)
}

struct ItemUnsafePrefix;

impl syn::parse::Parse for ItemUnsafePrefix {
    fn parse(input: syn::parse::ParseStream<'_>) -> syn::Result<Self> {
        let _vis: Visibility = input.parse()?;
        let _const: Option<syn::Token![const]> = input.parse()?;
        let _async: Option<syn::Token![async]> = input.parse()?;
        if !input.is_empty() {
            return Err(input.error("unexpected tokens before `unsafe` item modifier"));
        }
        Ok(Self)
    }
}

fn is_valid_item_unsafe_prefix(prefix: &str) -> bool {
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        return true;
    }
    syn::parse_str::<ItemUnsafePrefix>(trimmed).is_ok()
}

/// Requires an immediately preceding genuine lexed non-doc `// SAFETY: <non-empty text>` line
/// comment (never text inside string literals, raw strings, block comments, doc comments, or
/// attributes), skipping ONLY genuinely blank lines, genuine standalone non-doc `//` continuation
/// lines, and AST-verified `OuterAttrSpan` blocks whose uncovered columns contain exclusively
/// whitespace or genuine non-doc `//` comments.
/// On `unsafe`'s own line (after masking outer attributes):
/// - `UnsafeSyntaxKind::StrictLineStart`: requires ONLY whitespace before `unsafe` (rejects
///   `fn f() { unsafe {} }`, `if c { unsafe {} }`, `let _ = 1; unsafe { 2 }`, `/* */ unsafe {}`).
/// - `UnsafeSyntaxKind::ItemModifier`: requires ONLY `[Visibility] [const] [async]` code tokens
///   before `unsafe` (accepts `pub(crate) const unsafe fn`, rejects `/* */ pub unsafe fn`).
pub(crate) fn has_strict_preceding_safety_comment(
    lexed: &LexedSource<'_>,
    unsafe_line_1based: usize,
    unsafe_col: usize,
    outer_attr_spans: &[OuterAttrSpan],
    kind: UnsafeSyntaxKind,
) -> bool {
    if unsafe_line_1based == 0 || unsafe_line_1based > lexed.lines.len() {
        return false;
    }

    let unsafe_line = &lexed.lines[unsafe_line_1based - 1];
    if !unsafe_line.starts_normal
        && !col_covered_by_outer_attrs(unsafe_line_1based, 0, outer_attr_spans)
    {
        return false;
    }

    let mut same_line_prefix = String::with_capacity(unsafe_col);
    for (col, (ch, &ch_kind)) in unsafe_line
        .raw
        .chars()
        .zip(unsafe_line.kinds.iter())
        .enumerate()
    {
        if col >= unsafe_col {
            break;
        }
        if col_covered_by_outer_attrs(unsafe_line_1based, col, outer_attr_spans) {
            same_line_prefix.push(' ');
            continue;
        }
        match ch_kind {
            LexCharKind::Whitespace => same_line_prefix.push(' '),
            LexCharKind::Code if matches!(kind, UnsafeSyntaxKind::ItemModifier) => {
                same_line_prefix.push(ch);
            }
            _ => return false,
        }
    }
    let prefix_ok = match kind {
        UnsafeSyntaxKind::StrictLineStart => same_line_prefix.trim().is_empty(),
        UnsafeSyntaxKind::ItemModifier => is_valid_item_unsafe_prefix(&same_line_prefix),
    };
    if !prefix_ok {
        return false;
    }

    let mut line_1based = unsafe_line_1based.saturating_sub(1);
    while line_1based > 0 {
        let line = &lexed.lines[line_1based - 1];

        // Case 1: genuinely blank line in normal lexer state.
        if line.starts_normal && line.kinds.iter().all(|&k| k == LexCharKind::Whitespace) {
            line_1based -= 1;
            continue;
        }

        // Case 2: genuine standalone non-doc `// ...` line (not inside strings, block comments,
        // doc comments, or outer attributes, and with zero preceding code on the same line).
        if line.starts_normal && !line_overlaps_any_outer_attr(line_1based, outer_attr_spans) {
            let mut first_comment_col: Option<usize> = None;
            let mut only_ws_and_line_comment = true;
            for (col, &k) in line.kinds.iter().enumerate() {
                match k {
                    LexCharKind::Whitespace if first_comment_col.is_none() => {}
                    LexCharKind::LineComment => {
                        if first_comment_col.is_none() {
                            first_comment_col = Some(col);
                        }
                    }
                    _ => {
                        only_ws_and_line_comment = false;
                        break;
                    }
                }
            }
            if only_ws_and_line_comment {
                if let Some(comment_col) = first_comment_col {
                    if let Some((byte_idx, _)) = line.raw.char_indices().nth(comment_col) {
                        let comment = &line.raw[byte_idx..];
                        if let Some(rest) = comment.strip_prefix("// SAFETY:") {
                            return !rest.trim().is_empty();
                        }
                        line_1based -= 1;
                        continue;
                    }
                }
            }
        }

        // Case 3: jump over AST-verified outer attribute span blocks ONLY if EVERY line in the
        // block has normal state whenever column 0 is uncovered AND every uncovered column is
        // exclusively whitespace or genuine non-doc `//` line comment.
        let initial_start = outer_attr_spans
            .iter()
            .filter(|s| s.start_line <= line_1based && line_1based <= s.end_line)
            .map(|s| s.start_line)
            .min();
        if let Some(mut block_start) = initial_start {
            loop {
                let expanded = outer_attr_spans
                    .iter()
                    .filter(|s| s.start_line <= block_start && block_start <= s.end_line)
                    .map(|s| s.start_line)
                    .min()
                    .unwrap_or(block_start);
                if expanded < block_start {
                    block_start = expanded;
                } else {
                    break;
                }
            }

            let all_clean = (block_start..=line_1based).all(|l| {
                let l_line = &lexed.lines[l - 1];
                if !l_line.starts_normal && !col_covered_by_outer_attrs(l, 0, outer_attr_spans) {
                    return false;
                }
                l_line.kinds.iter().enumerate().all(|(col, &k)| {
                    col_covered_by_outer_attrs(l, col, outer_attr_spans)
                        || matches!(k, LexCharKind::Whitespace | LexCharKind::LineComment)
                })
            });
            if all_clean {
                line_1based = block_start.saturating_sub(1);
                continue;
            }
        }

        return false;
    }

    false
}

fn parse_lint_names(tokens: &TokenStream) -> Result<Vec<(String, Span)>, ()> {
    let mut out = Vec::new();
    let parser = syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated;
    let metas = syn::parse::Parser::parse2(parser, tokens.clone()).map_err(|_| ())?;
    for meta in metas {
        if let Meta::NameValue(nv) = &meta {
            if meta_path_string(&nv.path) == "reason" {
                continue;
            }
        }
        let path = meta.path();
        let name = meta_path_string(path);
        let span = path
            .segments
            .first()
            .map(|s| s.ident.span())
            .unwrap_or_else(Span::call_site);
        out.push((name, span));
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tri {
    True,
    False,
    Unknown,
}

impl Tri {
    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

fn eval_cfg(meta: &Meta, test_val: bool) -> Tri {
    match meta {
        Meta::Path(p) => {
            if p.is_ident("test") {
                if test_val { Tri::True } else { Tri::False }
            } else {
                Tri::Unknown
            }
        }
        Meta::List(list) => {
            if list.path.leading_colon.is_some() || list.path.segments.len() != 1 {
                return Tri::Unknown;
            }
            let head = normalize_ident(&list.path.segments[0].ident);
            let parser = syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated;
            let Ok(children) = syn::parse::Parser::parse2(parser, list.tokens.clone()) else {
                return Tri::Unknown;
            };
            match head.as_str() {
                "not" => {
                    if children.len() == 1 {
                        eval_cfg(&children[0], test_val).not()
                    } else {
                        Tri::Unknown
                    }
                }
                "all" => children
                    .iter()
                    .fold(Tri::True, |acc, c| acc.and(eval_cfg(c, test_val))),
                "any" => children
                    .iter()
                    .fold(Tri::False, |acc, c| acc.or(eval_cfg(c, test_val))),
                _ => Tri::Unknown,
            }
        }
        Meta::NameValue(_) => Tri::Unknown,
    }
}

fn cfg_mentions_test(meta: &Meta) -> bool {
    match meta {
        Meta::Path(p) => p.is_ident("test"),
        Meta::List(list) => {
            let parser = syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated;
            let Ok(children) = syn::parse::Parser::parse2(parser, list.tokens.clone()) else {
                return false;
            };
            children.iter().any(cfg_mentions_test)
        }
        Meta::NameValue(_) => false,
    }
}

fn meta_is_test_marker(meta: &Meta) -> bool {
    meta.path()
        .segments
        .last()
        .map(|s| normalize_ident(&s.ident))
        .as_deref()
        == Some("test")
}

/// Recursively checks whether a meta (including arbitrarily nested `cfg_attr`) marks an item as
/// test code under `cfg(test) = true`.
fn meta_marks_test_in_test_build(meta: &Meta) -> bool {
    if meta_is_test_marker(meta) {
        return true;
    }
    let path_str = meta_path_string(meta.path());
    if path_str == "cfg" {
        if let Meta::List(list) = meta {
            if let Ok(cond) = syn::parse2::<Meta>(list.tokens.clone()) {
                return eval_cfg(&cond, true) != Tri::False && cfg_mentions_test(&cond);
            }
        }
        return false;
    }
    if path_str == "cfg_attr" {
        if let Meta::List(list) = meta {
            let parts = split_top_level_commas(&list.tokens);
            if parts.len() >= 2 {
                let cond_ok = match syn::parse2::<Meta>(parts[0].clone()) {
                    Ok(cond) => {
                        if eval_cfg(&cond, true) == Tri::False {
                            return false;
                        }
                        if cfg_mentions_test(&cond) {
                            return true;
                        }
                        true
                    }
                    Err(_) => true,
                };
                if cond_ok {
                    for applied in &parts[1..] {
                        if let Ok(nested) = syn::parse2::<Meta>(applied.clone()) {
                            if meta_marks_test_in_test_build(&nested) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn is_canonical_prelude_test_path(refs: &[&str]) -> bool {
    matches!(
        refs,
        [
            "core" | "std",
            "prelude",
            "v1" | "rust_2015" | "rust_2018" | "rust_2021" | "rust_2024",
            "test"
        ]
    )
}

/// Strict canonical under-approximation for test-function attributes (ONLY valid on free `ItemFn`).
/// Built-in `#[test]` never accepts `Meta::List` arguments (`#[test(skip_all)]` is NEVER built-in),
/// and non-canonical `m::test` or aliased proc-macros are NEVER trusted here.
fn attr_is_strict_canonical_test_fn(attr: &Attribute) -> bool {
    if !matches!(attr.style, AttrStyle::Outer) {
        return false;
    }
    let path = attr.path();
    let segs = path_segments_normalized(path);
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    match &attr.meta {
        Meta::Path(_) => {
            (refs.as_slice() == ["test"] && path.leading_colon.is_none())
                || is_canonical_prelude_test_path(&refs)
                || refs.as_slice() == ["tokio", "test"]
        }
        Meta::List(_) => refs.as_slice() == ["tokio", "test"],
        Meta::NameValue(_) => false,
    }
}

/// Strict under-approximation for ANY non-free-function AST node (`File`, `mod`, `use`, `struct`,
/// `enum`, `union`, `impl`, `trait`, `const`, `static`, `type`, `ImplItem*`, `TraitItem*`,
/// `ForeignItem*`, `Expr`, `Local`, etc.): returns `true` ONLY if `#[cfg(...)]` / `#![cfg(...)]`
/// evaluates to `Tri::False` under `test_val = false`.
fn is_strictly_test_only_non_fn(attrs: &[Attribute]) -> bool {
    let mut prod_eval = Tri::True;
    for attr in attrs {
        if attr.path().is_ident("cfg") {
            if let Meta::List(list) = &attr.meta {
                if let Ok(cond) = syn::parse2::<Meta>(list.tokens.clone()) {
                    prod_eval = prod_eval.and(eval_cfg(&cond, false));
                }
            }
        }
    }
    prod_eval == Tri::False
}

/// Strict under-approximation EXCLUSIVELY for free function items (`ItemFn`): returns `true` iff
/// `#[cfg(...)]` evaluates to `Tri::False` under `test_val = false` OR an outer attribute is a
/// strict canonical `#[test]` / `#[core|std::prelude::*::test]` / `#[tokio::test]`.
fn is_strictly_test_only_fn(attrs: &[Attribute]) -> bool {
    attrs.iter().any(attr_is_strict_canonical_test_fn) || is_strictly_test_only_non_fn(attrs)
}

/// Over-approximation: returns `true` if the item may compile in a test build and is
/// associated with test code (safe for banning bare `sleep` calls and test-scoped `allow`s).
fn item_test_scope(parent_in_test: bool, attrs: &[Attribute]) -> bool {
    let mut test_build_eval = Tri::True;
    let mut attr_marks_test = false;

    for attr in attrs {
        if meta_path_string(attr.path()) == "cfg" {
            if let Meta::List(list) = &attr.meta {
                if let Ok(cond) = syn::parse2::<Meta>(list.tokens.clone()) {
                    test_build_eval = test_build_eval.and(eval_cfg(&cond, true));
                }
            }
        }
        if meta_marks_test_in_test_build(&attr.meta) {
            attr_marks_test = true;
        }
    }

    if test_build_eval == Tri::False {
        return false;
    }

    parent_in_test || attr_marks_test
}

struct FlattenedUse {
    segments: Vec<String>,
    local_binding: Option<String>,
    span: Span,
}

fn flatten_use_tree(tree: &UseTree, mut prefix: Vec<String>, out: &mut Vec<FlattenedUse>) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(normalize_ident(&p.ident));
            flatten_use_tree(&p.tree, prefix, out);
        }
        UseTree::Name(n) => {
            let name = normalize_ident(&n.ident);
            let mut full = prefix;
            if name != "self" {
                full.push(name.clone());
                out.push(FlattenedUse {
                    segments: full,
                    local_binding: Some(name),
                    span: n.ident.span(),
                });
            } else {
                let binding = full.last().cloned();
                out.push(FlattenedUse {
                    segments: full,
                    local_binding: binding,
                    span: n.ident.span(),
                });
            }
        }
        UseTree::Rename(r) => {
            let orig = normalize_ident(&r.ident);
            let alias = normalize_ident(&r.rename);
            let mut full = prefix;
            if orig != "self" {
                full.push(orig);
            }
            out.push(FlattenedUse {
                segments: full,
                local_binding: Some(alias),
                span: r.ident.span(),
            });
        }
        UseTree::Glob(g) => {
            let mut full = prefix;
            full.push(String::from("*"));
            out.push(FlattenedUse {
                segments: full,
                local_binding: None,
                span: g.star_token.span,
            });
        }
        UseTree::Group(g) => {
            for item in &g.items {
                flatten_use_tree(item, prefix.clone(), out);
            }
        }
    }
}

fn is_std_sleep_fn(name: &str) -> bool {
    matches!(
        name,
        "sleep" | "sleep_ms" | "park_timeout" | "park_timeout_ms"
    )
}

fn is_tokio_sleep_fn(name: &str) -> bool {
    matches!(name, "sleep" | "sleep_until" | "interval" | "interval_at")
}

fn is_sleep_capable_module(segments: &[String], taint: &SleepAliasTaint) -> bool {
    let segs = strip_nav_prefix(segments);
    let len = segs.len();
    if len == 0 {
        return false;
    }
    let last = segs[len - 1].as_str();
    let prev = if len >= 2 {
        Some(segs[len - 2].as_str())
    } else {
        None
    };
    if taint.std_roots.contains(last)
        || taint.tokio_roots.contains(last)
        || taint.async_std_roots.contains(last)
        || taint.smol_roots.contains(last)
        || taint.thread_mods.contains(last)
        || taint.tokio_time_mods.contains(last)
        || taint.async_std_task_mods.contains(last)
    {
        return true;
    }
    if let Some(p) = prev {
        if (last == "thread"
            && (taint.std_roots.contains(p) || taint.tainted_local_mods.contains(p)))
            || (last == "time"
                && (taint.tokio_roots.contains(p) || taint.tainted_local_mods.contains(p)))
            || (last == "task"
                && (taint.async_std_roots.contains(p) || taint.tainted_local_mods.contains(p)))
        {
            return true;
        }
    }
    false
}

fn is_forbidden_sleep_use(segments: &[String], taint: &SleepAliasTaint) -> bool {
    let segs = strip_nav_prefix(segments);
    let len = segs.len();
    if len == 0 {
        return false;
    }
    let last = segs[len - 1].as_str();
    if is_forbidden_sleep_path(segs, taint) {
        return true;
    }
    if len >= 2 {
        let prev = segs[len - 2].as_str();
        if last == "Timer" && taint.smol_roots.contains(prev) {
            return true;
        }
        if last == "*" {
            if len >= 3 {
                let prev2 = segs[len - 3].as_str();
                if (prev == "thread"
                    && (taint.std_roots.contains(prev2)
                        || taint.tainted_local_mods.contains(prev2)))
                    || (prev == "time"
                        && (taint.tokio_roots.contains(prev2)
                            || taint.tainted_local_mods.contains(prev2)))
                    || (prev == "task"
                        && (taint.async_std_roots.contains(prev2)
                            || taint.tainted_local_mods.contains(prev2)))
                {
                    return true;
                }
            }
            if taint.thread_mods.contains(prev)
                || taint.tokio_time_mods.contains(prev)
                || taint.async_std_task_mods.contains(prev)
                || (len == 2 && prev == "thread")
            {
                return true;
            }
        }
    }
    false
}

fn is_forbidden_sleep_path(segments: &[String], taint: &SleepAliasTaint) -> bool {
    let segs = strip_nav_prefix(segments);
    let len = segs.len();
    if len == 0 {
        return false;
    }
    let last = segs[len - 1].as_str();
    if taint.sleep_items.contains(last) {
        return true;
    }
    if len >= 3 {
        let a = segs[len - 3].as_str();
        let b = segs[len - 2].as_str();
        if (taint.std_roots.contains(a) && b == "thread" && is_std_sleep_fn(last))
            || (taint.tokio_roots.contains(a) && b == "time" && is_tokio_sleep_fn(last))
            || (taint.async_std_roots.contains(a) && b == "task" && last == "sleep")
            || (taint.smol_roots.contains(a) && b == "Timer" && last == "after")
        {
            return true;
        }
    }
    if len >= 2 {
        let prev = segs[len - 2].as_str();
        if ((taint.thread_mods.contains(prev) || prev == "thread") && is_std_sleep_fn(last))
            || ((taint.tokio_time_mods.contains(prev) || prev == "time") && is_tokio_sleep_fn(last))
            || (taint.async_std_task_mods.contains(prev) && last == "sleep")
        {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnwindChannelKind {
    ResumeUnwind,
    OtherPanicChannel,
}

fn classify_unwind_channel_path(
    segments: &[String],
    taint: &UnwindChannelAliasTaint,
) -> Option<UnwindChannelKind> {
    let segs = strip_nav_prefix(segments);
    let len = segs.len();
    if len == 0 {
        return None;
    }
    let last = segs[len - 1].as_str();
    if taint.other_panic_channel_items.contains(last) {
        return Some(UnwindChannelKind::OtherPanicChannel);
    }
    if taint.resume_unwind_items.contains(last) {
        return Some(UnwindChannelKind::ResumeUnwind);
    }
    if len >= 3 {
        let a = segs[len - 3].as_str();
        let b = segs[len - 2].as_str();
        if (taint.std_or_core_roots.contains(a) || taint.tainted_local_mods.contains(a))
            && b == "panic"
        {
            if is_other_panic_channel_fn(last) {
                return Some(UnwindChannelKind::OtherPanicChannel);
            }
            if last == "resume_unwind" {
                return Some(UnwindChannelKind::ResumeUnwind);
            }
        }
    }
    if len >= 2 {
        let prev = segs[len - 2].as_str();
        if taint.panic_mods.contains(prev) || prev == "panic" {
            if is_other_panic_channel_fn(last) {
                return Some(UnwindChannelKind::OtherPanicChannel);
            }
            if last == "resume_unwind" {
                return Some(UnwindChannelKind::ResumeUnwind);
            }
        }
    }
    None
}

fn classify_unwind_channel_use(
    segments: &[String],
    taint: &UnwindChannelAliasTaint,
) -> Option<UnwindChannelKind> {
    if let Some(kind) = classify_unwind_channel_path(segments, taint) {
        return Some(kind);
    }
    let segs = strip_nav_prefix(segments);
    let len = segs.len();
    if len >= 2 && segs[len - 1] == "*" {
        let prev = segs[len - 2].as_str();
        if taint.panic_mods.contains(prev)
            || (len >= 3
                && prev == "panic"
                && (taint.std_or_core_roots.contains(&segs[len - 3])
                    || taint.tainted_local_mods.contains(&segs[len - 3])))
        {
            return Some(UnwindChannelKind::OtherPanicChannel);
        }
    }
    None
}

fn meta_is_feature_eq(meta: &Meta, feature: &str) -> bool {
    if let Meta::NameValue(nv) = meta {
        if meta_path_string(&nv.path) == "feature" {
            if let Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
            {
                return s.value() == feature;
            }
        }
    }
    false
}

fn meta_is_exact_feature_cfg(meta: &Meta, feature: &str, allow_test_or: bool) -> bool {
    if meta_is_feature_eq(meta, feature) {
        return true;
    }
    if allow_test_or {
        if let Meta::List(list) = meta {
            if meta_path_string(&list.path) == "any" {
                let parser = syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated;
                if let Ok(children) = syn::parse::Parser::parse2(parser, list.tokens.clone()) {
                    if children.len() == 2 {
                        let a_feat = meta_is_feature_eq(&children[0], feature);
                        let b_feat = meta_is_feature_eq(&children[1], feature);
                        let a_test = matches!(&children[0], Meta::Path(p) if p.is_ident("test"));
                        let b_test = matches!(&children[1], Meta::Path(p) if p.is_ident("test"));
                        return (a_feat && b_test) || (b_feat && a_test);
                    }
                }
            }
        }
    }
    false
}

fn has_exact_feature_cfg(attrs: &[Attribute], feature: &str, allow_test_or: bool) -> bool {
    for attr in attrs {
        if meta_path_string(attr.path()) == "cfg" {
            if let Meta::List(list) = &attr.meta {
                if let Ok(cond) = syn::parse2::<Meta>(list.tokens.clone()) {
                    if meta_is_exact_feature_cfg(&cond, feature, allow_test_or) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn is_allowed_sealed_derive_path(path: &syn::Path) -> bool {
    let segs = path_segments_normalized(path);
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    matches!(
        refs.as_slice(),
        ["Debug"]
            | ["PartialEq"]
            | ["Eq"]
            | ["core" | "std", "fmt", "Debug"]
            | ["core" | "std", "cmp", "PartialEq" | "Eq"]
    )
}

fn is_allowed_sealed_trait_impl_path(path: &syn::Path) -> bool {
    let segs = path_segments_normalized(path);
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    matches!(
        refs.as_slice(),
        ["Debug"]
            | ["PartialEq"]
            | ["Eq"]
            | ["Send"]
            | ["Sync"]
            | ["fmt", "Debug"]
            | ["core" | "std", "fmt", "Debug"]
            | ["core" | "std", "cmp", "PartialEq" | "Eq"]
            | ["core" | "std", "marker", "Send" | "Sync"]
    )
}

/// Closed positive outer-attribute allowlist on all 4 sealed `rx-api` structs (`ApprovalTicket`,
/// `PreparedMutation`, `ApprovalTicketIssuer`, `HostStagingAuthority`). Permits ONLY unqualified
/// `#[doc ...]`, `#[cfg(...)]`, bare `#[derive(...)]` (with `Debug`/`PartialEq`/`Eq` only), and
/// `#[cfg_attr(cond, ...)]` whose applied metas recursively satisfy this exact same allowlist
/// (failing closed on malformed `cfg_attr`, qualified `core::prelude::*::derive`, or aliased attrs).
fn check_allowed_sealed_struct_meta(
    meta: &Meta,
    rel_path: &str,
    struct_name: &str,
    violations: &mut Vec<String>,
) {
    let path = meta.path();
    let fallback_span = path
        .segments
        .first()
        .map(|s| s.ident.span())
        .unwrap_or_else(Span::call_site);
    if path.leading_colon.is_some() || path.segments.len() != 1 {
        violations.push(format!(
            "{rel_path}:{}: sealed `rx-api` struct `{struct_name}` forbids qualified attribute `#[{}]` (only unqualified `doc`, `cfg`, `derive`, and `cfg_attr` are permitted)",
            line_of(fallback_span),
            meta_path_string(path)
        ));
        return;
    }
    let head = normalize_ident(&path.segments[0].ident);
    match head.as_str() {
        "doc" => {}
        "cfg" => {
            if !matches!(meta, Meta::List(_)) {
                violations.push(format!(
                    "{rel_path}:{}: malformed `#[cfg]` on sealed `rx-api` struct `{struct_name}`",
                    line_of(fallback_span)
                ));
            }
        }
        "derive" => {
            let Meta::List(list) = meta else {
                violations.push(format!(
                    "{rel_path}:{}: malformed `#[derive]` on sealed `rx-api` struct `{struct_name}`",
                    line_of(fallback_span)
                ));
                return;
            };
            let parser = syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated;
            match syn::parse::Parser::parse2(parser, list.tokens.clone()) {
                Ok(paths) => {
                    for p in paths {
                        let no_generics = p.segments.iter().all(|s| s.arguments.is_none());
                        if !no_generics || !is_allowed_sealed_derive_path(&p) {
                            let span = p
                                .segments
                                .last()
                                .map(|s| s.ident.span())
                                .unwrap_or(fallback_span);
                            violations.push(format!(
                                "{rel_path}:{}: sealed `rx-api` struct `{struct_name}` must not derive `{}` (may only derive `Debug`/`PartialEq`/`Eq`)",
                                line_of(span),
                                meta_path_string(&p)
                            ));
                        }
                    }
                }
                Err(_) => {
                    violations.push(format!(
                        "{rel_path}:{}: unparseable `#[derive(...)]` on sealed `rx-api` struct `{struct_name}`",
                        line_of(fallback_span)
                    ));
                }
            }
        }
        "cfg_attr" => {
            let Meta::List(list) = meta else {
                violations.push(format!(
                    "{rel_path}:{}: malformed `#[cfg_attr]` on sealed `rx-api` struct `{struct_name}`",
                    line_of(fallback_span)
                ));
                return;
            };
            let parts = split_top_level_commas(&list.tokens);
            if parts.len() < 2 {
                violations.push(format!(
                    "{rel_path}:{}: malformed `#[cfg_attr(...)]` on sealed `rx-api` struct `{struct_name}` (expected condition and at least one attribute)",
                    line_of(fallback_span)
                ));
                return;
            }
            for applied in &parts[1..] {
                match syn::parse2::<Meta>(applied.clone()) {
                    Ok(nested) => {
                        check_allowed_sealed_struct_meta(
                            &nested,
                            rel_path,
                            struct_name,
                            violations,
                        );
                    }
                    Err(_) => {
                        violations.push(format!(
                            "{rel_path}:{}: unparseable nested attribute inside `#[cfg_attr(...)]` on sealed `rx-api` struct `{struct_name}`",
                            line_of(fallback_span)
                        ));
                    }
                }
            }
        }
        other => {
            violations.push(format!(
                "{rel_path}:{}: sealed `rx-api` struct `{struct_name}` forbids outer attribute `#[{other}]` (only `doc`, `cfg`, `derive`, and `cfg_attr` are permitted)",
                line_of(fallback_span)
            ));
        }
    }
}

fn simple_type_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Paren(p) => simple_type_ident(&p.elem),
        Type::Group(g) => simple_type_ident(&g.elem),
        Type::Path(tp) => {
            if tp.qself.is_some() || tp.path.leading_colon.is_some() || tp.path.segments.len() != 1
            {
                return None;
            }
            Some(normalize_ident(&tp.path.segments[0].ident))
        }
        _ => None,
    }
}

fn resolve_sealed_struct_type(
    ty: &Type,
    sealed_struct_aliases: &BTreeMap<String, &'static str>,
) -> Option<&'static str> {
    match ty {
        Type::Paren(p) => resolve_sealed_struct_type(&p.elem, sealed_struct_aliases),
        Type::Group(g) => resolve_sealed_struct_type(&g.elem, sealed_struct_aliases),
        Type::Path(tp) => tp.path.segments.last().and_then(|s| {
            sealed_struct_aliases
                .get(&normalize_ident(&s.ident))
                .copied()
        }),
        _ => None,
    }
}

fn find_any_ident_in_return_type(
    ret: &syn::ReturnType,
    targets: &BTreeSet<String>,
) -> Option<Span> {
    match ret {
        syn::ReturnType::Default => None,
        syn::ReturnType::Type(_, ty) => find_any_ident_in_type(ty, targets),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CanonicalConstructorSite {
    TicketFromSpec,
    IssuerNewAuthority,
    IssuerIssue,
    MutationFromStaging,
    MutationDisarmInner,
    StagingNewAuthority,
    StagingStageMutation,
    StagingDisarmCleanup,
}

/// Closed-world sealed-surface and positive construction invariant audit for `crates/rx-api`.
/// Ensures `rx-api`:
/// 1. Exposes sealed authorities ONLY via their exact top-level feature-gated canonical structs,
///    methods (`tool.rs`, `host.rs`), and unrenamed re-exports (`lib.rs`).
/// 2. Enforces non-empty strictly private named fields, positive derive allowlist
///    (`Debug`/`PartialEq`/`Eq`), and positive trait-impl allowlist (`Debug`/`PartialEq`/`Eq`/
///    `Send`/`Sync`) on all 4 sealed structs at EVERY nesting depth (including inside `const _`).
/// 3. Locks `Expr::Struct` construction of the 4 sealed structs, internal calls/refs to
///    `from_spec`/`from_staging`/`disarm_cleanup_inner`/`new_authority`/`from_spec_for_tests`,
///    and `_cleanup` field access exclusively to their exact canonical constructor/authority sites.
fn audit_rx_api_sealed_surface(
    unit: &SourceUnit,
    file: &File,
    crate_ctx: &CrateAuditContext,
) -> (Vec<String>, RxApiCanonicalPresence) {
    let mut all_tainted_types = BTreeSet::new();
    let mut all_tainted_products = BTreeSet::new();
    for taint in &crate_ctx.capability_taints {
        all_tainted_types.extend(taint.tainted_types.iter().cloned());
        all_tainted_products.extend(taint.tainted_product_types.iter().cloned());
    }
    let mut product_or_self = all_tainted_products.clone();
    product_or_self.insert(String::from("Self"));

    let sealed_struct_alias_keys: BTreeSet<String> =
        crate_ctx.sealed_struct_aliases.keys().cloned().collect();

    let mut presence = RxApiCanonicalPresence::default();
    if unit.rel_path == RX_API_LIB_FILE {
        presence.lib_audited = true;
    } else if unit.rel_path == RX_API_TOOL_FILE {
        presence.tool_audited = true;
    } else if unit.rel_path == RX_API_HOST_FILE {
        presence.host_audited = true;
    }

    let mut violations = Vec::new();
    let mut auditor = RxApiSurfaceAuditor {
        unit,
        all_tainted_types: &all_tainted_types,
        all_tainted_products: &all_tainted_products,
        product_or_self: &product_or_self,
        sealed_struct_aliases: &crate_ctx.sealed_struct_aliases,
        sealed_struct_alias_keys: &sealed_struct_alias_keys,
        strictly_test_only: unit.strictly_test_only,
        nesting_depth: 0,
        enclosing_impl_self: Vec::new(),
        constructor_site_stack: Vec::new(),
        presence: &mut presence,
        violations: &mut violations,
    };
    auditor.visit_file(file);
    (violations, presence)
}

struct RxApiSurfaceAuditor<'a> {
    unit: &'a SourceUnit,
    all_tainted_types: &'a BTreeSet<String>,
    all_tainted_products: &'a BTreeSet<String>,
    product_or_self: &'a BTreeSet<String>,
    sealed_struct_aliases: &'a BTreeMap<String, &'static str>,
    sealed_struct_alias_keys: &'a BTreeSet<String>,
    strictly_test_only: bool,
    nesting_depth: usize,
    enclosing_impl_self: Vec<Option<&'static str>>,
    constructor_site_stack: Vec<Option<CanonicalConstructorSite>>,
    presence: &'a mut RxApiCanonicalPresence,
    violations: &'a mut Vec<String>,
}

impl RxApiSurfaceAuditor<'_> {
    fn with_strict_test<F: FnOnce(&mut Self)>(&mut self, attrs: &[Attribute], f: F) {
        let prev = self.strictly_test_only;
        self.strictly_test_only = prev || is_strictly_test_only_non_fn(attrs);
        f(self);
        self.strictly_test_only = prev;
    }

    fn with_strict_test_fn<F: FnOnce(&mut Self)>(&mut self, attrs: &[Attribute], f: F) {
        let prev = self.strictly_test_only;
        self.strictly_test_only = prev || is_strictly_test_only_fn(attrs);
        f(self);
        self.strictly_test_only = prev;
    }

    fn current_site(&self) -> Option<CanonicalConstructorSite> {
        self.constructor_site_stack.last().copied().flatten()
    }

    fn with_site<F: FnOnce(&mut Self)>(&mut self, site: Option<CanonicalConstructorSite>, f: F) {
        self.constructor_site_stack.push(site);
        f(self);
        self.constructor_site_stack.pop();
    }

    fn check_sealed_constructor_ref(&mut self, ident_name: &str, span: Span, context: &str) {
        if self.strictly_test_only {
            return;
        }
        let site = self.current_site();
        match ident_name {
            "from_spec" if site != Some(CanonicalConstructorSite::IssuerIssue) => {
                self.violations.push(format!(
                    "{}:{}: `rx-api` must only invoke or reference `from_spec` inside canonical `ApprovalTicketIssuer::issue` ({context})",
                    self.unit.rel_path,
                    line_of(span)
                ));
            }
            "from_staging" if site != Some(CanonicalConstructorSite::StagingStageMutation) => {
                self.violations.push(format!(
                    "{}:{}: `rx-api` must only invoke or reference `from_staging` inside canonical `HostStagingAuthority::stage_mutation` ({context})",
                    self.unit.rel_path,
                    line_of(span)
                ));
            }
            "disarm_cleanup_inner"
                if site != Some(CanonicalConstructorSite::StagingDisarmCleanup) =>
            {
                self.violations.push(format!(
                    "{}:{}: `rx-api` must only invoke or reference `disarm_cleanup_inner` inside canonical `HostStagingAuthority::disarm_cleanup` ({context})",
                    self.unit.rel_path,
                    line_of(span)
                ));
            }
            "from_spec_for_tests" | "new_authority" => {
                self.violations.push(format!(
                    "{}:{}: `rx-api` must not invoke or reference `{ident_name}` in non-test code ({context})",
                    self.unit.rel_path,
                    line_of(span)
                ));
            }
            _ => {}
        }
    }

    fn verify_sealed_struct_invariants(&mut self, node: &ItemStruct, name: &str) {
        match &node.fields {
            Fields::Named(named) if !named.named.is_empty() => {
                for field in &named.named {
                    let field_span = field
                        .ident
                        .as_ref()
                        .map(Ident::span)
                        .unwrap_or_else(|| node.ident.span());
                    if !matches!(field.vis, Visibility::Inherited) {
                        self.violations.push(format!(
                            "{}:{}: sealed `rx-api` struct `{name}` must keep all fields strictly private",
                            self.unit.rel_path,
                            line_of(field_span)
                        ));
                    }
                    if has_cfg_attr(&field.attrs) {
                        self.violations.push(format!(
                            "{}:{}: sealed `rx-api` struct `{name}` must not conditionally strip fields via `#[cfg]` / `#[cfg_attr]`",
                            self.unit.rel_path,
                            line_of(field_span)
                        ));
                    }
                }
            }
            _ => {
                self.violations.push(format!(
                    "{}:{}: sealed `rx-api` struct `{name}` must declare at least one strictly private named field (unit, tuple, and empty structs are forbidden)",
                    self.unit.rel_path,
                    line_of(node.ident.span())
                ));
            }
        }
        for attr in &node.attrs {
            if matches!(attr.style, AttrStyle::Outer) {
                check_allowed_sealed_struct_meta(
                    &attr.meta,
                    &self.unit.rel_path,
                    name,
                    self.violations,
                );
            }
        }
    }
}

impl<'ast> Visit<'ast> for RxApiSurfaceAuditor<'_> {
    fn visit_file(&mut self, node: &'ast File) {
        self.with_strict_test(&node.attrs, |this| {
            visit::visit_file(this, node);
        });
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        self.with_strict_test(&node.attrs, |this| {
            if !this.strictly_test_only {
                if normalize_ident(&node.ident) == "fmt" {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` must not declare `mod fmt` (prevents shadowing `core::fmt::Debug`)",
                        this.unit.rel_path,
                        line_of(node.ident.span())
                    ));
                }
                this.nesting_depth += 1;
                this.with_site(None, |inner| {
                    visit::visit_item_mod(inner, node);
                });
                this.nesting_depth -= 1;
            }
        });
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        self.with_strict_test(&node.attrs, |this| {
            if this.strictly_test_only {
                return;
            }
            let mut entries = Vec::new();
            flatten_use_tree(&node.tree, Vec::new(), &mut entries);
            let is_pub = matches!(node.vis, Visibility::Public(_));
            for entry in entries {
                let segs = strip_nav_prefix(&entry.segments);
                let refs: Vec<&str> = segs.iter().map(String::as_str).collect();

                // Anti-shadowing for prelude attribute macros (`derive`, `test`), sealed-struct
                // positive trait allowlist names (`Debug`, `PartialEq`, `Eq`, `Send`, `Sync`, `fmt`),
                // and sealed internal constructor names.
                if entry.segments.last().map(String::as_str) == Some("derive") {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` must not import or alias `derive` attribute macro (`{}`)",
                        this.unit.rel_path,
                        line_of(entry.span),
                        entry.segments.join("::")
                    ));
                }
                if let Some(binding) = entry.local_binding.as_deref() {
                    let shadow_forbidden = match binding {
                        "derive" => true,
                        "test" => !is_canonical_prelude_test_path(&refs),
                        "Debug" => !matches!(refs.as_slice(), ["core" | "std", "fmt", "Debug"]),
                        "PartialEq" => {
                            !matches!(refs.as_slice(), ["core" | "std", "cmp", "PartialEq"])
                        }
                        "Eq" => !matches!(refs.as_slice(), ["core" | "std", "cmp", "Eq"]),
                        "Send" => !matches!(refs.as_slice(), ["core" | "std", "marker", "Send"]),
                        "Sync" => !matches!(refs.as_slice(), ["core" | "std", "marker", "Sync"]),
                        "fmt" => !matches!(refs.as_slice(), ["core" | "std", "fmt"]),
                        _ => false,
                    };
                    if shadow_forbidden {
                        this.violations.push(format!(
                            "{}:{}: `rx-api` must not alias `{}` to protected trait/module name `{binding}`",
                            this.unit.rel_path,
                            line_of(entry.span),
                            entry.segments.join("::")
                        ));
                    }
                    if matches!(
                        binding,
                        "from_spec"
                            | "from_staging"
                            | "disarm_cleanup_inner"
                            | "from_spec_for_tests"
                            | "new_authority"
                    ) {
                        this.violations.push(format!(
                            "{}:{}: `rx-api` must not import or alias sealed constructor `{binding}` via `use {}`",
                            this.unit.rel_path,
                            line_of(entry.span),
                            entry.segments.join("::")
                        ));
                    }
                }
                if entry.segments.last().is_some_and(|s| {
                    matches!(
                        s.as_str(),
                        "from_spec"
                            | "from_staging"
                            | "disarm_cleanup_inner"
                            | "from_spec_for_tests"
                            | "new_authority"
                    )
                }) {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` must not import sealed constructor `{}`",
                        this.unit.rel_path,
                        line_of(entry.span),
                        entry.segments.join("::")
                    ));
                }

                if !is_pub {
                    continue;
                }
                if matches!(refs.as_slice(), ["tool" | "host", "*"]) {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` must not use wildcard `pub use {}` on sealed modules `tool`/`host`",
                        this.unit.rel_path,
                        line_of(entry.span),
                        entry.segments.join("::")
                    ));
                    continue;
                }
                if entry
                    .segments
                    .iter()
                    .any(|s| this.all_tainted_types.contains(s))
                {
                    let unrenamed = entry.local_binding.as_deref()
                        == entry.segments.last().map(String::as_str);
                    let is_canonical_ticket = this.nesting_depth == 0
                        && this.unit.rel_path == RX_API_LIB_FILE
                        && unrenamed
                        && matches!(
                            refs.as_slice(),
                            ["tool", "ApprovalTicketIssuer" | "ApprovalTicketSpec"]
                        )
                        && has_exact_feature_cfg(&node.attrs, "ticket-minting", false);
                    let is_canonical_staging = this.nesting_depth == 0
                        && this.unit.rel_path == RX_API_LIB_FILE
                        && unrenamed
                        && matches!(
                            refs.as_slice(),
                            ["host", "HostStagingAuthority" | "StagedMutationInput"]
                        )
                        && has_exact_feature_cfg(&node.attrs, "host-staging", false);

                    if is_canonical_ticket {
                        match refs.last().copied() {
                            Some("ApprovalTicketIssuer") => {
                                this.presence.lib_reexport_ticket_issuer = true;
                            }
                            Some("ApprovalTicketSpec") => {
                                this.presence.lib_reexport_ticket_spec = true;
                            }
                            _ => {}
                        }
                    } else if is_canonical_staging {
                        match refs.last().copied() {
                            Some("HostStagingAuthority") => {
                                this.presence.lib_reexport_staging_auth = true;
                            }
                            Some("StagedMutationInput") => {
                                this.presence.lib_reexport_staging_input = true;
                            }
                            _ => {}
                        }
                    } else {
                        this.violations.push(format!(
                            "{}:{}: `rx-api` unauthorized `pub use {}` of sealed capability (allowed only as exact top-level unrenamed feature-gated re-export in `{RX_API_LIB_FILE}`)",
                            this.unit.rel_path,
                            line_of(entry.span),
                            entry.segments.join("::")
                        ));
                    }
                }
            }
        });
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        self.with_strict_test(&node.attrs, |this| {
            if this.strictly_test_only {
                return;
            }
            if matches!(node.vis, Visibility::Public(_)) {
                if let Some(span) = find_any_ident_in_type(&node.ty, this.all_tainted_types)
                    .or_else(|| find_any_ident_in_generics(&node.generics, this.all_tainted_types))
                {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` must not expose `pub type {}` aliasing or mentioning sealed capability",
                        this.unit.rel_path,
                        line_of(span),
                        normalize_ident(&node.ident)
                    ));
                }
            }
            this.nesting_depth += 1;
            this.with_site(None, |inner| visit::visit_item_type(inner, node));
            this.nesting_depth -= 1;
        });
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        self.with_strict_test(&node.attrs, |this| {
            if this.strictly_test_only {
                return;
            }
            let name = normalize_ident(&node.ident);
            let mut is_canonical_sealed_def = false;
            match name.as_str() {
                "ApprovalTicket" => {
                    this.verify_sealed_struct_invariants(node, &name);
                    if this.nesting_depth == 0 && this.unit.rel_path == RX_API_TOOL_FILE {
                        this.presence.tool_struct_ticket = true;
                    } else {
                        this.violations.push(format!(
                            "{}:{}: `ApprovalTicket` must be defined exclusively at top level in `{RX_API_TOOL_FILE}`",
                            this.unit.rel_path,
                            line_of(node.ident.span())
                        ));
                    }
                }
                "PreparedMutation" => {
                    this.verify_sealed_struct_invariants(node, &name);
                    if this.nesting_depth == 0 && this.unit.rel_path == RX_API_HOST_FILE {
                        this.presence.host_struct_prepared_mutation = true;
                    } else {
                        this.violations.push(format!(
                            "{}:{}: `PreparedMutation` must be defined exclusively at top level in `{RX_API_HOST_FILE}`",
                            this.unit.rel_path,
                            line_of(node.ident.span())
                        ));
                    }
                }
                "ApprovalTicketIssuer" => {
                    is_canonical_sealed_def = true;
                    this.verify_sealed_struct_invariants(node, &name);
                    if this.nesting_depth == 0
                        && this.unit.rel_path == RX_API_TOOL_FILE
                        && has_exact_feature_cfg(&node.attrs, "ticket-minting", false)
                    {
                        this.presence.tool_struct_ticket_issuer = true;
                    } else {
                        this.violations.push(format!(
                            "{}:{}: `ApprovalTicketIssuer` must be defined exclusively at top level in `{RX_API_TOOL_FILE}` with `#[cfg(feature = \"ticket-minting\")]`",
                            this.unit.rel_path,
                            line_of(node.ident.span())
                        ));
                    }
                }
                "ApprovalTicketSpec" => {
                    is_canonical_sealed_def = true;
                    if this.nesting_depth == 0
                        && this.unit.rel_path == RX_API_TOOL_FILE
                        && has_exact_feature_cfg(&node.attrs, "ticket-minting", true)
                    {
                        this.presence.tool_struct_ticket_spec = true;
                    } else {
                        this.violations.push(format!(
                            "{}:{}: `ApprovalTicketSpec` must be defined exclusively at top level in `{RX_API_TOOL_FILE}` with `ticket-minting` feature gate",
                            this.unit.rel_path,
                            line_of(node.ident.span())
                        ));
                    }
                }
                "HostStagingAuthority" => {
                    is_canonical_sealed_def = true;
                    this.verify_sealed_struct_invariants(node, &name);
                    if this.nesting_depth == 0
                        && this.unit.rel_path == RX_API_HOST_FILE
                        && has_exact_feature_cfg(&node.attrs, "host-staging", false)
                    {
                        this.presence.host_struct_staging_auth = true;
                    } else {
                        this.violations.push(format!(
                            "{}:{}: `HostStagingAuthority` must be defined exclusively at top level in `{RX_API_HOST_FILE}` with `#[cfg(feature = \"host-staging\")]`",
                            this.unit.rel_path,
                            line_of(node.ident.span())
                        ));
                    }
                }
                "StagedMutationInput" => {
                    is_canonical_sealed_def = true;
                    if this.nesting_depth == 0
                        && this.unit.rel_path == RX_API_HOST_FILE
                        && has_exact_feature_cfg(&node.attrs, "host-staging", false)
                    {
                        this.presence.host_struct_staging_input = true;
                    } else {
                        this.violations.push(format!(
                            "{}:{}: `StagedMutationInput` must be defined exclusively at top level in `{RX_API_HOST_FILE}` with `#[cfg(feature = \"host-staging\")]`",
                            this.unit.rel_path,
                            line_of(node.ident.span())
                        ));
                    }
                }
                _ => {}
            }

            if !is_canonical_sealed_def && matches!(node.vis, Visibility::Public(_)) {
                if let Some(span) = find_any_ident_in_generics(&node.generics, this.all_tainted_types)
                {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` public struct `{name}` must not mention sealed capability in generics",
                        this.unit.rel_path,
                        line_of(span)
                    ));
                }
                for field in &node.fields {
                    if let Some(span) = find_any_ident_in_type(&field.ty, this.all_tainted_types) {
                        this.violations.push(format!(
                            "{}:{}: `rx-api` public struct `{name}` must not contain sealed capability field",
                            this.unit.rel_path,
                            line_of(span)
                        ));
                    }
                }
            }

            this.nesting_depth += 1;
            this.with_site(None, |inner| visit::visit_item_struct(inner, node));
            this.nesting_depth -= 1;
        });
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        self.with_strict_test(&node.attrs, |this| {
            if this.strictly_test_only {
                return;
            }
            if matches!(node.vis, Visibility::Public(_)) {
                if let Some(span) = find_any_ident_in_generics(&node.generics, this.all_tainted_types)
                {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` public enum `{}` must not mention sealed capability in generics",
                        this.unit.rel_path,
                        line_of(span),
                        normalize_ident(&node.ident)
                    ));
                }
                for variant in &node.variants {
                    for field in &variant.fields {
                        if let Some(span) =
                            find_any_ident_in_type(&field.ty, this.all_tainted_types)
                        {
                            this.violations.push(format!(
                                "{}:{}: `rx-api` public enum `{}` must not contain sealed capability variant",
                                this.unit.rel_path,
                                line_of(span),
                                normalize_ident(&node.ident)
                            ));
                        }
                    }
                }
            }
            this.nesting_depth += 1;
            this.with_site(None, |inner| visit::visit_item_enum(inner, node));
            this.nesting_depth -= 1;
        });
    }

    fn visit_item_union(&mut self, node: &'ast ItemUnion) {
        self.with_strict_test(&node.attrs, |this| {
            if this.strictly_test_only {
                return;
            }
            if matches!(node.vis, Visibility::Public(_)) {
                if let Some(span) = find_any_ident_in_generics(&node.generics, this.all_tainted_types)
                {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` public union `{}` must not mention sealed capability in generics",
                        this.unit.rel_path,
                        line_of(span),
                        normalize_ident(&node.ident)
                    ));
                }
                for field in &node.fields.named {
                    if let Some(span) = find_any_ident_in_type(&field.ty, this.all_tainted_types) {
                        this.violations.push(format!(
                            "{}:{}: `rx-api` public union `{}` must not contain sealed capability field",
                            this.unit.rel_path,
                            line_of(span),
                            normalize_ident(&node.ident)
                        ));
                    }
                }
            }
            this.nesting_depth += 1;
            this.with_site(None, |inner| visit::visit_item_union(inner, node));
            this.nesting_depth -= 1;
        });
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        self.with_strict_test(&node.attrs, |this| {
            if this.strictly_test_only {
                return;
            }
            let name = normalize_ident(&node.ident);
            if matches!(name.as_str(), "Debug" | "PartialEq" | "Eq" | "Send" | "Sync") {
                this.violations.push(format!(
                    "{}:{}: `rx-api` must not declare local `trait {name}` shadowing protected standard trait",
                    this.unit.rel_path,
                    line_of(node.ident.span())
                ));
            }
            if matches!(node.vis, Visibility::Public(_)) {
                if let Some(span) = find_any_ident_in_trait(node, this.all_tainted_types) {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` public trait `{name}` must not mention sealed capability",
                        this.unit.rel_path,
                        line_of(span)
                    ));
                }
            }
            this.nesting_depth += 1;
            this.with_site(None, |inner| visit::visit_item_trait(inner, node));
            this.nesting_depth -= 1;
        });
    }

    fn visit_item_trait_alias(&mut self, node: &'ast ItemTraitAlias) {
        self.with_strict_test(&node.attrs, |this| {
            if this.strictly_test_only {
                return;
            }
            let name = normalize_ident(&node.ident);
            if matches!(name.as_str(), "Debug" | "PartialEq" | "Eq" | "Send" | "Sync") {
                this.violations.push(format!(
                    "{}:{}: `rx-api` must not declare local trait alias `{name}` shadowing protected standard trait",
                    this.unit.rel_path,
                    line_of(node.ident.span())
                ));
            }
            if matches!(node.vis, Visibility::Public(_)) {
                if let Some(span) = find_any_ident_in_trait_alias(node, this.all_tainted_types) {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` public trait alias `{name}` must not mention sealed capability",
                        this.unit.rel_path,
                        line_of(span)
                    ));
                }
            }
            this.nesting_depth += 1;
            this.with_site(None, |inner| visit::visit_item_trait_alias(inner, node));
            this.nesting_depth -= 1;
        });
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.with_strict_test_fn(&node.attrs, |this| {
            if this.strictly_test_only {
                return;
            }
            if matches!(node.vis, Visibility::Public(_)) {
                if let Some(span) = find_any_ident_in_signature(&node.sig, this.all_tainted_types) {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` public function `{}` must not expose sealed capability",
                        this.unit.rel_path,
                        line_of(span),
                        normalize_ident(&node.sig.ident)
                    ));
                }
                if let Some(span) =
                    find_any_ident_in_return_type(&node.sig.output, this.all_tainted_products)
                {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` public function `{}` must not construct or return sealed product directly (must mint via `ApprovalTicketIssuer` / `HostStagingAuthority`)",
                        this.unit.rel_path,
                        line_of(span),
                        normalize_ident(&node.sig.ident)
                    ));
                }
            }
            this.nesting_depth += 1;
            this.with_site(None, |inner| visit::visit_item_fn(inner, node));
            this.nesting_depth -= 1;
        });
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        self.with_strict_test(&node.attrs, |this| {
            if this.strictly_test_only {
                return;
            }
            if matches!(node.vis, Visibility::Public(_)) {
                if let Some(span) = find_any_ident_in_type(&node.ty, this.all_tainted_types)
                    .or_else(|| find_any_ident_in_generics(&node.generics, this.all_tainted_types))
                    .or_else(|| find_any_ident_in_type(&node.ty, this.all_tainted_products))
                {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` public const `{}` must not expose sealed capability or product",
                        this.unit.rel_path,
                        line_of(span),
                        normalize_ident(&node.ident)
                    ));
                }
            }
            this.nesting_depth += 1;
            this.with_site(None, |inner| visit::visit_item_const(inner, node));
            this.nesting_depth -= 1;
        });
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        self.with_strict_test(&node.attrs, |this| {
            if this.strictly_test_only {
                return;
            }
            if matches!(node.vis, Visibility::Public(_)) {
                if let Some(span) = find_any_ident_in_type(&node.ty, this.all_tainted_types)
                    .or_else(|| find_any_ident_in_type(&node.ty, this.all_tainted_products))
                {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` public static `{}` must not expose sealed capability or product",
                        this.unit.rel_path,
                        line_of(span),
                        normalize_ident(&node.ident)
                    ));
                }
            }
            this.nesting_depth += 1;
            this.with_site(None, |inner| visit::visit_item_static(inner, node));
            this.nesting_depth -= 1;
        });
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        self.with_strict_test(&node.attrs, |this| {
            if this.strictly_test_only {
                return;
            }
            let self_sealed = resolve_sealed_struct_type(&node.self_ty, this.sealed_struct_aliases);
            let self_touches_product =
                find_any_ident_in_type(&node.self_ty, this.all_tainted_products).is_some();

            this.enclosing_impl_self.push(self_sealed);

            if let Some((trait_path, _)) = &node.trait_ {
                // Positive trait-impl allowlist on the 4 sealed structs (at ANY nesting depth).
                if find_any_ident_in_type(&node.self_ty, this.sealed_struct_alias_keys).is_some()
                    && !is_allowed_sealed_trait_impl_path(trait_path)
                {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` trait impl `{}` on sealed struct is forbidden (only canonical `Debug`/`PartialEq`/`Eq`/`Send`/`Sync` permitted)",
                        this.unit.rel_path,
                        line_of(
                            trait_path
                                .segments
                                .last()
                                .map(|s| s.ident.span())
                                .unwrap_or(node.impl_token.span)
                        ),
                        meta_path_string(trait_path)
                    ));
                }
                if let Some(span) = find_any_ident_in_path(trait_path, this.all_tainted_types)
                    .or_else(|| find_any_ident_in_type(&node.self_ty, this.all_tainted_types))
                    .or_else(|| find_any_ident_in_generics(&node.generics, this.all_tainted_types))
                {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` trait impl must not expose sealed capability",
                        this.unit.rel_path,
                        line_of(span)
                    ));
                }
                let ret_targets = if self_touches_product {
                    this.product_or_self
                } else {
                    this.all_tainted_products
                };
                for item in &node.items {
                    match item {
                        ImplItem::Fn(f) if !is_strictly_test_only_non_fn(&f.attrs) => {
                            if let Some(span) =
                                find_any_ident_in_signature(&f.sig, this.all_tainted_types)
                            {
                                this.violations.push(format!(
                                    "{}:{}: `rx-api` trait impl method `{}` must not mention sealed capability",
                                    this.unit.rel_path,
                                    line_of(span),
                                    normalize_ident(&f.sig.ident)
                                ));
                            }
                            if let Some(span) =
                                find_any_ident_in_return_type(&f.sig.output, ret_targets)
                            {
                                this.violations.push(format!(
                                    "{}:{}: `rx-api` trait impl method `{}` must not forge or return sealed product",
                                    this.unit.rel_path,
                                    line_of(span),
                                    normalize_ident(&f.sig.ident)
                                ));
                            }
                        }
                        ImplItem::Type(t) if !is_strictly_test_only_non_fn(&t.attrs) => {
                            if let Some(span) = find_any_ident_in_type(&t.ty, this.all_tainted_types)
                            {
                                this.violations.push(format!(
                                    "{}:{}: `rx-api` trait impl associated type `{}` must not mention sealed capability",
                                    this.unit.rel_path,
                                    line_of(span),
                                    normalize_ident(&t.ident)
                                ));
                            }
                        }
                        ImplItem::Const(c) if !is_strictly_test_only_non_fn(&c.attrs) => {
                            if let Some(span) = find_any_ident_in_type(&c.ty, this.all_tainted_types)
                                .or_else(|| find_any_ident_in_type(&c.ty, ret_targets))
                            {
                                this.violations.push(format!(
                                    "{}:{}: `rx-api` trait impl associated const `{}` must not expose sealed capability or product",
                                    this.unit.rel_path,
                                    line_of(span),
                                    normalize_ident(&c.ident)
                                ));
                            }
                        }
                        _ => {}
                    }
                }
                this.nesting_depth += 1;
                this.with_site(None, |inner| visit::visit_item_impl(inner, node));
                this.nesting_depth -= 1;
                this.enclosing_impl_self.pop();
                return;
            }

            // Inherent impl in `rx-api`.
            let self_ident = simple_type_ident(&node.self_ty);
            let at_top_level = this.nesting_depth == 0;
            let is_canonical_ticket_impl = at_top_level
                && self_ident.as_deref() == Some("ApprovalTicket")
                && this.unit.rel_path == RX_API_TOOL_FILE
                && !has_cfg_attr(&node.attrs);
            let is_canonical_ticket_issuer = at_top_level
                && self_ident.as_deref() == Some("ApprovalTicketIssuer")
                && this.unit.rel_path == RX_API_TOOL_FILE
                && has_exact_feature_cfg(&node.attrs, "ticket-minting", false);
            let is_canonical_ticket_spec = at_top_level
                && self_ident.as_deref() == Some("ApprovalTicketSpec")
                && this.unit.rel_path == RX_API_TOOL_FILE
                && has_exact_feature_cfg(&node.attrs, "ticket-minting", true);
            let is_canonical_mutation_impl = at_top_level
                && self_ident.as_deref() == Some("PreparedMutation")
                && this.unit.rel_path == RX_API_HOST_FILE
                && !has_cfg_attr(&node.attrs);
            let is_canonical_staging_auth = at_top_level
                && self_ident.as_deref() == Some("HostStagingAuthority")
                && this.unit.rel_path == RX_API_HOST_FILE
                && has_exact_feature_cfg(&node.attrs, "host-staging", false);
            let is_canonical_staging_input = at_top_level
                && self_ident.as_deref() == Some("StagedMutationInput")
                && this.unit.rel_path == RX_API_HOST_FILE
                && has_exact_feature_cfg(&node.attrs, "host-staging", false);

            if is_canonical_ticket_issuer || is_canonical_staging_auth {
                this.nesting_depth += 1;
                for item in &node.items {
                    match item {
                        ImplItem::Fn(f) => {
                            this.with_strict_test(&f.attrs, |inner| {
                                if inner.strictly_test_only {
                                    return;
                                }
                                let fname = normalize_ident(&f.sig.ident);
                                let site = if is_canonical_ticket_issuer {
                                    match fname.as_str() {
                                        "new_authority"
                                            if matches!(f.vis, Visibility::Public(_))
                                                && f.sig.inputs.is_empty()
                                                && !has_cfg_attr(&f.attrs) =>
                                        {
                                            inner.presence.tool_fn_issuer_new_authority = true;
                                            Some(CanonicalConstructorSite::IssuerNewAuthority)
                                        }
                                        "issue"
                                            if matches!(f.vis, Visibility::Public(_))
                                                && matches!(
                                                    f.sig.inputs.first(),
                                                    Some(syn::FnArg::Receiver(_))
                                                )
                                                && !has_cfg_attr(&f.attrs) =>
                                        {
                                            inner.presence.tool_fn_issuer_issue = true;
                                            Some(CanonicalConstructorSite::IssuerIssue)
                                        }
                                        _ => {
                                            inner.violations.push(format!(
                                                "{}:{}: unauthorized method `{fname}` inside canonical `impl ApprovalTicketIssuer`",
                                                inner.unit.rel_path,
                                                line_of(f.sig.ident.span())
                                            ));
                                            None
                                        }
                                    }
                                } else {
                                    match fname.as_str() {
                                        "new_authority"
                                            if matches!(f.vis, Visibility::Public(_))
                                                && f.sig.inputs.is_empty()
                                                && !has_cfg_attr(&f.attrs) =>
                                        {
                                            inner.presence.host_fn_staging_new_authority = true;
                                            Some(CanonicalConstructorSite::StagingNewAuthority)
                                        }
                                        "stage_mutation"
                                            if matches!(f.vis, Visibility::Public(_))
                                                && matches!(
                                                    f.sig.inputs.first(),
                                                    Some(syn::FnArg::Receiver(_))
                                                )
                                                && !has_cfg_attr(&f.attrs) =>
                                        {
                                            inner.presence.host_fn_staging_stage_mutation = true;
                                            Some(CanonicalConstructorSite::StagingStageMutation)
                                        }
                                        "disarm_cleanup"
                                            if matches!(f.vis, Visibility::Public(_))
                                                && matches!(
                                                    f.sig.inputs.first(),
                                                    Some(syn::FnArg::Receiver(_))
                                                )
                                                && !has_cfg_attr(&f.attrs) =>
                                        {
                                            inner.presence.host_fn_staging_disarm_cleanup = true;
                                            Some(CanonicalConstructorSite::StagingDisarmCleanup)
                                        }
                                        _ => {
                                            inner.violations.push(format!(
                                                "{}:{}: unauthorized method `{fname}` inside canonical `impl HostStagingAuthority`",
                                                inner.unit.rel_path,
                                                line_of(f.sig.ident.span())
                                            ));
                                            None
                                        }
                                    }
                                };
                                inner.with_site(site, |scoped| visit::visit_impl_item_fn(scoped, f));
                            });
                        }
                        other => {
                            this.violations.push(format!(
                                "{}:{}: canonical sealed authority impl must contain only its canonical methods",
                                this.unit.rel_path,
                                line_of(node.impl_token.span)
                            ));
                            this.with_site(None, |scoped| visit::visit_impl_item(scoped, other));
                        }
                    }
                }
                this.nesting_depth -= 1;
                this.enclosing_impl_self.pop();
                return;
            }

            if !is_canonical_ticket_spec && !is_canonical_staging_input {
                if let Some(span) = find_any_ident_in_type(&node.self_ty, this.all_tainted_types)
                    .or_else(|| find_any_ident_in_generics(&node.generics, this.all_tainted_types))
                {
                    this.violations.push(format!(
                        "{}:{}: `rx-api` inherent impl must not expose unguarded sealed capability",
                        this.unit.rel_path,
                        line_of(span)
                    ));
                }
            }

            let ret_targets = if self_touches_product {
                this.product_or_self
            } else {
                this.all_tainted_products
            };
            this.nesting_depth += 1;
            for item in &node.items {
                match item {
                    ImplItem::Fn(f) => {
                        this.with_strict_test(&f.attrs, |inner| {
                            if inner.strictly_test_only {
                                return;
                            }
                            let fname = normalize_ident(&f.sig.ident);
                            if matches!(f.vis, Visibility::Public(_)) {
                                if !is_canonical_ticket_spec && !is_canonical_staging_input {
                                    if let Some(span) =
                                        find_any_ident_in_signature(&f.sig, inner.all_tainted_types)
                                    {
                                        inner.violations.push(format!(
                                            "{}:{}: `rx-api` public method `{fname}` must not expose sealed capability",
                                            inner.unit.rel_path,
                                            line_of(span)
                                        ));
                                    }
                                }
                                if let Some(span) =
                                    find_any_ident_in_return_type(&f.sig.output, ret_targets)
                                {
                                    inner.violations.push(format!(
                                        "{}:{}: `rx-api` public method `{fname}` must not construct or return sealed product directly",
                                        inner.unit.rel_path,
                                        line_of(span)
                                    ));
                                }
                            }
                            let site = if is_canonical_ticket_impl
                                && fname == "from_spec"
                                && matches!(f.vis, Visibility::Inherited)
                                && has_exact_feature_cfg(&f.attrs, "ticket-minting", true)
                            {
                                inner.presence.tool_fn_ticket_from_spec = true;
                                Some(CanonicalConstructorSite::TicketFromSpec)
                            } else if is_canonical_mutation_impl
                                && fname == "from_staging"
                                && matches!(f.vis, Visibility::Inherited)
                                && has_exact_feature_cfg(&f.attrs, "host-staging", true)
                            {
                                inner.presence.host_fn_mutation_from_staging = true;
                                Some(CanonicalConstructorSite::MutationFromStaging)
                            } else if is_canonical_mutation_impl
                                && fname == "disarm_cleanup_inner"
                                && matches!(f.vis, Visibility::Inherited)
                                && has_exact_feature_cfg(&f.attrs, "host-staging", true)
                            {
                                inner.presence.host_fn_mutation_disarm_inner = true;
                                Some(CanonicalConstructorSite::MutationDisarmInner)
                            } else {
                                None
                            };
                            inner.with_site(site, |scoped| visit::visit_impl_item_fn(scoped, f));
                        });
                    }
                    ImplItem::Type(t) => {
                        this.with_strict_test(&t.attrs, |inner| {
                            if inner.strictly_test_only {
                                return;
                            }
                            if matches!(t.vis, Visibility::Public(_)) {
                                if let Some(span) =
                                    find_any_ident_in_type(&t.ty, inner.all_tainted_types)
                                {
                                    inner.violations.push(format!(
                                        "{}:{}: `rx-api` public associated type `{}` must not expose sealed capability",
                                        inner.unit.rel_path,
                                        line_of(span),
                                        normalize_ident(&t.ident)
                                    ));
                                }
                            }
                            inner.with_site(None, |scoped| visit::visit_impl_item_type(scoped, t));
                        });
                    }
                    ImplItem::Const(c) => {
                        this.with_strict_test(&c.attrs, |inner| {
                            if inner.strictly_test_only {
                                return;
                            }
                            if matches!(c.vis, Visibility::Public(_)) {
                                if let Some(span) =
                                    find_any_ident_in_type(&c.ty, inner.all_tainted_types)
                                        .or_else(|| find_any_ident_in_type(&c.ty, ret_targets))
                                {
                                    inner.violations.push(format!(
                                        "{}:{}: `rx-api` public associated const `{}` must not expose sealed capability or product",
                                        inner.unit.rel_path,
                                        line_of(span),
                                        normalize_ident(&c.ident)
                                    ));
                                }
                            }
                            inner.with_site(None, |scoped| visit::visit_impl_item_const(scoped, c));
                        });
                    }
                    other => {
                        this.with_site(None, |scoped| visit::visit_impl_item(scoped, other));
                    }
                }
            }
            this.nesting_depth -= 1;
            this.enclosing_impl_self.pop();
        });
    }

    fn visit_expr_closure(&mut self, node: &'ast ExprClosure) {
        self.with_site(None, |inner| visit::visit_expr_closure(inner, node));
    }

    fn visit_expr_struct(&mut self, node: &'ast ExprStruct) {
        if !self.strictly_test_only {
            let mut target_sealed = node.path.segments.last().and_then(|seg| {
                let norm = normalize_ident(&seg.ident);
                if norm == "Self" {
                    self.enclosing_impl_self.last().copied().flatten()
                } else {
                    self.sealed_struct_aliases.get(&norm).copied()
                }
            });
            if target_sealed.is_none() {
                if let Some(qself) = &node.qself {
                    target_sealed =
                        resolve_sealed_struct_type(&qself.ty, self.sealed_struct_aliases);
                }
            }
            if let Some(canon) = target_sealed {
                let allowed = matches!(
                    (canon, self.current_site()),
                    (
                        "ApprovalTicket",
                        Some(CanonicalConstructorSite::TicketFromSpec)
                    ) | (
                        "ApprovalTicketIssuer",
                        Some(CanonicalConstructorSite::IssuerNewAuthority)
                    ) | (
                        "PreparedMutation",
                        Some(CanonicalConstructorSite::MutationFromStaging)
                    ) | (
                        "HostStagingAuthority",
                        Some(CanonicalConstructorSite::StagingNewAuthority)
                    )
                );
                if !allowed {
                    let span = node
                        .path
                        .segments
                        .last()
                        .map(|s| s.ident.span())
                        .unwrap_or_else(Span::call_site);
                    self.violations.push(format!(
                        "{}:{}: `rx-api` must only construct sealed struct `{canon}` inside its canonical private/feature-gated constructor",
                        self.unit.rel_path,
                        line_of(span)
                    ));
                }
            }
            for fv in &node.fields {
                if let syn::Member::Named(id) = &fv.member {
                    if normalize_ident(id) == "_cleanup"
                        && self.current_site()
                            != Some(CanonicalConstructorSite::MutationFromStaging)
                    {
                        self.violations.push(format!(
                            "{}:{}: `rx-api` must only initialize `_cleanup` inside canonical `PreparedMutation::from_staging`",
                            self.unit.rel_path,
                            line_of(id.span())
                        ));
                    }
                }
            }
        }
        visit::visit_expr_struct(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        if let Some(last) = node.path.segments.last() {
            let norm = normalize_ident(&last.ident);
            self.check_sealed_constructor_ref(&norm, last.ident.span(), "expression path");
        }
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let norm = normalize_ident(&node.method);
        self.check_sealed_constructor_ref(&norm, node.method.span(), "method call");
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast ExprField) {
        if !self.strictly_test_only {
            if let syn::Member::Named(id) = &node.member {
                if normalize_ident(id) == "_cleanup"
                    && self.current_site() != Some(CanonicalConstructorSite::MutationDisarmInner)
                {
                    self.violations.push(format!(
                        "{}:{}: `rx-api` must only access `PreparedMutation::_cleanup` inside canonical `PreparedMutation::disarm_cleanup_inner`",
                        self.unit.rel_path,
                        line_of(id.span())
                    ));
                }
            }
        }
        visit::visit_expr_field(self, node);
    }

    fn visit_pat_struct(&mut self, node: &'ast PatStruct) {
        if !self.strictly_test_only {
            for fp in &node.fields {
                if let syn::Member::Named(id) = &fp.member {
                    if normalize_ident(id) == "_cleanup"
                        && self.current_site()
                            != Some(CanonicalConstructorSite::MutationDisarmInner)
                    {
                        self.violations.push(format!(
                            "{}:{}: `rx-api` must not destructure `PreparedMutation::_cleanup` outside canonical `PreparedMutation::disarm_cleanup_inner`",
                            self.unit.rel_path,
                            line_of(id.span())
                        ));
                    }
                }
            }
        }
        visit::visit_pat_struct(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        self.with_strict_test(&node.attrs, |this| {
            this.visit_macro(&node.mac);
        });
    }

    fn visit_impl_item_macro(&mut self, node: &'ast ImplItemMacro) {
        self.with_strict_test(&node.attrs, |this| {
            this.visit_macro(&node.mac);
        });
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if self.strictly_test_only {
            return;
        }
        let segs = path_segments_normalized(&node.path);
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        if matches!(
            refs.as_slice(),
            ["stringify"] | ["core" | "std", "stringify"] | ["cfg"] | ["core" | "std", "cfg"]
        ) {
            return;
        }
        self.audit_rx_api_macro_tokens(&node.tokens);
        visit::visit_macro(self, node);
    }
}

impl RxApiSurfaceAuditor<'_> {
    fn audit_rx_api_macro_tokens(&mut self, tokens: &TokenStream) {
        let tts: Vec<TokenTree> = tokens.clone().into_iter().collect();
        for (idx, tt) in tts.iter().enumerate() {
            match tt {
                TokenTree::Ident(id) => {
                    if id == "impl"
                        || id == "trait"
                        || id == "struct"
                        || id == "enum"
                        || id == "union"
                        || id == "mod"
                        || id == "use"
                        || id == "extern"
                        || id == "static"
                        || id == "const"
                        || id == "fn"
                        || id == "type"
                    {
                        self.violations.push(format!(
                            "{}:{}: `rx-api` non-test macro tokens must not contain item keyword `{id}`",
                            self.unit.rel_path,
                            line_of(id.span())
                        ));
                    }
                    let norm = normalize_ident(id);
                    self.with_site(None, |inner| {
                        inner.check_sealed_constructor_ref(&norm, id.span(), "macro tokens");
                    });
                    if norm == "_cleanup" {
                        self.violations.push(format!(
                            "{}:{}: `rx-api` non-test macro tokens must not reference `_cleanup`",
                            self.unit.rel_path,
                            line_of(id.span())
                        ));
                    }
                    if self.all_tainted_types.contains(&norm) {
                        self.violations.push(format!(
                            "{}:{}: `rx-api` non-test macro tokens must not reference sealed authority/spec `{norm}`",
                            self.unit.rel_path,
                            line_of(id.span())
                        ));
                    }
                    let is_sealed_ctor_target = self.sealed_struct_aliases.contains_key(&norm)
                        || (norm == "Self"
                            && self.enclosing_impl_self.last().copied().flatten().is_some());
                    if is_sealed_ctor_target
                        && matches!(
                            tts.get(idx + 1),
                            Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace
                        )
                    {
                        self.violations.push(format!(
                            "{}:{}: `rx-api` non-test macro tokens must not construct sealed struct `{norm}`",
                            self.unit.rel_path,
                            line_of(id.span())
                        ));
                    }
                }
                TokenTree::Group(g) => {
                    if g.delimiter() == Delimiter::Brace {
                        if let Ok(block) =
                            syn::parse2::<Block>(TokenStream::from(TokenTree::Group(g.clone())))
                        {
                            self.with_site(None, |inner| inner.visit_block(&block));
                            continue;
                        }
                    }
                    self.audit_rx_api_macro_tokens(&g.stream());
                }
                _ => {}
            }
        }

        // Also parse comma-separated expression arguments (e.g. `assert!(ApprovalTicket { ... }.x == 0)`)
        // excluding bare `{ ... }` blocks already audited above.
        for part in split_top_level_commas(tokens) {
            let part_tts: Vec<TokenTree> = part.clone().into_iter().collect();
            let is_single_brace = part_tts.len() == 1
                && matches!(&part_tts[0], TokenTree::Group(g) if g.delimiter() == Delimiter::Brace);
            if !is_single_brace {
                if let Ok(expr) = syn::parse2::<Expr>(part) {
                    self.with_site(None, |inner| inner.visit_expr(&expr));
                }
            }
        }
    }
}

fn expr_parse_u64_lit(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Paren(p) => expr_parse_u64_lit(&p.expr),
        Expr::Group(g) => expr_parse_u64_lit(&g.expr),
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(li),
            ..
        }) => li.base10_parse::<u64>().ok(),
        _ => None,
    }
}

fn expr_unwrap_some(expr: &Expr) -> Option<&Expr> {
    match expr {
        Expr::Paren(p) => expr_unwrap_some(&p.expr),
        Expr::Group(g) => expr_unwrap_some(&g.expr),
        Expr::Call(call) if call.args.len() == 1 => {
            let Expr::Path(ep) = &*call.func else {
                return None;
            };
            let segs = path_segments_normalized(&ep.path);
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            if matches!(
                refs.as_slice(),
                ["Some"] | ["Option", "Some"] | ["core" | "std", "option", "Option", "Some"]
            ) {
                Some(&call.args[0])
            } else {
                None
            }
        }
        _ => None,
    }
}

fn expr_single_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Paren(p) => expr_single_ident(&p.expr),
        Expr::Group(g) => expr_single_ident(&g.expr),
        Expr::Path(ep)
            if ep.qself.is_none()
                && ep.path.leading_colon.is_none()
                && ep.path.segments.len() == 1 =>
        {
            Some(normalize_ident(&ep.path.segments[0].ident))
        }
        _ => None,
    }
}

fn is_builder_new_call(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => is_builder_new_call(&p.expr),
        Expr::Group(g) => is_builder_new_call(&g.expr),
        Expr::Call(call) if call.args.is_empty() => {
            if let Expr::Path(ep) = &*call.func {
                let segs = path_segments_normalized(&ep.path);
                let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                return matches!(
                    refs.as_slice(),
                    ["Builder", "new"] | ["loom", "model", "Builder", "new"]
                );
            }
            false
        }
        _ => false,
    }
}

fn expr_is_ident(expr: &Expr, expected: &str) -> bool {
    expr_single_ident(expr).as_deref() == Some(expected)
}

fn attr_contains_ident_meta(meta: &Meta, target: &str) -> bool {
    if meta
        .path()
        .segments
        .last()
        .map(|s| normalize_ident(&s.ident))
        .as_deref()
        == Some(target)
    {
        return true;
    }
    if meta_path_string(meta.path()) == "cfg_attr" {
        if let Meta::List(list) = meta {
            for applied in split_top_level_commas(&list.tokens).iter().skip(1) {
                if let Ok(nested) = syn::parse2::<Meta>(applied.clone()) {
                    if attr_contains_ident_meta(&nested, target) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[derive(Clone, Debug, Default)]
struct LoomClosureFacts {
    has_cancel_token_ctor: bool,
    has_non_empty_thread_spawn: bool,
    all_spawns_overlapped: bool,
    has_observed_overlapped_root: bool,
    has_thread_join: bool,
    all_spawns_joined: bool,
    has_state_or_creation_op: bool,
    has_observation_op: bool,
    assert_count: usize,
    has_nontrivial_assert: bool,
    has_dead_branch: bool,
    has_forbidden_control_flow: bool,
    has_pre_spawn_cancel: bool,
    has_disallowed_closure: bool,
    has_empty_or_non_cancel_spawn: bool,
    used_cancel: bool,
    used_concurrent_cancel: bool,
    used_child_token: bool,
    used_concurrent_child_token: bool,
    used_cancelled_future: bool,
    used_block_on: bool,
    used_concurrent_block_on: bool,
    used_concurrent_drop: bool,
    used_live_child_count: bool,
    used_live_waker_count: bool,
    used_reason: bool,
    used_is_cancelled: bool,
}

impl LoomClosureFacts {
    fn is_semantically_valid(&self) -> bool {
        !self.has_dead_branch
            && !self.has_forbidden_control_flow
            && !self.has_pre_spawn_cancel
            && !self.has_disallowed_closure
            && !self.has_empty_or_non_cancel_spawn
            && self.has_cancel_token_ctor
            && self.has_non_empty_thread_spawn
            && self.all_spawns_overlapped
            && self.has_observed_overlapped_root
            && self.has_thread_join
            && self.all_spawns_joined
            && self.has_state_or_creation_op
            && self.has_observation_op
            && self.assert_count >= 2
            && self.has_nontrivial_assert
    }

    fn merge_coverage(&mut self, other: &Self) {
        self.used_cancel |= other.used_cancel;
        self.used_concurrent_cancel |= other.used_concurrent_cancel;
        self.used_child_token |= other.used_child_token;
        self.used_concurrent_child_token |= other.used_concurrent_child_token;
        self.used_cancelled_future |= other.used_cancelled_future;
        self.used_block_on |= other.used_block_on;
        self.used_concurrent_block_on |= other.used_concurrent_block_on;
        self.used_concurrent_drop |= other.used_concurrent_drop;
        self.used_live_child_count |= other.used_live_child_count;
        self.used_live_waker_count |= other.used_live_waker_count;
        self.used_reason |= other.used_reason;
        self.used_is_cancelled |= other.used_is_cancelled;
    }
}

const FORBIDDEN_LOOM_BUILDER_FIELDS: &[&str] = &[
    "max_permutations",
    "max_branches",
    "max_threads",
    "max_duration",
    "max_states",
    "checkpoint_file",
    "checkpoint_interval",
    "log",
    "expect_explicit_explore",
    "location",
];

const FORBIDDEN_LOOM_CONTROL_FNS: &[&str] = &["stop_exploring", "skip_branch", "explore"];

const FORBIDDEN_LOOM_ESCAPE_IDENTS: &[&str] = &[
    "lazy_static",
    "thread_local",
    "exit",
    "abort",
    "forget",
    "black_box",
    "leak",
    "panic_any",
    "resume_unwind",
    "set_hook",
    "new_cancelled",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DropRoots {
    bits: u64,
    overflow: bool,
}

impl DropRoots {
    const EMPTY: Self = Self {
        bits: 0,
        overflow: false,
    };

    fn singleton(root_id: u32) -> Self {
        if root_id < 64 {
            Self {
                bits: 1u64 << root_id,
                overflow: false,
            }
        } else {
            Self {
                bits: 0,
                overflow: true,
            }
        }
    }

    fn union(self, other: Self) -> Self {
        Self {
            bits: self.bits | other.bits,
            overflow: self.overflow || other.overflow,
        }
    }

    fn is_empty(self) -> bool {
        self.bits == 0 && !self.overflow
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoomValKind {
    CancelToken {
        root_id: u32,
        node_id: u32,
        is_child: bool,
    },
    CancelledFuture {
        root_id: u32,
        node_id: u32,
        fut_id: u32,
    },
    /// Opaque wrapper/container (`Some`, `Ok`, `Err`, `Poll::Ready`, branch merge, etc.) that owns
    /// one or more drop-bearing child tokens or `Cancelled` futures for `DropRoots`.
    OwnedDrop(DropRoots),
}

impl LoomValKind {
    fn drop_roots(self) -> DropRoots {
        match self {
            Self::CancelToken {
                root_id,
                is_child: true,
                ..
            }
            | Self::CancelledFuture { root_id, .. } => DropRoots::singleton(root_id),
            Self::OwnedDrop(roots) => roots,
            Self::CancelToken {
                is_child: false, ..
            } => DropRoots::EMPTY,
        }
    }

    fn into_var_kind(self) -> LoomVarKind {
        match self {
            Self::CancelToken {
                root_id,
                node_id,
                is_child,
            } => LoomVarKind::CancelToken {
                root_id,
                node_id,
                is_child,
                owned: true,
            },
            Self::CancelledFuture {
                root_id,
                node_id,
                fut_id,
            } => LoomVarKind::CancelledFuture {
                root_id,
                node_id,
                fut_id,
                owned: true,
            },
            Self::OwnedDrop(roots) => LoomVarKind::OwnedDrop(roots),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObsKind {
    Reason,
    IsCancelled,
    LiveChildren,
    LiveWakers,
    BlockOn,
    Poll,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoomConstKind {
    Bool(bool),
    Int,
    CancelReason,
    SomeCancelReason,
    NoneOption,
    PollPending,
    PollReadyConst,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ObsOrigin {
    root_id: u32,
    node_id: u32,
    obs_id: u32,
    obs_kind: ObsKind,
    observed_epoch: Option<u32>,
    cancel_seq: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObsValue {
    /// Direct, untransformed value returned by an observation method (or `.clone()` thereof).
    Raw(ObsOrigin),
    /// Single `!` applied strictly to `Raw` of `ObsKind::IsCancelled`.
    NegatedBool(ObsOrigin),
    /// Positive equality `Raw(origin) == Const(ck)` (or bounded `<= 3` `||` disjunction on the
    /// exact same static observation when `or_eligible == true`).
    EqConcrete {
        origin: ObsOrigin,
        /// `true` ONLY for `(ObsKind::Reason, SomeCancelReason)` and
        /// `(ObsKind::BlockOn, CancelReason)` (excludes `None`, `Bool`, `Int`, and `Poll`).
        or_eligible: bool,
        /// `true` iff this asserts a positive cancelled outcome (`SomeCancelReason`,
        /// `CancelReason`, or `Bool(true)`).
        positive_cancel: bool,
        disjuncts: u8,
    },
    /// Allowlisted observation method (`.is_some()`, `.is_none()`, `.is_pending()`, `.is_ready()`)
    /// applied strictly to `Raw(origin)`. Retains `origin` so self-tautologies hit
    /// `are_same_static_obs`.
    MethodBoolPred {
        origin: ObsOrigin,
        positive_cancel: bool,
    },
    /// Non-creditable provenance carrier for `!=`, `obs1 == obs2`, `&&`, `!pred`, `pred == x`,
    /// or `raw == non_const`. NEVER credits `has_nontrivial_assert` or `note_asserted_epoch`,
    /// NEVER resets to `EqConcrete`, and NEVER erases `origin` to `Other`.
    DerivedPred(ObsOrigin),
}

impl ObsValue {
    fn origin(self) -> ObsOrigin {
        match self {
            Self::Raw(o)
            | Self::NegatedBool(o)
            | Self::EqConcrete { origin: o, .. }
            | Self::MethodBoolPred { origin: o, .. }
            | Self::DerivedPred(o) => o,
        }
    }
}

fn is_compatible_const(obs_kind: ObsKind, ck: LoomConstKind) -> bool {
    matches!(
        (obs_kind, ck),
        (
            ObsKind::Reason,
            LoomConstKind::SomeCancelReason | LoomConstKind::NoneOption
        ) | (ObsKind::BlockOn, LoomConstKind::CancelReason)
            | (
                ObsKind::LiveChildren | ObsKind::LiveWakers,
                LoomConstKind::Int
            )
            | (ObsKind::IsCancelled, LoomConstKind::Bool(_))
            | (
                ObsKind::Poll,
                LoomConstKind::PollPending | LoomConstKind::PollReadyConst
            )
    )
}

fn is_positive_cancel_const(ck: LoomConstKind) -> bool {
    matches!(
        ck,
        LoomConstKind::SomeCancelReason | LoomConstKind::CancelReason | LoomConstKind::Bool(true)
    )
}

fn are_same_static_obs(a: ObsOrigin, b: ObsOrigin) -> bool {
    if a.obs_id == b.obs_id {
        return true;
    }
    if a.root_id != b.root_id || a.node_id != b.node_id || a.observed_epoch != b.observed_epoch {
        return false;
    }
    let same_or_equiv_kind = a.obs_kind == b.obs_kind
        || matches!(
            (a.obs_kind, b.obs_kind),
            (ObsKind::Reason, ObsKind::IsCancelled) | (ObsKind::IsCancelled, ObsKind::Reason)
        );
    if !same_or_equiv_kind {
        return false;
    }
    // `cancel_seq` distinguishes pre-/post-cancel idempotency checks on `Reason`/`IsCancelled`
    // (Test #2 `root.cancel(Shutdown); assert_eq!(root.reason(), winner)`), whereas
    // `LiveChildren`/`LiveWakers` are unaffected by post-quiescent `cancel()` bumps.
    matches!(a.obs_kind, ObsKind::LiveChildren | ObsKind::LiveWakers)
        || a.cancel_seq == b.cancel_seq
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoomVarKind {
    CancelToken {
        root_id: u32,
        node_id: u32,
        is_child: bool,
        owned: bool,
    },
    CancelledFuture {
        root_id: u32,
        node_id: u32,
        fut_id: u32,
        owned: bool,
    },
    JoinHandle {
        output: Option<LoomValKind>,
        spawn_id: Option<usize>,
    },
    JoinResult {
        output: Option<LoomValKind>,
        asserted_ok: bool,
    },
    CancelObservation(ObsValue),
    Const(LoomConstKind),
    /// Opaque wrapper/container owning drop-bearing child tokens or `Cancelled` futures.
    OwnedDrop(DropRoots),
    Other,
}

impl LoomVarKind {
    fn drop_roots(self) -> DropRoots {
        match self {
            Self::CancelToken {
                root_id,
                is_child: true,
                owned: true,
                ..
            }
            | Self::CancelledFuture {
                root_id,
                owned: true,
                ..
            } => DropRoots::singleton(root_id),
            Self::OwnedDrop(roots) => roots,
            Self::JoinResult {
                output: Some(val), ..
            } => val.drop_roots(),
            _ => DropRoots::EMPTY,
        }
    }

    fn from_drop_roots(roots: DropRoots) -> Self {
        if roots.is_empty() {
            Self::Other
        } else {
            Self::OwnedDrop(roots)
        }
    }

    fn to_val_kind(self) -> Option<LoomValKind> {
        match self {
            Self::CancelToken {
                root_id,
                node_id,
                is_child,
                owned: true,
            } => Some(LoomValKind::CancelToken {
                root_id,
                node_id,
                is_child,
            }),
            Self::CancelledFuture {
                root_id,
                node_id,
                fut_id,
                owned: true,
            } => Some(LoomValKind::CancelledFuture {
                root_id,
                node_id,
                fut_id,
            }),
            Self::OwnedDrop(roots) if !roots.is_empty() => Some(LoomValKind::OwnedDrop(roots)),
            Self::JoinResult {
                output: Some(val), ..
            } => {
                let roots = val.drop_roots();
                (!roots.is_empty()).then_some(LoomValKind::OwnedDrop(roots))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoomWorkOp {
    ChildToken,
    BlockOn,
    Poll,
    DropChild,
    DropFuture,
}

#[derive(Default)]
struct RootCausalState {
    overlap_epoch: u32,
    max_asserted_epoch: u32,
    /// Set when ANY post-join main-thread state mutation occurs on `root_id` while
    /// `overlap_epoch > 0` and zero active spawns touch `root_id`. Cleared ONLY when a new
    /// genuine concurrent overlap bumps `overlap_epoch`.
    quiescent_epoch_invalidated: bool,
    cancel_seq: u32,
    nodes_with_child_token: BTreeSet<u32>,
    nodes_with_registered_waker: BTreeSet<u32>,
    cancel_overlap_epoch_by_node: BTreeMap<u32, u32>,
    child_or_drop_overlap_epoch_by_node: BTreeMap<u32, u32>,
    waker_overlap_epoch_by_node: BTreeMap<u32, u32>,
}

#[derive(Clone, Debug, Default)]
struct RootNodeOps {
    /// Populated ONLY when `self.unconditional == true` (positive credit only).
    unconditional_cancel_nodes: BTreeSet<u32>,
    /// Unconditional direct `CancelNode` touches (`child_token(n)`, `block_on(n)`, `poll(n)`,
    /// `drop(fut_on_n)`, `drop(child)` -> `{child}` plus `parent_of[child]` iff childless).
    direct_nodes: BTreeSet<u32>,
    child_token_nodes: BTreeSet<u32>,
    block_on_nodes: BTreeSet<u32>,
    polled_nodes: BTreeSet<u32>,
    dropped_child_nodes: BTreeSet<u32>,
    dropped_child_parent_nodes: BTreeSet<u32>,
    dropped_future_nodes: BTreeSet<u32>,
}

impl RootNodeOps {
    fn has_unconditional_work(&self) -> bool {
        !self.unconditional_cancel_nodes.is_empty() || !self.direct_nodes.is_empty()
    }
}

#[derive(Default)]
struct PairOverlap {
    cancel_nodes: BTreeSet<u32>,
    child_or_drop_nodes: BTreeSet<u32>,
    waker_nodes: BTreeSet<u32>,
    concurrent_cancel: bool,
    concurrent_child_token: bool,
    concurrent_block_on: bool,
    concurrent_drop: bool,
}

#[derive(Default)]
struct SpawnRecord {
    ops_by_root: BTreeMap<u32, RootNodeOps>,
    /// Conservative over-approximation (updated even when `!self.unconditional`): used ONLY for
    /// `completed_cancel_roots` / `has_pre_spawn_cancel`. NEVER grants positive credit.
    may_cancel_roots: BTreeSet<u32>,
    overlapped_roots: BTreeSet<u32>,
    joined: bool,
}

#[derive(Default)]
struct SpawnBuildState {
    ops_by_root: BTreeMap<u32, RootNodeOps>,
    may_cancel_roots: BTreeSet<u32>,
}

fn collect_pat_idents(pat: &Pat, out: &mut Vec<String>) {
    match pat {
        Pat::Ident(pi) => {
            out.push(normalize_ident(&pi.ident));
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_idents(sub, out);
            }
        }
        Pat::Or(po) => {
            for case in &po.cases {
                collect_pat_idents(case, out);
            }
        }
        Pat::Paren(pp) => collect_pat_idents(&pp.pat, out),
        Pat::Reference(pr) => collect_pat_idents(&pr.pat, out),
        Pat::Slice(ps) => {
            for elem in &ps.elems {
                collect_pat_idents(elem, out);
            }
        }
        Pat::Struct(ps) => {
            for fp in &ps.fields {
                collect_pat_idents(&fp.pat, out);
            }
        }
        Pat::Tuple(pt) => {
            for elem in &pt.elems {
                collect_pat_idents(elem, out);
            }
        }
        Pat::TupleStruct(pts) => {
            for elem in &pts.elems {
                collect_pat_idents(elem, out);
            }
        }
        Pat::Guard(pg) => collect_pat_idents(&pg.pat, out),
        Pat::Type(pt) => collect_pat_idents(&pt.pat, out),
        _ => {}
    }
}

fn unwrap_local_ident_pat(pat: &Pat) -> Option<&syn::PatIdent> {
    match pat {
        Pat::Ident(pi) => Some(pi),
        Pat::Paren(pp) => unwrap_local_ident_pat(&pp.pat),
        Pat::Type(pt) => unwrap_local_ident_pat(&pt.pat),
        _ => None,
    }
}

fn unwrap_ok_ident_pat(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Paren(pp) => unwrap_ok_ident_pat(&pp.pat),
        Pat::TupleStruct(pts) if pts.elems.len() == 1 => {
            let segs = path_segments_normalized(&pts.path);
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            let is_ok = matches!(
                refs.as_slice(),
                ["Ok"] | ["Result", "Ok"] | ["core", "result", "Result", "Ok"]
            );
            if is_ok {
                if let Pat::Ident(pi) = &pts.elems[0] {
                    if pi.subpat.is_none() && pi.by_ref.is_none() {
                        return Some(normalize_ident(&pi.ident));
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn unwrap_expr_parens(expr: &Expr) -> &Expr {
    match expr {
        Expr::Paren(p) => unwrap_expr_parens(&p.expr),
        Expr::Group(g) => unwrap_expr_parens(&g.expr),
        other => other,
    }
}

/// Fail-closed check that `expr` carries ZERO attributes across all 40 `syn 3.0.10` variants.
fn expr_attrs_empty(expr: &Expr) -> bool {
    match expr {
        Expr::Array(e) => e.attrs.is_empty(),
        Expr::Assign(e) => e.attrs.is_empty(),
        Expr::Async(e) => e.attrs.is_empty(),
        Expr::Await(e) => e.attrs.is_empty(),
        Expr::Binary(e) => e.attrs.is_empty(),
        Expr::Block(e) => e.attrs.is_empty(),
        Expr::Break(e) => e.attrs.is_empty(),
        Expr::Call(e) => e.attrs.is_empty(),
        Expr::Cast(e) => e.attrs.is_empty(),
        Expr::Closure(e) => e.attrs.is_empty(),
        Expr::Const(e) => e.attrs.is_empty(),
        Expr::Continue(e) => e.attrs.is_empty(),
        Expr::Field(e) => e.attrs.is_empty(),
        Expr::ForLoop(e) => e.attrs.is_empty(),
        Expr::Group(e) => e.attrs.is_empty(),
        Expr::If(e) => e.attrs.is_empty(),
        Expr::Index(e) => e.attrs.is_empty(),
        Expr::Infer(e) => e.attrs.is_empty(),
        Expr::Let(e) => e.attrs.is_empty(),
        Expr::Lit(e) => e.attrs.is_empty(),
        Expr::Loop(e) => e.attrs.is_empty(),
        Expr::Macro(e) => e.attrs.is_empty(),
        Expr::Match(e) => e.attrs.is_empty(),
        Expr::MethodCall(e) => e.attrs.is_empty(),
        Expr::Paren(e) => e.attrs.is_empty(),
        Expr::Path(e) => e.attrs.is_empty(),
        Expr::Range(e) => e.attrs.is_empty(),
        Expr::RawAddr(e) => e.attrs.is_empty(),
        Expr::Reference(e) => e.attrs.is_empty(),
        Expr::Repeat(e) => e.attrs.is_empty(),
        Expr::Return(e) => e.attrs.is_empty(),
        Expr::Struct(e) => e.attrs.is_empty(),
        Expr::Try(e) => e.attrs.is_empty(),
        Expr::TryBlock(e) => e.attrs.is_empty(),
        Expr::Tuple(e) => e.attrs.is_empty(),
        Expr::Unary(e) => e.attrs.is_empty(),
        Expr::Unsafe(e) => e.attrs.is_empty(),
        Expr::While(e) => e.attrs.is_empty(),
        Expr::Yield(e) => e.attrs.is_empty(),
        _ => false,
    }
}

fn unwrap_expr_parens_checked(expr: &Expr) -> Option<&Expr> {
    match expr {
        Expr::Paren(p) => {
            if !p.attrs.is_empty() {
                return None;
            }
            unwrap_expr_parens_checked(&p.expr)
        }
        Expr::Group(g) => {
            if !g.attrs.is_empty() {
                return None;
            }
            unwrap_expr_parens_checked(&g.expr)
        }
        other => {
            if !expr_attrs_empty(other) {
                return None;
            }
            Some(other)
        }
    }
}

fn expr_is_mut_ref(expr: &Expr) -> bool {
    matches!(
        unwrap_expr_parens(expr),
        Expr::Reference(r) if r.mutability.is_some()
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LoomVarBinding {
    kind: LoomVarKind,
    immutable: bool,
}

struct LoomClosureEvaluator {
    facts: LoomClosureFacts,
    env_stack: Vec<BTreeMap<String, LoomVarBinding>>,
    shadowed_drops_stack: Vec<Vec<LoomVarKind>>,
    next_root_id: u32,
    next_node_id: u32,
    next_fut_id: u32,
    next_obs_id: u32,
    parent_of: BTreeMap<u32, u32>,
    shared_node_ids: BTreeSet<u32>,
    registered_future_ids: BTreeSet<u32>,
    root_state: BTreeMap<u32, RootCausalState>,
    spawns: Vec<SpawnRecord>,
    active_spawns: Vec<usize>,
    spawn_stack: Vec<SpawnBuildState>,
    completed_cancel_roots: BTreeSet<u32>,
    total_unjoined_spawns: usize,
    unconditional: bool,
}

impl LoomClosureEvaluator {
    fn new() -> Self {
        Self {
            facts: LoomClosureFacts::default(),
            env_stack: vec![BTreeMap::new()],
            shadowed_drops_stack: vec![Vec::new()],
            next_root_id: 0,
            next_node_id: 0,
            next_fut_id: 0,
            next_obs_id: 0,
            parent_of: BTreeMap::new(),
            shared_node_ids: BTreeSet::new(),
            registered_future_ids: BTreeSet::new(),
            root_state: BTreeMap::new(),
            spawns: Vec::new(),
            active_spawns: Vec::new(),
            spawn_stack: Vec::new(),
            completed_cancel_roots: BTreeSet::new(),
            total_unjoined_spawns: 0,
            unconditional: true,
        }
    }

    fn is_ancestor_or_eq(&self, anc: u32, mut cur: u32) -> bool {
        if cur == anc {
            return true;
        }
        let max_steps = self.parent_of.len();
        let mut steps = 0usize;
        while let Some(&parent) = self.parent_of.get(&cur) {
            if parent == anc {
                return true;
            }
            cur = parent;
            steps += 1;
            if steps > max_steps {
                break;
            }
        }
        false
    }

    fn node_hit_by_ops(&self, node_id: u32, other: &RootNodeOps) -> bool {
        other.direct_nodes.contains(&node_id)
            || other
                .unconditional_cancel_nodes
                .iter()
                .any(|&c| self.is_ancestor_or_eq(c, node_id))
    }

    fn compute_root_ops_overlap(&self, a: &RootNodeOps, b: &RootNodeOps) -> Option<PairOverlap> {
        let mut ov = PairOverlap::default();
        let mut intersected = false;

        // 1. Direct ∩ Direct
        for &d in &a.direct_nodes {
            if b.direct_nodes.contains(&d) {
                intersected = true;
            }
        }

        // 2. `a` Cancel vs `b` Direct
        for &c in &a.unconditional_cancel_nodes {
            for &d in &b.direct_nodes {
                if self.is_ancestor_or_eq(c, d) {
                    intersected = true;
                    ov.cancel_nodes.insert(d);
                    ov.concurrent_cancel = true;
                }
            }
        }

        // 3. `b` Cancel vs `a` Direct
        for &c in &b.unconditional_cancel_nodes {
            for &d in &a.direct_nodes {
                if self.is_ancestor_or_eq(c, d) {
                    intersected = true;
                    ov.cancel_nodes.insert(d);
                    ov.concurrent_cancel = true;
                }
            }
        }

        // 4. `a` Cancel vs `b` Cancel (deeper node = exact root of Subtree(ca) ∩ Subtree(cb))
        for &ca in &a.unconditional_cancel_nodes {
            for &cb in &b.unconditional_cancel_nodes {
                if self.is_ancestor_or_eq(ca, cb) {
                    intersected = true;
                    ov.cancel_nodes.insert(cb);
                    ov.concurrent_cancel = true;
                } else if self.is_ancestor_or_eq(cb, ca) {
                    intersected = true;
                    ov.cancel_nodes.insert(ca);
                    ov.concurrent_cancel = true;
                }
            }
        }

        if !intersected {
            return None;
        }

        // 5. Attribute ONLY actually colliding non-cancel operations from both sides
        //    (blocks piggybacking an uncontested op inside an overlapping spawn).
        for (side, partner) in [(a, b), (b, a)] {
            for &n in &side.child_token_nodes {
                if self.node_hit_by_ops(n, partner) {
                    ov.child_or_drop_nodes.insert(n);
                    ov.concurrent_child_token = true;
                }
            }
            for &p in &side.dropped_child_parent_nodes {
                if self.node_hit_by_ops(p, partner) {
                    ov.child_or_drop_nodes.insert(p);
                    ov.concurrent_drop = true;
                }
            }
            for &c in &side.dropped_child_nodes {
                if self.node_hit_by_ops(c, partner) {
                    ov.concurrent_drop = true;
                }
            }
            for &n in &side.dropped_future_nodes {
                if self.node_hit_by_ops(n, partner) {
                    ov.waker_nodes.insert(n);
                    ov.concurrent_drop = true;
                }
            }
            for &n in &side.block_on_nodes {
                if self.node_hit_by_ops(n, partner) {
                    ov.waker_nodes.insert(n);
                    ov.concurrent_block_on = true;
                }
            }
            for &n in &side.polled_nodes {
                if self.node_hit_by_ops(n, partner) {
                    ov.waker_nodes.insert(n);
                }
            }
        }

        Some(ov)
    }

    fn apply_pair_overlap(&mut self, root_id: u32, epoch: u32, ov: &PairOverlap) {
        let st = self.root_state.entry(root_id).or_default();
        for &n in &ov.cancel_nodes {
            st.cancel_overlap_epoch_by_node.insert(n, epoch);
        }
        for &n in &ov.child_or_drop_nodes {
            st.child_or_drop_overlap_epoch_by_node.insert(n, epoch);
        }
        for &n in &ov.waker_nodes {
            st.waker_overlap_epoch_by_node.insert(n, epoch);
        }
        if ov.concurrent_cancel {
            self.facts.used_concurrent_cancel = true;
        }
        if ov.concurrent_child_token {
            self.facts.used_concurrent_child_token = true;
        }
        if ov.concurrent_block_on {
            self.facts.used_concurrent_block_on = true;
        }
        if ov.concurrent_drop {
            self.facts.used_concurrent_drop = true;
        }
    }

    fn populate_work_op_nodes(
        &self,
        ops: &mut RootNodeOps,
        root_id: u32,
        node_id: u32,
        op: LoomWorkOp,
    ) {
        match op {
            LoomWorkOp::ChildToken => {
                ops.direct_nodes.insert(node_id);
                ops.child_token_nodes.insert(node_id);
            }
            LoomWorkOp::BlockOn => {
                ops.direct_nodes.insert(node_id);
                ops.block_on_nodes.insert(node_id);
            }
            LoomWorkOp::Poll => {
                ops.direct_nodes.insert(node_id);
                ops.polled_nodes.insert(node_id);
            }
            LoomWorkOp::DropFuture => {
                ops.direct_nodes.insert(node_id);
                ops.dropped_future_nodes.insert(node_id);
            }
            LoomWorkOp::DropChild => {
                ops.direct_nodes.insert(node_id);
                ops.dropped_child_nodes.insert(node_id);
                // Only childless nodes drop their final strong `Arc` and run `detach_from_parent`;
                // intermediate nodes with a live descendant (`mid -> leaf`) remain held by the
                // child's strong `parent: Option<Arc<CancelNode>>` pointer.
                let has_own_child = self
                    .root_state
                    .get(&root_id)
                    .is_some_and(|st| st.nodes_with_child_token.contains(&node_id));
                if !has_own_child {
                    if let Some(&parent_node) = self.parent_of.get(&node_id) {
                        ops.direct_nodes.insert(parent_node);
                        ops.dropped_child_parent_nodes.insert(parent_node);
                    }
                }
            }
        }
    }

    fn alloc_root_id(&mut self) -> u32 {
        let id = self.next_root_id;
        self.next_root_id = self.next_root_id.saturating_add(1);
        id
    }

    fn alloc_node_id(&mut self) -> u32 {
        let id = self.next_node_id;
        self.next_node_id = self.next_node_id.saturating_add(1);
        id
    }

    fn alloc_fut_id(&mut self) -> u32 {
        let id = self.next_fut_id;
        self.next_fut_id = self.next_fut_id.saturating_add(1);
        id
    }

    fn alloc_obs_id(&mut self) -> u32 {
        let id = self.next_obs_id;
        self.next_obs_id = self.next_obs_id.saturating_add(1);
        id
    }

    fn current_cancel_seq(&self, root_id: u32) -> u32 {
        self.root_state.get(&root_id).map_or(0, |st| st.cancel_seq)
    }

    fn bump_overlap_epoch(&mut self, root_id: u32) -> u32 {
        let st = self.root_state.entry(root_id).or_default();
        st.overlap_epoch = st.overlap_epoch.saturating_add(1);
        st.quiescent_epoch_invalidated = false;
        st.overlap_epoch
    }

    fn note_asserted_epoch(&mut self, root_id: u32, epoch: u32) {
        let st = self.root_state.entry(root_id).or_default();
        if epoch > st.max_asserted_epoch {
            st.max_asserted_epoch = epoch;
        }
    }

    fn invalidate_quiescent_if_post_join(&mut self, root_id: u32) {
        if !self.spawn_stack.is_empty() {
            return;
        }
        let has_active = self
            .active_spawns
            .iter()
            .any(|&sid| self.spawns[sid].ops_by_root.contains_key(&root_id));
        if !has_active {
            if let Some(st) = self.root_state.get_mut(&root_id) {
                if st.overlap_epoch > 0 {
                    st.quiescent_epoch_invalidated = true;
                }
            }
        }
    }

    fn invalidate_drop_roots(&mut self, roots: DropRoots) {
        if roots.is_empty() {
            return;
        }
        if roots.overflow {
            let all_ids: Vec<u32> = self.root_state.keys().copied().collect();
            for root_id in all_ids {
                self.invalidate_quiescent_if_post_join(root_id);
            }
            return;
        }
        let mut bits = roots.bits;
        while bits != 0 {
            let root_id = bits.trailing_zeros();
            self.invalidate_quiescent_if_post_join(root_id);
            bits &= bits - 1;
        }
    }

    fn note_potential_post_join_drop(&mut self, kind: LoomVarKind) {
        self.invalidate_drop_roots(kind.drop_roots());
    }

    fn can_credit_root_epoch(&self, origin: ObsOrigin, positive_cancel: bool) -> bool {
        let Some(ep) = origin.observed_epoch else {
            return false;
        };
        let Some(st) = self.root_state.get(&origin.root_id) else {
            return false;
        };
        match origin.obs_kind {
            ObsKind::Reason | ObsKind::IsCancelled => {
                positive_cancel
                    && st
                        .cancel_overlap_epoch_by_node
                        .iter()
                        .any(|(&cancel_node, &node_ep)| {
                            node_ep == ep && self.is_ancestor_or_eq(cancel_node, origin.node_id)
                        })
            }
            ObsKind::BlockOn => {
                st.cancel_overlap_epoch_by_node
                    .iter()
                    .any(|(&cancel_node, &node_ep)| {
                        node_ep == ep && self.is_ancestor_or_eq(cancel_node, origin.node_id)
                    })
            }
            ObsKind::LiveChildren => {
                st.nodes_with_child_token.contains(&origin.node_id)
                    && st.child_or_drop_overlap_epoch_by_node.get(&origin.node_id) == Some(&ep)
            }
            ObsKind::LiveWakers => {
                st.nodes_with_registered_waker.contains(&origin.node_id)
                    && st.waker_overlap_epoch_by_node.get(&origin.node_id) == Some(&ep)
            }
            ObsKind::Poll => false,
        }
    }

    /// Returns the active overlap epoch for non-blocking main-thread observations ONLY when
    /// running on the main thread, zero unjoined spawns touching `root_id` remain (quiescent
    /// post-join state), AND no post-join main-thread mutation has invalidated the epoch.
    fn current_quiescent_main_epoch(&self, root_id: u32) -> Option<u32> {
        if !self.spawn_stack.is_empty() {
            return None;
        }
        if self
            .active_spawns
            .iter()
            .any(|&sid| self.spawns[sid].ops_by_root.contains_key(&root_id))
        {
            return None;
        }
        self.root_state
            .get(&root_id)
            .filter(|st| st.overlap_epoch > 0 && !st.quiescent_epoch_invalidated)
            .map(|st| st.overlap_epoch)
    }

    /// Returns the active overlap epoch for causal main-thread `loom::future::block_on(...)`
    /// observations ONLY while `root_id` has not yet been completed-cancelled AND at least one
    /// unjoined spawn unconditionally cancels `target_node_id` (or an ancestor of it).
    fn current_blocking_main_epoch(&self, root_id: u32, target_node_id: u32) -> Option<u32> {
        if !self.spawn_stack.is_empty() || self.completed_cancel_roots.contains(&root_id) {
            return None;
        }
        let has_active_canceller = self.active_spawns.iter().any(|&sid| {
            self.spawns[sid]
                .ops_by_root
                .get(&root_id)
                .is_some_and(|ops| {
                    ops.unconditional_cancel_nodes
                        .iter()
                        .any(|&c| self.is_ancestor_or_eq(c, target_node_id))
                })
        });
        if !has_active_canceller {
            return None;
        }
        self.root_state
            .get(&root_id)
            .map(|st| st.overlap_epoch)
            .filter(|&e| e > 0)
    }

    fn is_bound(&self, name: &str) -> bool {
        self.env_stack.iter().rev().any(|f| f.contains_key(name))
    }

    fn push_scope(&mut self) {
        self.env_stack.push(BTreeMap::new());
        self.shadowed_drops_stack.push(Vec::new());
    }

    fn pop_scope(&mut self) {
        let popped = self.env_stack.pop();
        let popped_shadowed = self.shadowed_drops_stack.pop();
        if self.spawn_stack.is_empty() && !self.env_stack.is_empty() {
            if let Some(frame) = popped {
                for binding in frame.values() {
                    self.note_potential_post_join_drop(binding.kind);
                }
            }
            if let Some(shadowed) = popped_shadowed {
                for kind in shadowed {
                    self.note_potential_post_join_drop(kind);
                }
            }
        }
    }

    fn lookup(&self, name: &str) -> LoomVarKind {
        for frame in self.env_stack.iter().rev() {
            if let Some(binding) = frame.get(name) {
                return binding.kind;
            }
        }
        LoomVarKind::Other
    }

    fn bind_with_mut(&mut self, name: String, kind: LoomVarKind, immutable: bool) {
        if let Some(frame) = self.env_stack.last_mut() {
            if let Some(prev) = frame.insert(name, LoomVarBinding { kind, immutable }) {
                if let Some(shadowed) = self.shadowed_drops_stack.last_mut() {
                    shadowed.push(prev.kind);
                }
            }
        }
    }

    fn bind(&mut self, name: String, kind: LoomVarKind) {
        self.bind_with_mut(name, kind, true);
    }

    fn update_existing(&mut self, name: &str, kind: LoomVarKind) {
        for frame in self.env_stack.iter_mut().rev() {
            if let Some(slot) = frame.get_mut(name) {
                slot.kind = kind;
                slot.immutable = false;
                return;
            }
        }
    }

    fn mark_join_result_asserted_ok(&mut self, name: &str) {
        if !self.unconditional {
            return;
        }
        for frame in self.env_stack.iter_mut().rev() {
            if let Some(slot) = frame.get_mut(name) {
                if slot.immutable {
                    if let LoomVarKind::JoinResult { asserted_ok, .. } = &mut slot.kind {
                        *asserted_ok = true;
                    }
                }
                return;
            }
        }
    }

    fn bind_pat_with_kind(&mut self, pat: &Pat, kind: LoomVarKind) {
        let mut names = Vec::new();
        collect_pat_idents(pat, &mut names);
        for name in names {
            self.bind_with_mut(name, kind, false);
        }
    }

    fn record_node_work_op(&mut self, root_id: u32, node_id: u32, op: LoomWorkOp) {
        if !self.spawn_stack.is_empty() {
            if !self.unconditional {
                return;
            }
            let mut delta = RootNodeOps::default();
            self.populate_work_op_nodes(&mut delta, root_id, node_id, op);
            if let Some(top) = self.spawn_stack.last_mut() {
                let entry = top.ops_by_root.entry(root_id).or_default();
                entry.direct_nodes.extend(delta.direct_nodes);
                entry.child_token_nodes.extend(delta.child_token_nodes);
                entry.block_on_nodes.extend(delta.block_on_nodes);
                entry.polled_nodes.extend(delta.polled_nodes);
                entry.dropped_child_nodes.extend(delta.dropped_child_nodes);
                entry
                    .dropped_child_parent_nodes
                    .extend(delta.dropped_child_parent_nodes);
                entry
                    .dropped_future_nodes
                    .extend(delta.dropped_future_nodes);
            }
            return;
        }
        if !self.unconditional || self.completed_cancel_roots.contains(&root_id) {
            self.invalidate_quiescent_if_post_join(root_id);
            return;
        }
        let mut main_ops = RootNodeOps::default();
        self.populate_work_op_nodes(&mut main_ops, root_id, node_id, op);
        let mut overlaps: Vec<(usize, PairOverlap)> = Vec::new();
        for &sid in &self.active_spawns {
            if let Some(other_ops) = self.spawns[sid].ops_by_root.get(&root_id) {
                if let Some(ov) = self.compute_root_ops_overlap(&main_ops, other_ops) {
                    overlaps.push((sid, ov));
                }
            }
        }
        if overlaps.is_empty() {
            self.invalidate_quiescent_if_post_join(root_id);
            return;
        }
        let ep = self.bump_overlap_epoch(root_id);
        for (sid, ov) in overlaps {
            self.spawns[sid].overlapped_roots.insert(root_id);
            self.apply_pair_overlap(root_id, ep, &ov);
        }
    }

    fn record_cancel_on_node(&mut self, root_id: u32, node_id: u32) {
        if let Some(top) = self.spawn_stack.last_mut() {
            // Even conditional cancellation inside a spawn conservatively marks `may_cancel_roots`
            // (used ONLY for `completed_cancel_roots` / `has_pre_spawn_cancel`), whereas ONLY
            // unconditional cancellation enters `unconditional_cancel_nodes` for positive credit.
            top.may_cancel_roots.insert(root_id);
            if self.unconditional {
                top.ops_by_root
                    .entry(root_id)
                    .or_default()
                    .unconditional_cancel_nodes
                    .insert(node_id);
                self.facts.has_state_or_creation_op = true;
                self.facts.used_cancel = true;
            }
            return;
        }
        // Main-thread `cancel()` on `(root_id, node_id)`:
        {
            let st = self.root_state.entry(root_id).or_default();
            st.cancel_seq = st.cancel_seq.saturating_add(1);
        }
        let mut main_ops = RootNodeOps::default();
        main_ops.unconditional_cancel_nodes.insert(node_id);
        let mut overlaps: Vec<(usize, PairOverlap)> = Vec::new();
        for &sid in &self.active_spawns {
            if let Some(other_ops) = self.spawns[sid].ops_by_root.get(&root_id) {
                if let Some(ov) = self.compute_root_ops_overlap(&main_ops, other_ops) {
                    overlaps.push((sid, ov));
                }
            }
        }
        let has_live_overlap = !overlaps.is_empty();
        let had_prior_overlap = self
            .root_state
            .get(&root_id)
            .is_some_and(|st| st.overlap_epoch > 0);
        if has_live_overlap && self.unconditional && !self.completed_cancel_roots.contains(&root_id)
        {
            let ep = self.bump_overlap_epoch(root_id);
            for (sid, ov) in overlaps {
                self.spawns[sid].overlapped_roots.insert(root_id);
                self.apply_pair_overlap(root_id, ep, &ov);
            }
            self.facts.has_state_or_creation_op = true;
            self.facts.used_cancel = true;
        } else if !has_live_overlap && !had_prior_overlap {
            // Main thread cancelled `root_id` with no live overlapping thread AND before any
            // genuine concurrent overlap occurred on `root_id`.
            self.facts.has_pre_spawn_cancel = true;
        } else {
            if !has_live_overlap {
                self.invalidate_quiescent_if_post_join(root_id);
            }
            if self.unconditional {
                self.facts.has_state_or_creation_op = true;
                self.facts.used_cancel = true;
            }
        }
        // Once main-thread `cancel()` runs on `root_id`, `root_id` is permanently cancelled for
        // any subsequent `thread::spawn` (closing post-dummy-join pre-cancel bypasses).
        self.completed_cancel_roots.insert(root_id);
    }

    fn make_obs(
        &mut self,
        root_id: u32,
        node_id: u32,
        obs_kind: ObsKind,
        observed_epoch: Option<u32>,
    ) -> LoomVarKind {
        let obs_id = self.alloc_obs_id();
        let cancel_seq = self.current_cancel_seq(root_id);
        LoomVarKind::CancelObservation(ObsValue::Raw(ObsOrigin {
            root_id,
            node_id,
            obs_id,
            obs_kind,
            observed_epoch,
            cancel_seq,
        }))
    }

    fn record_cancel_token_method(
        &mut self,
        root_id: u32,
        node_id: u32,
        is_child: bool,
        method: &str,
    ) -> LoomVarKind {
        match method {
            "clone" => {
                // Cloning increments `Arc<CancelNode>` strong count on `node_id` regardless of
                // reference aliases, block wrappers, or branches. Preserve `node_id` on the clone
                // so both sides share identity (blocking non-detaching drops AND clone self-eq).
                self.shared_node_ids.insert(node_id);
                LoomVarKind::CancelToken {
                    root_id,
                    node_id,
                    is_child,
                    owned: true,
                }
            }
            "cancel" => {
                self.record_cancel_on_node(root_id, node_id);
                LoomVarKind::Other
            }
            "child_token" => {
                // `child_token()` creates a distinct child `node_id` and records `parent_of`
                // without marking the parent's `node_id` as shared (preserving Test #10).
                let child_node_id = self.alloc_node_id();
                self.parent_of.insert(child_node_id, node_id);
                if self.unconditional {
                    self.facts.has_state_or_creation_op = true;
                    self.facts.used_child_token = true;
                    self.root_state
                        .entry(root_id)
                        .or_default()
                        .nodes_with_child_token
                        .insert(node_id);
                    self.record_node_work_op(root_id, node_id, LoomWorkOp::ChildToken);
                } else {
                    self.invalidate_quiescent_if_post_join(root_id);
                }
                LoomVarKind::CancelToken {
                    root_id,
                    node_id: child_node_id,
                    is_child: true,
                    owned: true,
                }
            }
            "cancelled_future" | "cancelled" => {
                // `Cancelled` holds `Arc::clone(&self.node)` (incrementing `node_id` strong count),
                // so mark `node_id` as shared; constructing the future registers NO waker until polled.
                self.shared_node_ids.insert(node_id);
                let fut_id = self.alloc_fut_id();
                LoomVarKind::CancelledFuture {
                    root_id,
                    node_id,
                    fut_id,
                    owned: true,
                }
            }
            "reason" => {
                if self.unconditional {
                    self.facts.has_observation_op = true;
                    self.facts.used_reason = true;
                    let ep = self.current_quiescent_main_epoch(root_id);
                    self.make_obs(root_id, node_id, ObsKind::Reason, ep)
                } else {
                    LoomVarKind::Other
                }
            }
            "is_cancelled" => {
                if self.unconditional {
                    self.facts.has_observation_op = true;
                    self.facts.used_is_cancelled = true;
                    let ep = self.current_quiescent_main_epoch(root_id);
                    self.make_obs(root_id, node_id, ObsKind::IsCancelled, ep)
                } else {
                    LoomVarKind::Other
                }
            }
            "live_child_count" => {
                if self.unconditional {
                    self.facts.has_observation_op = true;
                    self.facts.used_live_child_count = true;
                    let ep = self.current_quiescent_main_epoch(root_id);
                    self.make_obs(root_id, node_id, ObsKind::LiveChildren, ep)
                } else {
                    LoomVarKind::Other
                }
            }
            "live_waker_count" => {
                if self.unconditional {
                    self.facts.has_observation_op = true;
                    self.facts.used_live_waker_count = true;
                    let ep = self.current_quiescent_main_epoch(root_id);
                    self.make_obs(root_id, node_id, ObsKind::LiveWakers, ep)
                } else {
                    LoomVarKind::Other
                }
            }
            _ => LoomVarKind::Other,
        }
    }

    fn eval_block(&mut self, block: &Block) -> LoomVarKind {
        self.push_scope();
        let mut last_kind = LoomVarKind::Other;
        for stmt in &block.stmts {
            match stmt {
                syn::Stmt::Local(local) => {
                    if !local.attrs.is_empty() {
                        self.facts.has_forbidden_control_flow = true;
                    }
                    let init_kind = if let Some(init) = &local.init {
                        if expr_is_mut_ref(&init.expr) {
                            self.facts.has_forbidden_control_flow = true;
                        }
                        let k = self.eval_expr(&init.expr);
                        if let Some((_, diverge)) = &init.diverge {
                            self.facts.has_forbidden_control_flow = true;
                            let prev = self.unconditional;
                            self.unconditional = false;
                            let diverge_kind = self.eval_expr(diverge);
                            self.note_potential_post_join_drop(diverge_kind);
                            self.unconditional = prev;
                        }
                        k
                    } else {
                        LoomVarKind::Other
                    };
                    if let Some(pi) = unwrap_local_ident_pat(&local.pat) {
                        if pi.by_ref.is_some() || pi.subpat.is_some() {
                            self.facts.has_forbidden_control_flow = true;
                        }
                        let immutable = pi.mutability.is_none() && pi.by_ref.is_none();
                        self.bind_with_mut(normalize_ident(&pi.ident), init_kind, immutable);
                        if let Some((_, sub)) = &pi.subpat {
                            self.bind_pat_with_kind(
                                sub,
                                LoomVarKind::from_drop_roots(init_kind.drop_roots()),
                            );
                        }
                    } else {
                        self.note_potential_post_join_drop(init_kind);
                        self.bind_pat_with_kind(
                            &local.pat,
                            LoomVarKind::from_drop_roots(init_kind.drop_roots()),
                        );
                    }
                    last_kind = LoomVarKind::Other;
                }
                syn::Stmt::Item(_) => {
                    self.facts.has_forbidden_control_flow = true;
                    last_kind = LoomVarKind::Other;
                }
                syn::Stmt::Expr(expr, semi) => {
                    let k = self.eval_expr(expr);
                    last_kind = if semi.is_none() {
                        k
                    } else {
                        self.note_potential_post_join_drop(k);
                        LoomVarKind::Other
                    };
                }
                syn::Stmt::Macro(stmt_mac) => {
                    if !stmt_mac.attrs.is_empty() {
                        self.facts.has_forbidden_control_flow = true;
                    }
                    self.eval_macro(&stmt_mac.mac);
                    last_kind = LoomVarKind::Other;
                }
            }
        }
        self.pop_scope();
        last_kind
    }

    fn eval_macro(&mut self, mac: &syn::Macro) {
        let segs = path_segments_normalized(&mac.path);
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let leaf = match refs.as_slice() {
            [name @ ("assert" | "assert_eq" | "assert_ne")]
            | ["core", name @ ("assert" | "assert_eq" | "assert_ne")] => *name,
            _ => return,
        };

        let parts = split_top_level_commas(&mac.tokens);
        let checked_operands = if leaf == "assert" { 1 } else { 2 };
        let parsed: Vec<Option<Expr>> = parts
            .into_iter()
            .map(|ts| syn::parse2::<Expr>(ts).ok())
            .collect();
        let checked_ok = parsed.len() >= checked_operands
            && parsed[..checked_operands].iter().all(Option::is_some);

        if self.unconditional && checked_ok {
            self.facts.assert_count += 1;
        }
        let mut checked_kinds: Vec<LoomVarKind> = Vec::with_capacity(checked_operands);
        for (idx, maybe_expr) in parsed.into_iter().enumerate() {
            let Some(arg_expr) = maybe_expr else {
                if idx < checked_operands {
                    checked_kinds.push(LoomVarKind::Other);
                }
                continue;
            };
            if idx < checked_operands {
                let kind = self.eval_expr(&arg_expr);
                if expr_single_ident(&arg_expr).is_none() {
                    self.note_potential_post_join_drop(kind);
                }
                checked_kinds.push(kind);
                if self.unconditional && leaf == "assert" && idx == 0 {
                    if let Some(Expr::MethodCall(mc)) = unwrap_expr_parens_checked(&arg_expr) {
                        if normalize_ident(&mc.method) == "is_ok" && mc.args.is_empty() {
                            if let Some(var_name) = expr_single_ident(&mc.receiver) {
                                self.mark_join_result_asserted_ok(&var_name);
                            }
                        }
                    }
                }
            } else {
                // Panic format arguments only execute when the assertion FAILS; they MUST NEVER
                // credit unconditional semantic facts, spawns, joins, or observations.
                let prev = self.unconditional;
                self.unconditional = false;
                let kind = self.eval_expr(&arg_expr);
                if expr_single_ident(&arg_expr).is_none() {
                    self.note_potential_post_join_drop(kind);
                }
                self.unconditional = prev;
            }
        }
        if self.unconditional && checked_ok {
            let credited: Option<(ObsOrigin, bool)> = if leaf == "assert" {
                match checked_kinds.first().copied() {
                    Some(LoomVarKind::CancelObservation(ObsValue::Raw(o)))
                        if o.obs_kind == ObsKind::IsCancelled =>
                    {
                        Some((o, true))
                    }
                    Some(LoomVarKind::CancelObservation(ObsValue::NegatedBool(o))) => {
                        Some((o, false))
                    }
                    Some(LoomVarKind::CancelObservation(ObsValue::EqConcrete {
                        origin,
                        positive_cancel,
                        ..
                    })) => Some((origin, positive_cancel)),
                    Some(LoomVarKind::CancelObservation(ObsValue::MethodBoolPred {
                        origin,
                        positive_cancel,
                    })) => Some((origin, positive_cancel)),
                    _ => None,
                }
            } else if leaf == "assert_eq" {
                match (
                    checked_kinds.first().copied(),
                    checked_kinds.get(1).copied(),
                ) {
                    (
                        Some(LoomVarKind::CancelObservation(lhs)),
                        Some(LoomVarKind::CancelObservation(rhs)),
                    ) => {
                        if are_same_static_obs(lhs.origin(), rhs.origin()) {
                            self.facts.has_dead_branch = true;
                        }
                        // Relative obs-vs-obs equality (`assert_eq!(child.reason(), winner)`)
                        // is allowed as an auxiliary check when operands differ, but NEVER
                        // credits `has_nontrivial_assert` or `max_asserted_epoch`.
                        None
                    }
                    (
                        Some(LoomVarKind::CancelObservation(ObsValue::Raw(origin))),
                        Some(LoomVarKind::Const(ck)),
                    )
                    | (
                        Some(LoomVarKind::Const(ck)),
                        Some(LoomVarKind::CancelObservation(ObsValue::Raw(origin))),
                    ) if is_compatible_const(origin.obs_kind, ck) => {
                        Some((origin, is_positive_cancel_const(ck)))
                    }
                    _ => None,
                }
            } else {
                // `assert_ne!`: reject static self-inequality and NEVER credit concrete
                // post-overlap verification (an `!=` check passes even when `cancel()` is no-op).
                if let (
                    Some(LoomVarKind::CancelObservation(lhs)),
                    Some(LoomVarKind::CancelObservation(rhs)),
                ) = (
                    checked_kinds.first().copied(),
                    checked_kinds.get(1).copied(),
                ) {
                    if are_same_static_obs(lhs.origin(), rhs.origin()) {
                        self.facts.has_dead_branch = true;
                    }
                }
                None
            };
            if let Some((origin, positive_cancel)) = credited {
                self.facts.has_nontrivial_assert = true;
                if self.spawn_stack.is_empty() {
                    if let Some(ep) = origin.observed_epoch {
                        if self.can_credit_root_epoch(origin, positive_cancel) {
                            self.note_asserted_epoch(origin.root_id, ep);
                        }
                    }
                }
            }
        }
    }

    fn eval_expr(&mut self, expr: &Expr) -> LoomVarKind {
        if !expr_attrs_empty(expr) {
            self.facts.has_forbidden_control_flow = true;
        }
        match expr {
            Expr::Paren(p) => self.eval_expr(&p.expr),
            Expr::Group(g) => self.eval_expr(&g.expr),
            Expr::Lit(el) => match &el.lit {
                syn::Lit::Bool(lb) => LoomVarKind::Const(LoomConstKind::Bool(lb.value)),
                syn::Lit::Int(_) => LoomVarKind::Const(LoomConstKind::Int),
                _ => LoomVarKind::Other,
            },
            Expr::Reference(r) => {
                let is_ident = expr_single_ident(&r.expr).is_some();
                let inner = self.eval_expr(&r.expr);
                if r.mutability.is_some() {
                    // Only `&mut fut` (for `Pin::new(&mut fut)`) and `&mut cx` (`Other`, for
                    // `.poll(&mut cx)`) are permitted. Taking `&mut` of a `CancelToken`,
                    // `JoinHandle`, `JoinResult`, `OwnedDrop`, `Const`, or `CancelObservation`
                    // is forbidden & demoted.
                    if !matches!(
                        inner,
                        LoomVarKind::CancelledFuture { .. } | LoomVarKind::Other
                    ) {
                        if let Some(var_name) = expr_single_ident(&r.expr) {
                            self.update_existing(&var_name, LoomVarKind::Other);
                        }
                        self.note_potential_post_join_drop(inner);
                        self.facts.has_forbidden_control_flow = true;
                        return LoomVarKind::from_drop_roots(inner.drop_roots());
                    }
                }
                if !is_ident {
                    // Borrowing a temporary (`&t_child.join()`, `&Some(c)`, `&root.child_token()`)
                    // drops the temporary at statement end (or at scope exit if lifetime-extended).
                    self.note_potential_post_join_drop(inner);
                    return LoomVarKind::from_drop_roots(inner.drop_roots());
                }
                match inner {
                    LoomVarKind::CancelToken {
                        root_id,
                        node_id,
                        is_child,
                        ..
                    } => LoomVarKind::CancelToken {
                        root_id,
                        node_id,
                        is_child,
                        owned: false,
                    },
                    LoomVarKind::CancelledFuture {
                        root_id,
                        node_id,
                        fut_id,
                        ..
                    } => LoomVarKind::CancelledFuture {
                        root_id,
                        node_id,
                        fut_id,
                        owned: false,
                    },
                    LoomVarKind::OwnedDrop(_) | LoomVarKind::JoinResult { .. } => {
                        LoomVarKind::Other
                    }
                    other => other,
                }
            }
            Expr::Path(ep) => {
                let no_generics = ep.path.segments.iter().all(|s| s.arguments.is_empty());
                if ep.qself.is_none()
                    && ep.path.leading_colon.is_none()
                    && ep.path.segments.len() == 1
                {
                    let name = normalize_ident(&ep.path.segments[0].ident);
                    if !self.is_bound(&name)
                        && matches!(
                            name.as_str(),
                            "cancel" | "new_cancelled" | "spawn" | "model" | "block_on"
                        )
                    {
                        self.facts.has_forbidden_control_flow = true;
                    }
                    if !self.is_bound(&name) && no_generics && name == "None" {
                        return LoomVarKind::Const(LoomConstKind::NoneOption);
                    }
                    self.lookup(&name)
                } else {
                    if let Some(last) = ep.path.segments.last() {
                        let leaf = normalize_ident(&last.ident);
                        if matches!(
                            leaf.as_str(),
                            "cancel" | "new_cancelled" | "spawn" | "model" | "block_on"
                        ) {
                            self.facts.has_forbidden_control_flow = true;
                        }
                    }
                    if ep.qself.is_none() && ep.path.leading_colon.is_none() && no_generics {
                        let segs = path_segments_normalized(&ep.path);
                        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                        match refs.as_slice() {
                            ["Option", "None"] | ["core", "option", "Option", "None"] => {
                                return LoomVarKind::Const(LoomConstKind::NoneOption);
                            }
                            ["Poll", "Pending"] | ["core", "task", "Poll", "Pending"] => {
                                return LoomVarKind::Const(LoomConstKind::PollPending);
                            }
                            ["CancelReason", v]
                            | ["rx_ir", "CancelReason", v]
                            | ["rx_ir", "events", "CancelReason", v]
                                if matches!(
                                    *v,
                                    "UserAbort"
                                        | "Timeout"
                                        | "BudgetExhausted"
                                        | "ParentCancelled"
                                        | "Preempted"
                                        | "Shutdown"
                                ) =>
                            {
                                return LoomVarKind::Const(LoomConstKind::CancelReason);
                            }
                            _ => {}
                        }
                    }
                    LoomVarKind::Other
                }
            }
            Expr::Block(b) => {
                if b.label.is_some() {
                    self.facts.has_forbidden_control_flow = true;
                }
                self.eval_block(&b.block)
            }
            Expr::Assign(a) => {
                if expr_is_mut_ref(&a.right) {
                    self.facts.has_forbidden_control_flow = true;
                }
                let rhs = self.eval_expr(&a.right);
                if let Some(lhs_name) = expr_single_ident(&a.left) {
                    let old_kind = self.lookup(&lhs_name);
                    self.note_potential_post_join_drop(old_kind);
                    let next_kind = if self.unconditional {
                        rhs
                    } else {
                        self.note_potential_post_join_drop(rhs);
                        LoomVarKind::from_drop_roots(old_kind.drop_roots().union(rhs.drop_roots()))
                    };
                    self.update_existing(&lhs_name, next_kind);
                } else {
                    // Reject deref/field/index assignment (`*r = other`, `x.0 = ...`).
                    self.facts.has_forbidden_control_flow = true;
                    self.note_potential_post_join_drop(rhs);
                    let lhs = self.eval_expr(&a.left);
                    self.note_potential_post_join_drop(lhs);
                }
                LoomVarKind::Other
            }
            Expr::Unary(u) => {
                if matches!(u.op, syn::UnOp::Deref(_)) {
                    self.facts.has_forbidden_control_flow = true;
                    let inner = self.eval_expr(&u.expr);
                    self.note_potential_post_join_drop(inner);
                    return LoomVarKind::Other;
                }
                let inner = self.eval_expr(&u.expr);
                if expr_single_ident(&u.expr).is_none() {
                    self.note_potential_post_join_drop(inner);
                }
                if matches!(u.op, syn::UnOp::Not(_)) {
                    match inner {
                        LoomVarKind::Const(LoomConstKind::Bool(b)) => {
                            LoomVarKind::Const(LoomConstKind::Bool(!b))
                        }
                        LoomVarKind::CancelObservation(ObsValue::Raw(o))
                            if o.obs_kind == ObsKind::IsCancelled =>
                        {
                            LoomVarKind::CancelObservation(ObsValue::NegatedBool(o))
                        }
                        LoomVarKind::CancelObservation(other) => {
                            // Negating derived predicates (`!(r == A)`, `!(obs && !obs)`, `!!b`)
                            // never credits and retains `origin` for self-tautology detection.
                            LoomVarKind::CancelObservation(ObsValue::DerivedPred(other.origin()))
                        }
                        _ => LoomVarKind::Other,
                    }
                } else {
                    LoomVarKind::Other
                }
            }
            Expr::Binary(b) => {
                if !matches!(
                    b.op,
                    syn::BinOp::Eq(_) | syn::BinOp::Ne(_) | syn::BinOp::And(_) | syn::BinOp::Or(_)
                ) {
                    // Closed positive `BinOp` allowlist: reject bitwise `|`/`&`/`^`, arithmetic,
                    // ordering, and compound-assign operators inside loom model closures.
                    self.facts.has_forbidden_control_flow = true;
                    let left = self.eval_expr(&b.left);
                    let right = self.eval_expr(&b.right);
                    self.note_potential_post_join_drop(left);
                    self.note_potential_post_join_drop(right);
                    return LoomVarKind::Other;
                }
                let left = self.eval_expr(&b.left);
                if expr_single_ident(&b.left).is_none() {
                    self.note_potential_post_join_drop(left);
                }
                match b.op {
                    syn::BinOp::Or(_) => {
                        let prev = self.unconditional;
                        self.unconditional = false;
                        let right = self.eval_expr(&b.right);
                        if expr_single_ident(&b.right).is_none() {
                            self.note_potential_post_join_drop(right);
                        }
                        self.unconditional = prev;
                        if matches!(left, LoomVarKind::Const(LoomConstKind::Bool(true)))
                            || matches!(right, LoomVarKind::Const(LoomConstKind::Bool(true)))
                        {
                            self.facts.has_dead_branch = true;
                            return LoomVarKind::Const(LoomConstKind::Bool(true));
                        }
                        if let (
                            LoomVarKind::Const(LoomConstKind::Bool(la)),
                            LoomVarKind::Const(LoomConstKind::Bool(rb)),
                        ) = (left, right)
                        {
                            return LoomVarKind::Const(LoomConstKind::Bool(la || rb));
                        }
                        if let (
                            LoomVarKind::CancelObservation(lv),
                            LoomVarKind::CancelObservation(rv),
                        ) = (left, right)
                        {
                            if let (
                                ObsValue::EqConcrete {
                                    origin: lo,
                                    or_eligible: true,
                                    positive_cancel: true,
                                    disjuncts: dl,
                                },
                                ObsValue::EqConcrete {
                                    origin: ro,
                                    or_eligible: true,
                                    positive_cancel: true,
                                    disjuncts: dr,
                                },
                            ) = (lv, rv)
                            {
                                let total = dl.saturating_add(dr);
                                if are_same_static_obs(lo, ro)
                                    && lo.observed_epoch.is_some()
                                    && total <= 3
                                {
                                    return LoomVarKind::CancelObservation(ObsValue::EqConcrete {
                                        origin: lo,
                                        or_eligible: true,
                                        positive_cancel: true,
                                        disjuncts: total,
                                    });
                                }
                            }
                            if are_same_static_obs(lv.origin(), rv.origin()) {
                                self.facts.has_dead_branch = true;
                            }
                        }
                        LoomVarKind::Other
                    }
                    syn::BinOp::And(_) => {
                        let prev = self.unconditional;
                        self.unconditional = false;
                        let right = self.eval_expr(&b.right);
                        if expr_single_ident(&b.right).is_none() {
                            self.note_potential_post_join_drop(right);
                        }
                        self.unconditional = prev;
                        if matches!(left, LoomVarKind::Const(LoomConstKind::Bool(false)))
                            || matches!(right, LoomVarKind::Const(LoomConstKind::Bool(false)))
                        {
                            self.facts.has_dead_branch = true;
                            return LoomVarKind::Const(LoomConstKind::Bool(false));
                        }
                        if let (
                            LoomVarKind::Const(LoomConstKind::Bool(la)),
                            LoomVarKind::Const(LoomConstKind::Bool(rb)),
                        ) = (left, right)
                        {
                            return LoomVarKind::Const(LoomConstKind::Bool(la && rb));
                        }
                        match (left, right) {
                            (
                                LoomVarKind::CancelObservation(lv),
                                LoomVarKind::CancelObservation(rv),
                            ) => {
                                if are_same_static_obs(lv.origin(), rv.origin()) {
                                    self.facts.has_dead_branch = true;
                                }
                                LoomVarKind::CancelObservation(ObsValue::DerivedPred(lv.origin()))
                            }
                            (LoomVarKind::CancelObservation(v), _)
                            | (_, LoomVarKind::CancelObservation(v)) => {
                                LoomVarKind::CancelObservation(ObsValue::DerivedPred(v.origin()))
                            }
                            _ => LoomVarKind::Other,
                        }
                    }
                    syn::BinOp::Eq(_) | syn::BinOp::Ne(_) => {
                        let right = self.eval_expr(&b.right);
                        if expr_single_ident(&b.right).is_none() {
                            self.note_potential_post_join_drop(right);
                        }
                        let is_eq = matches!(b.op, syn::BinOp::Eq(_));
                        match (left, right) {
                            (
                                LoomVarKind::Const(LoomConstKind::Bool(la)),
                                LoomVarKind::Const(LoomConstKind::Bool(rb)),
                            ) => LoomVarKind::Const(LoomConstKind::Bool(if is_eq {
                                la == rb
                            } else {
                                la != rb
                            })),
                            (
                                LoomVarKind::CancelObservation(lv),
                                LoomVarKind::CancelObservation(rv),
                            ) => {
                                if are_same_static_obs(lv.origin(), rv.origin()) {
                                    self.facts.has_dead_branch = true;
                                    LoomVarKind::Other
                                } else {
                                    LoomVarKind::CancelObservation(ObsValue::DerivedPred(
                                        lv.origin(),
                                    ))
                                }
                            }
                            (
                                LoomVarKind::CancelObservation(ObsValue::Raw(origin)),
                                LoomVarKind::Const(ck),
                            )
                            | (
                                LoomVarKind::Const(ck),
                                LoomVarKind::CancelObservation(ObsValue::Raw(origin)),
                            ) if is_eq && is_compatible_const(origin.obs_kind, ck) => {
                                let or_eligible = matches!(
                                    (origin.obs_kind, ck),
                                    (ObsKind::Reason, LoomConstKind::SomeCancelReason)
                                        | (ObsKind::BlockOn, LoomConstKind::CancelReason)
                                );
                                let positive_cancel = is_positive_cancel_const(ck);
                                LoomVarKind::CancelObservation(ObsValue::EqConcrete {
                                    origin,
                                    or_eligible,
                                    positive_cancel,
                                    disjuncts: 1,
                                })
                            }
                            (LoomVarKind::CancelObservation(v), _)
                            | (_, LoomVarKind::CancelObservation(v)) => {
                                LoomVarKind::CancelObservation(ObsValue::DerivedPred(v.origin()))
                            }
                            _ => LoomVarKind::Other,
                        }
                    }
                    _ => LoomVarKind::Other,
                }
            }
            Expr::If(node) => {
                // Proven-`Ok` unconditional unwrap: `assert!(res.is_ok()); if let Ok(x) = res { ... }`
                // (strictly `Ok`, no `else`, `res` is a tracked `JoinResult` previously asserted `Ok`
                // unconditionally with no intervening shadowing or mutation, zero attrs on `Expr::Let`).
                if self.unconditional && node.else_branch.is_none() {
                    if let Some(Expr::Let(el)) = unwrap_expr_parens_checked(&node.cond) {
                        if let Some(src_var) = expr_single_ident(&el.expr) {
                            if let (
                                LoomVarKind::JoinResult {
                                    output: Some(vk),
                                    asserted_ok: true,
                                },
                                Some(bound_name),
                            ) = (self.lookup(&src_var), unwrap_ok_ident_pat(&el.pat))
                            {
                                self.push_scope();
                                self.bind(bound_name, vk.into_var_kind());
                                let then_kind = self.eval_block(&node.then_branch);
                                self.note_potential_post_join_drop(then_kind);
                                self.pop_scope();
                                return LoomVarKind::Other;
                            }
                        }
                    }
                }
                // All other `if` branches are conditionally executed and MUST NOT credit facts.
                if let Expr::Let(el) = unwrap_expr_parens(&node.cond) {
                    if !el.attrs.is_empty() {
                        self.facts.has_forbidden_control_flow = true;
                    }
                    let scrutinee_kind = self.eval_expr(&el.expr);
                    let scrutinee_roots = scrutinee_kind.drop_roots();
                    self.note_potential_post_join_drop(scrutinee_kind);
                    let prev = self.unconditional;
                    self.unconditional = false;
                    self.push_scope();
                    self.bind_pat_with_kind(&el.pat, LoomVarKind::from_drop_roots(scrutinee_roots));
                    let then_kind = self.eval_block(&node.then_branch);
                    self.pop_scope();
                    let else_kind = if let Some((_, else_branch)) = &node.else_branch {
                        self.eval_expr(else_branch)
                    } else {
                        LoomVarKind::Other
                    };
                    self.unconditional = prev;
                    let result_roots = then_kind.drop_roots().union(else_kind.drop_roots());
                    if node.else_branch.is_none() {
                        self.invalidate_drop_roots(result_roots);
                        LoomVarKind::Other
                    } else {
                        LoomVarKind::from_drop_roots(result_roots)
                    }
                } else {
                    let cond_kind = self.eval_expr(&node.cond);
                    if expr_single_ident(&node.cond).is_none() {
                        self.note_potential_post_join_drop(cond_kind);
                    }
                    if matches!(cond_kind, LoomVarKind::Const(LoomConstKind::Bool(false)))
                        || (matches!(cond_kind, LoomVarKind::Const(LoomConstKind::Bool(true)))
                            && node.else_branch.is_some())
                    {
                        self.facts.has_dead_branch = true;
                    }
                    let prev = self.unconditional;
                    self.unconditional = false;
                    let then_kind = self.eval_block(&node.then_branch);
                    let else_kind = if let Some((_, else_branch)) = &node.else_branch {
                        self.eval_expr(else_branch)
                    } else {
                        LoomVarKind::Other
                    };
                    self.unconditional = prev;
                    let result_roots = then_kind.drop_roots().union(else_kind.drop_roots());
                    if node.else_branch.is_none() {
                        self.invalidate_drop_roots(result_roots);
                        LoomVarKind::Other
                    } else {
                        LoomVarKind::from_drop_roots(result_roots)
                    }
                }
            }
            Expr::Call(call) => {
                if let Some(Expr::Path(ep)) = unwrap_expr_parens_checked(&call.func) {
                    if ep.qself.is_none() && ep.path.leading_colon.is_none() {
                        let segs = path_segments_normalized(&ep.path);
                        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                        match refs.as_slice() {
                            ["CancelToken", "new_cancelled"]
                            | ["rx_api", "CancelToken", "new_cancelled"]
                            | ["rx_api", "cancel", "CancelToken", "new_cancelled"] => {
                                for arg in &call.args {
                                    let arg_kind = self.eval_expr(arg);
                                    self.note_potential_post_join_drop(arg_kind);
                                }
                                self.facts.has_pre_spawn_cancel = true;
                                self.facts.has_forbidden_control_flow = true;
                                return LoomVarKind::Other;
                            }
                            ["CancelToken", "new" | "default"]
                            | ["rx_api", "CancelToken", "new" | "default"]
                            | ["rx_api", "cancel", "CancelToken", "new" | "default"] => {
                                for arg in &call.args {
                                    let arg_kind = self.eval_expr(arg);
                                    self.note_potential_post_join_drop(arg_kind);
                                }
                                if self.unconditional {
                                    self.facts.has_cancel_token_ctor = true;
                                }
                                let root_id = self.alloc_root_id();
                                let node_id = self.alloc_node_id();
                                return LoomVarKind::CancelToken {
                                    root_id,
                                    node_id,
                                    is_child: false,
                                    owned: true,
                                };
                            }
                            [
                                "CancelToken",
                                method @ ("clone" | "cancel" | "child_token" | "cancelled_future"
                                | "cancelled" | "reason" | "is_cancelled"
                                | "live_child_count" | "live_waker_count"),
                            ]
                            | [
                                "rx_api",
                                "CancelToken",
                                method @ ("clone" | "cancel" | "child_token" | "cancelled_future"
                                | "cancelled" | "reason" | "is_cancelled"
                                | "live_child_count" | "live_waker_count"),
                            ]
                            | [
                                "rx_api",
                                "cancel",
                                "CancelToken",
                                method @ ("clone" | "cancel" | "child_token" | "cancelled_future"
                                | "cancelled" | "reason" | "is_cancelled"
                                | "live_child_count" | "live_waker_count"),
                            ] => {
                                let arg_kinds: Vec<LoomVarKind> =
                                    call.args.iter().map(|a| self.eval_expr(a)).collect();
                                for (idx, (arg, &kind)) in
                                    call.args.iter().zip(&arg_kinds).enumerate()
                                {
                                    if idx > 0 || expr_single_ident(arg).is_none() {
                                        self.note_potential_post_join_drop(kind);
                                    }
                                }
                                if let Some(LoomVarKind::CancelToken {
                                    root_id,
                                    node_id,
                                    is_child,
                                    ..
                                }) = arg_kinds.first().copied()
                                {
                                    return self.record_cancel_token_method(
                                        root_id, node_id, is_child, method,
                                    );
                                }
                                if *method == "cancel" {
                                    self.facts.has_pre_spawn_cancel = true;
                                }
                                return LoomVarKind::Other;
                            }
                            ["Pin", "new"] | ["core", "pin", "Pin", "new"]
                                if call.args.len() == 1 =>
                            {
                                let inner = self.eval_expr(&call.args[0]);
                                if let LoomVarKind::CancelledFuture {
                                    root_id,
                                    node_id,
                                    fut_id,
                                    ..
                                } = inner
                                {
                                    return LoomVarKind::CancelledFuture {
                                        root_id,
                                        node_id,
                                        fut_id,
                                        owned: false,
                                    };
                                }
                                return LoomVarKind::from_drop_roots(inner.drop_roots());
                            }
                            ["Some"]
                            | ["Option", "Some"]
                            | ["core", "option", "Option", "Some"]
                                if call.args.len() == 1 =>
                            {
                                let inner = self.eval_expr(&call.args[0]);
                                if inner == LoomVarKind::Const(LoomConstKind::CancelReason) {
                                    return LoomVarKind::Const(LoomConstKind::SomeCancelReason);
                                }
                                return LoomVarKind::from_drop_roots(inner.drop_roots());
                            }
                            ["Poll", "Ready"] | ["core", "task", "Poll", "Ready"]
                                if call.args.len() == 1 =>
                            {
                                let inner = self.eval_expr(&call.args[0]);
                                if inner == LoomVarKind::Const(LoomConstKind::CancelReason) {
                                    return LoomVarKind::Const(LoomConstKind::PollReadyConst);
                                }
                                return LoomVarKind::from_drop_roots(inner.drop_roots());
                            }
                            ["Ok" | "Err"]
                            | ["Result", "Ok" | "Err"]
                            | ["core", "result", "Result", "Ok" | "Err"] => {
                                // Wrapper constructors NEVER leak `CancelObservation`, but ALWAYS
                                // preserve owned drop-bearing roots across nesting and spawn returns.
                                let mut roots = DropRoots::EMPTY;
                                for arg in &call.args {
                                    let arg_kind = self.eval_expr(arg);
                                    roots = roots.union(arg_kind.drop_roots());
                                }
                                return LoomVarKind::from_drop_roots(roots);
                            }
                            ["Context", "from_waker"]
                            | ["core", "task", "Context", "from_waker"]
                            | ["Waker", "noop"]
                            | ["core", "task", "Waker", "noop"] => {
                                for arg in &call.args {
                                    let arg_kind = self.eval_expr(arg);
                                    self.note_potential_post_join_drop(arg_kind);
                                }
                                return LoomVarKind::Other;
                            }
                            ["drop"] | ["core", "mem", "drop"] if call.args.len() == 1 => {
                                let arg_kind = self.eval_expr(&call.args[0]);
                                match arg_kind {
                                    LoomVarKind::CancelToken {
                                        root_id,
                                        node_id,
                                        is_child: true,
                                        owned: true,
                                    } => {
                                        if !self.shared_node_ids.contains(&node_id) {
                                            self.record_node_work_op(
                                                root_id,
                                                node_id,
                                                LoomWorkOp::DropChild,
                                            );
                                        } else {
                                            self.invalidate_quiescent_if_post_join(root_id);
                                        }
                                    }
                                    LoomVarKind::CancelledFuture {
                                        root_id,
                                        node_id,
                                        fut_id,
                                        owned: true,
                                    } => {
                                        if self.registered_future_ids.contains(&fut_id) {
                                            self.record_node_work_op(
                                                root_id,
                                                node_id,
                                                LoomWorkOp::DropFuture,
                                            );
                                        } else {
                                            self.invalidate_quiescent_if_post_join(root_id);
                                        }
                                    }
                                    other => {
                                        self.note_potential_post_join_drop(other);
                                    }
                                }
                                return LoomVarKind::Other;
                            }
                            ["loom", "thread", "spawn"] | ["thread", "spawn"] | ["spawn"] => {
                                self.total_unjoined_spawns += 1;
                                if call.args.len() == 1 {
                                    if let Some(Expr::Closure(closure)) =
                                        unwrap_expr_parens_checked(&call.args[0])
                                    {
                                        if closure.asyncness.is_none() && closure.inputs.is_empty()
                                        {
                                            self.push_scope();
                                            self.spawn_stack.push(SpawnBuildState::default());
                                            let body_ret = self.eval_expr(&closure.body);
                                            let build = self.spawn_stack.pop().unwrap_or_default();
                                            self.pop_scope();
                                            let valid_work = self.unconditional
                                                && build
                                                    .ops_by_root
                                                    .values()
                                                    .any(RootNodeOps::has_unconditional_work);
                                            if valid_work {
                                                self.facts.has_non_empty_thread_spawn = true;
                                            } else {
                                                self.facts.has_empty_or_non_cancel_spawn = true;
                                            }
                                            if build
                                                .ops_by_root
                                                .keys()
                                                .any(|r| self.completed_cancel_roots.contains(r))
                                                || build.may_cancel_roots.iter().any(|r| {
                                                    self.completed_cancel_roots.contains(r)
                                                })
                                            {
                                                self.facts.has_pre_spawn_cancel = true;
                                            }
                                            let spawn_id = self.spawns.len();
                                            self.spawns.push(SpawnRecord {
                                                ops_by_root: build.ops_by_root,
                                                may_cancel_roots: build.may_cancel_roots,
                                                overlapped_roots: BTreeSet::new(),
                                                joined: false,
                                            });
                                            if valid_work {
                                                let active_ids = self.active_spawns.clone();
                                                let mut pair_overlaps: Vec<(
                                                    usize,
                                                    u32,
                                                    PairOverlap,
                                                )> = Vec::new();
                                                let mut newly_overlapped_roots: BTreeSet<u32> =
                                                    BTreeSet::new();
                                                for &other_id in &active_ids {
                                                    let new_roots: Vec<u32> = self.spawns[spawn_id]
                                                        .ops_by_root
                                                        .keys()
                                                        .copied()
                                                        .collect();
                                                    for r in new_roots {
                                                        let maybe_ov = match (
                                                            self.spawns[other_id]
                                                                .ops_by_root
                                                                .get(&r),
                                                            self.spawns[spawn_id]
                                                                .ops_by_root
                                                                .get(&r),
                                                        ) {
                                                            (Some(other_ops), Some(new_ops)) => {
                                                                self.compute_root_ops_overlap(
                                                                    other_ops, new_ops,
                                                                )
                                                            }
                                                            _ => None,
                                                        };
                                                        if let Some(ov) = maybe_ov {
                                                            pair_overlaps.push((other_id, r, ov));
                                                            newly_overlapped_roots.insert(r);
                                                        }
                                                    }
                                                }
                                                let mut epoch_by_root: BTreeMap<u32, u32> =
                                                    BTreeMap::new();
                                                for r in newly_overlapped_roots {
                                                    let ep = self.bump_overlap_epoch(r);
                                                    epoch_by_root.insert(r, ep);
                                                }
                                                for (other_id, r, ov) in pair_overlaps {
                                                    self.spawns[other_id]
                                                        .overlapped_roots
                                                        .insert(r);
                                                    self.spawns[spawn_id]
                                                        .overlapped_roots
                                                        .insert(r);
                                                    if let Some(&ep) = epoch_by_root.get(&r) {
                                                        self.apply_pair_overlap(r, ep, &ov);
                                                    }
                                                }
                                                self.active_spawns.push(spawn_id);
                                            }
                                            return LoomVarKind::JoinHandle {
                                                output: body_ret.to_val_kind(),
                                                spawn_id: Some(spawn_id),
                                            };
                                        }
                                    }
                                }
                                self.facts.has_empty_or_non_cancel_spawn = true;
                                for arg in &call.args {
                                    let arg_kind = self.eval_expr(arg);
                                    self.note_potential_post_join_drop(arg_kind);
                                }
                                return LoomVarKind::Other;
                            }
                            ["loom", "future", "block_on"]
                            | ["future", "block_on"]
                            | ["block_on"]
                                if call.args.len() == 1 =>
                            {
                                let arg_kind = self.eval_expr(&call.args[0]);
                                if let LoomVarKind::CancelledFuture {
                                    root_id, node_id, ..
                                } = arg_kind
                                {
                                    if self.unconditional {
                                        self.facts.has_state_or_creation_op = true;
                                        self.facts.has_observation_op = true;
                                        self.facts.used_cancelled_future = true;
                                        self.facts.used_block_on = true;
                                        // Record node-level overlap BEFORE reading
                                        // current_blocking_main_epoch so main-thread `block_on`
                                        // overlapping an active cancelling ancestor observes the
                                        // newly bumped epoch, while post-join `block_on`
                                        // invalidates any prior quiescent epoch.
                                        self.record_node_work_op(
                                            root_id,
                                            node_id,
                                            LoomWorkOp::BlockOn,
                                        );
                                        let ep = self.current_blocking_main_epoch(root_id, node_id);
                                        return self.make_obs(
                                            root_id,
                                            node_id,
                                            ObsKind::BlockOn,
                                            ep,
                                        );
                                    } else {
                                        self.invalidate_quiescent_if_post_join(root_id);
                                    }
                                } else {
                                    self.note_potential_post_join_drop(arg_kind);
                                }
                                return LoomVarKind::Other;
                            }
                            _ => {}
                        }
                    }
                }
                // Closed positive call discipline: any indirect call, helper call, or unallowlisted
                // callee inside a loom test closure is forbidden.
                self.facts.has_forbidden_control_flow = true;
                let func_kind = self.eval_expr(&call.func);
                self.note_potential_post_join_drop(func_kind);
                for arg in &call.args {
                    let arg_kind = self.eval_expr(arg);
                    self.note_potential_post_join_drop(arg_kind);
                }
                LoomVarKind::Other
            }
            Expr::MethodCall(mc) => {
                let temp_recv = expr_single_ident(&mc.receiver).is_none();
                let recv = self.eval_expr(&mc.receiver);
                for arg in &mc.args {
                    let arg_kind = self.eval_expr(arg);
                    self.note_potential_post_join_drop(arg_kind);
                }
                if temp_recv {
                    // Temporary receivers (`t_child.join().is_ok()`, `Some(c).is_some()`,
                    // `{ c }.is_cancelled()`, etc.) drop their owned drop-bearing values at
                    // expression end.
                    self.note_potential_post_join_drop(recv);
                }
                let method = normalize_ident(&mc.method);
                match (recv, method.as_str()) {
                    (
                        LoomVarKind::CancelToken {
                            root_id,
                            node_id,
                            is_child,
                            ..
                        },
                        m @ ("clone" | "cancel" | "child_token" | "cancelled_future" | "cancelled"
                        | "reason" | "is_cancelled" | "live_child_count" | "live_waker_count"),
                    ) => self.record_cancel_token_method(root_id, node_id, is_child, m),
                    (LoomVarKind::CancelToken { .. }, _) => {
                        self.note_potential_post_join_drop(recv);
                        LoomVarKind::from_drop_roots(recv.drop_roots())
                    }
                    (_, "cancel") => {
                        self.facts.has_pre_spawn_cancel = true;
                        LoomVarKind::Other
                    }
                    (
                        LoomVarKind::CancelledFuture {
                            root_id,
                            node_id,
                            fut_id,
                            ..
                        },
                        "as_mut",
                    ) => LoomVarKind::CancelledFuture {
                        root_id,
                        node_id,
                        fut_id,
                        owned: false,
                    },
                    (
                        LoomVarKind::CancelledFuture {
                            root_id,
                            node_id,
                            fut_id,
                            ..
                        },
                        "poll",
                    ) => {
                        if self.unconditional {
                            self.facts.has_state_or_creation_op = true;
                            self.facts.has_observation_op = true;
                            self.facts.used_cancelled_future = true;
                            self.registered_future_ids.insert(fut_id);
                            self.root_state
                                .entry(root_id)
                                .or_default()
                                .nodes_with_registered_waker
                                .insert(node_id);
                            self.record_node_work_op(root_id, node_id, LoomWorkOp::Poll);
                            let ep = self.current_quiescent_main_epoch(root_id);
                            self.make_obs(root_id, node_id, ObsKind::Poll, ep)
                        } else {
                            self.invalidate_quiescent_if_post_join(root_id);
                            LoomVarKind::Other
                        }
                    }
                    (LoomVarKind::CancelledFuture { .. }, _) => {
                        self.note_potential_post_join_drop(recv);
                        LoomVarKind::from_drop_roots(recv.drop_roots())
                    }
                    (LoomVarKind::OwnedDrop(roots), "clone") if mc.args.is_empty() => {
                        LoomVarKind::OwnedDrop(roots)
                    }
                    (
                        LoomVarKind::OwnedDrop(_),
                        "is_some" | "is_none" | "is_ok" | "is_err" | "is_ready" | "is_pending",
                    ) if mc.args.is_empty() => LoomVarKind::Other,
                    (LoomVarKind::OwnedDrop(roots), _) => {
                        // Consuming or mutating methods on wrapped owned values (`w.take()`,
                        // `w.err()`, `w.ok()`, `w.and(...)`, `w.into_iter()`, etc.) may drop or
                        // move owned tokens/futures out of the wrapper.
                        self.invalidate_drop_roots(roots);
                        LoomVarKind::from_drop_roots(roots)
                    }
                    (LoomVarKind::Const(ck), "clone") if mc.args.is_empty() => {
                        LoomVarKind::Const(ck)
                    }
                    (LoomVarKind::CancelObservation(obs_val), m) => match m {
                        "clone" if mc.args.is_empty() => LoomVarKind::CancelObservation(obs_val),
                        "is_some" | "is_none" if mc.args.is_empty() => {
                            if let ObsValue::Raw(o) = obs_val {
                                if o.obs_kind == ObsKind::Reason {
                                    return LoomVarKind::CancelObservation(
                                        ObsValue::MethodBoolPred {
                                            origin: o,
                                            positive_cancel: m == "is_some",
                                        },
                                    );
                                }
                            }
                            LoomVarKind::CancelObservation(ObsValue::DerivedPred(obs_val.origin()))
                        }
                        "is_pending" | "is_ready" if mc.args.is_empty() => {
                            if let ObsValue::Raw(o) = obs_val {
                                if o.obs_kind == ObsKind::Poll {
                                    return LoomVarKind::CancelObservation(
                                        ObsValue::MethodBoolPred {
                                            origin: o,
                                            positive_cancel: false,
                                        },
                                    );
                                }
                            }
                            LoomVarKind::CancelObservation(ObsValue::DerivedPred(obs_val.origin()))
                        }
                        _ => {
                            LoomVarKind::CancelObservation(ObsValue::DerivedPred(obs_val.origin()))
                        }
                    },
                    (LoomVarKind::JoinHandle { output, spawn_id }, "join") => {
                        if self.unconditional {
                            self.total_unjoined_spawns =
                                self.total_unjoined_spawns.saturating_sub(1);
                            if let Some(sid) = spawn_id {
                                self.facts.has_thread_join = true;
                                self.spawns[sid].joined = true;
                                self.active_spawns.retain(|&id| id != sid);
                                let may_cancel_roots = self.spawns[sid].may_cancel_roots.clone();
                                for r in may_cancel_roots {
                                    self.completed_cancel_roots.insert(r);
                                    if !self.spawns[sid].overlapped_roots.contains(&r) {
                                        self.facts.has_pre_spawn_cancel = true;
                                    }
                                }
                            }
                        }
                        LoomVarKind::JoinResult {
                            output,
                            asserted_ok: false,
                        }
                    }
                    (LoomVarKind::JoinResult { .. }, "is_ok" | "is_err") if mc.args.is_empty() => {
                        LoomVarKind::Other
                    }
                    (LoomVarKind::JoinResult { .. }, _) => {
                        // Consuming methods on `JoinResult` (`res.err()`, `res.ok()`,
                        // `res.and(...)`, etc.) may drop `Ok(child/future)` immediately or move
                        // ownership into the return value.
                        let roots = recv.drop_roots();
                        self.invalidate_drop_roots(roots);
                        LoomVarKind::from_drop_roots(roots)
                    }
                    _ => LoomVarKind::Other,
                }
            }
            Expr::Macro(em) => {
                self.eval_macro(&em.mac);
                LoomVarKind::Other
            }
            Expr::Closure(_) => {
                self.facts.has_disallowed_closure = true;
                LoomVarKind::Other
            }
            // Closed fail-closed catch-all: EVERY remaining `syn::Expr` variant (`Range`,
            // `RawAddr`, `Return`, `Break`, `Continue`, `Try`, `TryBlock`, `Const`, `Async`,
            // `Await`, `Unsafe`, `Yield`, `While`, `Loop`, `ForLoop`, `Match`, `Let`, `Field`,
            // `Tuple`, `Array`, `Repeat`, `Struct`, `Index`, `Cast`, `Infer`, `Verbatim`, etc.)
            // is unconditionally rejected inside loom test closures!
            _ => {
                self.facts.has_forbidden_control_flow = true;
                LoomVarKind::Other
            }
        }
    }
}

fn analyze_loom_cancel_closure(expr: &Expr) -> Option<LoomClosureFacts> {
    let closure = match unwrap_expr_parens_checked(expr)? {
        Expr::Closure(c) => c,
        _ => return None,
    };
    if closure.asyncness.is_some() || !closure.inputs.is_empty() || !closure.attrs.is_empty() {
        return None;
    }
    match &*closure.body {
        Expr::Block(b) if b.block.stmts.is_empty() => return None,
        Expr::Tuple(t) if t.elems.is_empty() => return None,
        _ => {}
    }
    let mut evaluator = LoomClosureEvaluator::new();
    let _ = evaluator.eval_expr(&closure.body);
    evaluator.facts.all_spawns_joined = evaluator.total_unjoined_spawns == 0
        && !evaluator.spawns.is_empty()
        && evaluator.spawns.iter().all(|s| s.joined);
    evaluator.facts.all_spawns_overlapped = !evaluator.spawns.is_empty()
        && evaluator
            .spawns
            .iter()
            .all(|s| !s.overlapped_roots.is_empty());
    // Universal per-root epoch check: EVERY overlapped root MUST have a causally relevant
    // concrete assertion at or after its latest overlap epoch (kills unrelated-root assertions,
    // pre-overlap assertions, post-join mutation assertions, and causally irrelevant checks).
    let overlapped_root_count = evaluator
        .root_state
        .values()
        .filter(|st| st.overlap_epoch > 0)
        .count();
    evaluator.facts.has_observed_overlapped_root = overlapped_root_count > 0
        && evaluator
            .root_state
            .values()
            .filter(|st| st.overlap_epoch > 0)
            .all(|st| st.max_asserted_epoch >= st.overlap_epoch);
    Some(evaluator.facts)
}

fn loom_fn_sig_violation(sig: &Signature) -> Option<&'static str> {
    if sig.asyncness.is_some() {
        return Some("must not be `async fn`");
    }
    if sig.constness.is_some() {
        return Some("must not be `const fn`");
    }
    if !matches!(sig.safety, Safety::Default) {
        return Some("must not be `unsafe fn`");
    }
    if sig.abi.is_some() {
        return Some("must not declare an `extern` ABI");
    }
    if !matches!(sig.output, syn::ReturnType::Default) {
        return Some("must have default unit return type (no `-> ...`)");
    }
    None
}

fn is_cfg_loom_inner_attr(attr: &Attribute) -> bool {
    matches!(attr.style, AttrStyle::Inner(_))
        && meta_path_string(attr.path()) == "cfg"
        && matches!(&attr.meta, Meta::List(list) if syn::parse2::<Meta>(list.tokens.clone())
            .is_ok_and(|m| matches!(m, Meta::Path(p) if p.is_ident("loom"))))
}

fn is_allowed_loom_inner_attr(attr: &Attribute) -> bool {
    is_cfg_loom_inner_attr(attr)
        || (matches!(attr.style, AttrStyle::Inner(_))
            && matches!(&attr.meta, Meta::NameValue(_))
            && attr.path().is_ident("doc"))
}

fn collect_fn_int_params(sig: &Signature) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for (idx, input) in sig.inputs.iter().enumerate() {
        if let syn::FnArg::Typed(pt) = input {
            if let Pat::Ident(pi) = &*pt.pat {
                // Require immutable parameter binding so a helper cannot mutate its bound param.
                if pi.mutability.is_some() {
                    continue;
                }
                if let Some(ty_ident) = simple_type_ident(&pt.ty) {
                    if matches!(
                        ty_ident.as_str(),
                        "usize" | "u8" | "u16" | "u32" | "u64" | "u128"
                    ) {
                        out.insert(normalize_ident(&pi.ident), idx);
                    }
                }
            }
        }
    }
    out
}

fn is_field_named(expr: &Expr, field_name: &str) -> bool {
    if let Expr::Field(ef) = unwrap_expr_parens(expr) {
        if let syn::Member::Named(id) = &ef.member {
            return normalize_ident(id) == field_name;
        }
    }
    false
}

/// Zero-short-circuit exhaustive attribute visitor covering all 112 `attrs` sites in `syn 3.0.10`.
/// After validating and skipping ONLY the closed set of allowed file/top-level attributes, EVERY
/// attribute reached anywhere inside statements, expressions, closures, blocks, locals, patterns,
/// macros, or parameters is unconditionally rejected (closes `#[cfg(not(loom))]` / `#[cfg(any())]`).
struct LoomAllAttrChecker<'a> {
    rel_path: &'a str,
    violations: &'a mut Vec<String>,
}

impl<'ast> Visit<'ast> for LoomAllAttrChecker<'_> {
    fn visit_file(&mut self, node: &'ast File) {
        // File-level inner attributes are audited in Step 1 (`#![cfg(loom)]` & `#![doc = ...]`).
        for item in &node.items {
            match item {
                Item::Use(u) => {
                    // `u.attrs` validated against `is_allowed_loom_doc_attr` in `LoomSuitePrecheck`.
                    self.visit_visibility(&u.vis);
                    self.visit_use_tree(&u.tree);
                }
                Item::Fn(f) => {
                    let is_test = f
                        .attrs
                        .iter()
                        .any(|a| attr_contains_ident_meta(&a.meta, "test"));
                    let fn_name = normalize_ident(&f.sig.ident);
                    let fn_line = line_of(f.sig.ident.span());
                    for attr in &f.attrs {
                        let allowed = if is_test {
                            is_allowed_loom_test_attr(attr)
                        } else {
                            is_allowed_loom_doc_attr(attr)
                        };
                        if !allowed {
                            let attr_path = meta_path_string(attr.path());
                            self.violations.push(format!(
                                "{}:{}: loom suite item `fn {fn_name}` carries disallowed attribute `#[{attr_path}]`",
                                self.rel_path, fn_line
                            ));
                        }
                    }
                    self.visit_visibility(&f.vis);
                    self.visit_signature(&f.sig);
                    self.visit_block(&f.block);
                }
                other => self.visit_item(other),
            }
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        for part in split_top_level_commas(&node.tokens) {
            if let Ok(expr) = syn::parse2::<Expr>(part) {
                self.visit_expr(&expr);
            }
        }
        visit::visit_macro(self, node);
    }

    fn visit_attribute(&mut self, node: &'ast Attribute) {
        let attr_path = meta_path_string(node.path());
        self.violations.push(format!(
            "{}:{}: loom suite forbids attribute `#[{attr_path}]` on statements, expressions, patterns, closures, or parameters",
            self.rel_path,
            line_of(node.pound_token.span)
        ));
    }
}

fn loom_forbidden_expr_label(expr: &Expr) -> Option<&'static str> {
    match expr {
        Expr::Paren(_)
        | Expr::Group(_)
        | Expr::Lit(_)
        | Expr::Path(_)
        | Expr::Block(_)
        | Expr::Call(_)
        | Expr::MethodCall(_)
        | Expr::Macro(_)
        | Expr::Reference(_)
        | Expr::Unary(_)
        | Expr::Binary(_)
        | Expr::If(_)
        | Expr::Assign(_)
        | Expr::Field(_)
        | Expr::Closure(_) => None,
        Expr::Array(_) => Some("array literal"),
        Expr::Async(_) => Some("`async` block"),
        Expr::Await(_) => Some("`.await`"),
        Expr::Break(_) => Some("`break`"),
        Expr::Cast(_) => Some("`as` cast"),
        Expr::Const(_) => Some("`const` block"),
        Expr::Continue(_) => Some("`continue`"),
        Expr::ForLoop(_) => Some("`for` loop"),
        Expr::Index(_) => Some("indexing"),
        Expr::Infer(_) => Some("wildcard `_` assignment"),
        Expr::Let(_) => Some("`let` expression outside direct `if let` condition"),
        Expr::Loop(_) => Some("`loop`"),
        Expr::Match(_) => Some("`match`"),
        Expr::Range(_) => Some("range `..`"),
        Expr::RawAddr(_) => Some("`&raw` pointer"),
        Expr::Repeat(_) => Some("array repeat"),
        Expr::Return(_) => Some("`return`"),
        Expr::Struct(_) => Some("struct literal"),
        Expr::Try(_) => Some("`?` try"),
        Expr::TryBlock(_) => Some("`try` block"),
        Expr::Tuple(_) => Some("tuple"),
        Expr::Unsafe(_) => Some("`unsafe` block"),
        Expr::While(_) => Some("`while` loop"),
        Expr::Yield(_) => Some("`yield`"),
        _ => Some("unsupported expression"),
    }
}

struct LoomSuitePrecheck<'a> {
    rel_path: &'a str,
    violations: &'a mut Vec<String>,
    verified_helpers: &'a BTreeMap<String, VerifiedLoomHelper>,
    fn_int_params_stack: Vec<BTreeSet<String>>,
    fn_depth: usize,
    model_closure_depth: usize,
    spawn_closure_depth: usize,
}

impl LoomSuitePrecheck<'_> {
    fn audit_loom_macro_tokens(&mut self, tokens: &TokenStream) {
        let tts: Vec<TokenTree> = tokens.clone().into_iter().collect();
        for tt in &tts {
            match tt {
                TokenTree::Punct(p) if p.as_char() == '#' => {
                    self.violations.push(format!(
                        "{}:{}: loom suite must not embed `#` attribute tokens inside macro arguments",
                        self.rel_path,
                        line_of(p.span())
                    ));
                }
                TokenTree::Ident(id) => {
                    let norm = normalize_ident(id);
                    if norm == "preemption_bound" {
                        self.violations.push(format!(
                            "{}:{}: loom suite must not touch `preemption_bound` inside macro tokens",
                            self.rel_path,
                            line_of(id.span())
                        ));
                    } else if FORBIDDEN_LOOM_BUILDER_FIELDS.contains(&norm.as_str()) {
                        self.violations.push(format!(
                            "{}:{}: loom suite must not touch forbidden Builder cap `{norm}` inside macro tokens",
                            self.rel_path,
                            line_of(id.span())
                        ));
                    } else if FORBIDDEN_LOOM_CONTROL_FNS.contains(&norm.as_str())
                        || FORBIDDEN_LOOM_ESCAPE_IDENTS.contains(&norm.as_str())
                    {
                        self.violations.push(format!(
                            "{}:{}: loom suite must not reference forbidden loom control/global `{norm}` inside macro tokens",
                            self.rel_path,
                            line_of(id.span())
                        ));
                    } else if norm == "Builder" {
                        self.violations.push(format!(
                            "{}:{}: loom suite must not construct or mutate `Builder` inside macro tokens",
                            self.rel_path,
                            line_of(id.span())
                        ));
                    } else if norm == "std" {
                        self.violations.push(format!(
                            "{}:{}: loom suite must not reference `std` inside macro tokens",
                            self.rel_path,
                            line_of(id.span())
                        ));
                    } else if id == "struct"
                        || id == "enum"
                        || id == "union"
                        || id == "trait"
                        || id == "impl"
                        || id == "mod"
                        || id == "type"
                        || id == "static"
                        || id == "const"
                        || id == "fn"
                        || id == "use"
                        || id == "extern"
                        || id == "async"
                        || id == "await"
                        || id == "return"
                        || id == "break"
                        || id == "continue"
                    {
                        self.violations.push(format!(
                            "{}:{}: loom suite must not use `{id}` inside macro tokens",
                            self.rel_path,
                            line_of(id.span())
                        ));
                    }
                }
                TokenTree::Group(g) => self.audit_loom_macro_tokens(&g.stream()),
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for LoomSuitePrecheck<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        match node {
            Item::Use(_) | Item::Fn(_) => {}
            Item::Mod(_)
            | Item::ExternCrate(_)
            | Item::Struct(_)
            | Item::Enum(_)
            | Item::Union(_)
            | Item::Trait(_)
            | Item::TraitAlias(_)
            | Item::Impl(_)
            | Item::Type(_)
            | Item::Static(_)
            | Item::Const(_)
            | Item::ForeignMod(_) => {
                // Dedicated per-variant visitors below emit detailed diagnostics.
            }
            Item::Macro(im) => {
                let line = im
                    .mac
                    .path
                    .segments
                    .last()
                    .map(|s| line_of(s.ident.span()))
                    .unwrap_or(1);
                self.violations.push(format!(
                    "{}:{}: loom suite must not declare item-level macro invocation",
                    self.rel_path, line
                ));
            }
            _ => {
                self.violations.push(format!(
                    "{}: loom suite contains disallowed item outside closed positive grammar",
                    self.rel_path
                ));
            }
        }
        visit::visit_item(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        if let syn::Stmt::Item(_) = node {
            self.violations.push(format!(
                "{}: loom suite must not declare nested items inside function or closure bodies",
                self.rel_path
            ));
        }
        visit::visit_stmt(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        // Closed positive expression grammar over all 40 `syn 3.0.10` `Expr` variants.
        // (`Async`, `Await`, and `Struct` also have dedicated visitors below; skip duplicating them.)
        if !matches!(node, Expr::Async(_) | Expr::Await(_) | Expr::Struct(_)) {
            if let Some(label) = loom_forbidden_expr_label(node) {
                self.violations.push(format!(
                    "{}: loom suite forbids {label} expression (closed positive expression grammar)",
                    self.rel_path
                ));
            }
        }
        visit::visit_expr(self, node);
    }

    fn visit_expr_block(&mut self, node: &'ast syn::ExprBlock) {
        if let Some(lbl) = &node.label {
            self.violations.push(format!(
                "{}:{}: loom suite must not use labeled blocks (`{}`)",
                self.rel_path,
                line_of(lbl.name.ident.span()),
                lbl.name.ident
            ));
        }
        visit::visit_expr_block(self, node);
    }

    fn visit_expr_unary(&mut self, node: &'ast syn::ExprUnary) {
        if let syn::UnOp::Deref(star) = node.op {
            self.violations.push(format!(
                "{}:{}: loom suite forbids dereference operator `*` (prevents mutable-reference aliasing)",
                self.rel_path,
                line_of(star.span)
            ));
        }
        visit::visit_expr_unary(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if !matches!(
            node.op,
            syn::BinOp::Eq(_) | syn::BinOp::Ne(_) | syn::BinOp::And(_) | syn::BinOp::Or(_)
        ) {
            self.violations.push(format!(
                "{}: loom suite only permits `==`, `!=`, `&&`, and `||` binary operators",
                self.rel_path
            ));
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        // Permit `Expr::Let` ONLY as the direct condition of `if let Ok(ident) = res`.
        if let Expr::Let(el) = unwrap_expr_parens(&node.cond) {
            self.visit_pat(&el.pat);
            self.visit_expr(&el.expr);
            self.visit_block(&node.then_branch);
            if let Some((_, else_branch)) = &node.else_branch {
                self.visit_expr(else_branch);
            }
            return;
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_pat(&mut self, node: &'ast Pat) {
        // Closed positive pattern grammar over all 18 `syn 3.0.10` `Pat` variants.
        match node {
            Pat::Ident(pi) => {
                if let Some(ref_tok) = pi.by_ref {
                    self.violations.push(format!(
                        "{}:{}: loom suite forbids `ref` / `ref mut` pattern bindings",
                        self.rel_path,
                        line_of(ref_tok.span)
                    ));
                }
                if let Some((at_tok, _)) = &pi.subpat {
                    self.violations.push(format!(
                        "{}:{}: loom suite forbids `@` subpattern bindings",
                        self.rel_path,
                        line_of(at_tok.span)
                    ));
                }
            }
            Pat::Wild(_) | Pat::Type(_) | Pat::Paren(_) => {}
            Pat::TupleStruct(pts) => {
                if unwrap_ok_ident_pat(node).is_none() {
                    let line = pts
                        .path
                        .segments
                        .last()
                        .map(|s| line_of(s.ident.span()))
                        .unwrap_or(1);
                    self.violations.push(format!(
                        "{}:{}: loom suite only permits `Ok(<ident>)` tuple-struct patterns",
                        self.rel_path, line
                    ));
                }
            }
            Pat::Struct(_) => {
                // Dedicated `visit_pat_struct` below emits detailed diagnostic.
            }
            _ => {
                self.violations.push(format!(
                    "{}: loom suite forbids disallowed pattern outside closed positive pattern grammar",
                    self.rel_path
                ));
            }
        }
        visit::visit_pat(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let name = normalize_ident(&node.ident);
        self.violations.push(format!(
            "{}:{}: loom suite must not declare local `mod {name}`",
            self.rel_path,
            line_of(node.ident.span())
        ));
        visit::visit_item_mod(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast ItemExternCrate) {
        let orig = normalize_ident(&node.ident);
        let alias_norm = node
            .rename
            .as_ref()
            .map(|(_, a)| normalize_ident(a))
            .unwrap_or_else(|| orig.clone());
        self.violations.push(format!(
            "{}:{}: loom suite must not declare `extern crate {orig} as {alias_norm}`",
            self.rel_path,
            line_of(node.ident.span())
        ));
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let name = normalize_ident(&node.sig.ident);
        let line = line_of(node.sig.ident.span());
        if self.fn_depth > 0 {
            self.violations.push(format!(
                "{}:{}: loom suite must not declare nested `fn {name}`",
                self.rel_path, line
            ));
        }
        if let Some(reason) = loom_fn_sig_violation(&node.sig) {
            self.violations.push(format!(
                "{}:{}: loom suite `fn {name}` {reason}",
                self.rel_path, line
            ));
        }
        if matches!(name.as_str(), "model" | "spawn" | "block_on") {
            self.violations.push(format!(
                "{}:{}: loom suite must not declare local `fn {name}` shadowing canonical `loom` function",
                self.rel_path, line
            ));
        }
        let int_params: BTreeSet<String> = collect_fn_int_params(&node.sig).into_keys().collect();
        self.fn_int_params_stack.push(int_params);
        let prev_model_depth = self.model_closure_depth;
        let prev_spawn_depth = self.spawn_closure_depth;
        self.model_closure_depth = 0;
        self.spawn_closure_depth = 0;
        self.fn_depth += 1;
        visit::visit_item_fn(self, node);
        self.fn_depth -= 1;
        self.model_closure_depth = prev_model_depth;
        self.spawn_closure_depth = prev_spawn_depth;
        self.fn_int_params_stack.pop();
    }

    fn visit_expr_async(&mut self, node: &'ast ExprAsync) {
        self.violations.push(format!(
            "{}:{}: loom suite must not use `async` blocks",
            self.rel_path,
            line_of(node.async_token.span)
        ));
        visit::visit_expr_async(self, node);
    }

    fn visit_expr_await(&mut self, node: &'ast ExprAwait) {
        self.violations.push(format!(
            "{}:{}: loom suite must not use `.await`",
            self.rel_path,
            line_of(node.await_token.span)
        ));
        visit::visit_expr_await(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(ep) = unwrap_expr_parens(&node.func) {
            let segs = path_segments_normalized(&ep.path);
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            let model_closure_idx = if self.model_closure_depth == 0 {
                if refs.as_slice() == ["loom", "model"] && node.args.len() == 1 {
                    Some(0)
                } else if refs.len() == 1 {
                    self.verified_helpers
                        .get(refs[0])
                        .map(|h| h.closure_param_idx)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(cidx) = model_closure_idx {
                if let Some(arg) = node.args.get(cidx) {
                    if let Expr::Closure(closure) = unwrap_expr_parens(arg) {
                        self.visit_expr(&node.func);
                        for (idx, a) in node.args.iter().enumerate() {
                            if idx == cidx {
                                if let Some(tok) = closure.asyncness {
                                    self.violations.push(format!(
                                        "{}:{}: loom suite must not use `async` closures",
                                        self.rel_path,
                                        line_of(tok.span)
                                    ));
                                }
                                if !closure.inputs.is_empty() {
                                    self.violations.push(format!(
                                        "{}:{}: loom suite model closure must take 0 arguments",
                                        self.rel_path,
                                        line_of(closure.inputs_begin.span)
                                    ));
                                }
                                self.model_closure_depth += 1;
                                self.visit_expr(&closure.body);
                                self.model_closure_depth -= 1;
                            } else {
                                self.visit_expr(a);
                            }
                        }
                        return;
                    }
                }
            }
            let is_spawn = self.model_closure_depth == 1
                && self.spawn_closure_depth == 0
                && node.args.len() == 1
                && matches!(
                    refs.as_slice(),
                    ["loom", "thread", "spawn"] | ["thread", "spawn"] | ["spawn"]
                );
            if is_spawn {
                if let Expr::Closure(closure) = unwrap_expr_parens(&node.args[0]) {
                    self.visit_expr(&node.func);
                    if let Some(tok) = closure.asyncness {
                        self.violations.push(format!(
                            "{}:{}: loom suite must not use `async` closures",
                            self.rel_path,
                            line_of(tok.span)
                        ));
                    }
                    if !closure.inputs.is_empty() {
                        self.violations.push(format!(
                            "{}:{}: loom suite `thread::spawn` closure must take 0 arguments",
                            self.rel_path,
                            line_of(closure.inputs_begin.span)
                        ));
                    }
                    self.spawn_closure_depth += 1;
                    self.visit_expr(&closure.body);
                    self.spawn_closure_depth -= 1;
                    return;
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast ExprClosure) {
        if let Some(tok) = node.asyncness {
            self.violations.push(format!(
                "{}:{}: loom suite must not use `async` closures",
                self.rel_path,
                line_of(tok.span)
            ));
        }
        self.violations.push(format!(
            "{}:{}: loom suite closure is permitted only as a direct zero-arg synchronous argument to `loom::model` / `Builder::check` / verified helper / `thread::spawn`",
            self.rel_path,
            line_of(node.inputs_begin.span)
        ));
        visit::visit_expr_closure(self, node);
    }

    fn visit_use_rename(&mut self, node: &'ast syn::UseRename) {
        self.violations.push(format!(
            "{}:{}: loom suite must not rename imports (`{} as {}`)",
            self.rel_path,
            line_of(node.ident.span()),
            normalize_ident(&node.ident),
            normalize_ident(&node.rename)
        ));
        visit::visit_use_rename(self, node);
    }

    fn visit_local(&mut self, node: &'ast Local) {
        if let Some(init) = &node.init {
            if expr_is_mut_ref(&init.expr) {
                self.violations.push(format!(
                    "{}:{}: loom suite forbids binding `&mut` references to local variables",
                    self.rel_path,
                    line_of(node.let_token.span)
                ));
            }
            self.visit_expr(&init.expr);
            if let Some((else_tok, diverge)) = &init.diverge {
                self.violations.push(format!(
                    "{}:{}: loom suite forbids `let ... else` diverging bindings",
                    self.rel_path,
                    line_of(else_tok.span)
                ));
                self.visit_expr(diverge);
            }
        }
        self.visit_pat(&node.pat);
        // Any local `let` binding removes shadowed names from the active helper bound-param set.
        if let Some(active) = self.fn_int_params_stack.last_mut() {
            let mut bound = Vec::new();
            collect_pat_idents(&node.pat, &mut bound);
            for name in bound {
                active.remove(&name);
            }
        }
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        let name = normalize_ident(&node.ident);
        self.violations.push(format!(
            "{}:{}: loom suite must not declare local `struct {name}` (only canonical `rx_api::CancelToken` and `loom` types are permitted)",
            self.rel_path,
            line_of(node.ident.span())
        ));
        visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        let name = normalize_ident(&node.ident);
        self.violations.push(format!(
            "{}:{}: loom suite must not declare local `enum {name}`",
            self.rel_path,
            line_of(node.ident.span())
        ));
        visit::visit_item_enum(self, node);
    }

    fn visit_item_union(&mut self, node: &'ast ItemUnion) {
        let name = normalize_ident(&node.ident);
        self.violations.push(format!(
            "{}:{}: loom suite must not declare local `union {name}`",
            self.rel_path,
            line_of(node.ident.span())
        ));
        visit::visit_item_union(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        let name = normalize_ident(&node.ident);
        self.violations.push(format!(
            "{}:{}: loom suite must not declare local `trait {name}`",
            self.rel_path,
            line_of(node.ident.span())
        ));
        visit::visit_item_trait(self, node);
    }

    fn visit_item_trait_alias(&mut self, node: &'ast ItemTraitAlias) {
        let name = normalize_ident(&node.ident);
        self.violations.push(format!(
            "{}:{}: loom suite must not declare local trait alias `{name}`",
            self.rel_path,
            line_of(node.ident.span())
        ));
        visit::visit_item_trait_alias(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        self.violations.push(format!(
            "{}:{}: loom suite must not declare local `impl` blocks (prevents fake `CancelToken` method spoofing)",
            self.rel_path,
            line_of(node.impl_token.span)
        ));
        visit::visit_item_impl(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        let name = normalize_ident(&node.ident);
        self.violations.push(format!(
            "{}:{}: loom suite must not declare local `type {name}`",
            self.rel_path,
            line_of(node.ident.span())
        ));
        visit::visit_item_type(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        let name = normalize_ident(&node.ident);
        self.violations.push(format!(
            "{}:{}: loom suite must not declare `static {name}`",
            self.rel_path,
            line_of(node.ident.span())
        ));
        visit::visit_item_static(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        let name = normalize_ident(&node.ident);
        self.violations.push(format!(
            "{}:{}: loom suite must not declare `const {name}`",
            self.rel_path,
            line_of(node.ident.span())
        ));
        visit::visit_item_const(self, node);
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast ItemForeignMod) {
        self.violations.push(format!(
            "{}:{}: loom suite must not declare `extern` blocks",
            self.rel_path,
            line_of(node.abi.extern_token.span)
        ));
        visit::visit_item_foreign_mod(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if !matches!(node.vis, Visibility::Inherited) {
            self.violations.push(format!(
                "{}:{}: loom suite must not declare non-private `use` item",
                self.rel_path,
                line_of(node.use_token.span)
            ));
        }
        if !node.attrs.iter().all(is_allowed_loom_doc_attr) {
            self.violations.push(format!(
                "{}:{}: loom suite `use` item carries disallowed attribute (only `#[doc]` is permitted)",
                self.rel_path,
                line_of(node.use_token.span)
            ));
        }
        let mut entries = Vec::new();
        flatten_use_tree(&node.tree, Vec::new(), &mut entries);
        for entry in entries {
            let raw_refs: Vec<&str> = entry.segments.iter().map(String::as_str).collect();
            if matches!(raw_refs.first().copied(), Some("crate" | "super" | "self")) {
                self.violations.push(format!(
                    "{}:{}: loom suite import `use {}` is outside the closed allowlist (relative imports are forbidden)",
                    self.rel_path,
                    line_of(entry.span),
                    entry.segments.join("::")
                ));
                continue;
            }
            if raw_refs.last().copied() == Some("*") {
                self.violations.push(format!(
                    "{}:{}: loom suite must not use glob import `use {}`",
                    self.rel_path,
                    line_of(entry.span),
                    entry.segments.join("::")
                ));
                continue;
            }
            if raw_refs.first().copied() == Some("std") {
                self.violations.push(format!(
                    "{}:{}: loom suite must not import from `std` (`use {}`)",
                    self.rel_path,
                    line_of(entry.span),
                    entry.segments.join("::")
                ));
                continue;
            }
            if raw_refs.iter().any(|s| {
                FORBIDDEN_LOOM_CONTROL_FNS.contains(s) || FORBIDDEN_LOOM_ESCAPE_IDENTS.contains(s)
            }) {
                self.violations.push(format!(
                    "{}:{}: loom suite must not import forbidden loom control/global item (`use {}`)",
                    self.rel_path,
                    line_of(entry.span),
                    entry.segments.join("::")
                ));
                continue;
            }
            let is_renamed = entry.local_binding.as_deref() == Some("_")
                || entry.local_binding.as_deref() != entry.segments.last().map(String::as_str);
            if is_renamed {
                self.violations.push(format!(
                    "{}:{}: loom suite must not alias or discard import `use {}`",
                    self.rel_path,
                    line_of(entry.span),
                    entry.segments.join("::")
                ));
                continue;
            }
            let allowed_import = matches!(
                raw_refs.as_slice(),
                ["core", "future", "Future"]
                    | ["core", "pin", "Pin" | "pin"]
                    | ["core", "task", "Context" | "Poll" | "Waker"]
                    | ["core", "mem", "drop"]
                    | ["loom", "model"]
                    | ["loom", "model", "Builder"]
                    | ["loom", "thread"]
                    | ["loom", "thread", "spawn"]
                    | ["loom", "future"]
                    | ["loom", "future", "block_on"]
                    | ["rx_api", "CancelToken" | "Cancelled"]
                    | ["rx_api", "cancel", "CancelToken" | "Cancelled"]
                    | ["rx_ir", "CancelReason"]
            );
            if !allowed_import {
                self.violations.push(format!(
                    "{}:{}: loom suite import `use {}` is outside the closed allowlist (`core::{{future,pin,task,mem::drop}}`, `loom::{{model,thread,future}}`, `rx_api::{{CancelToken, Cancelled}}`, `rx_ir::CancelReason`)",
                    self.rel_path,
                    line_of(entry.span),
                    entry.segments.join("::")
                ));
            }
        }
        visit::visit_item_use(self, node);
    }

    fn visit_qself(&mut self, node: &'ast syn::QSelf) {
        self.violations.push(format!(
            "{}:{}: loom suite must not use UFCS qualified `<Type as Trait>::...` paths",
            self.rel_path,
            line_of(node.lt_token.span)
        ));
        visit::visit_qself(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let segs = path_segments_normalized(node);
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let line = node
            .segments
            .last()
            .map(|s| line_of(s.ident.span()))
            .unwrap_or(1);
        if node.leading_colon.is_some() {
            let first_line = node
                .segments
                .first()
                .map(|s| line_of(s.ident.span()))
                .unwrap_or(line);
            self.violations.push(format!(
                "{}:{}: loom suite must not use leading-`::` absolute path `::{}`",
                self.rel_path,
                first_line,
                segs.join("::")
            ));
        } else if matches!(
            refs.first().copied(),
            Some("self" | "Self" | "crate" | "super" | "std" | "alloc")
        ) {
            let first_line = node
                .segments
                .first()
                .map(|s| line_of(s.ident.span()))
                .unwrap_or(line);
            self.violations.push(format!(
                "{}:{}: loom suite must not access `{}` path `{}`",
                self.rel_path,
                first_line,
                refs[0],
                segs.join("::")
            ));
        } else if refs.contains(&"new_cancelled") {
            self.violations.push(format!(
                "{}:{}: loom suite must not reference `CancelToken::new_cancelled` (`{}`)",
                self.rel_path,
                line,
                segs.join("::")
            ));
        } else if refs.iter().any(|s| {
            FORBIDDEN_LOOM_CONTROL_FNS.contains(s) || FORBIDDEN_LOOM_ESCAPE_IDENTS.contains(s)
        }) {
            self.violations.push(format!(
                "{}:{}: loom suite must not invoke forbidden loom exploration-control/global item `{}`",
                self.rel_path,
                line,
                segs.join("::")
            ));
        } else if refs.len() >= 2 {
            let allowed_qualified = matches!(
                refs.as_slice(),
                ["loom", "model"]
                    | ["loom", "model", "Builder"]
                    | ["loom", "model", "Builder", "new"]
                    | ["loom", "thread", "spawn"]
                    | ["loom", "future", "block_on"]
                    | ["thread", "spawn"]
                    | ["future", "block_on"]
                    | ["Builder", "new"]
                    | [
                        "CancelToken",
                        "new"
                            | "default"
                            | "clone"
                            | "cancel"
                            | "child_token"
                            | "cancelled_future"
                            | "cancelled"
                            | "reason"
                            | "is_cancelled"
                            | "live_child_count"
                            | "live_waker_count"
                    ]
                    | ["rx_api", "CancelToken" | "Cancelled"]
                    | [
                        "rx_api",
                        "CancelToken",
                        "new"
                            | "default"
                            | "clone"
                            | "cancel"
                            | "child_token"
                            | "cancelled_future"
                            | "cancelled"
                            | "reason"
                            | "is_cancelled"
                            | "live_child_count"
                            | "live_waker_count"
                    ]
                    | ["rx_api", "cancel", "CancelToken" | "Cancelled"]
                    | [
                        "rx_api",
                        "cancel",
                        "CancelToken",
                        "new"
                            | "default"
                            | "clone"
                            | "cancel"
                            | "child_token"
                            | "cancelled_future"
                            | "cancelled"
                            | "reason"
                            | "is_cancelled"
                            | "live_child_count"
                            | "live_waker_count"
                    ]
                    | [
                        "CancelReason",
                        "UserAbort"
                            | "Timeout"
                            | "BudgetExhausted"
                            | "ParentCancelled"
                            | "Preempted"
                            | "Shutdown"
                    ]
                    | ["rx_ir", "CancelReason"]
                    | [
                        "rx_ir",
                        "CancelReason",
                        "UserAbort"
                            | "Timeout"
                            | "BudgetExhausted"
                            | "ParentCancelled"
                            | "Preempted"
                            | "Shutdown"
                    ]
                    | ["Pin", "new"]
                    | ["Context", "from_waker"]
                    | ["Waker", "noop"]
                    | ["Poll", "Pending" | "Ready"]
                    | ["Option", "Some" | "None"]
                    | ["Result", "Ok" | "Err"]
                    | ["core", "assert" | "assert_eq" | "assert_ne"]
                    | ["core", "prelude", "v1", "test"]
                    | ["core", "pin", "Pin" | "pin"]
                    | ["core", "pin", "Pin", "new"]
                    | ["core", "task", "Context" | "Poll" | "Waker"]
                    | ["core", "task", "Context", "from_waker"]
                    | ["core", "task", "Waker", "noop"]
                    | ["core", "task", "Poll", "Pending" | "Ready"]
                    | ["core", "future", "Future"]
                    | ["core", "mem", "drop"]
                    | ["core", "option", "Option", "Some" | "None"]
                    | ["core", "result", "Result", "Ok" | "Err"]
            );
            if !allowed_qualified {
                self.violations.push(format!(
                    "{}:{}: loom suite path `{}` is outside the closed positive path allowlist",
                    self.rel_path,
                    line,
                    segs.join("::")
                ));
            }
        }
        visit::visit_path(self, node);
    }

    fn visit_expr_struct(&mut self, node: &'ast ExprStruct) {
        let line = node
            .path
            .segments
            .last()
            .map(|s| line_of(s.ident.span()))
            .unwrap_or(1);
        self.violations.push(format!(
            "{}:{}: loom suite must not use struct literal `{}` (construct `Builder` via `Builder::new()` only)",
            self.rel_path,
            line,
            path_segments_normalized(&node.path).join("::")
        ));
        visit::visit_expr_struct(self, node);
    }

    fn visit_field_value(&mut self, node: &'ast FieldValue) {
        if let syn::Member::Named(id) = &node.member {
            let field = normalize_ident(id);
            self.violations.push(format!(
                "{}:{}: loom suite must not initialize struct field `{field}` in struct literal",
                self.rel_path,
                line_of(id.span())
            ));
        }
        visit::visit_field_value(self, node);
    }

    fn visit_pat_struct(&mut self, node: &'ast PatStruct) {
        let line = node
            .path
            .segments
            .last()
            .map(|s| line_of(s.ident.span()))
            .unwrap_or(1);
        self.violations.push(format!(
            "{}:{}: loom suite must not destructure struct fields via struct pattern `{}`",
            self.rel_path,
            line,
            path_segments_normalized(&node.path).join("::")
        ));
        visit::visit_pat_struct(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method_name = normalize_ident(&node.method);
        // Positive syntactic allowlist on `preemption_bound`: the ONLY allowed method call on
        // `.preemption_bound` is zero-argument `.is_none()` (rejects `.replace(1)`, `.insert(1)`,
        // `.get_or_insert*(1)`, `.take()`, etc.).
        if self.model_closure_depth == 0
            && is_field_named(&node.receiver, "preemption_bound")
            && method_name == "is_none"
            && node.args.is_empty()
        {
            if let Expr::Field(ef) = unwrap_expr_parens(&node.receiver) {
                self.visit_expr(&ef.base);
            }
            return;
        }
        if method_name == "check" && node.args.len() == 1 && self.model_closure_depth == 0 {
            if let Expr::Closure(closure) = unwrap_expr_parens(&node.args[0]) {
                self.visit_expr(&node.receiver);
                if let Some(tok) = closure.asyncness {
                    self.violations.push(format!(
                        "{}:{}: loom suite must not use `async` closures",
                        self.rel_path,
                        line_of(tok.span)
                    ));
                }
                if !closure.inputs.is_empty() {
                    self.violations.push(format!(
                        "{}:{}: loom suite `Builder::check` closure must take 0 arguments",
                        self.rel_path,
                        line_of(closure.inputs_begin.span)
                    ));
                }
                self.model_closure_depth += 1;
                self.visit_expr(&closure.body);
                self.model_closure_depth -= 1;
                return;
            }
            // Runner helper forwarding `builder.check(f)` with a closure parameter.
            visit::visit_expr_method_call(self, node);
            return;
        }
        let allowed_method = matches!(
            method_name.as_str(),
            "clone"
                | "cancel"
                | "child_token"
                | "cancelled_future"
                | "cancelled"
                | "reason"
                | "is_cancelled"
                | "live_child_count"
                | "live_waker_count"
                | "poll"
                | "as_mut"
                | "join"
                | "is_ok"
                | "is_err"
                | "is_some"
                | "is_none"
                | "is_pending"
                | "is_ready"
        );
        if !allowed_method {
            self.violations.push(format!(
                "{}:{}: loom suite method call `.{method_name}(...)` is outside the closed positive method allowlist",
                self.rel_path,
                line_of(node.method.span())
            ));
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast ExprAssign) {
        if expr_is_mut_ref(&node.right) {
            self.violations.push(format!(
                "{}:{}: loom suite forbids assigning `&mut` references",
                self.rel_path,
                line_of(node.eq_token.span)
            ));
        }
        // Positive syntactic allowlist on field assignment: ONLY `.preemption_bound = Some(...)`
        // outside model closures (with literal >= 2 or active immutable helper int param) is
        // permitted. Inside model closures, ONLY bare single-identifier LHS is permitted.
        if self.model_closure_depth == 0 {
            if let Expr::Field(ef) = unwrap_expr_parens(&node.left) {
                if let syn::Member::Named(field_ident) = &ef.member {
                    let field = normalize_ident(field_ident);
                    if field == "preemption_bound" {
                        let valid = expr_unwrap_some(&node.right).is_some_and(|inner| {
                            expr_parse_u64_lit(inner).is_some_and(|v| v >= 2)
                                || expr_single_ident(inner).is_some_and(|id| {
                                    self.fn_int_params_stack
                                        .last()
                                        .is_some_and(|params| params.contains(&id))
                                })
                        });
                        if !valid {
                            self.violations.push(format!(
                                "{}:{}: loom suite `.preemption_bound` must be assigned `Some(<literal >= 2>)` or `Some(<unshadowed_helper_bound_param>)`",
                                self.rel_path,
                                line_of(field_ident.span())
                            ));
                        }
                        self.visit_expr(&ef.base);
                        self.visit_expr(&node.right);
                        return;
                    }
                    self.violations.push(format!(
                        "{}:{}: loom suite must not assign named field `.{field}` (only `.preemption_bound` is permitted)",
                        self.rel_path,
                        line_of(field_ident.span())
                    ));
                    self.visit_expr(&ef.base);
                    self.visit_expr(&node.right);
                    return;
                }
            }
        } else if expr_single_ident(&node.left).is_none() {
            self.violations.push(format!(
                "{}:{}: loom suite assignment inside model closure must target a bare local identifier (deref/field/index assignment is forbidden)",
                self.rel_path,
                line_of(node.eq_token.span)
            ));
        }
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast ExprField) {
        // Positive allowlist on field access: valid `.preemption_bound.is_none()` and
        // `.preemption_bound = Some(...)` outside model closures are intercepted above and never
        // reach here; EVERY remaining field access (named OR unnamed `.0`, inside or outside model
        // closures) is unconditionally rejected.
        match &node.member {
            syn::Member::Named(field_ident) => {
                let field = normalize_ident(field_ident);
                if field == "preemption_bound" {
                    self.violations.push(format!(
                        "{}:{}: loom suite `.preemption_bound` may only be read via `.is_none()` or assigned directly as `= Some(>= 2)` outside model closures (rejects `.replace`/`.insert`/`.get_or_insert`/`&mut` aliasing)",
                        self.rel_path,
                        line_of(field_ident.span())
                    ));
                } else {
                    self.violations.push(format!(
                        "{}:{}: loom suite must not access or mutate named field `.{field}` (only `.preemption_bound` is permitted)",
                        self.rel_path,
                        line_of(field_ident.span())
                    ));
                }
            }
            syn::Member::Unnamed(idx) => {
                self.violations.push(format!(
                    "{}:{}: loom suite must not access tuple field `.{}`",
                    self.rel_path,
                    line_of(idx.span),
                    idx.index
                ));
            }
        }
        visit::visit_expr_field(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        let segs = path_segments_normalized(&node.path);
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let allowed_macro = matches!(
            refs.as_slice(),
            ["assert" | "assert_eq" | "assert_ne"] | ["core", "assert" | "assert_eq" | "assert_ne"]
        );
        if !allowed_macro {
            let line = node
                .path
                .segments
                .last()
                .map(|s| line_of(s.ident.span()))
                .unwrap_or(1);
            self.violations.push(format!(
                "{}:{}: loom suite must not invoke macro `{}!` (only `assert!`, `assert_eq!`, `assert_ne!` are permitted)",
                self.rel_path,
                line,
                segs.join("::")
            ));
        }
        self.audit_loom_macro_tokens(&node.tokens);
        if allowed_macro {
            for part in split_top_level_commas(&node.tokens) {
                if let Ok(expr) = syn::parse2::<Expr>(part) {
                    self.visit_expr(&expr);
                }
            }
        }
        visit::visit_macro(self, node);
    }
}

fn is_allowed_loom_doc_attr(attr: &Attribute) -> bool {
    matches!(attr.style, AttrStyle::Outer)
        && matches!(&attr.meta, Meta::NameValue(_))
        && attr.path().is_ident("doc")
}

fn is_allowed_loom_test_attr(attr: &Attribute) -> bool {
    if is_allowed_loom_doc_attr(attr) {
        return true;
    }
    if !matches!(attr.style, AttrStyle::Outer) {
        return false;
    }
    if !matches!(&attr.meta, Meta::Path(_)) {
        return false;
    }
    let segs = path_segments_normalized(attr.path());
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    matches!(
        refs.as_slice(),
        ["test"] | ["core", "prelude", "v1", "test"]
    )
}

fn match_preemption_bound_assign(
    expr: &Expr,
    local_builders: &BTreeSet<String>,
    int_params: Option<&BTreeMap<String, usize>>,
    used_bound_indices: &mut BTreeSet<usize>,
) -> bool {
    let Expr::Assign(assign) = unwrap_expr_parens(expr) else {
        return false;
    };
    if !assign.attrs.is_empty() {
        return false;
    }
    let Expr::Field(ef) = unwrap_expr_parens(&assign.left) else {
        return false;
    };
    let syn::Member::Named(field_ident) = &ef.member else {
        return false;
    };
    if normalize_ident(field_ident) != "preemption_bound" {
        return false;
    }
    let Some(base_ident) = expr_single_ident(&ef.base) else {
        return false;
    };
    if !local_builders.contains(&base_ident) {
        return false;
    }
    let Some(inner) = expr_unwrap_some(&assign.right) else {
        return false;
    };
    if expr_parse_u64_lit(inner).is_some_and(|v| v >= 2) {
        return true;
    }
    if let (Some(params), Some(id)) = (int_params, expr_single_ident(inner)) {
        if let Some(&idx) = params.get(&id) {
            used_bound_indices.insert(idx);
            return true;
        }
    }
    false
}

/// Strict positive statement grammar for prefix statements in verified loom helpers and `#[test]`
/// functions prior to the unconditional final runner call. Permits ONLY:
/// 1. `let [mut] <b_ident> = Builder::new();` (not shadowing any param)
/// 2. `<b_ident>.preemption_bound = Some(<lit >= 2 | active helper int param>);`
/// 3. `if <b_ident>.preemption_bound.is_none() { <b_ident>.preemption_bound = Some(...); }`
fn match_builder_setup_stmt(
    stmt: &syn::Stmt,
    local_builders: &mut BTreeSet<String>,
    forbidden_local_names: &BTreeSet<String>,
    int_params: Option<&BTreeMap<String, usize>>,
    used_bound_indices: &mut BTreeSet<usize>,
) -> bool {
    match stmt {
        syn::Stmt::Local(local) => {
            if !local.attrs.is_empty() {
                return false;
            }
            let (Pat::Ident(pi), Some(init)) = (&local.pat, &local.init) else {
                return false;
            };
            if pi.subpat.is_some() || init.diverge.is_some() || !is_builder_new_call(&init.expr) {
                return false;
            }
            let b_name = normalize_ident(&pi.ident);
            if forbidden_local_names.contains(&b_name) {
                return false;
            }
            local_builders.insert(b_name);
            true
        }
        syn::Stmt::Expr(expr, _) => {
            if match_preemption_bound_assign(expr, local_builders, int_params, used_bound_indices) {
                return true;
            }
            let Expr::If(if_expr) = unwrap_expr_parens(expr) else {
                return false;
            };
            if !if_expr.attrs.is_empty()
                || if_expr.else_branch.is_some()
                || if_expr.then_branch.stmts.len() != 1
            {
                return false;
            }
            let Expr::MethodCall(mc) = unwrap_expr_parens(&if_expr.cond) else {
                return false;
            };
            if normalize_ident(&mc.method) != "is_none" || !mc.args.is_empty() {
                return false;
            }
            let Expr::Field(ef) = unwrap_expr_parens(&mc.receiver) else {
                return false;
            };
            let syn::Member::Named(field_ident) = &ef.member else {
                return false;
            };
            if normalize_ident(field_ident) != "preemption_bound" {
                return false;
            }
            let Some(base_ident) = expr_single_ident(&ef.base) else {
                return false;
            };
            if !local_builders.contains(&base_ident) {
                return false;
            }
            match &if_expr.then_branch.stmts[0] {
                syn::Stmt::Expr(inner_expr, _) => match_preemption_bound_assign(
                    inner_expr,
                    local_builders,
                    int_params,
                    used_bound_indices,
                ),
                _ => false,
            }
        }
        _ => false,
    }
}

struct VerifiedLoomHelper {
    closure_param_idx: usize,
    bound_param_indices: Vec<usize>,
}

/// Statically verifies `crates/rx-api/tests/cancel_loom.rs` so no-op tests, dead branches,
/// `#[ignore]`, `#[should_panic]`, local `loom`/`Builder`/`thread`/`future` shadowing, capped
/// bounds, early returns, uncalled closures, or conditional branches cannot satisfy Stage `[7/8]`.
/// Returns `(violations, verified_loom_test_names)`.
pub(crate) fn audit_loom_test_suite(
    rel_path: &str,
    file: &File,
) -> (Vec<String>, BTreeSet<String>) {
    let mut violations = Vec::new();
    let mut verified_tests = BTreeSet::new();

    // 1. Require unconditional `#![cfg(loom)]` and forbid all other inner attributes except `#![doc]`.
    let has_cfg_loom = file.attrs.iter().any(is_cfg_loom_inner_attr);
    if !has_cfg_loom {
        violations.push(format!(
            "{rel_path}: loom test suite must declare unconditional `#![cfg(loom)]`"
        ));
    }
    for attr in &file.attrs {
        if !is_allowed_loom_inner_attr(attr) {
            let attr_path = meta_path_string(attr.path());
            violations.push(format!(
                "{rel_path}: loom test suite carries disallowed inner attribute `#![{attr_path}]` (only `#![cfg(loom)]` and `#![doc = ...]` are permitted)"
            ));
        }
    }

    // 2. Identify verified top-level local runner helpers (such as `check_bounded_preemptions`)
    //    via the strict positive setup-statement + unconditional final runner call grammar BEFORE
    //    running `LoomSuitePrecheck` so positive closure position enforcement recognizes verified helpers.
    let mut verified_helpers: BTreeMap<String, VerifiedLoomHelper> = BTreeMap::new();
    for item in &file.items {
        let Item::Fn(func) = item else {
            continue;
        };
        if !matches!(func.vis, Visibility::Inherited)
            || loom_fn_sig_violation(&func.sig).is_some()
            || !func.attrs.iter().all(is_allowed_loom_doc_attr)
        {
            continue;
        }
        let mut closure_params: Vec<(usize, String)> = Vec::new();
        for (idx, input) in func.sig.inputs.iter().enumerate() {
            if let syn::FnArg::Typed(pt) = input {
                if let Pat::Ident(pi) = &*pt.pat {
                    let mut ty_idents = BTreeSet::new();
                    collect_all_idents_in_type(&pt.ty, &mut ty_idents);
                    if ty_idents.contains("Fn")
                        || ty_idents.contains("FnOnce")
                        || ty_idents.contains("FnMut")
                    {
                        closure_params.push((idx, normalize_ident(&pi.ident)));
                    }
                }
            }
        }
        if closure_params.is_empty() || func.block.stmts.is_empty() {
            continue;
        }
        let has_mut_param = func.sig.inputs.iter().any(|input| {
            matches!(
                input,
                syn::FnArg::Typed(pt) if matches!(&*pt.pat, Pat::Ident(pi) if pi.mutability.is_some())
            )
        });
        if has_mut_param {
            continue;
        }
        let int_params = collect_fn_int_params(&func.sig);
        let mut forbidden_local_names: BTreeSet<String> = int_params.keys().cloned().collect();
        for (_, pname) in &closure_params {
            forbidden_local_names.insert(pname.clone());
        }

        let mut local_builders: BTreeSet<String> = BTreeSet::new();
        let mut used_bound_indices: BTreeSet<usize> = BTreeSet::new();
        let prefix_len = func.block.stmts.len() - 1;
        let prefix_ok = func.block.stmts[..prefix_len].iter().all(|stmt| {
            match_builder_setup_stmt(
                stmt,
                &mut local_builders,
                &forbidden_local_names,
                Some(&int_params),
                &mut used_bound_indices,
            )
        });
        if !prefix_ok {
            continue;
        }

        let Some(syn::Stmt::Expr(last_expr, _)) = func.block.stmts.last() else {
            continue;
        };
        let Some(last_inner) = unwrap_expr_parens_checked(last_expr) else {
            continue;
        };
        let mut matched_param_idx = None;
        match last_inner {
            Expr::Call(call) if call.args.len() == 1 => {
                if let Some(Expr::Path(ep)) = unwrap_expr_parens_checked(&call.func) {
                    let segs = path_segments_normalized(&ep.path);
                    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                    if refs.as_slice() == ["loom", "model"] {
                        for (pidx, pname) in &closure_params {
                            if unwrap_expr_parens_checked(&call.args[0])
                                .is_some_and(|a| expr_is_ident(a, pname))
                            {
                                matched_param_idx = Some(*pidx);
                            }
                        }
                    }
                }
            }
            Expr::MethodCall(mc)
                if normalize_ident(&mc.method) == "check" && mc.args.len() == 1 =>
            {
                let recv_ok = unwrap_expr_parens_checked(&mc.receiver).is_some_and(|r| {
                    is_builder_new_call(r) || local_builders.iter().any(|b| expr_is_ident(r, b))
                });
                if recv_ok {
                    for (pidx, pname) in &closure_params {
                        if unwrap_expr_parens_checked(&mc.args[0])
                            .is_some_and(|a| expr_is_ident(a, pname))
                        {
                            matched_param_idx = Some(*pidx);
                        }
                    }
                }
            }
            _ => {}
        }
        if let Some(pidx) = matched_param_idx {
            verified_helpers.insert(
                normalize_ident(&func.sig.ident),
                VerifiedLoomHelper {
                    closure_param_idx: pidx,
                    bound_param_indices: used_bound_indices.into_iter().collect(),
                },
            );
        }
    }

    // 3a. Exhaustive zero-short-circuit attribute audit across all 112 `attrs` AST sites.
    let mut attr_checker = LoomAllAttrChecker {
        rel_path,
        violations: &mut violations,
    };
    attr_checker.visit_file(file);

    // 3b. Closed positive allowlists on items, statements, expressions, patterns, imports, paths,
    //     closures, macros, Builder fields, and shadowing.
    let mut precheck = LoomSuitePrecheck {
        rel_path,
        violations: &mut violations,
        verified_helpers: &verified_helpers,
        fn_int_params_stack: Vec::new(),
        fn_depth: 0,
        model_closure_depth: 0,
        spawn_closure_depth: 0,
    };
    precheck.visit_file(file);

    // 4. Enforce closed top-level item grammar: every top-level `Item::Fn` MUST be either a
    //    verified loom runner helper OR a clean `#[test] fn loom_*()` carrying ONLY `#[test]` /
    //    `#[doc]` attributes and unconditionally executing a semantically real, concurrently
    //    overlapping `CancelToken` test via the strict positive statement grammar.
    let mut suite_coverage = LoomClosureFacts::default();
    let empty_forbidden_locals: BTreeSet<String> = BTreeSet::new();
    for item in &file.items {
        if let Item::Verbatim(_) = item {
            violations.push(format!(
                "{rel_path}: loom suite must not contain unparsed verbatim top-level items"
            ));
            continue;
        }
        let Item::Fn(func) = item else {
            continue;
        };
        let fn_name = normalize_ident(&func.sig.ident);
        let fn_line = line_of(func.sig.ident.span());
        let is_test = func
            .attrs
            .iter()
            .any(|a| attr_contains_ident_meta(&a.meta, "test"));
        if !is_test {
            if !verified_helpers.contains_key(&fn_name) {
                violations.push(format!(
                    "{rel_path}:{fn_line}: loom suite must not declare unverified helper function `{fn_name}` (only verified loom runner helpers and `#[test] fn loom_*` are permitted)"
                ));
            }
            continue;
        }
        if !fn_name.starts_with("loom_") {
            violations.push(format!(
                "{rel_path}:{fn_line}: loom test `{fn_name}` must be named `loom_*`"
            ));
            continue;
        }
        if !matches!(func.vis, Visibility::Inherited)
            || loom_fn_sig_violation(&func.sig).is_some()
            || !func.sig.inputs.is_empty()
            || !func.sig.generics.params.is_empty()
            || func.sig.generics.where_clause.is_some()
        {
            violations.push(format!(
                "{rel_path}:{fn_line}: loom test `{fn_name}` must be a private, non-generic, zero-argument, synchronous unit `fn`"
            ));
            continue;
        }
        let mut disallowed_attr = false;
        for attr in &func.attrs {
            if !is_allowed_loom_test_attr(attr) {
                let attr_path = meta_path_string(attr.path());
                violations.push(format!(
                    "{rel_path}:{fn_line}: loom test `{fn_name}` carries disallowed attribute `#[{attr_path}]` (only `#[test]` and `#[doc]` are permitted)"
                ));
                disallowed_attr = true;
            }
        }
        if disallowed_attr {
            continue;
        }

        let mut local_builders: BTreeSet<String> = BTreeSet::new();
        let mut dummy_used: BTreeSet<usize> = BTreeSet::new();
        let mut matched_facts: Option<LoomClosureFacts> = None;
        if !func.block.stmts.is_empty() {
            let prefix_len = func.block.stmts.len() - 1;
            let prefix_ok = func.block.stmts[..prefix_len].iter().all(|stmt| {
                match_builder_setup_stmt(
                    stmt,
                    &mut local_builders,
                    &empty_forbidden_locals,
                    None,
                    &mut dummy_used,
                )
            });
            if prefix_ok {
                if let Some(syn::Stmt::Expr(last_expr, _)) = func.block.stmts.last() {
                    if let Some(last_inner) = unwrap_expr_parens_checked(last_expr) {
                        match last_inner {
                            Expr::Call(call) => {
                                if let Some(Expr::Path(ep)) = unwrap_expr_parens_checked(&call.func)
                                {
                                    let segs = path_segments_normalized(&ep.path);
                                    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
                                    if refs.as_slice() == ["loom", "model"] && call.args.len() == 1
                                    {
                                        if let Some(facts) =
                                            analyze_loom_cancel_closure(&call.args[0])
                                        {
                                            if facts.is_semantically_valid() {
                                                matched_facts = Some(facts);
                                            }
                                        }
                                    } else if refs.len() == 1 {
                                        if let Some(helper) = verified_helpers.get(refs[0]) {
                                            let bounds_ok =
                                                helper.bound_param_indices.iter().all(|&bidx| {
                                                    call.args
                                                        .get(bidx)
                                                        .and_then(unwrap_expr_parens_checked)
                                                        .and_then(expr_parse_u64_lit)
                                                        .is_some_and(|v| v >= 2)
                                                });
                                            if bounds_ok {
                                                if let Some(facts) = call
                                                    .args
                                                    .get(helper.closure_param_idx)
                                                    .and_then(analyze_loom_cancel_closure)
                                                {
                                                    if facts.is_semantically_valid() {
                                                        matched_facts = Some(facts);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Expr::MethodCall(mc)
                                if normalize_ident(&mc.method) == "check" && mc.args.len() == 1 =>
                            {
                                let recv_ok =
                                    unwrap_expr_parens_checked(&mc.receiver).is_some_and(|r| {
                                        is_builder_new_call(r)
                                            || local_builders.iter().any(|b| expr_is_ident(r, b))
                                    });
                                if recv_ok {
                                    if let Some(facts) = analyze_loom_cancel_closure(&mc.args[0]) {
                                        if facts.is_semantically_valid() {
                                            matched_facts = Some(facts);
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        if let Some(facts) = matched_facts {
            suite_coverage.merge_coverage(&facts);
            verified_tests.insert(fn_name);
        } else {
            violations.push(format!(
                "{rel_path}:{fn_line}: loom test `{fn_name}` must invoke `loom::model` / `Builder::check` (or verified helper with literal bound >= 2) with a real concurrent `CancelToken` closure (`CancelToken::new`, non-empty `thread::spawn` + `.join()`, state/observation ops, and >= 2 assertions with >= 1 non-trivial assertion; no dead branches)"
            ));
        }
    }

    if verified_tests.len() < MIN_EXPECTED_LOOM_TESTS {
        violations.push(format!(
            "{rel_path}: expected at least {MIN_EXPECTED_LOOM_TESTS} verified `loom_*` tests exercising `CancelToken`, found {}",
            verified_tests.len()
        ));
    }

    // 5. Suite-wide primitive coverage floor across all verified concurrent tests.
    let required_coverage = [
        (
            suite_coverage.used_cancel && suite_coverage.used_concurrent_cancel,
            "concurrent `CancelToken::cancel`",
        ),
        (
            suite_coverage.used_child_token && suite_coverage.used_concurrent_child_token,
            "concurrent `CancelToken::child_token`",
        ),
        (
            suite_coverage.used_cancelled_future
                && suite_coverage.used_block_on
                && suite_coverage.used_concurrent_block_on,
            "concurrent `CancelToken::cancelled_future` + `loom::future::block_on`",
        ),
        (
            suite_coverage.used_concurrent_drop,
            "concurrent `CancelToken`/`Cancelled` `drop`",
        ),
        (
            suite_coverage.used_live_child_count,
            "`CancelToken::live_child_count`",
        ),
        (
            suite_coverage.used_live_waker_count,
            "`CancelToken::live_waker_count`",
        ),
        (suite_coverage.used_reason, "`CancelToken::reason`"),
        (
            suite_coverage.used_is_cancelled,
            "`CancelToken::is_cancelled`",
        ),
    ];
    for (covered, label) in required_coverage {
        if !covered {
            violations.push(format!(
                "{rel_path}: loom test suite must exercise {label} across its verified concurrent tests"
            ));
        }
    }

    (violations, verified_tests)
}
