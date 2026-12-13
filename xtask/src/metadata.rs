use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Component, Path};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::toolchain::AuthenticToolchain;

pub(crate) const PURE_CORE_CRATES: &[&str] = &["rx-ir", "rx-state", "rx-api", "rx-core"];
pub(crate) const NO_STD_CRATES: &[&str] = &["rx-ir", "rx-state"];

const CRATES_IO_REGISTRY_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";
pub(crate) const MAX_ALLOWED_MSRV: (u64, u64, u64) = (1, 85, 0);

/// Complete per-crate direct external dependency allowlist aligned with
/// `docs/architecture/rx-final-architecture-blueprint.md` §3.3.
/// Note: `rx-api` additionally allows `cfg(loom)`-scoped `loom`.
pub(crate) fn allowed_direct_external_deps(
    crate_name: &str,
    include_dev: bool,
) -> &'static [&'static str] {
    match (crate_name, include_dev) {
        ("rx-ir" | "rx-state" | "rx-api" | "rx-core" | "rx-testkit", false) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
        ],
        ("rx-ir" | "rx-state" | "rx-api" | "rx-core" | "rx-testkit", true) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "proptest",
        ],
        ("rx-session", false) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "tracing",
            "rusqlite",
            "libsqlite3-sys",
        ],
        ("rx-session", true) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "tracing",
            "rusqlite",
            "libsqlite3-sys",
            "proptest",
            "tempfile",
        ],
        ("rx-providers", false) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "tracing",
            "reqwest",
            "rustls",
            "http",
            "bytes",
            "url",
        ],
        ("rx-providers", true) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "tracing",
            "reqwest",
            "rustls",
            "http",
            "bytes",
            "url",
            "proptest",
        ],
        ("rx-platform", false) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "tracing",
            "tokio",
            "tokio-util",
            "windows-sys",
            "nix",
            "landlock",
            "seccompiler",
            "keyring",
        ],
        ("rx-platform", true) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "tracing",
            "tokio",
            "tokio-util",
            "windows-sys",
            "nix",
            "landlock",
            "seccompiler",
            "keyring",
            "proptest",
            "tempfile",
        ],
        ("rx-workspace", false) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "tracing",
            "ignore",
            "globset",
            "regex",
        ],
        ("rx-workspace", true) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "tracing",
            "ignore",
            "globset",
            "regex",
            "proptest",
            "tempfile",
        ],
        ("rx-permissions", false) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "tracing",
            "toml",
            "globset",
        ],
        ("rx-permissions", true) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "tracing",
            "toml",
            "globset",
            "proptest",
        ],
        ("rx-tools", false) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "tracing",
            "regex",
            "similar",
        ],
        ("rx-tools", true) => &[
            "blake3",
            "serde",
            "serde_json",
            "thiserror",
            "futures-core",
            "futures-util",
            "tracing",
            "regex",
            "similar",
            "proptest",
        ],
        ("rx-cli", false) => &[
            "anyhow",
            "blake3",
            "clap",
            "futures-core",
            "futures-util",
            "rustls",
            "serde",
            "serde_json",
            "thiserror",
            "tokio",
            "tokio-util",
            "tracing",
            "tracing-subscriber",
        ],
        ("rx-cli", true) => &[
            "anyhow",
            "blake3",
            "clap",
            "futures-core",
            "futures-util",
            "rustls",
            "serde",
            "serde_json",
            "thiserror",
            "tokio",
            "tokio-util",
            "tracing",
            "tracing-subscriber",
            "assert_cmd",
            "predicates",
            "proptest",
            "tempfile",
        ],
        ("xtask", false) => &[
            "anyhow",
            "proc-macro2",
            "serde",
            "serde_json",
            "syn",
            "toml",
        ],
        ("xtask", true) => &[
            "anyhow",
            "proc-macro2",
            "serde",
            "serde_json",
            "syn",
            "toml",
            "tempfile",
        ],
        _ => &[],
    }
}

struct TransitiveDepBoundary {
    crates: &'static [&'static str],
    allowed_owners: &'static [&'static str],
    enforce_dev: bool,
    reason: &'static str,
}

const TRANSITIVE_DEP_BOUNDARIES: &[TransitiveDepBoundary] = &[
    TransitiveDepBoundary {
        crates: &["async-trait", "crossterm", "ratatui"],
        allowed_owners: &[],
        enforce_dev: true,
        reason: "forbidden across the entire V0 workspace",
    },
    TransitiveDepBoundary {
        crates: &["tokio", "tokio-util"],
        allowed_owners: &["rx-cli", "rx-platform"],
        enforce_dev: true,
        reason: "Tokio runtime is confined strictly to `rx-platform` and `rx-cli`",
    },
    TransitiveDepBoundary {
        crates: &["anyhow"],
        allowed_owners: &["rx-cli", "xtask"],
        enforce_dev: true,
        reason: "`anyhow` is permitted only in binary roots (`rx-cli`, `xtask`); library crates must use typed `thiserror` errors",
    },
    TransitiveDepBoundary {
        crates: &["clap", "tracing-subscriber"],
        allowed_owners: &["rx-cli"],
        enforce_dev: true,
        reason: "CLI parsing and subscriber setup belong strictly to `rx-cli`",
    },
    TransitiveDepBoundary {
        crates: &["rusqlite"],
        allowed_owners: &["rx-session", "rx-cli"],
        enforce_dev: true,
        reason: "SQLite persistence belongs strictly to `rx-session` (and `rx-cli` wiring)",
    },
    TransitiveDepBoundary {
        crates: &["reqwest"],
        allowed_owners: &["rx-providers", "rx-cli"],
        enforce_dev: true,
        reason: "HTTP client stack belongs strictly to `rx-providers` (and `rx-cli` wiring)",
    },
    TransitiveDepBoundary {
        crates: &["nix", "landlock", "seccompiler", "keyring"],
        allowed_owners: &["rx-platform", "rx-cli"],
        enforce_dev: true,
        reason: "OS-specific bindings belong strictly to `rx-platform` (and `rx-cli` wiring)",
    },
    TransitiveDepBoundary {
        crates: &["windows-sys"],
        allowed_owners: &["rx-platform", "rx-cli"],
        enforce_dev: false,
        reason: "OS-specific Windows bindings belong strictly to `rx-platform` (and `rx-cli` wiring) in production builds",
    },
];

/// Exact closed V0 workspace crate allowlist (no V1/V2 placeholder crates such as `rx-mcp`,
/// `rx-hooks`, `rx-acp`, or `rx-tui`, and no silently dropped support crates).
pub(crate) const EXPECTED_V0_WORKSPACE_CRATES: &[&str] = &[
    "xtask",
    "rx-ir",
    "rx-state",
    "rx-api",
    "rx-core",
    "rx-session",
    "rx-providers",
    "rx-platform",
    "rx-workspace",
    "rx-permissions",
    "rx-tools",
    "rx-cli",
    "rx-testkit",
];

/// External runtime/IO/OS crates forbidden across pure-core normal/build/dev transitive
/// closures and all `rx-testkit` closures (no global `windows-sys` exemption).
pub(crate) const FORBIDDEN_PURE_DEPS: &[&str] = &[
    "tokio",
    "tokio-util",
    "reqwest",
    "rusqlite",
    "crossterm",
    "ratatui",
    "windows-sys",
    "nix",
    "async-trait",
    "tempfile",
    "assert_cmd",
    "clap",
    "tracing-subscriber",
    "anyhow",
];

/// Workspace crates permitted to depend on `rx-core`.
const RX_CORE_ALLOWED_DEPENDENTS: &[&str] = &["rx-cli", "rx-core", "xtask"];

/// Workspace crates permitted to depend on `rx-permissions` (prevents adapters from
/// transitively pulling `rx-api/ticket-minting` or authority handles).
const RX_PERMISSIONS_ALLOWED_DEPENDENTS: &[&str] = &["rx-cli", "rx-permissions"];

/// Workspace crates permitted to depend on `rx-platform` (prevents adapters from
/// transitively pulling `rx-api/host-staging`, `tokio`, or localized `unsafe`).
const RX_PLATFORM_ALLOWED_DEPENDENTS: &[&str] = &["rx-cli", "rx-platform"];

#[derive(Debug, Deserialize)]
pub(crate) struct CargoMetadata {
    pub(crate) workspace_members: Vec<String>,
    pub(crate) packages: Vec<MetadataPackage>,
    pub(crate) resolve: MetadataResolve,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MetadataPackage {
    pub(crate) id: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) version: String,
    pub(crate) manifest_path: String,
    #[serde(default)]
    pub(crate) source: Option<String>,
    #[serde(default)]
    pub(crate) rust_version: Option<String>,
    #[serde(default)]
    pub(crate) targets: Vec<MetadataTarget>,
    #[serde(default)]
    pub(crate) dependencies: Vec<MetadataDeclaredDep>,
    #[serde(default)]
    pub(crate) features: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MetadataDeclaredDep {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) kind: Option<String>,
    #[serde(default)]
    pub(crate) optional: bool,
    #[serde(default)]
    pub(crate) target: Option<String>,
    #[serde(default)]
    pub(crate) rename: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MetadataTarget {
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) kind: Vec<String>,
    pub(crate) src_path: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MetadataResolve {
    pub(crate) nodes: Vec<ResolveNode>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ResolveNode {
    pub(crate) id: String,
    pub(crate) deps: Vec<ResolveDep>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ResolveDep {
    #[serde(default)]
    pub(crate) name: String,
    pub(crate) pkg: String,
    #[serde(default)]
    pub(crate) dep_kinds: Vec<DepKindInfo>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DepKindInfo {
    pub(crate) kind: Option<String>,
    #[serde(default)]
    pub(crate) target: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EdgeFilter {
    /// Normal and build edges across the entire graph (excluding ONLY `rx-api -> loom [cfg(loom)]`).
    NormalAndBuild,
    /// Mirrors Cargo's real test compilation graph: `normal + build + dev` from the root crate,
    /// then `normal + build` from every transitive dependency (excluding ONLY `rx-api -> loom [cfg(loom)]`).
    RootDevThenNormalBuild,
    /// `normal + build + dev` from the root crate, then `normal + build` from every transitive
    /// dependency with zero exemptions (used for adapter back-edge & isolation detection).
    RootDevUnfiltered,
}

fn is_scoped_loom_exemption(
    from_name: &str,
    to_name: &str,
    kind: Option<&str>,
    target: Option<&str>,
) -> bool {
    from_name == "rx-api" && to_name == "loom" && kind.is_none() && target == Some("cfg(loom)")
}

impl ResolveDep {
    fn matches(&self, from_name: &str, to_name: &str, is_root: bool, filter: EdgeFilter) -> bool {
        if self.dep_kinds.is_empty() {
            return true;
        }
        self.dep_kinds.iter().any(|k| {
            let exempt = is_scoped_loom_exemption(
                from_name,
                to_name,
                k.kind.as_deref(),
                k.target.as_deref(),
            );
            let is_nb = matches!(k.kind.as_deref(), None | Some("build"));
            match filter {
                EdgeFilter::NormalAndBuild => !exempt && is_nb,
                EdgeFilter::RootDevThenNormalBuild => !exempt && (is_root || is_nb),
                EdgeFilter::RootDevUnfiltered => is_root || is_nb,
            }
        })
    }

    fn has_direct_dev(&self) -> bool {
        self.dep_kinds
            .iter()
            .any(|k| k.kind.as_deref() == Some("dev"))
    }

    fn has_normal_or_build(&self) -> bool {
        self.dep_kinds.is_empty()
            || self
                .dep_kinds
                .iter()
                .any(|k| matches!(k.kind.as_deref(), None | Some("build")))
    }

    fn is_only_scoped_loom_dep(&self, from_name: &str, to_name: &str) -> bool {
        !self.dep_kinds.is_empty()
            && self.dep_kinds.iter().all(|k| {
                is_scoped_loom_exemption(from_name, to_name, k.kind.as_deref(), k.target.as_deref())
            })
    }
}

/// Strictly parses `MAJOR.MINOR` (patch = 0) or `MAJOR.MINOR.PATCH` numeric Rust version strings
/// (rejecting pre-release suffixes like `-nightly` or malformed strings).
pub(crate) fn parse_rust_version_triple(raw: &str) -> Option<(u64, u64, u64)> {
    let mut parts = raw.trim().split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SleepExternNames {
    pub(crate) tokio: BTreeSet<String>,
    pub(crate) async_std: BTreeSet<String>,
    pub(crate) smol: BTreeSet<String>,
}

pub(crate) fn load_cargo_metadata(
    workspace_root: &Path,
    toolchain: &AuthenticToolchain,
) -> Result<CargoMetadata> {
    let output = toolchain
        .cargo_command(workspace_root, "")
        .args([
            "metadata",
            "--locked",
            "--all-features",
            "--format-version",
            "1",
        ])
        .output()
        .context("failed to execute `cargo metadata --locked --all-features`")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("`cargo metadata --locked --all-features` failed: {stderr}");
    }

    serde_json::from_slice(&output.stdout).context("failed to parse `cargo metadata` JSON")
}

/// Collects every extern crate identifier resolving to sleep-capable runtimes (`tokio`,
/// `async-std`, `smol`) across the resolved dependency graph (defense-in-depth alongside
/// the manifest/metadata package-rename ban).
pub(crate) fn sleep_crate_extern_names(metadata: &CargoMetadata) -> SleepExternNames {
    let mut out = SleepExternNames::default();
    out.tokio.insert(String::from("tokio"));
    out.async_std.insert(String::from("async_std"));
    out.smol.insert(String::from("smol"));

    let pkg_names: BTreeMap<&str, &str> = metadata
        .packages
        .iter()
        .map(|p| (p.id.as_str(), p.name.as_str()))
        .collect();
    for node in &metadata.resolve.nodes {
        for dep in &node.deps {
            if dep.name.is_empty() {
                continue;
            }
            match pkg_names.get(dep.pkg.as_str()).copied() {
                Some("tokio") => {
                    out.tokio.insert(dep.name.clone());
                }
                Some("async-std") => {
                    out.async_std.insert(dep.name.clone());
                }
                Some("smol") => {
                    out.smol.insert(dep.name.clone());
                }
                _ => {}
            }
        }
    }
    out
}

/// Collects every extern crate identifier that resolves to `rx-api` across the workspace
/// dependency graph (always including canonical `"rx_api"` plus any Cargo package renames).
pub(crate) fn rx_api_extern_names(metadata: &CargoMetadata) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    names.insert(String::from("rx_api"));
    let Some(rx_api_id) = metadata
        .packages
        .iter()
        .find(|p| p.name == "rx-api")
        .map(|p| p.id.as_str())
    else {
        return names;
    };
    for node in &metadata.resolve.nodes {
        for dep in &node.deps {
            if dep.pkg == rx_api_id && !dep.name.is_empty() {
                names.insert(dep.name.clone());
            }
        }
    }
    names
}

/// Complete per-crate direct V0 workspace dependency allowlist aligned with
/// `docs/architecture/rx-final-architecture-blueprint.md`.
pub(crate) fn allowed_direct_workspace_deps(
    crate_name: &str,
    include_dev: bool,
) -> &'static [&'static str] {
    match (crate_name, include_dev) {
        ("rx-ir", _) => &[],
        ("rx-state", _) => &["rx-ir"],
        ("rx-api", _) => &["rx-ir", "rx-state"],
        ("rx-core", false) => &["rx-ir", "rx-state", "rx-api"],
        ("rx-core", true) => &["rx-ir", "rx-state", "rx-api", "rx-testkit"],
        ("rx-session", false) => &["rx-ir", "rx-state", "rx-api"],
        ("rx-session", true) => &["rx-ir", "rx-state", "rx-api", "rx-testkit"],
        ("rx-providers", false) => &["rx-ir", "rx-state", "rx-api"],
        ("rx-providers", true) => &["rx-ir", "rx-state", "rx-api", "rx-testkit"],
        ("rx-platform", false) => &["rx-ir", "rx-api"],
        ("rx-platform", true) => &["rx-ir", "rx-api", "rx-testkit"],
        ("rx-workspace", false) => &["rx-ir", "rx-state", "rx-api"],
        ("rx-workspace", true) => &["rx-ir", "rx-state", "rx-api", "rx-testkit"],
        ("rx-permissions", false) => &["rx-ir", "rx-state", "rx-api"],
        ("rx-permissions", true) => &["rx-ir", "rx-state", "rx-api", "rx-testkit"],
        ("rx-tools", false) => &["rx-ir", "rx-state", "rx-api", "rx-workspace"],
        ("rx-tools", true) => &["rx-ir", "rx-state", "rx-api", "rx-workspace", "rx-testkit"],
        ("rx-cli", false) => &[
            "rx-ir",
            "rx-state",
            "rx-api",
            "rx-core",
            "rx-session",
            "rx-providers",
            "rx-platform",
            "rx-workspace",
            "rx-permissions",
            "rx-tools",
        ],
        ("rx-cli", true) => &[
            "rx-ir",
            "rx-state",
            "rx-api",
            "rx-core",
            "rx-session",
            "rx-providers",
            "rx-platform",
            "rx-workspace",
            "rx-permissions",
            "rx-tools",
            "rx-testkit",
        ],
        ("rx-testkit", _) => &["rx-ir", "rx-state", "rx-api"],
        ("xtask", _) => &[],
        _ => &[],
    }
}

pub(crate) fn validate_metadata_graph(metadata: &CargoMetadata) -> Vec<String> {
    let mut violations = Vec::new();
    let workspace_member_ids: BTreeSet<&str> = metadata
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();
    let pkg_by_id: BTreeMap<&str, &MetadataPackage> = metadata
        .packages
        .iter()
        .map(|p| (p.id.as_str(), p))
        .collect();
    let pkg_names: BTreeMap<&str, &str> = metadata
        .packages
        .iter()
        .map(|p| (p.id.as_str(), p.name.as_str()))
        .collect();
    let node_by_id: BTreeMap<&str, &ResolveNode> = metadata
        .resolve
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();
    let workspace_id_by_name: BTreeMap<&str, &str> = metadata
        .workspace_members
        .iter()
        .filter_map(|id| pkg_names.get(id.as_str()).map(|&name| (name, id.as_str())))
        .collect();
    let workspace_names: BTreeSet<&str> = workspace_id_by_name.keys().copied().collect();

    // 0. Enforce exact V0 workspace crate allowlist (no missing support crates, no V1/V2 shells).
    let expected_set: BTreeSet<&str> = EXPECTED_V0_WORKSPACE_CRATES.iter().copied().collect();
    for &expected in &expected_set {
        if !workspace_names.contains(expected) {
            violations.push(format!("missing required V0 workspace crate `{expected}`"));
        }
    }
    for &actual in &workspace_names {
        if !expected_set.contains(actual) {
            violations.push(format!(
                "unexpected workspace crate `{actual}` is not in the V0 allowlist (no V1/V2 placeholder crates)"
            ));
        }
    }

    // 0b. Closed-world package provenance, locked dependency MSRV <= 1.85, and workspace
    //     build-script / proc-macro lockdown.
    for pkg in &metadata.packages {
        let is_ws = workspace_member_ids.contains(pkg.id.as_str());
        if !is_ws {
            if pkg.source.as_deref() != Some(CRATES_IO_REGISTRY_SOURCE) {
                violations.push(format!(
                    "non-workspace dependency `{}` has non-crates.io source `{:?}` (external path/git/custom-registry dependencies are forbidden)",
                    pkg.name, pkg.source
                ));
            }
        } else {
            for target in &pkg.targets {
                if pkg.name == "rx-cli" && target.kind.iter().any(|k| k == "lib" || k == "rlib") {
                    violations.push(String::from(
                        "composition root `rx-cli` must remain binary-only (must not declare a `lib`/`rlib` target)",
                    ));
                }
                if target.kind.iter().any(|k| k == "proc-macro") {
                    violations.push(format!(
                        "workspace crate `{}` must not declare a `proc-macro` target",
                        pkg.name
                    ));
                }
                if target.kind.iter().any(|k| k == "custom-build") {
                    let norm_src = target.src_path.replace('\\', "/");
                    let expected_build_rs = Path::new(&pkg.manifest_path)
                        .parent()
                        .map(|p| format!("{}/build.rs", p.to_string_lossy().replace('\\', "/")));
                    if !matches!(pkg.name.as_str(), "rx-cli" | "xtask")
                        || expected_build_rs.as_deref() != Some(norm_src.as_str())
                    {
                        violations.push(format!(
                            "unauthorized build script `{norm_src}` in workspace crate `{}` (only `crates/rx-cli/build.rs` and `xtask/build.rs` are permitted in V0)",
                            pkg.name
                        ));
                    }
                }
            }
        }

        if let Some(rv) = &pkg.rust_version {
            match parse_rust_version_triple(rv) {
                Some(ver) if ver <= MAX_ALLOWED_MSRV => {}
                Some(_) => violations.push(format!(
                    "locked package `{}` declares `rust-version = \"{rv}\"` exceeding workspace MSRV 1.85",
                    pkg.name
                )),
                None => violations.push(format!(
                    "locked package `{}` declares unparseable `rust-version = \"{rv}\"`",
                    pkg.name
                )),
            }
        }
    }

    // 0c-declared. Closed-world audit of ALL declared `pkg.dependencies` (including optional and
    //              target-conditional entries that may be dormant on the host target) and ALL
    //              declared `pkg.features` across every workspace member.
    for (&from_name, &from_id) in &workspace_id_by_name {
        let Some(pkg) = pkg_by_id.get(from_id) else {
            continue;
        };
        for dep in &pkg.dependencies {
            if dep.optional {
                violations.push(format!(
                    "crate `{from_name}` declares forbidden optional dependency `{}` (optional/dormant dependencies are forbidden in V0)",
                    dep.name
                ));
            }
            if let Some(rename) = dep.rename.as_deref() {
                if rename != dep.name {
                    violations.push(format!(
                        "crate `{from_name}` declares forbidden package rename `{rename}` -> `{}`",
                        dep.name
                    ));
                }
            }
            if dep.name == from_name {
                violations.push(format!(
                    "crate `{from_name}` declares forbidden self-dependency `{}`",
                    dep.name
                ));
                continue;
            }
            if !dep.optional
                && is_scoped_loom_exemption(
                    from_name,
                    &dep.name,
                    dep.kind.as_deref(),
                    dep.target.as_deref(),
                )
            {
                continue;
            }
            let is_dev = dep.kind.as_deref() == Some("dev");
            if workspace_names.contains(dep.name.as_str())
                || EXPECTED_V0_WORKSPACE_CRATES.contains(&dep.name.as_str())
            {
                let allowed_ws = allowed_direct_workspace_deps(from_name, is_dev);
                if !allowed_ws.contains(&dep.name.as_str()) {
                    violations.push(format!(
                        "crate `{from_name}` declared workspace dependency `{}` (kind={:?}, target={:?}) violates V0 allowlist (allowed: {allowed_ws:?})",
                        dep.name, dep.kind, dep.target
                    ));
                }
            } else {
                let allowed_ext = allowed_direct_external_deps(from_name, is_dev);
                if !allowed_ext.contains(&dep.name.as_str()) {
                    violations.push(format!(
                        "crate `{from_name}` declared external dependency `{}` (kind={:?}, target={:?}) violates V0 allowlist (allowed: {allowed_ext:?})",
                        dep.name, dep.kind, dep.target
                    ));
                }
            }
        }

        if from_name == "rx-api" {
            for (feat_name, targets) in &pkg.features {
                if !matches!(
                    feat_name.as_str(),
                    "default" | "ticket-minting" | "host-staging"
                ) {
                    violations.push(format!(
                        "crate `rx-api` declares unauthorized feature `{feat_name}` (only `default`, `ticket-minting`, and `host-staging` are permitted)"
                    ));
                }
                if !targets.is_empty() {
                    violations.push(format!(
                        "crate `rx-api` feature `{feat_name}` must remain empty (found `{targets:?}`)"
                    ));
                }
            }
        } else {
            for (feat_name, targets) in &pkg.features {
                violations.push(format!(
                    "crate `{from_name}` declares forbidden feature `{feat_name}` -> `{targets:?}` (only `rx-api` may declare `[features]` in V0)"
                ));
            }
        }
    }

    // 0c. Complete direct V0 workspace DAG & per-crate external dependency matrix enforcement
    //     across EVERY workspace crate (normal/build/dev).
    for (&from_name, &from_id) in &workspace_id_by_name {
        let Some(node) = node_by_id.get(from_id) else {
            continue;
        };
        let allowed_nb = allowed_direct_workspace_deps(from_name, false);
        let allowed_dev = allowed_direct_workspace_deps(from_name, true);
        let allowed_ext_nb = allowed_direct_external_deps(from_name, false);
        let allowed_ext_dev = allowed_direct_external_deps(from_name, true);

        for dep in &node.deps {
            let Some(&to_name) = pkg_names.get(dep.pkg.as_str()) else {
                continue;
            };
            if to_name == from_name {
                continue;
            }
            if !dep.name.is_empty() {
                let expected_extern = pkg_by_id
                    .get(dep.pkg.as_str())
                    .and_then(|p| {
                        p.targets
                            .iter()
                            .find(|t| {
                                t.kind
                                    .iter()
                                    .any(|k| k == "lib" || k == "rlib" || k == "proc-macro")
                            })
                            .map(|t| t.name.replace('-', "_"))
                    })
                    .unwrap_or_else(|| to_name.replace('-', "_"));
                if dep.name != expected_extern {
                    violations.push(format!(
                        "crate `{from_name}` renames dependency `{to_name}` to `{}` (expected canonical extern crate name `{expected_extern}`)",
                        dep.name
                    ));
                }
            }
            if workspace_names.contains(to_name) {
                if dep.has_normal_or_build() && !allowed_nb.contains(&to_name) {
                    violations.push(format!(
                        "workspace DAG violation: `{from_name}` must not directly depend (normal/build) on workspace crate `{to_name}`"
                    ));
                }
                if dep.has_direct_dev() && !allowed_dev.contains(&to_name) {
                    violations.push(format!(
                        "workspace DAG violation: `{from_name}` must not directly depend (dev) on workspace crate `{to_name}`"
                    ));
                }
            } else {
                if dep.is_only_scoped_loom_dep(from_name, to_name) {
                    continue;
                }
                if dep.has_normal_or_build() && !allowed_ext_nb.contains(&to_name) {
                    violations.push(format!(
                        "crate `{from_name}` has unallowlisted direct external dependency `{to_name}` (allowed: {allowed_ext_nb:?})"
                    ));
                }
                if dep.has_direct_dev() && !allowed_ext_dev.contains(&to_name) {
                    violations.push(format!(
                        "crate `{from_name}` has unallowlisted direct external dev-dependency `{to_name}` (allowed: {allowed_ext_dev:?})"
                    ));
                }
            }
        }
    }

    // 0d. Transitive external dependency boundary matrix across ALL 13 workspace crates.
    for (&from_name, &from_id) in &workspace_id_by_name {
        let normal_build =
            transitive_closure(from_id, &node_by_id, &pkg_names, EdgeFilter::NormalAndBuild);
        let with_dev = transitive_closure(
            from_id,
            &node_by_id,
            &pkg_names,
            EdgeFilter::RootDevThenNormalBuild,
        );
        for boundary in TRANSITIVE_DEP_BOUNDARIES {
            if boundary.allowed_owners.contains(&from_name) {
                continue;
            }
            for &dep in boundary.crates {
                if normal_build.contains(dep) {
                    violations.push(format!(
                        "crate `{from_name}` transitively depends (normal/build) on `{dep}` ({})",
                        boundary.reason
                    ));
                } else if boundary.enforce_dev && with_dev.contains(dep) {
                    violations.push(format!(
                        "crate `{from_name}` transitively depends (via dev) on `{dep}` ({})",
                        boundary.reason
                    ));
                }
            }
        }
    }

    // 1. Verify all 4 pure core crates exist, obey strict internal workspace allowlists,
    //    and exclude forbidden crates across normal, build, and dev closures.
    for &core_name in PURE_CORE_CRATES {
        let Some(&root_id) = workspace_id_by_name.get(core_name) else {
            continue;
        };

        let normal_build =
            transitive_closure(root_id, &node_by_id, &pkg_names, EdgeFilter::NormalAndBuild);
        for &forbidden in FORBIDDEN_PURE_DEPS {
            if normal_build.contains(forbidden) {
                violations.push(format!(
                    "pure core crate `{core_name}` transitively depends (normal/build) on forbidden crate `{forbidden}`"
                ));
            }
        }

        let allowed_nb = allowed_direct_workspace_deps(core_name, false);
        for &dep_name in &normal_build {
            if workspace_names.contains(dep_name)
                && dep_name != core_name
                && !allowed_nb.contains(&dep_name)
            {
                violations.push(format!(
                    "pure core layering violation: `{core_name}` must not depend (normal/build) on workspace crate `{dep_name}`"
                ));
            }
        }

        let with_dev = transitive_closure(
            root_id,
            &node_by_id,
            &pkg_names,
            EdgeFilter::RootDevThenNormalBuild,
        );
        for &forbidden in FORBIDDEN_PURE_DEPS {
            if with_dev.contains(forbidden) {
                violations.push(format!(
                    "pure core crate `{core_name}` transitively depends (via dev) on forbidden crate `{forbidden}`"
                ));
            }
        }

        let allowed_dev = allowed_direct_workspace_deps(core_name, true);
        for &dep_name in &with_dev {
            if workspace_names.contains(dep_name)
                && dep_name != core_name
                && !allowed_dev.contains(&dep_name)
            {
                violations.push(format!(
                    "pure core dev layering violation: `{core_name}` must not depend (via dev) on workspace crate `{dep_name}`"
                ));
            }
        }

        if let Some(node) = node_by_id.get(root_id) {
            for dep in &node.deps {
                if dep.has_direct_dev() {
                    if let Some(&dep_name) = pkg_names.get(dep.pkg.as_str()) {
                        if FORBIDDEN_PURE_DEPS.contains(&dep_name) {
                            violations.push(format!(
                                "pure core crate `{core_name}` has forbidden direct dev-dependency `{dep_name}`"
                            ));
                        }
                    }
                }
            }
        }
    }

    // 2. Verify `rx-testkit` exists and stays free of forbidden runtime/OS crates.
    if let Some(&testkit_id) = workspace_id_by_name.get("rx-testkit") {
        let closure = transitive_closure(
            testkit_id,
            &node_by_id,
            &pkg_names,
            EdgeFilter::RootDevThenNormalBuild,
        );
        for &forbidden in FORBIDDEN_PURE_DEPS {
            if closure.contains(forbidden) {
                violations.push(format!(
                    "test double crate `rx-testkit` must not depend on `{forbidden}`"
                ));
            }
        }
    }

    // 3. Verify NO adapter or testkit crate depends on `rx-core` across normal, build, OR dev.
    for (&name, &id) in &workspace_id_by_name {
        if RX_CORE_ALLOWED_DEPENDENTS.contains(&name) {
            continue;
        }
        let all_deps =
            transitive_closure(id, &node_by_id, &pkg_names, EdgeFilter::RootDevUnfiltered);
        if all_deps.contains("rx-core") {
            violations.push(format!(
                "crate `{name}` must not depend on `rx-core` in normal/build/dev dependencies (depend on `rx-api` / `rx-state` instead)"
            ));
        }
    }

    // 4. Verify ONLY `rx-cli` may depend on `rx-permissions`.
    for (&name, &id) in &workspace_id_by_name {
        if RX_PERMISSIONS_ALLOWED_DEPENDENTS.contains(&name) {
            continue;
        }
        let all_deps =
            transitive_closure(id, &node_by_id, &pkg_names, EdgeFilter::RootDevUnfiltered);
        if all_deps.contains("rx-permissions") {
            violations.push(format!(
                "crate `{name}` must not depend on `rx-permissions` (only `rx-cli` may wire `rx-permissions`)"
            ));
        }
    }

    // 5. Verify ONLY `rx-cli` may depend on `rx-platform`.
    for (&name, &id) in &workspace_id_by_name {
        if RX_PLATFORM_ALLOWED_DEPENDENTS.contains(&name) {
            continue;
        }
        let all_deps =
            transitive_closure(id, &node_by_id, &pkg_names, EdgeFilter::RootDevUnfiltered);
        if all_deps.contains("rx-platform") {
            violations.push(format!(
                "crate `{name}` must not depend on `rx-platform` (only `rx-cli` may wire `rx-platform`)"
            ));
        }
    }

    // 6. Verify `rx-testkit` is strictly dev-only (never a normal or build dependency of any crate).
    for (&name, &id) in &workspace_id_by_name {
        if name == "rx-testkit" {
            continue;
        }
        let normal_build =
            transitive_closure(id, &node_by_id, &pkg_names, EdgeFilter::NormalAndBuild);
        if normal_build.contains("rx-testkit") {
            violations.push(format!(
                "crate `{name}` must not depend on `rx-testkit` in normal or build dependencies (dev-dependencies only)"
            ));
        }
    }

    violations
}

fn transitive_closure<'a>(
    start_id: &'a str,
    node_by_id: &BTreeMap<&'a str, &'a ResolveNode>,
    pkg_names: &BTreeMap<&'a str, &'a str>,
    filter: EdgeFilter,
) -> BTreeSet<&'a str> {
    let mut visited_ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(start_id);
    visited_ids.insert(start_id);

    while let Some(id) = queue.pop_front() {
        let Some(node) = node_by_id.get(id) else {
            continue;
        };
        let is_root = id == start_id;
        let from_name = pkg_names.get(id).copied().unwrap_or("");
        for dep in &node.deps {
            let dep_id = dep.pkg.as_str();
            let to_name = pkg_names.get(dep_id).copied().unwrap_or("");
            if !dep.matches(from_name, to_name, is_root, filter) {
                continue;
            }
            if !to_name.is_empty() {
                names.insert(to_name);
            }
            if visited_ids.insert(dep_id) {
                queue.push_back(dep_id);
            }
        }
    }

    names
}

fn is_valid_crates_io_index_dir(name: &str) -> bool {
    if name == "github.com-1ecc6299db9ec823" {
        return true;
    }
    if let Some(hex) = name.strip_prefix("index.crates.io-") {
        return hex.len() >= 8 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// Verifies that every non-workspace dependency's `manifest_path` physically resides inside the
/// canonical `<CARGO_HOME>/registry/src/<crates.io-index-dir>/<name>-<version>/Cargo.toml` cache,
/// carries a regular `.cargo-ok` marker, has no `.cargo-checksum.json` (defeating `cargo vendor`
/// substitution even when Cargo preserves `source = registry+...crates.io-index`), and contains
/// no symlinks along the cache path.
pub(crate) fn validate_external_manifest_provenance(
    metadata: &CargoMetadata,
    cargo_home: &Path,
) -> Vec<String> {
    let mut violations = Vec::new();
    let workspace_member_ids: BTreeSet<&str> = metadata
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();

    let canonical_cargo_home = match fs::canonicalize(cargo_home) {
        Ok(p) => p,
        Err(err) => {
            violations.push(format!(
                "failed to canonicalize CARGO_HOME `{}` for provenance verification: {err}",
                cargo_home.display()
            ));
            return violations;
        }
    };

    let registry_dir = canonical_cargo_home.join("registry");
    match fs::symlink_metadata(&registry_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            violations.push(format!(
                "CARGO_HOME registry directory `{}` must not be a symlink",
                registry_dir.display()
            ));
            return violations;
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            violations.push(format!(
                "CARGO_HOME registry path `{}` is not a directory",
                registry_dir.display()
            ));
            return violations;
        }
        Ok(_) => {}
        Err(err) => {
            violations.push(format!(
                "failed to inspect CARGO_HOME registry directory `{}`: {err}",
                registry_dir.display()
            ));
            return violations;
        }
    }

    let registry_src = registry_dir.join("src");
    match fs::symlink_metadata(&registry_src) {
        Ok(meta) if meta.file_type().is_symlink() => {
            violations.push(format!(
                "CARGO_HOME registry src directory `{}` must not be a symlink",
                registry_src.display()
            ));
            return violations;
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            violations.push(format!(
                "CARGO_HOME registry src path `{}` is not a directory",
                registry_src.display()
            ));
            return violations;
        }
        Ok(_) => {}
        Err(err) => {
            violations.push(format!(
                "failed to inspect CARGO_HOME registry src directory `{}`: {err}",
                registry_src.display()
            ));
            return violations;
        }
    }

    let canonical_registry_src = match fs::canonicalize(&registry_src) {
        Ok(p) => p,
        Err(err) => {
            violations.push(format!(
                "failed to canonicalize `{}`: {err}",
                registry_src.display()
            ));
            return violations;
        }
    };

    for pkg in &metadata.packages {
        if workspace_member_ids.contains(pkg.id.as_str()) {
            continue;
        }
        let manifest_path = Path::new(&pkg.manifest_path);
        match fs::symlink_metadata(manifest_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                violations.push(format!(
                    "external dependency `{}` manifest `{}` must not be a symlink",
                    pkg.name, pkg.manifest_path
                ));
                continue;
            }
            Ok(meta) if !meta.file_type().is_file() => {
                violations.push(format!(
                    "external dependency `{}` manifest `{}` is not a regular file",
                    pkg.name, pkg.manifest_path
                ));
                continue;
            }
            Ok(_) => {}
            Err(err) => {
                violations.push(format!(
                    "failed to inspect external dependency `{}` manifest `{}`: {err}",
                    pkg.name, pkg.manifest_path
                ));
                continue;
            }
        }

        let canonical_manifest = match fs::canonicalize(manifest_path) {
            Ok(p) => p,
            Err(err) => {
                violations.push(format!(
                    "failed to canonicalize external dependency `{}` manifest `{}`: {err}",
                    pkg.name, pkg.manifest_path
                ));
                continue;
            }
        };

        let Ok(rel) = canonical_manifest.strip_prefix(&canonical_registry_src) else {
            violations.push(format!(
                "external dependency `{}` manifest `{}` resolves outside crates.io cache `{}` (vendored/replaced source is forbidden)",
                pkg.name,
                canonical_manifest.display(),
                canonical_registry_src.display()
            ));
            continue;
        };

        let comps: Vec<String> = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        if comps.len() != 3 || comps[2] != "Cargo.toml" {
            violations.push(format!(
                "external dependency `{}` manifest `{}` does not match `<index>/<crate>-<ver>/Cargo.toml` layout under registry cache",
                pkg.name,
                rel.display()
            ));
            continue;
        }

        let index_dir_name = &comps[0];
        let crate_dir_name = &comps[1];
        if !is_valid_crates_io_index_dir(index_dir_name) {
            violations.push(format!(
                "external dependency `{}` resides under non-crates.io index cache `{index_dir_name}`",
                pkg.name
            ));
            continue;
        }

        if !pkg.version.is_empty() {
            let expected_crate_dir = format!("{}-{}", pkg.name, pkg.version);
            if crate_dir_name != &expected_crate_dir {
                violations.push(format!(
                    "external dependency `{}` directory `{crate_dir_name}` does not match expected `{expected_crate_dir}`",
                    pkg.name
                ));
                continue;
            }
        }

        let index_dir_path = canonical_registry_src.join(index_dir_name);
        let crate_dir_path = index_dir_path.join(crate_dir_name);
        for check_dir in [&index_dir_path, &crate_dir_path] {
            match fs::symlink_metadata(check_dir) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    violations.push(format!(
                        "external dependency `{}` cache directory `{}` must not be a symlink",
                        pkg.name,
                        check_dir.display()
                    ));
                }
                Ok(_) => {}
                Err(err) => {
                    violations.push(format!(
                        "failed to inspect external dependency `{}` cache directory `{}`: {err}",
                        pkg.name,
                        check_dir.display()
                    ));
                }
            }
        }

        let cargo_ok_path = crate_dir_path.join(".cargo-ok");
        match fs::symlink_metadata(&cargo_ok_path) {
            Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {}
            _ => violations.push(format!(
                "external dependency `{}` cache `{}` is missing a regular `.cargo-ok` marker (untrusted or vendored crate directory)",
                pkg.name,
                crate_dir_path.display()
            )),
        }

        let vendor_checksum = crate_dir_path.join(".cargo-checksum.json");
        match fs::symlink_metadata(&vendor_checksum) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            _ => violations.push(format!(
                "external dependency `{}` cache `{}` contains `.cargo-checksum.json` (disguised vendored source is forbidden)",
                pkg.name,
                crate_dir_path.display()
            )),
        }
    }

    violations
}
