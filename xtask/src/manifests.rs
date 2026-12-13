use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use toml::Value;

use crate::ast_audit::clean_path;
use crate::metadata::{
    CargoMetadata, EXPECTED_V0_WORKSPACE_CRATES, PURE_CORE_CRATES, allowed_direct_external_deps,
    allowed_direct_workspace_deps,
};

const REQUIRED_XTASK_ALIAS: &str = "run --locked --package xtask --";

pub(crate) const NO_STD_WORKSPACE_DEPS: &[&str] = &[
    "serde",
    "serde_json",
    "blake3",
    "thiserror",
    "futures-core",
    "futures-util",
];

const REQUIRED_CLIPPY_DENIES: &[&str] = &[
    "all",
    "unwrap_used",
    "expect_used",
    "panic",
    "todo",
    "unimplemented",
    "dbg_macro",
    "undocumented_unsafe_blocks",
    "disallowed_methods",
    "disallowed_types",
    "disallowed_macros",
    "incompatible_msrv",
];

pub(crate) const EXPECTED_V0_MEMBER_PATHS: &[&str] = &[
    "xtask",
    "crates/rx-ir",
    "crates/rx-state",
    "crates/rx-api",
    "crates/rx-core",
    "crates/rx-session",
    "crates/rx-providers",
    "crates/rx-platform",
    "crates/rx-workspace",
    "crates/rx-permissions",
    "crates/rx-tools",
    "crates/rx-cli",
    "crates/rx-testkit",
];

pub(crate) struct SealedFeatureRule {
    pub(crate) feature: &'static str,
    pub(crate) allowed_crates: &'static [&'static str],
}

pub(crate) const SEALED_RX_API_FEATURES: &[SealedFeatureRule] = &[
    SealedFeatureRule {
        feature: "ticket-minting",
        allowed_crates: &["rx-permissions", "rx-testkit"],
    },
    SealedFeatureRule {
        feature: "host-staging",
        allowed_crates: &["rx-platform", "rx-testkit"],
    },
];

const ALLOWED_CLIPPY_CONFIG_PATHS: &[&str] = &[
    "clippy.toml",
    "crates/rx-api/clippy.toml",
    "crates/rx-core/clippy.toml",
];

const REQUIRED_ROOT_DISALLOWED_METHODS: &[&str] = &[
    "std::thread::sleep",
    "std::thread::sleep_ms",
    "std::thread::park_timeout",
    "std::thread::park_timeout_ms",
    "tokio::time::sleep",
    "tokio::time::sleep_until",
    "tokio::time::interval",
    "tokio::time::interval_at",
    "std::panic::panic_any",
];

const REQUIRED_PURE_DISALLOWED_TYPES: &[&str] = &[
    "std::fs::File",
    "std::fs::OpenOptions",
    "std::process::Command",
    "std::net::TcpStream",
    "std::net::TcpListener",
    "std::net::UdpSocket",
    "std::time::SystemTime",
    "std::time::Instant",
    "std::thread::Builder",
    "std::thread::JoinHandle",
    "std::sync::OnceLock",
    "std::sync::LazyLock",
    "std::sync::Once",
    "std::sync::Condvar",
    "std::sync::Barrier",
    "std::sync::mpsc::Sender",
    "std::sync::mpsc::SyncSender",
    "std::sync::mpsc::Receiver",
    "std::io::Stdin",
    "std::io::Stdout",
    "std::io::Stderr",
    "std::io::Error",
    "std::backtrace::Backtrace",
    "std::thread::LocalKey",
    "std::os::unix::net::UnixStream",
    "std::os::unix::net::UnixListener",
    "std::os::unix::net::UnixDatagram",
];

const REQUIRED_PURE_DISALLOWED_METHODS: &[&str] = &[
    "std::fs::read",
    "std::fs::read_dir",
    "std::fs::metadata",
    "std::fs::exists",
    "std::fs::read_link",
    "std::fs::hard_link",
    "std::fs::set_permissions",
    "std::fs::DirBuilder::new",
    "std::fs::soft_link",
    "std::path::Path::exists",
    "std::path::Path::try_exists",
    "std::path::Path::is_file",
    "std::path::Path::is_dir",
    "std::path::Path::is_symlink",
    "std::path::Path::read_link",
    "std::path::Path::canonicalize",
    "std::path::Path::metadata",
    "std::path::Path::symlink_metadata",
    "std::path::Path::read_dir",
    "std::path::absolute",
    "std::net::ToSocketAddrs::to_socket_addrs",
    "std::env::var",
    "std::env::vars",
    "std::env::current_dir",
    "std::env::set_var",
    "std::env::remove_var",
    "std::env::home_dir",
    "std::process::Command::new",
    "std::process::id",
    "std::panic::set_hook",
    "std::panic::take_hook",
    "std::thread::spawn",
    "std::thread::scope",
    "std::thread::available_parallelism",
    "std::thread::current",
    "std::thread::park",
    "std::thread::yield_now",
    "std::time::SystemTime::now",
    "std::time::Instant::now",
    "std::io::Error::last_os_error",
    "std::io::IsTerminal::is_terminal",
    "std::sync::Condvar::new",
    "std::sync::Barrier::new",
    "std::sync::mpsc::channel",
    "std::sync::mpsc::sync_channel",
    "std::os::windows::fs::symlink_file",
    "std::os::windows::fs::symlink_dir",
    "std::os::unix::fs::symlink",
    "std::backtrace::Backtrace::capture",
    "std::backtrace::Backtrace::force_capture",
];

const REQUIRED_PURE_DISALLOWED_MACROS: &[&str] = &[
    "std::print",
    "std::println",
    "std::eprint",
    "std::eprintln",
    "std::dbg",
    "std::thread_local",
];

pub(crate) fn validate_workspace_manifests(
    workspace_root: &Path,
    metadata: &CargoMetadata,
) -> (Vec<String>, BTreeSet<String>) {
    let mut violations = Vec::new();
    let mut rx_api_aliases = BTreeSet::new();
    rx_api_aliases.insert(String::from("rx-api"));

    let root_path = workspace_root.join("Cargo.toml");
    match fs::read_to_string(&root_path) {
        Ok(src) => {
            let (root_errs, aliases) = validate_root_manifest_toml_with_aliases(&src);
            violations.extend(root_errs);
            rx_api_aliases.extend(aliases);
        }
        Err(err) => violations.push(format!("failed to read root Cargo.toml: {err}")),
    }

    let workspace_set: BTreeSet<&str> = metadata
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();

    for pkg in &metadata.packages {
        if !workspace_set.contains(pkg.id.as_str()) {
            continue;
        }
        let manifest = Path::new(&pkg.manifest_path);
        match fs::read_to_string(manifest) {
            Ok(src) => violations.extend(validate_member_manifest_toml(
                &pkg.name,
                &src,
                &rx_api_aliases,
            )),
            Err(err) => {
                violations.push(format!("failed to read manifest for `{}`: {err}", pkg.name))
            }
        }
    }

    // Validate `.cargo/config.toml` and reject any legacy `.cargo/config`, case-variant,
    // nested Cargo config, or rustflags/env/target tampering.
    violations.extend(validate_cargo_config_files(workspace_root));

    // Detect any unauthorized or case-variant shadowing `clippy.toml` / `.clippy.toml` files.
    violations.extend(validate_clippy_config_locations(workspace_root));

    // Validate root + pure-core clippy.toml configurations structurally.
    let root_clippy = workspace_root.join("clippy.toml");
    match fs::read_to_string(&root_clippy) {
        Ok(src) => violations.extend(validate_clippy_toml("clippy.toml", &src, false)),
        Err(err) => violations.push(format!("failed to read root clippy.toml: {err}")),
    }

    for pure_crate in ["rx-api", "rx-core"] {
        let rel = format!("crates/{pure_crate}/clippy.toml");
        let path = workspace_root
            .join("crates")
            .join(pure_crate)
            .join("clippy.toml");
        match fs::read_to_string(&path) {
            Ok(src) => violations.extend(validate_clippy_toml(&rel, &src, true)),
            Err(err) => violations.push(format!("failed to read {rel}: {err}")),
        }
    }

    (violations, rx_api_aliases)
}

pub(crate) fn validate_cargo_config_files(workspace_root: &Path) -> Vec<String> {
    let mut violations = Vec::new();
    let mut discovered = Vec::new();
    collect_cargo_config_files(
        workspace_root,
        workspace_root,
        false,
        &mut discovered,
        &mut violations,
    );

    let mut found_root_config = false;
    for rel in discovered {
        if rel == ".cargo/config.toml" {
            found_root_config = true;
            let full = workspace_root.join(".cargo").join("config.toml");
            match fs::read_to_string(&full) {
                Ok(src) => violations.extend(validate_cargo_config_toml(&rel, &src)),
                Err(err) => violations.push(format!("failed to read `{rel}`: {err}")),
            }
        } else {
            violations.push(format!(
                "unauthorized, legacy, nested, or differently-cased Cargo config `{rel}` is forbidden (only root `.cargo/config.toml` is permitted)"
            ));
        }
    }

    if !found_root_config {
        violations.push(String::from(
            "missing required root `.cargo/config.toml` declaring `[alias].xtask` and `[build]` wrapper locks",
        ));
    }

    violations
}

fn collect_cargo_config_files(
    root: &Path,
    dir: &Path,
    inside_cargo_dir: bool,
    out: &mut Vec<String>,
    violations: &mut Vec<String>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            violations.push(format!(
                "failed to scan `{}` for Cargo configs: {err}",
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
                    "failed to read directory entry under `{}`: {err}",
                    dir.display()
                ));
                continue;
            }
        };
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();

        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) => {
                violations.push(format!("failed to inspect `{}`: {err}", path.display()));
                continue;
            }
        };

        if file_type.is_symlink() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            violations.push(format!(
                "symlink `{rel}` is forbidden inside workspace source/config tree"
            ));
            continue;
        }
        if file_type.is_dir() {
            if dir == root
                && matches!(
                    name.as_ref(),
                    ".git" | "target" | "docs" | "node_modules" | ".agents" | ".claude"
                )
            {
                continue;
            }
            let next_in_cargo = inside_cargo_dir || name.eq_ignore_ascii_case(".cargo");
            collect_cargo_config_files(root, &path, next_in_cargo, out, violations);
        } else if inside_cargo_dir
            && (name.eq_ignore_ascii_case("config.toml") || name.eq_ignore_ascii_case("config"))
        {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

pub(crate) fn validate_cargo_config_toml(rel_path: &str, src: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let doc: Value = match toml::from_str(src) {
        Ok(v) => v,
        Err(err) => {
            violations.push(format!("invalid TOML in `{rel_path}`: {err}"));
            return violations;
        }
    };

    let Some(root_tbl) = doc.as_table() else {
        violations.push(format!("`{rel_path}` must be a TOML table"));
        return violations;
    };

    for key in root_tbl.keys() {
        if key != "alias" && key != "build" && key != "target" {
            violations.push(format!(
                "`{rel_path}` must only contain `[alias]`, `[build]`, and `[target.'cfg(all())']` (forbidden top-level section `{key}` could tamper with rustflags/env/target/include gates)"
            ));
        }
    }

    match root_tbl.get("alias").and_then(Value::as_table) {
        Some(alias_tbl) => {
            for k in alias_tbl.keys() {
                if k != "xtask" {
                    violations.push(format!(
                        "`{rel_path}` `[alias]` must only define `xtask` (extra alias `{k}` could shadow Cargo subcommands such as `clippy`)"
                    ));
                }
            }
            if alias_tbl.get("xtask").and_then(Value::as_str) != Some(REQUIRED_XTASK_ALIAS) {
                violations.push(format!(
                    "`{rel_path}` must set exact `[alias].xtask = \"{REQUIRED_XTASK_ALIAS}\"`"
                ));
            }
        }
        None => violations.push(format!("`{rel_path}` must define `[alias]` table")),
    }

    match root_tbl.get("build").and_then(Value::as_table) {
        Some(build_tbl) => {
            for k in build_tbl.keys() {
                if !matches!(
                    k.as_str(),
                    "rustc-wrapper" | "rustc-workspace-wrapper" | "rustflags" | "rustdocflags"
                ) {
                    violations.push(format!(
                        "`{rel_path}` `[build]` must only set `rustc-wrapper = \"\"`, `rustc-workspace-wrapper = \"\"`, `rustflags = \"\"`, and `rustdocflags = \"\"` (unexpected key `{k}`)"
                    ));
                }
            }
            for (required_key, reason) in [
                (
                    "rustc-wrapper",
                    "neutralizes Cargo-config wrappers before `xtask` compiles",
                ),
                (
                    "rustc-workspace-wrapper",
                    "neutralizes Cargo-config workspace wrappers before `xtask` compiles",
                ),
                (
                    "rustflags",
                    "neutralizes ancestor string rustflags and aborts Cargo config loading on ancestor array rustflags before `rustc` runs",
                ),
                (
                    "rustdocflags",
                    "neutralizes ancestor string rustdocflags and aborts Cargo config loading on ancestor array rustdocflags",
                ),
            ] {
                if build_tbl.get(required_key).and_then(Value::as_str) != Some("") {
                    violations.push(format!(
                        "`{rel_path}` must set exact `[build].{required_key} = \"\"` ({reason})"
                    ));
                }
            }
        }
        None => violations.push(format!(
            "`{rel_path}` must define `[build]` table with `rustc-wrapper = \"\"`, `rustc-workspace-wrapper = \"\"`, `rustflags = \"\"`, and `rustdocflags = \"\"`"
        )),
    }

    match root_tbl.get("target").and_then(Value::as_table) {
        Some(target_tbl) => {
            for k in target_tbl.keys() {
                if k != "cfg(all())" {
                    violations.push(format!(
                        "`{rel_path}` `[target]` must only define `cfg(all())` (forbidden `target` table `{k}` could inject rustflags or runners)"
                    ));
                }
            }
            match target_tbl.get("cfg(all())").and_then(Value::as_table) {
                Some(all_tbl) => {
                    for k in all_tbl.keys() {
                        if k != "rustflags" {
                            violations.push(format!(
                                "`{rel_path}` `[target.'cfg(all())']` must only set `rustflags = \"\"` (unexpected `target` key `{k}`)"
                            ));
                        }
                    }
                    if all_tbl.get("rustflags").and_then(Value::as_str) != Some("") {
                        violations.push(format!(
                            "`{rel_path}` must set exact `[target.'cfg(all())'].rustflags = \"\"` (neutralizes ancestor `cfg(all())` rustflags before `rustc` runs)"
                        ));
                    }
                }
                None => violations.push(format!(
                    "`{rel_path}` must define `[target.'cfg(all())']` with `rustflags = \"\"`"
                )),
            }
        }
        None => violations.push(format!(
            "`{rel_path}` must define `[target.'cfg(all())']` with `rustflags = \"\"`"
        )),
    }

    violations
}

/// Returns `true` if `path` contains any `..` parent-directory traversal segment (checking both
/// parsed `Path::components` and raw `/` / `\`-delimited segments so Windows verbatim paths such
/// as `\\?\C:\a\..\b` cannot smuggle parent traversal past `Component::Normal`).
pub(crate) fn has_parent_dir_component(path: &Path) -> bool {
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return true;
    }
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        raw.split(['\\', '/']).any(|seg| seg == "..")
    }
    #[cfg(not(windows))]
    {
        raw.split('/').any(|seg| seg == "..")
    }
}

/// Returns `true` if `path` uses a Windows verbatim or NT/Win32 device prefix (`\\?\`, `\\.\`,
/// `\??\`, or any forward/mixed-slash variant such as `//?/`, `//./`, `/??/`).
pub(crate) fn has_windows_device_or_verbatim_prefix(path: &Path) -> bool {
    #[cfg(windows)]
    {
        let norm = path.to_string_lossy().replace('/', "\\");
        norm.starts_with(r"\\?\") || norm.starts_with(r"\\.\") || norm.starts_with(r"\??\")
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// Strips Windows verbatim/device prefixes (`\\?\UNC\`, `\\.\UNC\`, `\??\UNC\` -> `\\`;
/// `\\?\`, `\\.\`, `\??\` -> ``) so verbatim paths compare equal to standard Win32 paths.
pub(crate) fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        let norm = raw.replace('/', "\\");
        let lower = norm.to_ascii_lowercase();
        for unc_pfx in [r"\\?\unc\", r"\\.\unc\", r"\??\unc\"] {
            if lower.starts_with(unc_pfx) {
                return PathBuf::from(format!(r"\\{}", &norm[unc_pfx.len()..]));
            }
        }
        for dev_pfx in [r"\\?\", r"\\.\", r"\??\"] {
            if lower.starts_with(dev_pfx) {
                return PathBuf::from(&norm[dev_pfx.len()..]);
            }
        }
        path.to_path_buf()
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

pub(crate) fn path_starts_with_platform(candidate: &Path, base: &Path) -> bool {
    let norm_cand = strip_windows_verbatim_prefix(candidate);
    let norm_base = strip_windows_verbatim_prefix(base);
    let cand_comps: Vec<String> = norm_cand
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let base_comps: Vec<String> = norm_base
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if cand_comps.len() < base_comps.len() {
        return false;
    }
    #[cfg(windows)]
    {
        cand_comps[..base_comps.len()]
            .iter()
            .zip(base_comps.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }
    #[cfg(not(windows))]
    {
        cand_comps[..base_comps.len()] == base_comps[..]
    }
}

/// Resolves `candidate` through the longest existing ancestor (handling Windows junctions,
/// symlinks, verbatim prefixes, and nonexistent tails) WITHOUT lexically collapsing `..` before
/// symlink resolution, and checks whether EITHER the lexical OR canonical path is equal to or
/// inside `workspace_root`. Fails closed on `..` components, broken symlink/junction ancestors,
/// or uncanonicalizable `workspace_root`.
pub(crate) fn path_is_within_or_equal_workspace(
    workspace_root: &Path,
    candidate: &Path,
) -> Result<bool> {
    if has_parent_dir_component(candidate) {
        bail!(
            "path `{}` must not contain `..` parent-directory traversal components",
            candidate.display()
        );
    }
    let norm_ws = clean_path(&strip_windows_verbatim_prefix(workspace_root));
    let norm_cand = strip_windows_verbatim_prefix(candidate);
    if path_starts_with_platform(&norm_cand, &norm_ws) {
        return Ok(true);
    }
    let canon_ws = fs::canonicalize(workspace_root).map_err(|err| {
        anyhow::anyhow!(
            "failed to canonicalize workspace root `{}`: {err}",
            workspace_root.display()
        )
    })?;
    if path_starts_with_platform(&norm_cand, &canon_ws) {
        return Ok(true);
    }
    for anc in norm_cand.ancestors() {
        if anc.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(anc) {
            Ok(_) => {
                let canon_anc = fs::canonicalize(anc).map_err(|err| {
                    anyhow::anyhow!(
                        "failed to canonicalize ancestor `{}` of `{}` (broken symlink/junction?): {err}",
                        anc.display(),
                        candidate.display()
                    )
                })?;
                let resolved = match norm_cand.strip_prefix(anc) {
                    Ok(tail) if !tail.as_os_str().is_empty() => canon_anc.join(tail),
                    _ => canon_anc,
                };
                return Ok(path_starts_with_platform(&resolved, &canon_ws));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                bail!(
                    "failed to inspect ancestor `{}` of `{}`: {err}",
                    anc.display(),
                    candidate.display()
                );
            }
        }
    }
    Ok(false)
}

/// Validates and resolves a `CARGO_HOME` path (testable pure helper). Rejects non-absolute
/// paths, Windows verbatim/device prefixes, `..` traversal components, symlinks/junctions, and
/// any path residing inside `workspace_root` (lexical OR canonical via symlinks/junctions, even
/// for nonexistent tails).
pub(crate) fn validate_cargo_home_path(
    workspace_root: &Path,
    candidate: PathBuf,
) -> Result<PathBuf> {
    if !candidate.is_absolute() {
        bail!(
            "CARGO_HOME `{}` must be an absolute path (relative CARGO_HOME is forbidden)",
            candidate.display()
        );
    }
    if has_windows_device_or_verbatim_prefix(&candidate) {
        bail!(
            "CARGO_HOME `{}` must not use a Windows verbatim or device prefix (`\\\\?\\`, `\\\\.\\`, `\\??\\`)",
            candidate.display()
        );
    }
    if has_parent_dir_component(&candidate) {
        bail!(
            "CARGO_HOME `{}` must not contain `..` parent-directory traversal components",
            candidate.display()
        );
    }
    if path_is_within_or_equal_workspace(workspace_root, &candidate)? {
        bail!(
            "CARGO_HOME `{}` must not reside inside workspace root `{}`",
            candidate.display(),
            workspace_root.display()
        );
    }
    match fs::symlink_metadata(&candidate) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "CARGO_HOME `{}` must not be a symlink or junction",
                    candidate.display()
                );
            }
            if !meta.file_type().is_dir() {
                bail!("CARGO_HOME `{}` is not a directory", candidate.display());
            }
            let canon_ws = fs::canonicalize(workspace_root).map_err(|err| {
                anyhow::anyhow!(
                    "failed to canonicalize workspace root `{}`: {err}",
                    workspace_root.display()
                )
            })?;
            let canonical = fs::canonicalize(&candidate).map_err(|err| {
                anyhow::anyhow!(
                    "failed to canonicalize CARGO_HOME `{}`: {err}",
                    candidate.display()
                )
            })?;
            if path_starts_with_platform(&canonical, &canon_ws) {
                bail!(
                    "CARGO_HOME `{}` resolves to `{}` inside workspace root `{}`",
                    candidate.display(),
                    canonical.display(),
                    canon_ws.display()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            bail!(
                "failed to inspect CARGO_HOME `{}`: {err}",
                candidate.display()
            );
        }
    }
    Ok(candidate)
}

/// Resolves the platform-exact home directory matching Cargo & Rustup (`USERPROFILE` ONLY on
/// Windows — never falling back to `HOME`, which Windows Cargo/Rustup ignore — and `HOME` ONLY on Unix).
pub(crate) fn resolve_platform_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let raw = env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let raw = env::var_os("HOME");
    raw.filter(|h| !h.is_empty()).map(PathBuf::from)
}

/// Resolves the active `CARGO_HOME` directory following Cargo's platform-exact rules while rejecting
/// relative paths and workspace-internal `CARGO_HOME` directories.
pub(crate) fn resolve_cargo_home(workspace_root: &Path) -> Result<PathBuf> {
    if let Some(raw) = env::var_os("CARGO_HOME") {
        if !raw.is_empty() {
            return validate_cargo_home_path(workspace_root, PathBuf::from(raw));
        }
    }
    if let Some(home) = resolve_platform_home_dir() {
        return validate_cargo_home_path(workspace_root, home.join(".cargo"));
    }
    bail!(
        "unable to resolve CARGO_HOME (neither CARGO_HOME nor platform home env var is set in environment)"
    )
}

const AMBIENT_FORBIDDEN_SECTIONS: &[&str] = &[
    "include",
    "source",
    "patch",
    "replace",
    "registries",
    "unstable",
    "profile",
    "target",
    "credential-alias",
];

const AMBIENT_FORBIDDEN_ALIAS_COMMANDS: &[&str] = &[
    "clippy",
    "cargo-clippy",
    "check",
    "test",
    "metadata",
    "tree",
    "xtask",
    "build",
    "run",
    "rustc",
    "fmt",
    "c",
    "t",
    "b",
    "r",
];

const AMBIENT_FORBIDDEN_BUILD_KEYS: &[&str] = &[
    "rustflags",
    "rustdocflags",
    "rustc",
    "rustdoc",
    "rustc-workspace-wrapper",
    "target",
];

const ALLOWED_CARGO_HOME_RUSTC_WRAPPERS: &[&str] = &["", "kache", "sccache", "ccache"];

fn extract_ambient_env_str(val: &Value) -> Option<&str> {
    if let Some(s) = val.as_str() {
        return Some(s);
    }
    if let Some(tbl) = val.as_table() {
        if tbl
            .get("relative")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return None;
        }
        return tbl.get("value").and_then(Value::as_str);
    }
    None
}

fn is_forbidden_ambient_env_entry(key: &str, val: &Value) -> bool {
    let upper = key.to_ascii_uppercase();
    if crate::toolchain::is_forbidden_native_tool_env_var(&upper, extract_ambient_env_str(val)) {
        return true;
    }
    matches!(
        upper.as_str(),
        "PATH"
            | "RUSTUP_HOME"
            | "CARGO_HOME"
            | "RUSTFLAGS"
            | "RUSTDOCFLAGS"
            | "RUSTC"
            | "RUSTDOC"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "RUSTC_BOOTSTRAP"
            | "RUSTUP_TOOLCHAIN"
            | "CLIPPY_CONF_DIR"
            | "CARGO"
            | "RX_MSRV_TOOLCHAIN"
            | "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "DYLD_INSERT_LIBRARIES"
            | "DYLD_LIBRARY_PATH"
            | "DYLD_FORCE_FLAT_NAMESPACE"
    ) || upper.starts_with("CARGO_")
        || upper.starts_with("LOOM_")
        || upper.starts_with("RUSTC_")
        || upper.starts_with("RUSTUP_")
        || upper.starts_with("XTASK_BUILD_")
}

/// Validates a single ambient Cargo config file (from `$CARGO_HOME/config{,.toml}` or an
/// ancestor `<dir>/.cargo/config{,.toml}`). Forbids source replacement, patches, target runners/
/// rustflags, compiler/lint overrides, dangerous env injections, and Cargo command aliases while
/// permitting benign host cache wrappers such as `build.rustc-wrapper = "kache"` (which `xtask`
/// neutralizes per-subprocess via `CARGO_BUILD_RUSTC_WRAPPER=""`).
pub(crate) fn validate_ambient_cargo_config_toml(
    path_label: &str,
    src: &str,
    is_ancestor_config: bool,
) -> Vec<String> {
    let mut violations = Vec::new();
    let doc: Value = match toml::from_str(src) {
        Ok(v) => v,
        Err(err) => {
            violations.push(format!(
                "invalid TOML in ambient Cargo config `{path_label}`: {err}"
            ));
            return violations;
        }
    };

    let Some(root_tbl) = doc.as_table() else {
        violations.push(format!(
            "ambient Cargo config `{path_label}` must be a TOML table"
        ));
        return violations;
    };

    for key in root_tbl.keys() {
        if AMBIENT_FORBIDDEN_SECTIONS.contains(&key.as_str()) {
            violations.push(format!(
                "ambient Cargo config `{path_label}` contains forbidden section `[{key}]` (source replacement, patches, target runners/rustflags, profiles, and unstable overrides are forbidden)"
            ));
        }
    }

    if let Some(alias_val) = root_tbl.get("alias") {
        if is_ancestor_config {
            violations.push(format!(
                "ancestor Cargo config `{path_label}` must not define `[alias]`"
            ));
        } else if let Some(alias_tbl) = alias_val.as_table() {
            for k in alias_tbl.keys() {
                let lower = k.to_ascii_lowercase();
                if AMBIENT_FORBIDDEN_ALIAS_COMMANDS.contains(&lower.as_str()) {
                    violations.push(format!(
                        "ambient Cargo config `{path_label}` `[alias].{k}` shadows protected Cargo subcommand `{k}`"
                    ));
                }
            }
        } else {
            violations.push(format!(
                "ambient Cargo config `{path_label}` `[alias]` must be a table"
            ));
        }
    }

    if let Some(reg_val) = root_tbl.get("registry") {
        if is_ancestor_config {
            violations.push(format!(
                "ancestor Cargo config `{path_label}` must not define `[registry]`"
            ));
        } else if let Some(reg_tbl) = reg_val.as_table() {
            for k in [
                "default",
                "credential-provider",
                "global-credential-providers",
            ] {
                if reg_tbl.contains_key(k) {
                    violations.push(format!(
                        "ambient Cargo config `{path_label}` `[registry].{k}` is forbidden"
                    ));
                }
            }
        } else {
            violations.push(format!(
                "ambient Cargo config `{path_label}` `[registry]` must be a table"
            ));
        }
    }

    if let Some(build_val) = root_tbl.get("build") {
        if let Some(build_tbl) = build_val.as_table() {
            for (k, v) in build_tbl {
                if AMBIENT_FORBIDDEN_BUILD_KEYS.contains(&k.as_str()) {
                    violations.push(format!(
                        "ambient Cargo config `{path_label}` `[build].{k}` is forbidden (tampering with rustc/rustflags/target/workspace-wrapper is forbidden)"
                    ));
                } else if k == "rustc-wrapper" {
                    if is_ancestor_config {
                        violations.push(format!(
                            "ancestor Cargo config `{path_label}` must not define `[build].rustc-wrapper`"
                        ));
                    } else {
                        let allowed = v
                            .as_str()
                            .is_some_and(|s| ALLOWED_CARGO_HOME_RUSTC_WRAPPERS.contains(&s));
                        if !allowed {
                            violations.push(format!(
                                "ambient Cargo config `{path_label}` `[build].rustc-wrapper` value `{v}` is not in the benign cache-wrapper allowlist ({ALLOWED_CARGO_HOME_RUSTC_WRAPPERS:?})"
                            ));
                        }
                    }
                }
            }
        } else {
            violations.push(format!(
                "ambient Cargo config `{path_label}` `[build]` must be a table"
            ));
        }
    }

    if let Some(env_val) = root_tbl.get("env") {
        if is_ancestor_config {
            violations.push(format!(
                "ancestor Cargo config `{path_label}` must not define `[env]`"
            ));
        } else if let Some(env_tbl) = env_val.as_table() {
            for (k, v) in env_tbl {
                if is_forbidden_ambient_env_entry(k, v) {
                    violations.push(format!(
                        "ambient Cargo config `{path_label}` `[env].{k}` is forbidden (may override compiler, native tools, flags, runner, loom, or MSRV gate)"
                    ));
                }
            }
        } else {
            violations.push(format!(
                "ambient Cargo config `{path_label}` `[env]` must be a table"
            ));
        }
    }

    violations
}

fn inspect_ambient_config_dir(
    dir: &Path,
    is_ancestor_config: bool,
    seen_canonical: &mut BTreeSet<PathBuf>,
    violations: &mut Vec<String>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            violations.push(format!(
                "failed to scan ambient Cargo config directory `{}`: {err}",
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
                    "failed to read entry in ambient Cargo config directory `{}`: {err}",
                    dir.display()
                ));
                continue;
            }
        };
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !(name_str.eq_ignore_ascii_case("config.toml")
            || name_str.eq_ignore_ascii_case("config"))
        {
            continue;
        }
        let path = entry.path();
        match entry.file_type() {
            Ok(ft) if ft.is_symlink() => {
                violations.push(format!(
                    "ambient Cargo config `{}` must not be a symlink",
                    path.display()
                ));
                continue;
            }
            Ok(ft) if !ft.is_file() => continue,
            Ok(_) => {}
            Err(err) => {
                violations.push(format!(
                    "failed to inspect ambient Cargo config `{}`: {err}",
                    path.display()
                ));
                continue;
            }
        }
        let canonical = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !seen_canonical.insert(canonical) {
            continue;
        }
        match fs::read_to_string(&path) {
            Ok(src) => violations.extend(validate_ambient_cargo_config_toml(
                &path.display().to_string(),
                &src,
                is_ancestor_config,
            )),
            Err(err) => violations.push(format!(
                "failed to read ambient Cargo config `{}`: {err}",
                path.display()
            )),
        }
    }
}

fn paths_match_platform(a: &Path, b: &Path) -> bool {
    let na = strip_windows_verbatim_prefix(a);
    let nb = strip_windows_verbatim_prefix(b);
    #[cfg(windows)]
    {
        na.to_string_lossy()
            .eq_ignore_ascii_case(&nb.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        na == nb
    }
}

fn inspect_rust_toolchain_override_files(
    dir: &Path,
    scope_label: &str,
    violations: &mut Vec<String>,
) {
    // O(1) direct check: on Windows/macOS NTFS/APFS this is case-insensitive automatically,
    // and on case-sensitive Unix `rustup` only loads exact lowercase `rust-toolchain{,.toml}`.
    for name in ["rust-toolchain", "rust-toolchain.toml"] {
        let candidate = dir.join(name);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => {
                violations.push(format!(
                    "{scope_label} `{}` contains forbidden rustup override file `{name}`",
                    dir.display(),
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                violations.push(format!(
                    "failed to inspect rustup override `{}` in {scope_label}: {err}",
                    candidate.display()
                ));
            }
        }
    }
}

/// Inspects `<cargo_home>/config{,.toml}` FIRST (`is_ancestor_config = false`, permitting
/// allowlisted cache wrappers and non-shadowing aliases even when the checkout lives beneath
/// `$HOME`) and then every other ancestor `<dir>/.cargo/config{,.toml}` above `workspace_root`
/// (`is_ancestor_config = true`), plus rejects `rust-toolchain{,.toml}` override files in the
/// repo root and all ancestors.
pub(crate) fn validate_ambient_cargo_configs(
    workspace_root: &Path,
    cargo_home: &Path,
) -> Vec<String> {
    let mut violations = Vec::new();
    let mut seen_canonical = BTreeSet::new();

    // 1. Audit `$CARGO_HOME` FIRST so `$HOME/.cargo/config.toml` is never misclassified as a
    //    strict ancestor config when the workspace lives under `$HOME` (e.g. `~/code/rx`).
    let cleaned_cargo_home = clean_path(cargo_home);
    let mut canonical_cargo_home_dir: Option<PathBuf> = None;
    match fs::symlink_metadata(cargo_home) {
        Ok(meta) if meta.file_type().is_symlink() => {
            violations.push(format!(
                "CARGO_HOME `{}` must not be a symlink",
                cargo_home.display()
            ));
        }
        Ok(meta) if meta.file_type().is_dir() => {
            canonical_cargo_home_dir = fs::canonicalize(cargo_home).ok();
            inspect_ambient_config_dir(cargo_home, false, &mut seen_canonical, &mut violations);
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            violations.push(format!(
                "failed to inspect CARGO_HOME `{}`: {err}",
                cargo_home.display()
            ));
        }
    }

    // 2. Reject `rust-toolchain` / `rust-toolchain.toml` in workspace root AND every logical and
    //    canonical ancestor, and audit every logical and canonical ancestor `<dir>/.cargo` strictly
    //    above `workspace_root`, skipping any directory identical to `$CARGO_HOME` (already audited
    //    with `$CARGO_HOME` rules above).
    let canonical_ws =
        fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let mut checked_roots: Vec<PathBuf> = Vec::new();
    let mut checked_ancestors: Vec<PathBuf> = Vec::new();
    for root_dir in [clean_path(workspace_root), clean_path(&canonical_ws)] {
        if !checked_roots
            .iter()
            .any(|seen| paths_match_platform(seen, &root_dir))
        {
            inspect_rust_toolchain_override_files(&root_dir, "workspace root", &mut violations);
            checked_roots.push(root_dir.clone());
        }
        let mut cursor = root_dir.parent();
        while let Some(anc) = cursor {
            let anc_clean = clean_path(anc);
            if !checked_ancestors
                .iter()
                .any(|seen| paths_match_platform(seen, &anc_clean))
            {
                checked_ancestors.push(anc_clean.clone());
                inspect_rust_toolchain_override_files(
                    &anc_clean,
                    "ancestor directory",
                    &mut violations,
                );
                let dot_cargo = anc_clean.join(".cargo");
                if !paths_match_platform(&clean_path(&dot_cargo), &cleaned_cargo_home) {
                    match fs::symlink_metadata(&dot_cargo) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            violations.push(format!(
                                "ancestor Cargo config directory `{}` must not be a symlink",
                                dot_cargo.display()
                            ));
                        }
                        Ok(meta) if meta.file_type().is_dir() => {
                            let is_same_as_cargo_home =
                                canonical_cargo_home_dir.as_ref().is_some_and(|ch| {
                                    fs::canonicalize(&dot_cargo).ok().as_ref() == Some(ch)
                                });
                            if !is_same_as_cargo_home {
                                inspect_ambient_config_dir(
                                    &dot_cargo,
                                    true,
                                    &mut seen_canonical,
                                    &mut violations,
                                );
                            }
                        }
                        Ok(_) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(err) => {
                            violations.push(format!(
                                "failed to inspect ancestor Cargo config directory `{}`: {err}",
                                dot_cargo.display()
                            ));
                        }
                    }
                }
            }
            cursor = anc.parent();
        }
    }

    violations
}

pub(crate) fn validate_clippy_config_locations(workspace_root: &Path) -> Vec<String> {
    let mut violations = Vec::new();
    let mut discovered = Vec::new();
    collect_clippy_config_files(
        workspace_root,
        workspace_root,
        &mut discovered,
        &mut violations,
    );

    for rel in discovered {
        let lower = rel.to_ascii_lowercase();
        if lower.ends_with("/.clippy.toml") || lower == ".clippy.toml" {
            violations.push(format!(
                "shadowing Clippy config `{rel}` is forbidden (use validated `clippy.toml` only)"
            ));
        } else if !ALLOWED_CLIPPY_CONFIG_PATHS.contains(&rel.as_str()) {
            violations.push(format!(
                "unauthorized or differently-cased Clippy config `{rel}` would shadow workspace rules (allowed only at {ALLOWED_CLIPPY_CONFIG_PATHS:?})"
            ));
        }
    }

    violations
}

fn collect_clippy_config_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
    violations: &mut Vec<String>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            violations.push(format!(
                "failed to scan `{}` for Clippy configs: {err}",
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
                    "failed to read directory entry under `{}`: {err}",
                    dir.display()
                ));
                continue;
            }
        };
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();

        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) => {
                violations.push(format!("failed to inspect `{}`: {err}", path.display()));
                continue;
            }
        };

        if file_type.is_symlink() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            violations.push(format!(
                "symlink `{rel}` is forbidden inside workspace source/config tree"
            ));
            continue;
        }
        if file_type.is_dir() {
            if dir == root
                && matches!(
                    name.as_ref(),
                    ".git" | "target" | "docs" | "node_modules" | ".agents" | ".claude"
                )
            {
                continue;
            }
            collect_clippy_config_files(root, &path, out, violations);
        } else if name.eq_ignore_ascii_case("clippy.toml")
            || name.eq_ignore_ascii_case(".clippy.toml")
        {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

fn lint_level(entry: &Value) -> Option<&str> {
    match entry {
        Value::String(s) => Some(s.as_str()),
        Value::Table(t) => t.get("level").and_then(Value::as_str),
        _ => None,
    }
}

fn lint_priority(entry: &Value) -> i64 {
    match entry {
        Value::Table(t) => t.get("priority").and_then(Value::as_integer).unwrap_or(0),
        _ => 0,
    }
}

fn validate_required_rust_hygiene_lints(
    context: &str,
    rust_lints: Option<&toml::map::Map<String, Value>>,
    violations: &mut Vec<String>,
) {
    for lint in [
        "missing_debug_implementations",
        "unreachable_pub",
        "unused_qualifications",
    ] {
        match rust_lints.and_then(|r| r.get(lint)).and_then(lint_level) {
            Some("warn" | "deny" | "forbid") => {}
            other => violations.push(format!(
                "{context} must set `[lints.rust].{lint}` to `warn`/`deny`/`forbid` (found {other:?})"
            )),
        }
    }

    match rust_lints
        .and_then(|r| r.get("unexpected_cfgs"))
        .and_then(Value::as_table)
    {
        Some(tbl) => {
            match tbl.get("level").and_then(Value::as_str) {
                Some("warn" | "deny" | "forbid") => {}
                other => violations.push(format!(
                    "{context} `[lints.rust].unexpected_cfgs.level` must be `warn`/`deny`/`forbid` (found {other:?})"
                )),
            }
            if tbl.contains_key("check_cfg") {
                violations.push(format!(
                    "{context} `[lints.rust].unexpected_cfgs` must not use snake-case `check_cfg` (use `check-cfg`)"
                ));
            }
            let check_cfg_ok = tbl
                .get("check-cfg")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.len() == 1 && arr.first().and_then(Value::as_str) == Some("cfg(loom)")
                });
            if !check_cfg_ok {
                violations.push(format!(
                    "{context} `[lints.rust].unexpected_cfgs` must set exact `check-cfg = ['cfg(loom)']`"
                ));
            }
        }
        None => violations.push(format!(
            "{context} must set `[lints.rust].unexpected_cfgs = {{ level = \"warn\", check-cfg = ['cfg(loom)'] }}`"
        )),
    }
}

fn validate_lint_table_integrity(
    context: &str,
    lints: Option<&toml::map::Map<String, Value>>,
    rust_lints: Option<&toml::map::Map<String, Value>>,
    clippy_lints: Option<&toml::map::Map<String, Value>>,
    violations: &mut Vec<String>,
) {
    if let Some(lints_tbl) = lints {
        for key in lints_tbl.keys() {
            if key != "rust" && key != "clippy" {
                violations.push(format!(
                    "{context} `[lints]` contains unauthorized lint tool table `{key}` (only `rust` and `clippy` are permitted)"
                ));
            }
        }
    }

    if let Some(rust_tbl) = rust_lints {
        for (lint_name, entry) in rust_tbl {
            if !matches!(lint_level(entry), Some("warn" | "deny" | "forbid")) {
                violations.push(format!(
                    "{context} `[lints.rust].{lint_name}` must set level `warn`, `deny`, or `forbid` (found {:?}; `allow`/`expect` are forbidden)",
                    lint_level(entry)
                ));
            }
            if lint_priority(entry) > 0 {
                violations.push(format!(
                    "{context} `[lints.rust].{lint_name}` must not set positive priority"
                ));
            }
        }
    }

    if let Some(clippy_tbl) = clippy_lints {
        for (lint_name, entry) in clippy_tbl {
            if !matches!(lint_level(entry), Some("warn" | "deny" | "forbid")) {
                violations.push(format!(
                    "{context} `[lints.clippy].{lint_name}` must set level `warn`, `deny`, or `forbid` (found {:?}; `allow`/`expect` are forbidden)",
                    lint_level(entry)
                ));
            }
            let prio = lint_priority(entry);
            if lint_name == "all" {
                if prio > 0 {
                    violations.push(format!(
                        "{context} `[lints.clippy].all` must use priority <= 0 (found {prio})"
                    ));
                }
            } else if REQUIRED_CLIPPY_DENIES.contains(&lint_name.as_str()) {
                if prio < 0 {
                    violations.push(format!(
                        "{context} `[lints.clippy].{lint_name}` must use priority >= 0 (found {prio})"
                    ));
                }
            } else if matches!(
                lint_name.as_str(),
                "restriction"
                    | "suspicious"
                    | "correctness"
                    | "style"
                    | "complexity"
                    | "perf"
                    | "pedantic"
                    | "cargo"
                    | "nursery"
            ) && prio > 0
            {
                violations.push(format!(
                    "{context} clippy lint group `{lint_name}` must not set positive priority (found {prio})"
                ));
            }
        }
    }
}

fn is_workspace_inherited(val: Option<&Value>) -> bool {
    val.and_then(Value::as_table)
        .and_then(|t| t.get("workspace"))
        .and_then(Value::as_bool)
        == Some(true)
}

#[cfg(test)]
pub(crate) fn validate_root_manifest_toml(src: &str) -> Vec<String> {
    validate_root_manifest_toml_with_aliases(src).0
}

pub(crate) fn validate_root_manifest_toml_with_aliases(
    src: &str,
) -> (Vec<String>, BTreeSet<String>) {
    let mut violations = Vec::new();
    let mut rx_api_aliases = BTreeSet::new();
    rx_api_aliases.insert(String::from("rx-api"));

    let doc: Value = match toml::from_str(src) {
        Ok(v) => v,
        Err(err) => {
            violations.push(format!("invalid TOML in root Cargo.toml: {err}"));
            return (violations, rx_api_aliases);
        }
    };

    let Some(ws) = doc.get("workspace").and_then(Value::as_table) else {
        violations.push(String::from(
            "root Cargo.toml must be a virtual [workspace]",
        ));
        return (violations, rx_api_aliases);
    };

    if doc.get("package").is_some() {
        violations.push(String::from(
            "root Cargo.toml must be a virtual workspace (no root [package] table)",
        ));
    }
    if doc.get("patch").is_some() {
        violations.push(String::from(
            "root Cargo.toml must not define `[patch]` overrides (breaks closed-world audit)",
        ));
    }
    if doc.get("replace").is_some() {
        violations.push(String::from(
            "root Cargo.toml must not define `[replace]` overrides (breaks closed-world audit)",
        ));
    }

    if ws.get("resolver").and_then(Value::as_str) != Some("3") {
        violations.push(String::from(
            "root Cargo.toml must set `[workspace].resolver = \"3\"`",
        ));
    }

    // Enforce exact V0 workspace.members allowlist (no globs, no duplicates, no V1/V2 shells).
    let expected_members: BTreeSet<&str> = EXPECTED_V0_MEMBER_PATHS.iter().copied().collect();
    match ws.get("members").and_then(Value::as_array) {
        Some(members) => {
            let mut seen = BTreeSet::new();
            for entry in members {
                let Some(path) = entry.as_str() else {
                    violations.push(String::from(
                        "root Cargo.toml `[workspace].members` entries must be strings",
                    ));
                    continue;
                };
                if !seen.insert(path) {
                    violations.push(format!(
                        "root Cargo.toml `[workspace].members` contains duplicate entry `{path}`"
                    ));
                }
                if !expected_members.contains(path) {
                    violations.push(format!(
                        "root Cargo.toml `[workspace].members` contains non-V0 member `{path}`"
                    ));
                }
            }
            for &required in &expected_members {
                if !seen.contains(required) {
                    violations.push(format!(
                        "root Cargo.toml `[workspace].members` is missing required V0 member `{required}`"
                    ));
                }
            }
        }
        None => violations.push(String::from(
            "root Cargo.toml must declare explicit `[workspace].members`",
        )),
    }

    if ws.contains_key("default_members") {
        violations.push(String::from(
            "root Cargo.toml must not use snake-case `[workspace].default_members` (use `default-members`)",
        ));
    }
    let default_ok = ws
        .get("default-members")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.len() == 1 && arr.first().and_then(Value::as_str) == Some("crates/rx-cli")
        });
    if !default_ok {
        violations.push(String::from(
            "root Cargo.toml must set `[workspace].default-members = [\"crates/rx-cli\"]`",
        ));
    }

    if let Some(pkg) = ws.get("package").and_then(Value::as_table) {
        if pkg.contains_key("rust_version") {
            violations.push(String::from(
                "root Cargo.toml must not use snake-case `[workspace.package].rust_version` (use `rust-version`)",
            ));
        }
        if pkg.get("edition").and_then(Value::as_str) != Some("2024") {
            violations.push(String::from(
                "root Cargo.toml must set `[workspace.package].edition = \"2024\"`",
            ));
        }
        if pkg.get("rust-version").and_then(Value::as_str) != Some("1.85") {
            violations.push(String::from(
                "root Cargo.toml must set `[workspace.package].rust-version = \"1.85\"`",
            ));
        }
    } else {
        violations.push(String::from(
            "root Cargo.toml must define `[workspace.package]`",
        ));
    }

    let lints = ws.get("lints").and_then(Value::as_table);
    let rust_lints = lints.and_then(|l| l.get("rust")).and_then(Value::as_table);
    match rust_lints.and_then(|r| r.get("unsafe_code")).and_then(lint_level) {
        Some("forbid") => {}
        other => violations.push(format!(
            "root Cargo.toml must set `[workspace.lints.rust].unsafe_code = \"forbid\"` (found {other:?})"
        )),
    }
    validate_required_rust_hygiene_lints("root Cargo.toml", rust_lints, &mut violations);

    let clippy_lints = lints
        .and_then(|l| l.get("clippy"))
        .and_then(Value::as_table);
    for &lint in REQUIRED_CLIPPY_DENIES {
        match clippy_lints.and_then(|c| c.get(lint)).and_then(lint_level) {
            Some("deny" | "forbid") => {}
            other => violations.push(format!(
                "root Cargo.toml must set `[workspace.lints.clippy].{lint} = \"deny\"` (found {other:?})"
            )),
        }
    }
    validate_lint_table_integrity(
        "root Cargo.toml",
        lints,
        rust_lints,
        clippy_lints,
        &mut violations,
    );

    // Collect every `[workspace.dependencies]` key resolving to `rx-api`, enforce closed-world
    // dependency provenance (no git/custom-registry/external path crates), and ensure none enables
    // any restricted capability feature (`ticket-minting` / `host-staging`).
    if let Some(ws_deps) = ws.get("dependencies").and_then(Value::as_table) {
        for (dep_key, dep_val) in ws_deps {
            let target_pkg = dep_val
                .as_table()
                .and_then(|t| t.get("package"))
                .and_then(Value::as_str)
                .unwrap_or(dep_key.as_str());
            if target_pkg == "rx-api" {
                rx_api_aliases.insert(dep_key.clone());
            }
            if let Some(tbl) = dep_val.as_table() {
                if tbl.contains_key("default_features") {
                    violations.push(format!(
                        "root Cargo.toml `[workspace.dependencies].{dep_key}` must not use snake-case `default_features` (use canonical `default-features`)"
                    ));
                }
                if let Some(pkg_rename) = tbl.get("package").and_then(Value::as_str) {
                    if pkg_rename != dep_key.as_str() {
                        violations.push(format!(
                            "root Cargo.toml `[workspace.dependencies].{dep_key}` must not rename package `{pkg_rename}` (non-canonical Cargo package renames are forbidden)"
                        ));
                    }
                }
                for forbidden_key in ["git", "branch", "tag", "rev", "registry"] {
                    if tbl.contains_key(forbidden_key) {
                        violations.push(format!(
                            "root Cargo.toml `[workspace.dependencies].{dep_key}` must not use `{forbidden_key}` (only crates.io and internal V0 workspace crates are permitted)"
                        ));
                    }
                }
                if let Some(path_val) = tbl.get("path") {
                    let expected_path = format!("crates/{target_pkg}");
                    let valid_internal = target_pkg != "xtask"
                        && EXPECTED_V0_WORKSPACE_CRATES.contains(&target_pkg)
                        && path_val.as_str() == Some(expected_path.as_str());
                    if !valid_internal {
                        violations.push(format!(
                            "root Cargo.toml `[workspace.dependencies].{dep_key}` specifies forbidden `path = {path_val}` (only canonical internal V0 workspace crate paths `crates/<name>` are permitted)"
                        ));
                    }
                }
            }
            if NO_STD_WORKSPACE_DEPS.contains(&target_pkg) {
                let Some(tbl) = dep_val.as_table() else {
                    violations.push(format!(
                        "root Cargo.toml `[workspace.dependencies].{dep_key}` must be a table with `default-features = false` (no_std pure-core dependency)"
                    ));
                    continue;
                };
                if tbl.get("default-features").and_then(Value::as_bool) != Some(false) {
                    violations.push(format!(
                        "root Cargo.toml `[workspace.dependencies].{dep_key}` must set `default-features = false` (no_std pure-core dependency)"
                    ));
                }
                if let Some(feats_val) = tbl.get("features") {
                    match feats_val.as_array() {
                        Some(arr) => {
                            for entry in arr {
                                match entry.as_str() {
                                    Some(feat)
                                        if matches!(feat, "std" | "default")
                                            || (target_pkg == "blake3"
                                                && matches!(feat, "mmap" | "rayon")) =>
                                    {
                                        violations.push(format!(
                                            "root Cargo.toml `[workspace.dependencies].{dep_key}` must not enable `{feat}` feature (no_std pure-core dependency)"
                                        ));
                                    }
                                    Some(_) => {}
                                    None => violations.push(format!(
                                        "root Cargo.toml `[workspace.dependencies].{dep_key}` `features` entries must be strings"
                                    )),
                                }
                            }
                        }
                        None => violations.push(format!(
                            "root Cargo.toml `[workspace.dependencies].{dep_key}` `features` must be an array"
                        )),
                    }
                }
            }
        }
        for rule in SEALED_RX_API_FEATURES {
            if dep_table_enables_rx_api_feature(ws_deps, rule.feature, &rx_api_aliases) {
                violations.push(format!(
                    "root Cargo.toml `[workspace.dependencies]` must never enable `rx-api` feature `{}`",
                    rule.feature
                ));
            }
        }
    }

    (violations, rx_api_aliases)
}

pub(crate) fn validate_member_manifest_toml(
    crate_name: &str,
    src: &str,
    rx_api_workspace_aliases: &BTreeSet<String>,
) -> Vec<String> {
    let mut violations = Vec::new();
    let doc: Value = match toml::from_str(src) {
        Ok(v) => v,
        Err(err) => {
            violations.push(format!("invalid TOML in `{crate_name}` Cargo.toml: {err}"));
            return violations;
        }
    };

    if doc.get("patch").is_some() || doc.get("replace").is_some() {
        violations.push(format!(
            "crate `{crate_name}` manifest must not define `[patch]` or `[replace]` overrides"
        ));
    }
    for bad_sec in ["dev_dependencies", "build_dependencies"] {
        if doc.get(bad_sec).is_some() {
            violations.push(format!(
                "crate `{crate_name}` manifest must not use snake-case `[{bad_sec}]` (use kebab-case)"
            ));
        }
    }
    if let Some(targets) = doc.get("target").and_then(Value::as_table) {
        for (target_cfg, target_val) in targets {
            if let Some(target_tbl) = target_val.as_table() {
                for bad_sec in ["dev_dependencies", "build_dependencies"] {
                    if target_tbl.contains_key(bad_sec) {
                        violations.push(format!(
                            "crate `{crate_name}` manifest must not use snake-case `[target.'{target_cfg}'.{bad_sec}]` (use kebab-case)"
                        ));
                    }
                }
            }
        }
    }

    // Enforce full workspace package metadata inheritance on every member manifest.
    if let Some(pkg) = doc.get("package").and_then(Value::as_table) {
        if pkg.contains_key("rust_version") {
            violations.push(format!(
                "crate `{crate_name}` must not use snake-case `rust_version` (use `rust-version.workspace = true`)"
            ));
        }
        for field in [
            "version",
            "edition",
            "rust-version",
            "license",
            "repository",
        ] {
            if !is_workspace_inherited(pkg.get(field)) {
                violations.push(format!(
                    "crate `{crate_name}` must inherit `{field}.workspace = true` (no local override)"
                ));
            }
        }
    } else {
        violations.push(format!(
            "crate `{crate_name}` manifest is missing `[package]` table"
        ));
    }

    let lints = doc.get("lints").and_then(Value::as_table);
    if crate_name == "rx-platform" {
        let rust_lints = lints.and_then(|l| l.get("rust")).and_then(Value::as_table);
        match rust_lints.and_then(|r| r.get("unsafe_code")).and_then(lint_level) {
            Some("deny" | "forbid") => {}
            other => violations.push(format!(
                "rx-platform Cargo.toml must set `[lints.rust].unsafe_code = \"deny\"` (found {other:?})"
            )),
        }
        match rust_lints
            .and_then(|r| r.get("unsafe_op_in_unsafe_fn"))
            .and_then(lint_level)
        {
            Some("deny" | "forbid") => {}
            other => violations.push(format!(
                "rx-platform Cargo.toml must set `[lints.rust].unsafe_op_in_unsafe_fn = \"deny\"` (found {other:?})"
            )),
        }
        validate_required_rust_hygiene_lints("rx-platform Cargo.toml", rust_lints, &mut violations);
        let clippy_lints = lints
            .and_then(|l| l.get("clippy"))
            .and_then(Value::as_table);
        for &lint in REQUIRED_CLIPPY_DENIES {
            match clippy_lints.and_then(|c| c.get(lint)).and_then(lint_level) {
                Some("deny" | "forbid") => {}
                other => violations.push(format!(
                    "rx-platform Cargo.toml must set `[lints.clippy].{lint} = \"deny\"` (found {other:?})"
                )),
            }
        }
        validate_lint_table_integrity(
            "rx-platform Cargo.toml",
            lints,
            rust_lints,
            clippy_lints,
            &mut violations,
        );
    } else {
        let inherits = lints
            .and_then(|l| l.get("workspace"))
            .and_then(Value::as_bool)
            == Some(true);
        let has_override =
            lints.is_some_and(|l| l.contains_key("rust") || l.contains_key("clippy"));
        if !inherits || has_override {
            violations.push(format!(
                "crate `{crate_name}` must declare `[lints] workspace = true` without local overrides"
            ));
        }
    }

    // Require every member dependency across all dependency sections to inherit `.workspace = true`,
    // forbid non-canonical Cargo package renames (`package != dep_key`), forbid `default-features = true`,
    // and forbid local `features = [...]` overrides outside allowlisted sealed `rx-api` capabilities.
    for (section_name, tbl) in collect_member_dep_tables(&doc) {
        for (dep_key, dep_val) in tbl {
            let dep_tbl = dep_val.as_table();
            let inherits_ws = dep_tbl
                .and_then(|t| t.get("workspace"))
                .and_then(Value::as_bool)
                == Some(true);
            if !inherits_ws {
                violations.push(format!(
                    "crate `{crate_name}` dependency `{dep_key}` in `[{section_name}]` must inherit `workspace = true` from root `[workspace.dependencies]`"
                ));
            }
            let target_pkg = dep_tbl
                .and_then(|t| t.get("package"))
                .and_then(Value::as_str)
                .unwrap_or(dep_key.as_str());
            if target_pkg != dep_key.as_str() {
                violations.push(format!(
                    "crate `{crate_name}` dependency `{dep_key}` in `[{section_name}]` must not rename package `{target_pkg}` (non-canonical Cargo package renames are forbidden)"
                ));
            }
            let is_dev_section = section_name == "dev-dependencies"
                || section_name == "dev_dependencies"
                || section_name.ends_with(".dev-dependencies")
                || section_name.ends_with(".dev_dependencies");
            let is_loom_exemption = crate_name == "rx-api"
                && target_pkg == "loom"
                && section_name == "target.cfg(loom).dependencies";
            if !is_loom_exemption {
                if EXPECTED_V0_WORKSPACE_CRATES.contains(&target_pkg) {
                    let allowed_ws = allowed_direct_workspace_deps(crate_name, is_dev_section);
                    if !allowed_ws.contains(&target_pkg) {
                        violations.push(format!(
                            "crate `{crate_name}` dependency `{dep_key}` (`{target_pkg}`) in `[{section_name}]` violates V0 direct workspace dependency allowlist (allowed: {allowed_ws:?})"
                        ));
                    }
                } else {
                    let allowed_ext = allowed_direct_external_deps(crate_name, is_dev_section);
                    if !allowed_ext.contains(&target_pkg) {
                        violations.push(format!(
                            "crate `{crate_name}` dependency `{dep_key}` (`{target_pkg}`) in `[{section_name}]` is not in the V0 direct external dependency allowlist (allowed: {allowed_ext:?})"
                        ));
                    }
                }
            }
            if let Some(t) = dep_tbl {
                if t.contains_key("default_features") {
                    violations.push(format!(
                        "crate `{crate_name}` dependency `{dep_key}` in `[{section_name}]` must not set snake-case `default_features` (configure dependency features centrally in root `[workspace.dependencies]`)"
                    ));
                }
                if let Some(df_val) = t.get("default-features") {
                    if df_val.as_bool() != Some(false) {
                        violations.push(format!(
                            "crate `{crate_name}` dependency `{dep_key}` in `[{section_name}]` must not set `default-features = true` (configure dependency features centrally in root `[workspace.dependencies]`)"
                        ));
                    }
                }
                if t.contains_key("optional") {
                    violations.push(format!(
                        "crate `{crate_name}` dependency `{dep_key}` in `[{section_name}]` must not declare `optional` (optional/dormant dependencies are forbidden in V0)"
                    ));
                }
                for k in t.keys() {
                    if !matches!(
                        k.as_str(),
                        "workspace"
                            | "features"
                            | "default-features"
                            | "default_features"
                            | "package"
                            | "optional"
                    ) {
                        violations.push(format!(
                            "crate `{crate_name}` dependency `{dep_key}` in `[{section_name}]` contains unexpected key `{k}`"
                        ));
                    }
                }
                if let Some(feats_val) = t.get("features") {
                    let is_canonical_rx_api = dep_key == "rx-api" && target_pkg == "rx-api";
                    match (is_canonical_rx_api, feats_val.as_array()) {
                        (true, Some(arr)) => {
                            for entry in arr {
                                match entry.as_str() {
                                    Some(feat) => {
                                        let allowed = SEALED_RX_API_FEATURES.iter().any(|rule| {
                                            rule.feature == feat
                                                && rule.allowed_crates.contains(&crate_name)
                                        });
                                        if !allowed {
                                            violations.push(format!(
                                                "crate `{crate_name}` dependency `{dep_key}` in `[{section_name}]` must not enable unauthorized feature `{feat}`"
                                            ));
                                        }
                                    }
                                    None => violations.push(format!(
                                        "crate `{crate_name}` dependency `{dep_key}` in `[{section_name}]` `features` entries must be strings"
                                    )),
                                }
                            }
                        }
                        (true, None) => violations.push(format!(
                            "crate `{crate_name}` dependency `{dep_key}` in `[{section_name}]` `features` must be an array"
                        )),
                        (false, _) => violations.push(format!(
                            "crate `{crate_name}` dependency `{dep_key}` in `[{section_name}]` must not override `features` locally (configure dependency features centrally in root `[workspace.dependencies]`)"
                        )),
                    }
                }
            }
        }
    }

    // Pure-core `[target.*]` lockdown: `rx-ir`, `rx-state`, and `rx-core` must not declare
    // target-conditional dependencies; `rx-api` may ONLY declare `[target.'cfg(loom)'.dependencies]`
    // containing `loom`.
    if PURE_CORE_CRATES.contains(&crate_name) {
        if let Some(targets) = doc.get("target").and_then(Value::as_table) {
            for (target_cfg, target_val) in targets {
                if crate_name == "rx-api" && target_cfg == "cfg(loom)" {
                    let Some(tt) = target_val.as_table() else {
                        violations.push(String::from(
                            "rx-api `[target.'cfg(loom)']` must be a table",
                        ));
                        continue;
                    };
                    for (sec, sec_val) in tt {
                        if sec != "dependencies" {
                            violations.push(format!(
                                "rx-api `[target.'cfg(loom)']` may only define `dependencies` (found `{sec}`)"
                            ));
                            continue;
                        }
                        if let Some(deps) = sec_val.as_table() {
                            for k in deps.keys() {
                                if k != "loom" {
                                    violations.push(format!(
                                        "rx-api `[target.'cfg(loom)'.dependencies]` may only declare `loom` (found `{k}`)"
                                    ));
                                }
                            }
                        }
                    }
                } else {
                    violations.push(format!(
                        "pure-core crate `{crate_name}` must not define `[target.'{target_cfg}']` dependencies"
                    ));
                }
            }
        }
    }

    // Enforce closed-world `[features]` hygiene: ONLY `rx-api` may declare `[features]`
    // (`default = []`, `ticket-minting = []`, `host-staging = []`); all other 12 V0 crates
    // are unconditionally forbidden from declaring `[features]`.
    if crate_name == "rx-api" {
        validate_rx_api_features_table(&doc, &mut violations);
    } else {
        validate_non_rx_api_features_forbidden(crate_name, &doc, &mut violations);
        for rule in SEALED_RX_API_FEATURES {
            if !rule.allowed_crates.contains(&crate_name)
                && enables_rx_api_feature(&doc, rule.feature, rx_api_workspace_aliases)
            {
                violations.push(format!(
                    "crate `{crate_name}` is forbidden from enabling `rx-api` feature `{}` (allowed only in {:?})",
                    rule.feature, rule.allowed_crates
                ));
            }
        }
    }

    violations
}

fn collect_member_dep_tables(doc: &Value) -> Vec<(String, &toml::map::Map<String, Value>)> {
    let mut dep_tables = Vec::new();
    for section in [
        "dependencies",
        "dev-dependencies",
        "build-dependencies",
        "dev_dependencies",
        "build_dependencies",
    ] {
        if let Some(tbl) = doc.get(section).and_then(Value::as_table) {
            dep_tables.push((String::from(section), tbl));
        }
    }
    if let Some(targets) = doc.get("target").and_then(Value::as_table) {
        for (target_cfg, target_val) in targets {
            if let Some(target_tbl) = target_val.as_table() {
                for section in [
                    "dependencies",
                    "dev-dependencies",
                    "build-dependencies",
                    "dev_dependencies",
                    "build_dependencies",
                ] {
                    if let Some(tbl) = target_tbl.get(section).and_then(Value::as_table) {
                        dep_tables.push((format!("target.{target_cfg}.{section}"), tbl));
                    }
                }
            }
        }
    }
    dep_tables
}

fn validate_non_rx_api_features_forbidden(
    crate_name: &str,
    doc: &Value,
    violations: &mut Vec<String>,
) {
    let Some(features_val) = doc.get("features") else {
        return;
    };
    let Some(features) = features_val.as_table() else {
        violations.push(format!(
            "crate `{crate_name}` must not declare `[features]` (only `rx-api` may declare `[features]` in V0)"
        ));
        return;
    };
    if features.is_empty() {
        violations.push(format!(
            "crate `{crate_name}` must not declare `[features]` table (only `rx-api` may declare `[features]` in V0)"
        ));
        return;
    }
    for (feat_name, feat_val) in features {
        violations.push(format!(
            "crate `{crate_name}` must not declare feature `[features].{feat_name}` (only `rx-api` may declare `[features]` in V0)"
        ));
        match feat_val.as_array() {
            Some(arr) => {
                for entry in arr {
                    match entry.as_str() {
                        Some(s) => violations.push(format!(
                            "crate `{crate_name}` `[features].{feat_name}` must not activate feature `{s}` (member `[features]` are forbidden outside `rx-api`)"
                        )),
                        None => violations.push(format!(
                            "crate `{crate_name}` `[features].{feat_name}` entries must be strings"
                        )),
                    }
                }
            }
            None => violations.push(format!(
                "crate `{crate_name}` `[features].{feat_name}` must be an array"
            )),
        }
    }
}

fn validate_rx_api_features_table(doc: &Value, violations: &mut Vec<String>) {
    let Some(features) = doc.get("features").and_then(Value::as_table) else {
        violations.push(String::from(
            "rx-api Cargo.toml must declare `[features]` with explicit sealed capability features",
        ));
        return;
    };

    let sealed_names: BTreeSet<&str> = SEALED_RX_API_FEATURES.iter().map(|r| r.feature).collect();
    for &sealed in &sealed_names {
        match features.get(sealed).and_then(Value::as_array) {
            Some(arr) if arr.is_empty() => {}
            _ => violations.push(format!(
                "rx-api Cargo.toml must keep `[features].{sealed} = []` empty"
            )),
        }
    }

    for (feat_name, feat_val) in features {
        if sealed_names.contains(feat_name.as_str()) {
            continue;
        }
        if feat_name != "default" {
            violations.push(format!(
                "rx-api Cargo.toml `[features]` must only declare `default`, `ticket-minting`, and `host-staging` (unexpected feature `{feat_name}`)"
            ));
        }
        if let Some(arr) = feat_val.as_array() {
            if feat_name == "default" && !arr.is_empty() {
                violations.push(String::from(
                    "rx-api Cargo.toml must keep `[features].default = []` empty",
                ));
            }
            for entry in arr {
                match entry.as_str() {
                    Some(s) => {
                        for &sealed in &sealed_names {
                            let suffix = format!("/{sealed}");
                            if s == sealed || s.ends_with(&suffix) {
                                violations.push(format!(
                                    "rx-api feature `{feat_name}` must never activate sealed feature `{sealed}` (found `{s}`)"
                                ));
                            }
                        }
                        if s == "std"
                            || s.ends_with("/std")
                            || s.ends_with("/default")
                            || s.contains('/')
                            || s.starts_with("dep:")
                            || s.contains(':')
                            || s.contains('?')
                        {
                            violations.push(format!(
                                "rx-api feature `{feat_name}` must not activate external/std/dep feature `{s}`"
                            ));
                        }
                    }
                    None => violations.push(format!(
                        "rx-api Cargo.toml `[features].{feat_name}` entries must be strings"
                    )),
                }
            }
        } else {
            violations.push(format!(
                "rx-api Cargo.toml `[features].{feat_name}` must be an array"
            ));
        }
    }
}

fn dep_table_enables_rx_api_feature(
    tbl: &toml::map::Map<String, Value>,
    feature: &str,
    rx_api_workspace_aliases: &BTreeSet<String>,
) -> bool {
    for (dep_key, dep_val) in tbl {
        let Some(dep_tbl) = dep_val.as_table() else {
            continue;
        };
        let target_pkg = dep_tbl
            .get("package")
            .and_then(Value::as_str)
            .unwrap_or(dep_key.as_str());
        let is_rx_api = target_pkg == "rx-api"
            || (dep_tbl.get("workspace").and_then(Value::as_bool) == Some(true)
                && rx_api_workspace_aliases.contains(dep_key.as_str()));
        if !is_rx_api {
            continue;
        }
        if let Some(features) = dep_tbl.get("features").and_then(Value::as_array) {
            if features.iter().any(|f| f.as_str() == Some(feature)) {
                return true;
            }
        }
    }
    false
}

fn enables_rx_api_feature(
    doc: &Value,
    feature: &str,
    rx_api_workspace_aliases: &BTreeSet<String>,
) -> bool {
    for (_, tbl) in collect_member_dep_tables(doc) {
        if dep_table_enables_rx_api_feature(tbl, feature, rx_api_workspace_aliases) {
            return true;
        }
    }

    let suffix = format!("/{feature}");
    if let Some(features) = doc.get("features").and_then(Value::as_table) {
        for feat_val in features.values() {
            if let Some(arr) = feat_val.as_array() {
                for entry in arr {
                    if let Some(s) = entry.as_str() {
                        if s.ends_with(&suffix) {
                            return true;
                        }
                    }
                }
            }
        }
    }

    false
}

fn extract_disallowed_paths(doc: &Value, key: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(arr) = doc.get(key).and_then(Value::as_array) else {
        return out;
    };
    for entry in arr {
        match entry {
            Value::String(s) => {
                out.insert(s.clone());
            }
            Value::Table(tbl) => {
                if let Some(path) = tbl.get("path").and_then(Value::as_str) {
                    out.insert(path.to_owned());
                }
            }
            _ => {}
        }
    }
    out
}

pub(crate) fn validate_clippy_toml(rel_path: &str, src: &str, is_pure_core: bool) -> Vec<String> {
    let mut violations = Vec::new();
    let doc: Value = match toml::from_str(src) {
        Ok(v) => v,
        Err(err) => {
            violations.push(format!("invalid TOML in {rel_path}: {err}"));
            return violations;
        }
    };

    if let Some(root_tbl) = doc.as_table() {
        for key in root_tbl.keys() {
            if key == "msrv" {
                violations.push(format!(
                    "{rel_path} must not override `msrv` (always derive from workspace `rust-version = \"1.85\"`)"
                ));
            } else if !matches!(
                key.as_str(),
                "disallowed-methods" | "disallowed-types" | "disallowed-macros"
            ) {
                violations.push(format!(
                    "{rel_path} contains disallowed key `{key}` (only `disallowed-methods`, `disallowed-types`, and `disallowed-macros` are permitted for Rust 1.85.0 Clippy compatibility)"
                ));
            }
        }
    } else {
        violations.push(format!("{rel_path} must be a TOML table"));
        return violations;
    }

    let methods = extract_disallowed_paths(&doc, "disallowed-methods");
    for &required in REQUIRED_ROOT_DISALLOWED_METHODS {
        if !methods.contains(required) {
            violations.push(format!(
                "{rel_path} must disallow `{required}` in `disallowed-methods`"
            ));
        }
    }

    if is_pure_core {
        for &required in REQUIRED_PURE_DISALLOWED_METHODS {
            if !methods.contains(required) {
                violations.push(format!(
                    "{rel_path} must disallow `{required}` in `disallowed-methods`"
                ));
            }
        }

        let types = extract_disallowed_paths(&doc, "disallowed-types");
        for &required in REQUIRED_PURE_DISALLOWED_TYPES {
            if !types.contains(required) {
                violations.push(format!(
                    "{rel_path} must disallow `{required}` in `disallowed-types`"
                ));
            }
        }

        let macros = extract_disallowed_paths(&doc, "disallowed-macros");
        for &required in REQUIRED_PURE_DISALLOWED_MACROS {
            if !macros.contains(required) {
                violations.push(format!(
                    "{rel_path} must disallow `{required}` in `disallowed-macros`"
                ));
            }
        }
    }

    violations
}
