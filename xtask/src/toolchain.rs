use std::collections::BTreeSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use toml::Value;

use crate::metadata::parse_rust_version_triple;

/// Compile-time bootstrap environment check: verifies the `xtask/build.rs` dynamic environment
/// audit handshake (`XTASK_BUILD_ENV_VERIFIED == "clean"`) AND rejects any `xtask` binary
/// compiled while a hostile compiler wrapper, custom `RUSTC`, `RUSTFLAGS`, `RUSTC_BOOTSTRAP`,
/// `CLIPPY_CONF_DIR`, or native C/C++/linker tool override was active in the build environment
/// (defeats two-step build-tainted-binary then run-clean attacks).
pub(crate) fn validate_compile_time_bootstrap_env() -> Vec<String> {
    let mut violations = Vec::new();
    match option_env!("XTASK_BUILD_ENV_VERIFIED") {
        Some("clean") => {}
        Some(other) => violations.push(format!(
            "`xtask` was compiled with non-clean build-script handshake `XTASK_BUILD_ENV_VERIFIED={other}` — rebuild and run `cargo xtask check-arch` without wrapper overrides"
        )),
        None => violations.push(String::from(
            "`xtask` is missing the required `xtask/build.rs` compile-time env verification handshake (`XTASK_BUILD_ENV_VERIFIED`)"
        )),
    }

    let suf = env::consts::EXE_SUFFIX;
    let rustc_exe_name = format!("rustc{suf}");
    let cargo_exe_name = format!("cargo{suf}");
    for &(label, opt_val, expected_filename) in &[
        (
            "XTASK_BUILD_RUSTC",
            option_env!("XTASK_BUILD_RUSTC"),
            Some(rustc_exe_name.as_str()),
        ),
        (
            "XTASK_BUILD_CARGO",
            option_env!("XTASK_BUILD_CARGO"),
            Some(cargo_exe_name.as_str()),
        ),
        (
            "XTASK_BUILD_SYSROOT",
            option_env!("XTASK_BUILD_SYSROOT"),
            None,
        ),
    ] {
        match opt_val {
            Some(raw) if !raw.trim().is_empty() => {
                let p = Path::new(raw);
                if !p.is_absolute() {
                    violations.push(format!(
                        "`{label}` (`{raw}`) recorded by `xtask/build.rs` must be absolute"
                    ));
                }
                if crate::manifests::has_parent_dir_component(p) {
                    violations.push(format!(
                        "`{label}` (`{raw}`) recorded by `xtask/build.rs` must not contain `..`"
                    ));
                }
                if crate::manifests::has_windows_device_or_verbatim_prefix(p)
                    && !raw.starts_with(r"\\?\")
                {
                    violations.push(format!(
                        "`{label}` (`{raw}`) recorded by `xtask/build.rs` uses forbidden Windows device prefix"
                    ));
                }
                if let Some(expected_name) = expected_filename {
                    if !filename_matches_platform(p, expected_name) {
                        violations.push(format!(
                            "`{label}` (`{raw}`) recorded by `xtask/build.rs` must be named `{expected_name}`"
                        ));
                    }
                }
            }
            _ => violations.push(format!(
                "`xtask` is missing required compile-time toolchain provenance `{label}` from `xtask/build.rs`"
            )),
        }
    }

    let checks: &[(&str, Option<&str>)] = &[
        ("RUSTC_WRAPPER", option_env!("RUSTC_WRAPPER")),
        (
            "RUSTC_WORKSPACE_WRAPPER",
            option_env!("RUSTC_WORKSPACE_WRAPPER"),
        ),
        (
            "CARGO_BUILD_RUSTC_WRAPPER",
            option_env!("CARGO_BUILD_RUSTC_WRAPPER"),
        ),
        (
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
            option_env!("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"),
        ),
        ("RUSTC", option_env!("RUSTC")),
        ("CARGO_BUILD_RUSTC", option_env!("CARGO_BUILD_RUSTC")),
        ("RUSTDOC", option_env!("RUSTDOC")),
        ("CARGO_BUILD_RUSTDOC", option_env!("CARGO_BUILD_RUSTDOC")),
        ("RUSTFLAGS", option_env!("RUSTFLAGS")),
        (
            "CARGO_BUILD_RUSTFLAGS",
            option_env!("CARGO_BUILD_RUSTFLAGS"),
        ),
        (
            "CARGO_ENCODED_RUSTFLAGS",
            option_env!("CARGO_ENCODED_RUSTFLAGS"),
        ),
        ("RUSTDOCFLAGS", option_env!("RUSTDOCFLAGS")),
        (
            "CARGO_BUILD_RUSTDOCFLAGS",
            option_env!("CARGO_BUILD_RUSTDOCFLAGS"),
        ),
        (
            "CARGO_ENCODED_RUSTDOCFLAGS",
            option_env!("CARGO_ENCODED_RUSTDOCFLAGS"),
        ),
        ("RUSTC_BOOTSTRAP", option_env!("RUSTC_BOOTSTRAP")),
        ("CLIPPY_CONF_DIR", option_env!("CLIPPY_CONF_DIR")),
        ("CARGO_BUILD_TARGET", option_env!("CARGO_BUILD_TARGET")),
        (
            "CARGO_TARGET_APPLIES_TO_HOST",
            option_env!("CARGO_TARGET_APPLIES_TO_HOST"),
        ),
        (
            "CARGO_REGISTRY_DEFAULT",
            option_env!("CARGO_REGISTRY_DEFAULT"),
        ),
        (
            "CARGO_REGISTRY_CREDENTIAL_PROVIDER",
            option_env!("CARGO_REGISTRY_CREDENTIAL_PROVIDER"),
        ),
        (
            "CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS",
            option_env!("CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS"),
        ),
        ("CC", option_env!("CC")),
        ("CXX", option_env!("CXX")),
        ("AR", option_env!("AR")),
        ("LD", option_env!("LD")),
        ("AS", option_env!("AS")),
        ("RANLIB", option_env!("RANLIB")),
        ("NM", option_env!("NM")),
        ("STRIP", option_env!("STRIP")),
        ("OBJCOPY", option_env!("OBJCOPY")),
        ("DLLTOOL", option_env!("DLLTOOL")),
        ("NVCC", option_env!("NVCC")),
        ("CC_MASM_ASM", option_env!("CC_MASM_ASM")),
        ("CXXSTDLIB", option_env!("CXXSTDLIB")),
        ("CFLAGS", option_env!("CFLAGS")),
        ("CXXFLAGS", option_env!("CXXFLAGS")),
        ("CPPFLAGS", option_env!("CPPFLAGS")),
        ("ARFLAGS", option_env!("ARFLAGS")),
        ("RANLIBFLAGS", option_env!("RANLIBFLAGS")),
        ("LDFLAGS", option_env!("LDFLAGS")),
        ("ASFLAGS", option_env!("ASFLAGS")),
        ("HOST_CC", option_env!("HOST_CC")),
        ("TARGET_CC", option_env!("TARGET_CC")),
        ("HOST_CXX", option_env!("HOST_CXX")),
        ("TARGET_CXX", option_env!("TARGET_CXX")),
        ("HOST_AR", option_env!("HOST_AR")),
        ("TARGET_AR", option_env!("TARGET_AR")),
        ("HOST_LD", option_env!("HOST_LD")),
        ("TARGET_LD", option_env!("TARGET_LD")),
        ("HOST_AS", option_env!("HOST_AS")),
        ("TARGET_AS", option_env!("TARGET_AS")),
        ("HOST_RANLIB", option_env!("HOST_RANLIB")),
        ("TARGET_RANLIB", option_env!("TARGET_RANLIB")),
        ("HOST_NM", option_env!("HOST_NM")),
        ("TARGET_NM", option_env!("TARGET_NM")),
        ("HOST_STRIP", option_env!("HOST_STRIP")),
        ("TARGET_STRIP", option_env!("TARGET_STRIP")),
        ("HOST_OBJCOPY", option_env!("HOST_OBJCOPY")),
        ("TARGET_OBJCOPY", option_env!("TARGET_OBJCOPY")),
        ("HOST_DLLTOOL", option_env!("HOST_DLLTOOL")),
        ("TARGET_DLLTOOL", option_env!("TARGET_DLLTOOL")),
        ("HOST_NVCC", option_env!("HOST_NVCC")),
        ("TARGET_NVCC", option_env!("TARGET_NVCC")),
        ("HOST_CC_MASM_ASM", option_env!("HOST_CC_MASM_ASM")),
        ("TARGET_CC_MASM_ASM", option_env!("TARGET_CC_MASM_ASM")),
        ("HOST_CXXSTDLIB", option_env!("HOST_CXXSTDLIB")),
        ("TARGET_CXXSTDLIB", option_env!("TARGET_CXXSTDLIB")),
        ("HOST_CFLAGS", option_env!("HOST_CFLAGS")),
        ("TARGET_CFLAGS", option_env!("TARGET_CFLAGS")),
        ("HOST_CXXFLAGS", option_env!("HOST_CXXFLAGS")),
        ("TARGET_CXXFLAGS", option_env!("TARGET_CXXFLAGS")),
        ("HOST_CPPFLAGS", option_env!("HOST_CPPFLAGS")),
        ("TARGET_CPPFLAGS", option_env!("TARGET_CPPFLAGS")),
        ("HOST_ARFLAGS", option_env!("HOST_ARFLAGS")),
        ("TARGET_ARFLAGS", option_env!("TARGET_ARFLAGS")),
        ("HOST_RANLIBFLAGS", option_env!("HOST_RANLIBFLAGS")),
        ("TARGET_RANLIBFLAGS", option_env!("TARGET_RANLIBFLAGS")),
        ("HOST_LDFLAGS", option_env!("HOST_LDFLAGS")),
        ("TARGET_LDFLAGS", option_env!("TARGET_LDFLAGS")),
        ("HOST_ASFLAGS", option_env!("HOST_ASFLAGS")),
        ("TARGET_ASFLAGS", option_env!("TARGET_ASFLAGS")),
        ("RUSTC_LINKER", option_env!("RUSTC_LINKER")),
        ("LINK", option_env!("LINK")),
        ("_LINK_", option_env!("_LINK_")),
        ("CL", option_env!("CL")),
        ("_CL_", option_env!("_CL_")),
        ("CROSS_COMPILE", option_env!("CROSS_COMPILE")),
        ("CRATE_CC_NO_DEFAULTS", option_env!("CRATE_CC_NO_DEFAULTS")),
        ("COMPILER_PATH", option_env!("COMPILER_PATH")),
        ("GCC_EXEC_PREFIX", option_env!("GCC_EXEC_PREFIX")),
        ("CCC_OVERRIDE_OPTIONS", option_env!("CCC_OVERRIDE_OPTIONS")),
        ("LD_PRELOAD", option_env!("LD_PRELOAD")),
        ("LD_AUDIT", option_env!("LD_AUDIT")),
        ("LD_RUN_PATH", option_env!("LD_RUN_PATH")),
        (
            "DYLD_INSERT_LIBRARIES",
            option_env!("DYLD_INSERT_LIBRARIES"),
        ),
        (
            "DYLD_FORCE_FLAT_NAMESPACE",
            option_env!("DYLD_FORCE_FLAT_NAMESPACE"),
        ),
    ];

    for &(name, val) in checks {
        if let Some(v) = val {
            if !v.trim().is_empty() {
                violations.push(format!(
                    "`xtask` was compiled with non-empty bootstrap env override `{name}` (`{v}`) — rebuild and run `cargo xtask check-arch` in a clean environment"
                ));
            }
        }
    }
    violations
}

const NATIVE_TOOL_STEMS: &[&str] = &[
    "CC",
    "CXX",
    "AR",
    "LD",
    "AS",
    "RANLIB",
    "NM",
    "STRIP",
    "OBJCOPY",
    "DLLTOOL",
    "NVCC",
    "CC_MASM_ASM",
    "CXXSTDLIB",
    "CFLAGS",
    "CXXFLAGS",
    "CPPFLAGS",
    "ARFLAGS",
    "RANLIBFLAGS",
    "LDFLAGS",
    "ASFLAGS",
];

/// Returns `true` if `upper_key` is a native compiler, archiver, linker, or C/C++ build-script
/// override (honored by `cc-rs`, `blake3`, Cargo linkers, MSVC `cl.exe`/`link.exe`, or compiler
/// drivers), while explicitly preserving benign cache-wrapper hints (`CC_KNOWN_WRAPPER_CUSTOM` in
/// `{"", "kache", "sccache", "ccache"}`) and ambient runtime `LD_LIBRARY_PATH` (still blocked in
/// ambient Cargo `[env]` configs by `manifests::is_forbidden_ambient_env_entry`).
pub(crate) fn is_forbidden_native_tool_env_var(upper_key: &str, value_str: Option<&str>) -> bool {
    if upper_key == "LD_LIBRARY_PATH" {
        return false;
    }
    if upper_key == "CC_KNOWN_WRAPPER_CUSTOM" {
        return !value_str.is_some_and(|v| matches!(v.trim(), "" | "kache" | "sccache" | "ccache"));
    }
    if NATIVE_TOOL_STEMS.contains(&upper_key)
        || matches!(
            upper_key,
            "LINK"
                | "_LINK_"
                | "CROSS_COMPILE"
                | "RUSTC_LINKER"
                | "CRATE_CC_NO_DEFAULTS"
                | "COMPILER_PATH"
                | "GCC_EXEC_PREFIX"
                | "CCC_OVERRIDE_OPTIONS"
                | "CL"
                | "_CL_"
                | "CXXSTDLIB"
        )
    {
        return true;
    }
    if let Some(stem) = upper_key.strip_prefix("HOST_") {
        if NATIVE_TOOL_STEMS.contains(&stem) {
            return true;
        }
    }
    if let Some(stem) = upper_key.strip_prefix("TARGET_") {
        if NATIVE_TOOL_STEMS.contains(&stem) {
            return true;
        }
    }
    for prefix in [
        "CC_",
        "CXX_",
        "CXXSTDLIB_",
        "AR_",
        "LD_",
        "AS_",
        "RANLIB_",
        "NM_",
        "STRIP_",
        "NVCC_",
        "DLLTOOL_",
        "OBJCOPY_",
        "CFLAGS_",
        "CXXFLAGS_",
        "CPPFLAGS_",
        "ARFLAGS_",
        "RANLIBFLAGS_",
        "LDFLAGS_",
        "ASFLAGS_",
    ] {
        if upper_key.starts_with(prefix) {
            return true;
        }
    }
    false
}

fn is_forbidden_runtime_env_var(upper_key: &str, value_str: &str) -> bool {
    if value_str.trim().is_empty() {
        return false;
    }
    if is_forbidden_native_tool_env_var(upper_key, Some(value_str)) {
        return true;
    }
    if matches!(
        upper_key,
        "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "CARGO_BUILD_RUSTC_WRAPPER"
            | "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"
            | "RUSTC"
            | "CARGO_BUILD_RUSTC"
            | "RUSTDOC"
            | "CARGO_BUILD_RUSTDOC"
            | "RUSTFLAGS"
            | "CARGO_BUILD_RUSTFLAGS"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "RUSTDOCFLAGS"
            | "CARGO_BUILD_RUSTDOCFLAGS"
            | "CARGO_ENCODED_RUSTDOCFLAGS"
            | "RUSTC_BOOTSTRAP"
            | "CLIPPY_CONF_DIR"
            | "CARGO_BUILD_TARGET"
            | "LD_PRELOAD"
            | "DYLD_INSERT_LIBRARIES"
            | "DYLD_FORCE_FLAT_NAMESPACE"
            | "CARGO_REGISTRY_DEFAULT"
            | "CARGO_REGISTRY_CREDENTIAL_PROVIDER"
            | "CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS"
    ) {
        return true;
    }
    if upper_key == "RUSTUP_TOOLCHAIN" && !is_safe_single_path_segment(value_str.trim()) {
        return true;
    }
    if upper_key.starts_with("CARGO_TARGET_") && upper_key != "CARGO_TARGET_DIR" {
        return true;
    }
    if upper_key.starts_with("CARGO_ALIAS_")
        || upper_key.starts_with("CARGO_PATCH_")
        || upper_key.starts_with("CARGO_SOURCE_")
        || upper_key.starts_with("CARGO_ENV_")
        || upper_key.starts_with("CARGO_UNSTABLE_")
        || upper_key.starts_with("CARGO_PROFILE_")
        || upper_key.starts_with("CARGO_CREDENTIAL_ALIAS_")
        || upper_key.starts_with("LOOM_")
    {
        return true;
    }
    if upper_key.starts_with("XTASK_BUILD_") {
        // Cargo automatically forwards `cargo:rustc-env=XTASK_BUILD_*` directives from
        // `xtask/build.rs` into the runtime environment of `xtask`. Allow ONLY the exact
        // compile-time baked values of those four provenance keys; reject any tampered or
        // unexpected `XTASK_BUILD_*` variable.
        let matches_baked = match upper_key {
            "XTASK_BUILD_ENV_VERIFIED" => {
                option_env!("XTASK_BUILD_ENV_VERIFIED") == Some(value_str)
            }
            "XTASK_BUILD_RUSTC" => option_env!("XTASK_BUILD_RUSTC") == Some(value_str),
            "XTASK_BUILD_CARGO" => option_env!("XTASK_BUILD_CARGO") == Some(value_str),
            "XTASK_BUILD_SYSROOT" => option_env!("XTASK_BUILD_SYSROOT") == Some(value_str),
            _ => false,
        };
        return !matches_baked;
    }
    if upper_key.starts_with("CARGO_REGISTRIES_") {
        let benign_protocol = upper_key == "CARGO_REGISTRIES_CRATES_IO_PROTOCOL"
            && matches!(value_str.trim(), "sparse" | "git");
        return !benign_protocol;
    }
    false
}

/// Runtime pre-flight environment audit: fails closed immediately if the caller process inherits
/// any non-empty compiler wrapper, rustflags, runner/linker, Cargo source/patch/alias override, or
/// `LOOM_*` override. Benign host variables (`CARGO`, `CARGO_HOME`, `CARGO_TARGET_DIR`,
/// `CARGO_NET_*`, `CARGO_TERM_*`, `RUSTUP_HOME`, `RUSTUP_TOOLCHAIN`) remain permitted.
pub(crate) fn validate_ambient_env_vars<I>(vars: I) -> Vec<String>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut violations = Vec::new();
    for (k, v) in vars {
        let key_str = k.to_string_lossy();
        let upper = key_str.to_ascii_uppercase();
        let val_str = v.to_string_lossy();
        if is_forbidden_runtime_env_var(&upper, &val_str) {
            violations.push(format!(
                "forbidden ambient environment variable `{key_str}` is set (compiler wrappers, rustflags, runners, Cargo source/alias overrides, and LOOM_* overrides must be unset before invoking `cargo xtask check-arch`)"
            ));
        }
    }
    violations.sort();
    violations
}

pub(crate) fn apply_sanitized_env(
    cmd: &mut Command,
    encoded_rustflags: &str,
    strip_rustup_toolchain: bool,
    clear_workspace_wrapper: bool,
) {
    for key in [
        "CLIPPY_CONF_DIR",
        "RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "RUSTDOCFLAGS",
        "CARGO_BUILD_RUSTDOCFLAGS",
        "CARGO_ENCODED_RUSTDOCFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC",
        "RUSTDOC",
        "CARGO",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTDOC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "RUSTC_BOOTSTRAP",
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_RUN_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_FORCE_FLAT_NAMESPACE",
        "CARGO_REGISTRY_DEFAULT",
        "CARGO_REGISTRY_CREDENTIAL_PROVIDER",
        "CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS",
        "CC",
        "CXX",
        "AR",
        "LD",
        "AS",
        "LINK",
        "_LINK_",
        "CL",
        "_CL_",
        "HOST_CC",
        "TARGET_CC",
        "HOST_LD",
        "TARGET_LD",
        "HOST_AS",
        "TARGET_AS",
        "RUSTC_LINKER",
        "CFLAGS",
        "CXXFLAGS",
        "CPPFLAGS",
        "ARFLAGS",
        "RANLIBFLAGS",
        "LDFLAGS",
        "ASFLAGS",
    ] {
        cmd.env_remove(key);
    }
    if strip_rustup_toolchain {
        cmd.env_remove("RUSTUP_TOOLCHAIN");
    }
    for (k, v) in env::vars_os() {
        if let Some(key_str) = k.to_str() {
            let upper = key_str.to_ascii_uppercase();
            let val_str = v.to_string_lossy();
            if upper == "RUSTC_BOOTSTRAP"
                || is_forbidden_native_tool_env_var(&upper, Some(&val_str))
                || (upper.starts_with("CARGO_TARGET_") && upper != "CARGO_TARGET_DIR")
                || upper.starts_with("CARGO_ALIAS_")
                || upper.starts_with("CARGO_PATCH_")
                || upper.starts_with("CARGO_SOURCE_")
                || upper.starts_with("CARGO_ENV_")
                || upper.starts_with("CARGO_UNSTABLE_")
                || upper.starts_with("CARGO_REGISTRIES_")
                || upper.starts_with("CARGO_REGISTRY_")
                || upper.starts_with("CARGO_PROFILE_")
                || upper.starts_with("CARGO_CREDENTIAL_ALIAS_")
                || upper.starts_with("LOOM_")
                || upper.starts_with("XTASK_BUILD_")
                || upper == "CARGO_BUILD_TARGET"
                || upper == "LD_PRELOAD"
                || upper == "DYLD_INSERT_LIBRARIES"
                || upper == "DYLD_FORCE_FLAT_NAMESPACE"
            {
                cmd.env_remove(&k);
            }
        }
    }
    cmd.env("CARGO_ENCODED_RUSTFLAGS", encoded_rustflags);
    // Unconditionally neutralize ambient `build.rustc-wrapper` (such as `kache` or hostile wrappers).
    cmd.env("CARGO_BUILD_RUSTC_WRAPPER", "");
    if clear_workspace_wrapper {
        cmd.env("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "");
    }
}

#[derive(Clone, Debug)]
pub(crate) struct AuthenticCompilerPair {
    pub(crate) rustc_bin: PathBuf,
    pub(crate) cargo_bin: PathBuf,
    pub(crate) rustc_version_line: String,
}

#[derive(Clone, Debug)]
pub(crate) struct AuthenticToolchain {
    pub(crate) cargo_home: PathBuf,
    pub(crate) rustup_home: Option<PathBuf>,
    pub(crate) toolchains_dir: Option<PathBuf>,
    pub(crate) rustup_bin: Option<PathBuf>,
    pub(crate) rustc_bin: PathBuf,
    pub(crate) cargo_bin: PathBuf,
    pub(crate) clippy_bin: PathBuf,
    pub(crate) rustc_release: String,
    pub(crate) rustc_version_line: String,
}

pub(crate) fn parse_verbose_version_field(verbose_stdout: &str, field: &str) -> Option<String> {
    let prefix = format!("{field}:");
    for line in verbose_stdout.lines() {
        if let Some(rest) = line.trim().strip_prefix(&prefix) {
            let val = rest.trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

pub(crate) fn parse_rustc_commit_hash(verbose_version_stdout: &str) -> Option<String> {
    let hash = parse_verbose_version_field(verbose_version_stdout, "commit-hash")?;
    if hash.len() >= 7 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hash.to_ascii_lowercase())
    } else {
        None
    }
}

fn parse_release_major_minor(release: &str) -> Option<(u64, u64)> {
    let core = release.split('-').next()?;
    let (maj, min, _) = parse_rust_version_triple(core)?;
    Some((maj, min))
}

pub(crate) fn verify_cargo_matches_rustc(
    cargo_vv: &str,
    rustc_release: &str,
    rustc_host: &str,
) -> Result<()> {
    let Some(cargo_release) = parse_verbose_version_field(cargo_vv, "release") else {
        bail!("failed to parse `release:` from `cargo -vV`:\n{cargo_vv}");
    };
    let Some(cargo_host) = parse_verbose_version_field(cargo_vv, "host") else {
        bail!("failed to parse `host:` from `cargo -vV`:\n{cargo_vv}");
    };
    let Some(rustc_mm) = parse_release_major_minor(rustc_release) else {
        bail!("unparseable `rustc` release `{rustc_release}`");
    };
    let Some(cargo_mm) = parse_release_major_minor(&cargo_release) else {
        bail!("unparseable `cargo` release `{cargo_release}`");
    };
    if cargo_mm != rustc_mm {
        bail!(
            "`cargo` release `{cargo_release}` (major.minor {cargo_mm:?}) does not match `rustc` release `{rustc_release}` ({rustc_mm:?})"
        );
    }
    if cargo_host != rustc_host {
        bail!("`cargo` host `{cargo_host}` does not match `rustc` host `{rustc_host}`");
    }
    Ok(())
}

pub(crate) fn verify_clippy_matches_rustc_commit(
    clippy_version_stdout: &str,
    rustc_commit_hash: &str,
) -> Result<()> {
    let trimmed = clippy_version_stdout.trim();
    if !trimmed.starts_with("clippy ") {
        bail!("expected authentic clippy version (`clippy <ver> (<hash> ...)`), got `{trimmed}`");
    }
    let Some(open_paren) = trimmed.find('(') else {
        bail!("clippy version `{trimmed}` is missing commit hash metadata");
    };
    let after_open = &trimmed[open_paren + 1..];
    let Some(close_paren) = after_open.find(')') else {
        bail!("clippy version `{trimmed}` has malformed commit hash metadata");
    };
    let inside = &after_open[..close_paren];
    let Some(short_hash) = inside.split_ascii_whitespace().next() else {
        bail!("clippy version `{trimmed}` has empty commit hash metadata");
    };
    if short_hash.len() < 7 || !short_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("clippy version `{trimmed}` reported invalid commit hash `{short_hash}`");
    }
    let norm_rustc = rustc_commit_hash.trim().to_ascii_lowercase();
    let norm_clippy = short_hash.to_ascii_lowercase();
    if !norm_rustc.starts_with(&norm_clippy) {
        bail!(
            "clippy commit hash `{short_hash}` does not match active rustc commit `{rustc_commit_hash}`"
        );
    }
    Ok(())
}

/// Strictly verifies that `rustc --version` (or first line of `rustc -vV`) reports exact stable
/// Rust `1.85.0` (rejecting newer patches/minors like `1.85.1`, pre-releases, and `1.850.0`).
pub(crate) fn is_verified_msrv_rustc_version(stdout: &str) -> bool {
    let first_line = stdout.lines().next().unwrap_or("");
    let mut tokens = first_line.split_ascii_whitespace();
    if tokens.next() != Some("rustc") {
        return false;
    }
    let Some(version_token) = tokens.next() else {
        return false;
    };
    matches!(parse_rust_version_triple(version_token), Some((1, 85, 0)))
}

fn is_msrv_toolchain_name(tc: &str) -> bool {
    tc == "1.85.0" || tc.starts_with("1.85.0-")
}

pub(crate) fn parse_msrv_toolchain_candidates(list_stdout: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in list_stdout.lines() {
        let tc = line.split_whitespace().next().unwrap_or("");
        if is_msrv_toolchain_name(tc) && seen.insert(tc.to_owned()) {
            out.push(tc.to_owned());
        }
    }
    out
}

pub(crate) fn is_safe_single_path_segment(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().enumerate().all(|(idx, b)| {
            if idx == 0 {
                b.is_ascii_alphanumeric() || b == b'_'
            } else {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
            }
        })
}

fn verify_sysroot_bin_dir(canonical_sysroot: &Path) -> Result<PathBuf> {
    let sysroot_bin = canonical_sysroot.join("bin");
    let meta = fs::symlink_metadata(&sysroot_bin).with_context(|| {
        format!(
            "failed to inspect sysroot bin directory `{}`",
            sysroot_bin.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        bail!(
            "sysroot bin `{}` must be a regular non-symlink directory",
            sysroot_bin.display()
        );
    }
    let canonical_bin = fs::canonicalize(&sysroot_bin).with_context(|| {
        format!(
            "failed to canonicalize sysroot bin `{}`",
            sysroot_bin.display()
        )
    })?;
    if canonical_bin.parent() != Some(canonical_sysroot) {
        bail!(
            "sysroot bin `{}` escapes canonical sysroot `{}`",
            canonical_bin.display(),
            canonical_sysroot.display()
        );
    }
    Ok(canonical_bin)
}

fn verify_regular_non_symlink_file(label: &str, path: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect `{label}` at `{}`", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("`{label}` at `{}` must not be a symlink", path.display());
    }
    if !meta.file_type().is_file() {
        bail!("`{label}` at `{}` is not a regular file", path.display());
    }
    fs::canonicalize(path)
        .with_context(|| format!("failed to canonicalize `{label}` at `{}`", path.display()))
}

fn verify_binary_in_sysroot_bin(
    label: &str,
    bin: &Path,
    canonical_sysroot_bin: &Path,
) -> Result<PathBuf> {
    let canonical = verify_regular_non_symlink_file(label, bin)?;
    if canonical.parent() != Some(canonical_sysroot_bin) {
        bail!(
            "toolchain binary `{label}` at `{}` resides outside canonical sysroot bin `{}`",
            canonical.display(),
            canonical_sysroot_bin.display()
        );
    }
    Ok(canonical)
}

pub(crate) fn validate_rustup_home_path(
    workspace_root: &Path,
    candidate: &Path,
) -> Result<Option<PathBuf>> {
    if !candidate.is_absolute() {
        bail!(
            "RUSTUP_HOME `{}` must be an absolute path (relative RUSTUP_HOME is forbidden)",
            candidate.display()
        );
    }
    if crate::manifests::has_windows_device_or_verbatim_prefix(candidate) {
        bail!(
            "RUSTUP_HOME `{}` must not use a Windows verbatim or device prefix (`\\\\?\\`, `\\\\.\\`, `\\??\\`)",
            candidate.display()
        );
    }
    if crate::manifests::has_parent_dir_component(candidate) {
        bail!(
            "RUSTUP_HOME `{}` must not contain `..` parent-directory traversal components",
            candidate.display()
        );
    }
    if crate::manifests::path_is_within_or_equal_workspace(workspace_root, candidate)? {
        bail!(
            "RUSTUP_HOME `{}` must not reside inside the workspace root `{}`",
            candidate.display(),
            workspace_root.display()
        );
    }
    match fs::symlink_metadata(candidate) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!(
                "RUSTUP_HOME `{}` must not be a symlink or junction",
                candidate.display()
            );
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            bail!("RUSTUP_HOME `{}` is not a directory", candidate.display());
        }
        Ok(_) => {
            let canon_ws = fs::canonicalize(workspace_root).with_context(|| {
                format!(
                    "failed to canonicalize workspace root `{}`",
                    workspace_root.display()
                )
            })?;
            let canonical = fs::canonicalize(candidate).with_context(|| {
                format!(
                    "failed to canonicalize RUSTUP_HOME `{}`",
                    candidate.display()
                )
            })?;
            if crate::manifests::path_starts_with_platform(&canonical, &canon_ws) {
                bail!(
                    "RUSTUP_HOME `{}` resolves to `{}` inside workspace root `{}`",
                    candidate.display(),
                    canonical.display(),
                    canon_ws.display()
                );
            }
            Ok(Some(canonical))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            bail!(
                "failed to inspect RUSTUP_HOME `{}`: {err}",
                candidate.display()
            )
        }
    }
}

pub(crate) fn resolve_rustup_home_from_inputs(
    workspace_root: &Path,
    rustup_home_env: Option<OsString>,
    platform_home: Option<PathBuf>,
) -> Result<Option<PathBuf>> {
    let candidate = rustup_home_env
        .filter(|raw| !raw.is_empty())
        .map(PathBuf::from)
        .or_else(|| platform_home.map(|h| h.join(".rustup")));

    let Some(path) = candidate else {
        return Ok(None);
    };
    validate_rustup_home_path(workspace_root, &path)
}

fn resolve_rustup_home(workspace_root: &Path) -> Result<Option<PathBuf>> {
    resolve_rustup_home_from_inputs(
        workspace_root,
        env::var_os("RUSTUP_HOME"),
        crate::manifests::resolve_platform_home_dir(),
    )
}

fn resolve_rustup_toolchains_dir(rustup_home: &Path) -> Result<Option<PathBuf>> {
    let tc_dir = rustup_home.join("toolchains");
    match fs::symlink_metadata(&tc_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!(
                "rustup toolchains directory `{}` must not be a symlink",
                tc_dir.display()
            );
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            bail!(
                "rustup toolchains path `{}` is not a directory",
                tc_dir.display()
            );
        }
        Ok(_) => Ok(Some(fs::canonicalize(&tc_dir).with_context(|| {
            format!(
                "failed to canonicalize rustup toolchains directory `{}`",
                tc_dir.display()
            )
        })?)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => bail!(
            "failed to inspect rustup toolchains directory `{}`: {err}",
            tc_dir.display()
        ),
    }
}

fn validate_cargo_bin_dir(
    label: &str,
    parent_dir: &Path,
    canonical_parent: &Path,
    canonical_ws: &Path,
) -> Result<Option<PathBuf>> {
    let bin_dir = parent_dir.join("bin");
    match fs::symlink_metadata(&bin_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                bail!(
                    "{label} bin directory `{}` must be a regular non-symlink directory",
                    bin_dir.display()
                );
            }
            let canonical_bin = fs::canonicalize(&bin_dir).with_context(|| {
                format!("failed to canonicalize {label} bin `{}`", bin_dir.display())
            })?;
            if crate::manifests::path_starts_with_platform(&canonical_bin, canonical_ws) {
                bail!(
                    "{label} bin `{}` resolves inside workspace root `{}`",
                    canonical_bin.display(),
                    canonical_ws.display()
                );
            }
            if canonical_bin.parent() != Some(canonical_parent) {
                bail!(
                    "{label} bin `{}` escapes canonical parent directory `{}`",
                    canonical_bin.display(),
                    canonical_parent.display()
                );
            }
            Ok(Some(canonical_bin))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => bail!(
            "failed to inspect {label} bin `{}`: {err}",
            bin_dir.display()
        ),
    }
}

fn verify_rustup_file_in_bin(
    label: &str,
    canonical_bin: &Path,
    canonical_ws: &Path,
    exe_name: &str,
) -> Result<Option<PathBuf>> {
    let cand = canonical_bin.join(exe_name);
    match fs::symlink_metadata(&cand) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                bail!(
                    "{label} `{}` must be a regular non-symlink file",
                    cand.display()
                );
            }
            let canonical = fs::canonicalize(&cand)
                .with_context(|| format!("failed to canonicalize {label} `{}`", cand.display()))?;
            if canonical.parent() != Some(canonical_bin) {
                bail!(
                    "{label} `{}` escapes canonical bin directory `{}`",
                    canonical.display(),
                    canonical_bin.display()
                );
            }
            if crate::manifests::path_starts_with_platform(&canonical, canonical_ws) {
                bail!(
                    "{label} `{}` resolves inside workspace root `{}`",
                    canonical.display(),
                    canonical_ws.display()
                );
            }
            Ok(Some(canonical))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => bail!("failed to inspect {label} `{}`: {err}", cand.display()),
    }
}

pub(crate) fn locate_authentic_rustup_bin_with_home(
    workspace_root: &Path,
    canonical_ws: &Path,
    canonical_cargo_home: &Path,
    platform_home: Option<PathBuf>,
) -> Result<(Option<PathBuf>, Option<PathBuf>)> {
    let exe_name = format!("rustup{}", env::consts::EXE_SUFFIX);

    // 1. Validate `<CARGO_HOME>/bin` unconditionally (fails closed on junction/symlink/in-repo
    //    even if `rustup` is not found there).
    let canonical_cargo_bin = validate_cargo_bin_dir(
        "CARGO_HOME",
        canonical_cargo_home,
        canonical_cargo_home,
        canonical_ws,
    )?;
    let mut found_rustup: Option<PathBuf> = None;
    if let Some(ref cbin) = canonical_cargo_bin {
        found_rustup =
            verify_rustup_file_in_bin("CARGO_HOME rustup", cbin, canonical_ws, &exe_name)?;
    }

    // 2. Whenever platform home (`USERPROFILE` on Windows / `HOME` on Unix) is set, validate it
    //    unconditionally even when `CARGO_HOME` and `RUSTUP_HOME` are explicit (100% parity with
    //    bootstrap scripts), failing closed if poisoned or in-repo, and probe
    //    `<home>/.cargo/bin/rustup[.exe]` as fallback when `<CARGO_HOME>/bin` lacks rustup.
    if let Some(home) = platform_home {
        if !home.is_absolute() {
            bail!(
                "platform home `{}` must be an absolute path",
                home.display()
            );
        }
        if crate::manifests::has_windows_device_or_verbatim_prefix(&home) {
            bail!(
                "platform home `{}` must not use a Windows verbatim or device prefix",
                home.display()
            );
        }
        if crate::manifests::has_parent_dir_component(&home) {
            bail!(
                "platform home `{}` must not contain `..` traversal components",
                home.display()
            );
        }
        if crate::manifests::path_is_within_or_equal_workspace(workspace_root, &home)? {
            bail!(
                "platform home `{}` must not reside inside workspace root `{}`",
                home.display(),
                workspace_root.display()
            );
        }
        match fs::symlink_metadata(&home) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    bail!(
                        "platform home `{}` must be a regular non-symlink directory",
                        home.display()
                    );
                }
                let canonical_home = fs::canonicalize(&home).with_context(|| {
                    format!("failed to canonicalize platform home `{}`", home.display())
                })?;
                if crate::manifests::path_starts_with_platform(&canonical_home, canonical_ws) {
                    bail!(
                        "platform home `{}` resolves inside workspace root `{}`",
                        canonical_home.display(),
                        canonical_ws.display()
                    );
                }
                let dot_cargo = canonical_home.join(".cargo");
                match fs::symlink_metadata(&dot_cargo) {
                    Ok(dc_meta) => {
                        if dc_meta.file_type().is_symlink() || !dc_meta.file_type().is_dir() {
                            bail!(
                                "platform home `.cargo` directory `{}` must be a regular non-symlink directory",
                                dot_cargo.display()
                            );
                        }
                        let canonical_dot_cargo = fs::canonicalize(&dot_cargo)?;
                        if crate::manifests::path_starts_with_platform(
                            &canonical_dot_cargo,
                            canonical_ws,
                        ) || canonical_dot_cargo.parent() != Some(canonical_home.as_path())
                        {
                            bail!(
                                "platform home `.cargo` `{}` escapes platform home or enters workspace root",
                                canonical_dot_cargo.display()
                            );
                        }
                        if let Some(ref home_bin) = validate_cargo_bin_dir(
                            "platform home `.cargo`",
                            &canonical_dot_cargo,
                            &canonical_dot_cargo,
                            canonical_ws,
                        )? {
                            let home_rustup = verify_rustup_file_in_bin(
                                "platform home rustup",
                                home_bin,
                                canonical_ws,
                                &exe_name,
                            )?;
                            if found_rustup.is_none() {
                                found_rustup = home_rustup;
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        bail!(
                            "failed to inspect platform home `.cargo` `{}`: {err}",
                            dot_cargo.display()
                        );
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                bail!(
                    "failed to inspect platform home `{}`: {err}",
                    home.display()
                );
            }
        }
    }

    if let Some(found) = found_rustup {
        return Ok((Some(found), canonical_cargo_bin));
    }

    // 3. Unix fixed system paths (never PATH lookup).
    #[cfg(unix)]
    {
        for cand in [
            Path::new("/usr/bin/rustup"),
            Path::new("/usr/local/bin/rustup"),
            Path::new("/opt/homebrew/bin/rustup"),
        ] {
            if let Ok(meta) = fs::symlink_metadata(cand) {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    if let Ok(canonical) = fs::canonicalize(cand) {
                        if !crate::manifests::path_starts_with_platform(&canonical, canonical_ws) {
                            return Ok((Some(canonical), canonical_cargo_bin));
                        }
                    }
                }
            }
        }
    }

    Ok((None, canonical_cargo_bin))
}

/// Validates `rustc_raw`, its parent `bin/` directory, and its grandparent sysroot directory
/// strictly BEFORE executing `Command::new(&rustc_raw).args(["--print", "sysroot"])` (so an
/// attacker-controlled or symlinked/in-repo `rustc` binary can NEVER execute during startup).
pub(crate) fn prevalidate_rustc_before_exec(
    rustc_raw: &Path,
    canonical_ws: &Path,
    toolchains_dir: Option<&Path>,
) -> Result<(PathBuf, PathBuf, PathBuf)> {
    if !rustc_raw.is_absolute() {
        bail!(
            "candidate rustc `{}` must be an absolute path",
            rustc_raw.display()
        );
    }
    if crate::manifests::has_parent_dir_component(rustc_raw) {
        bail!(
            "candidate rustc `{}` must not contain `..` traversal components",
            rustc_raw.display()
        );
    }
    let Some(raw_bin_dir) = rustc_raw.parent() else {
        bail!(
            "candidate rustc `{}` has no parent `bin/` directory",
            rustc_raw.display()
        );
    };
    if raw_bin_dir.file_name().and_then(|n| n.to_str()) != Some("bin") {
        bail!(
            "candidate rustc `{}` must reside inside a `bin/` directory",
            rustc_raw.display()
        );
    }
    let raw_bin_meta = fs::symlink_metadata(raw_bin_dir).with_context(|| {
        format!(
            "failed to inspect candidate rustc bin directory `{}`",
            raw_bin_dir.display()
        )
    })?;
    if raw_bin_meta.file_type().is_symlink() || !raw_bin_meta.file_type().is_dir() {
        bail!(
            "candidate rustc bin directory `{}` must be a regular non-symlink directory",
            raw_bin_dir.display()
        );
    }
    let Some(raw_sysroot_dir) = raw_bin_dir.parent() else {
        bail!(
            "candidate rustc bin directory `{}` has no parent sysroot directory",
            raw_bin_dir.display()
        );
    };
    let raw_sysroot_meta = fs::symlink_metadata(raw_sysroot_dir).with_context(|| {
        format!(
            "failed to inspect candidate sysroot directory `{}`",
            raw_sysroot_dir.display()
        )
    })?;
    if raw_sysroot_meta.file_type().is_symlink() || !raw_sysroot_meta.file_type().is_dir() {
        bail!(
            "candidate sysroot `{}` must be a regular non-symlink directory",
            raw_sysroot_dir.display()
        );
    }
    let canonical_sysroot = fs::canonicalize(raw_sysroot_dir).with_context(|| {
        format!(
            "failed to canonicalize candidate sysroot `{}`",
            raw_sysroot_dir.display()
        )
    })?;
    if crate::manifests::path_starts_with_platform(&canonical_sysroot, canonical_ws) {
        bail!(
            "candidate sysroot `{}` must not reside inside workspace root `{}`",
            canonical_sysroot.display(),
            canonical_ws.display()
        );
    }
    if let Some(tc_dir) = toolchains_dir {
        if canonical_sysroot.parent() != Some(tc_dir) {
            bail!(
                "candidate sysroot `{}` resides outside canonical rustup toolchains directory `{}`",
                canonical_sysroot.display(),
                tc_dir.display()
            );
        }
    }
    let canonical_sysroot_bin = verify_sysroot_bin_dir(&canonical_sysroot)?;
    let canonical_raw_bin = fs::canonicalize(raw_bin_dir)?;
    if canonical_raw_bin != canonical_sysroot_bin {
        bail!(
            "candidate rustc bin `{}` does not match canonical sysroot bin `{}`",
            canonical_raw_bin.display(),
            canonical_sysroot_bin.display()
        );
    }
    let canonical_rustc = verify_binary_in_sysroot_bin("rustc", rustc_raw, &canonical_sysroot_bin)?;
    if crate::manifests::path_starts_with_platform(&canonical_rustc, canonical_ws) {
        bail!(
            "candidate rustc `{}` resolves inside workspace root `{}`",
            canonical_rustc.display(),
            canonical_ws.display()
        );
    }
    Ok((canonical_sysroot, canonical_sysroot_bin, canonical_rustc))
}

/// Validates compile-time `XTASK_BUILD_{RUSTC,CARGO,SYSROOT}` provenance recorded by
/// `xtask/build.rs` against the clean runtime `AuthenticToolchain` (`active_rustc`, `active_cargo`,
/// and validated `toolchains_dir`). Defeats two-step fake `RUSTUP_HOME` build-then-run-clean attacks.
pub(crate) fn validate_build_toolchain_provenance(
    workspace_root: &Path,
    build_rustc: &Path,
    build_cargo: &Path,
    build_sysroot: &Path,
    active_rustc: &Path,
    active_cargo: &Path,
    toolchains_dir: Option<&Path>,
) -> Result<()> {
    let canonical_ws = fs::canonicalize(workspace_root).with_context(|| {
        format!(
            "failed to canonicalize workspace root `{}`",
            workspace_root.display()
        )
    })?;
    for (label, p) in [
        ("XTASK_BUILD_RUSTC", build_rustc),
        ("XTASK_BUILD_CARGO", build_cargo),
        ("XTASK_BUILD_SYSROOT", build_sysroot),
    ] {
        if !p.is_absolute() {
            bail!("{label} `{}` must be absolute", p.display());
        }
        if crate::manifests::has_parent_dir_component(p) {
            bail!("{label} `{}` must not contain `..`", p.display());
        }
        if crate::manifests::has_windows_device_or_verbatim_prefix(p)
            && !p.to_string_lossy().starts_with(r"\\?\")
        {
            bail!(
                "{label} `{}` must not use a non-canonical Windows device prefix",
                p.display()
            );
        }
    }

    let suf = env::consts::EXE_SUFFIX;
    let rustc_exe_name = format!("rustc{suf}");
    let cargo_exe_name = format!("cargo{suf}");
    if !filename_matches_platform(build_rustc, &rustc_exe_name) {
        bail!(
            "compile-time `XTASK_BUILD_RUSTC` `{}` must be named `{rustc_exe_name}`",
            build_rustc.display()
        );
    }
    if !filename_matches_platform(build_cargo, &cargo_exe_name) {
        bail!(
            "compile-time `XTASK_BUILD_CARGO` `{}` must be named `{cargo_exe_name}`",
            build_cargo.display()
        );
    }

    let (preval_sysroot, preval_bin, canon_build_rustc) =
        prevalidate_rustc_before_exec(build_rustc, &canonical_ws, toolchains_dir)?;
    if !filename_matches_platform(&canon_build_rustc, &rustc_exe_name) {
        bail!(
            "canonical compile-time `XTASK_BUILD_RUSTC` `{}` must be named `{rustc_exe_name}`",
            canon_build_rustc.display()
        );
    }

    let sysroot_meta = fs::symlink_metadata(build_sysroot).with_context(|| {
        format!(
            "failed to inspect compile-time `XTASK_BUILD_SYSROOT` `{}`",
            build_sysroot.display()
        )
    })?;
    if sysroot_meta.file_type().is_symlink() || !sysroot_meta.file_type().is_dir() {
        bail!(
            "compile-time `XTASK_BUILD_SYSROOT` `{}` must be a regular non-symlink directory",
            build_sysroot.display()
        );
    }
    let canon_build_sysroot = fs::canonicalize(build_sysroot).with_context(|| {
        format!(
            "failed to canonicalize compile-time `XTASK_BUILD_SYSROOT` `{}`",
            build_sysroot.display()
        )
    })?;
    if canon_build_sysroot != preval_sysroot {
        bail!(
            "compile-time `XTASK_BUILD_SYSROOT` `{}` does not match prevalidated sysroot `{}`",
            canon_build_sysroot.display(),
            preval_sysroot.display()
        );
    }

    let canon_build_cargo =
        verify_binary_in_sysroot_bin("compile-time cargo", build_cargo, &preval_bin)?;
    if !filename_matches_platform(&canon_build_cargo, &cargo_exe_name) {
        bail!(
            "canonical compile-time `XTASK_BUILD_CARGO` `{}` must be named `{cargo_exe_name}`",
            canon_build_cargo.display()
        );
    }

    if toolchains_dir.is_none()
        && (canon_build_rustc != active_rustc || canon_build_cargo != active_cargo)
    {
        bail!(
            "non-rustup compile-time toolchain (`{}`, `{}`) does not match active authenticated toolchain (`{}`, `{}`)",
            canon_build_rustc.display(),
            canon_build_cargo.display(),
            active_rustc.display(),
            active_cargo.display()
        );
    }

    if canon_build_rustc != active_rustc {
        let mut sys_cmd = Command::new(&canon_build_rustc);
        sys_cmd.current_dir(workspace_root);
        apply_sanitized_env(&mut sys_cmd, "", true, true);
        let out = sys_cmd
            .args(["--print", "sysroot"])
            .output()
            .with_context(|| {
                format!(
                    "failed to authenticate compile-time rustc `{}` --print sysroot",
                    canon_build_rustc.display()
                )
            })?;
        if !out.status.success() {
            bail!(
                "compile-time rustc `{}` --print sysroot exited with {}",
                canon_build_rustc.display(),
                out.status
            );
        }
        let reported = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        let rep_meta = fs::symlink_metadata(&reported).with_context(|| {
            format!(
                "failed to inspect reported sysroot `{}` of compile-time rustc",
                reported.display()
            )
        })?;
        if rep_meta.file_type().is_symlink() || !rep_meta.file_type().is_dir() {
            bail!(
                "reported sysroot `{}` of compile-time rustc must be a regular non-symlink directory",
                reported.display()
            );
        }
        let canon_reported = fs::canonicalize(&reported)?;
        if canon_reported != preval_sysroot {
            bail!(
                "compile-time rustc `{}` reported sysroot `{}` (expected `{}`)",
                canon_build_rustc.display(),
                canon_reported.display(),
                preval_sysroot.display()
            );
        }
    }

    Ok(())
}

fn filename_matches_platform(path: &Path, expected: &str) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if cfg!(windows) {
        name.eq_ignore_ascii_case(expected)
    } else {
        name == expected
    }
}

/// Validates an inherited `CARGO` environment path against the authenticated sysroot `cargo`
/// binary OR an authentic rustup proxy inside validated `<CARGO_HOME>/bin` (safely permitting
/// real rustup same-directory sibling symlinks `cargo[.exe] -> rustup[.exe]` ONLY within the
/// exact same canonical `bin/` directory outside `canonical_ws`).
pub(crate) fn validate_inherited_cargo_path(
    inherited_path: &Path,
    cargo_bin: &Path,
    canonical_cargo_bin: Option<&Path>,
    canonical_ws: &Path,
) -> Result<()> {
    if !inherited_path.is_absolute() {
        bail!(
            "inherited `CARGO` path `{}` must be absolute",
            inherited_path.display()
        );
    }
    if crate::manifests::has_windows_device_or_verbatim_prefix(inherited_path) {
        // Cargo 1.85.0 on Windows sets `CARGO` via `fs::canonicalize`, emitting a `\\?\` prefix.
        // Permit exact `\\?\` ONLY (still rejecting `\\.\`, `\??\`, and forward-slash `//?/`),
        // since `symlink_metadata` + `canonicalize` below verifies exact equality against `cargo_bin`
        // or validated `<CARGO_HOME>/bin`.
        let raw = inherited_path.to_string_lossy();
        if !raw.starts_with(r"\\?\") {
            bail!(
                "inherited `CARGO` path `{}` must not use a Windows device or non-canonical verbatim prefix",
                inherited_path.display()
            );
        }
    }
    if crate::manifests::has_parent_dir_component(inherited_path) {
        bail!(
            "inherited `CARGO` path `{}` must not contain `..` traversal components",
            inherited_path.display()
        );
    }
    let meta = fs::symlink_metadata(inherited_path).with_context(|| {
        format!(
            "failed to inspect inherited `CARGO` at `{}`",
            inherited_path.display()
        )
    })?;
    let suf = env::consts::EXE_SUFFIX;
    let cargo_name = format!("cargo{suf}");
    let rustup_name = format!("rustup{suf}");

    if meta.file_type().is_symlink() {
        let Some(cbin) = canonical_cargo_bin else {
            bail!(
                "inherited `CARGO` at `{}` must not be a symlink outside a validated `<CARGO_HOME>/bin`",
                inherited_path.display()
            );
        };
        if !filename_matches_platform(inherited_path, &cargo_name) {
            bail!(
                "inherited `CARGO` symlink `{}` must be named `{cargo_name}`",
                inherited_path.display()
            );
        }
        let Some(lex_parent) = inherited_path.parent() else {
            bail!(
                "inherited `CARGO` symlink `{}` has no parent directory",
                inherited_path.display()
            );
        };
        let parent_meta = fs::symlink_metadata(lex_parent).with_context(|| {
            format!(
                "failed to inspect parent directory of inherited `CARGO` `{}`",
                lex_parent.display()
            )
        })?;
        if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            bail!(
                "inherited `CARGO` symlink parent `{}` must be a regular non-symlink directory",
                lex_parent.display()
            );
        }
        let canon_parent = fs::canonicalize(lex_parent).with_context(|| {
            format!(
                "failed to canonicalize parent directory of inherited `CARGO` `{}`",
                lex_parent.display()
            )
        })?;
        if canon_parent != cbin {
            bail!(
                "inherited `CARGO` symlink `{}` must reside directly inside validated `<CARGO_HOME>/bin` (`{}`)",
                inherited_path.display(),
                cbin.display()
            );
        }
        let target = fs::canonicalize(inherited_path).with_context(|| {
            format!(
                "failed to canonicalize inherited `CARGO` symlink `{}`",
                inherited_path.display()
            )
        })?;
        let target_meta = fs::symlink_metadata(&target).with_context(|| {
            format!(
                "failed to inspect canonical target `{}` of inherited `CARGO` symlink",
                target.display()
            )
        })?;
        if target_meta.file_type().is_symlink() || !target_meta.file_type().is_file() {
            bail!(
                "inherited `CARGO` symlink target `{}` must be a regular non-symlink file",
                target.display()
            );
        }
        if crate::manifests::path_starts_with_platform(&target, canonical_ws) {
            bail!(
                "inherited `CARGO` symlink target `{}` resolves inside workspace root `{}`",
                target.display(),
                canonical_ws.display()
            );
        }
        if target.parent() != Some(cbin) || !filename_matches_platform(&target, &rustup_name) {
            bail!(
                "inherited `CARGO` symlink `{}` must target sibling `{rustup_name}` directly inside `{}` (resolved to `{}`)",
                inherited_path.display(),
                cbin.display(),
                target.display()
            );
        }
        return Ok(());
    }

    if !meta.file_type().is_file() {
        bail!(
            "inherited `CARGO` at `{}` must be a regular file",
            inherited_path.display()
        );
    }
    let inherited_canonical = fs::canonicalize(inherited_path).with_context(|| {
        format!(
            "failed to canonicalize inherited `CARGO` `{}`",
            inherited_path.display()
        )
    })?;
    if crate::manifests::path_starts_with_platform(&inherited_canonical, canonical_ws) {
        bail!(
            "inherited `CARGO` at `{}` resolves inside workspace root `{}`",
            inherited_canonical.display(),
            canonical_ws.display()
        );
    }
    if inherited_canonical == cargo_bin {
        return Ok(());
    }
    if let Some(cbin) = canonical_cargo_bin {
        if inherited_canonical.parent() == Some(cbin)
            && filename_matches_platform(&inherited_canonical, &cargo_name)
        {
            return Ok(());
        }
    }
    bail!(
        "inherited `CARGO` env `{}` does not match authentic sysroot cargo `{}`",
        inherited_canonical.display(),
        cargo_bin.display()
    )
}

fn rustup_which_strict(
    workspace_root: &Path,
    rustup_bin: &Path,
    cargo_home: &Path,
    rustup_home: &Path,
    tool: &str,
) -> Result<PathBuf> {
    let mut cmd = Command::new(rustup_bin);
    cmd.current_dir(workspace_root);
    apply_sanitized_env(&mut cmd, "", false, false);
    cmd.env(
        "CARGO_HOME",
        crate::manifests::strip_windows_verbatim_prefix(cargo_home),
    );
    cmd.env(
        "RUSTUP_HOME",
        crate::manifests::strip_windows_verbatim_prefix(rustup_home),
    );
    let out = cmd
        .args(["which", tool])
        .output()
        .with_context(|| format!("failed to execute `{}` which {tool}", rustup_bin.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "`rustup which {tool}` failed ({}) — refusing unauthenticated PATH fallback: {}",
            out.status,
            stderr.trim()
        );
    }
    let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if trimmed.is_empty() {
        bail!("`rustup which {tool}` returned an empty path");
    }
    Ok(PathBuf::from(trimmed))
}

fn read_rustup_default_toolchain(rustup_home: &Path) -> Result<String> {
    let settings_path = rustup_home.join("settings.toml");
    let meta = fs::symlink_metadata(&settings_path).with_context(|| {
        format!(
            "failed to inspect `{}` to resolve default toolchain",
            settings_path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        bail!(
            "`{}` must be a regular non-symlink file",
            settings_path.display()
        );
    }
    let src = fs::read_to_string(&settings_path).with_context(|| {
        format!(
            "failed to read `{}` to resolve default toolchain without `PATH` lookup",
            settings_path.display()
        )
    })?;
    let doc: Value = toml::from_str(&src)
        .with_context(|| format!("failed to parse `{}`", settings_path.display()))?;
    let Some(tc) = doc.get("default_toolchain").and_then(Value::as_str) else {
        bail!(
            "`{}` is missing `default_toolchain` string",
            settings_path.display()
        );
    };
    Ok(tc.to_owned())
}

fn query_rustc_vv(workspace_root: &Path, rustc_bin: &Path) -> Result<String> {
    let mut cmd = Command::new(rustc_bin);
    cmd.current_dir(workspace_root);
    apply_sanitized_env(&mut cmd, "", false, true);
    let out = cmd
        .arg("-vV")
        .output()
        .with_context(|| format!("failed to execute `{}` -vV", rustc_bin.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "`{}` -vV exited with {}: {}",
            rustc_bin.display(),
            out.status,
            stderr.trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn query_cargo_vv(
    workspace_root: &Path,
    cargo_bin: &Path,
    rustc_bin: &Path,
    cargo_home: &Path,
) -> Result<String> {
    let mut cmd = Command::new(cargo_bin);
    cmd.current_dir(workspace_root);
    apply_sanitized_env(&mut cmd, "", false, true);
    cmd.env("RUSTC", rustc_bin);
    cmd.env("CARGO", cargo_bin);
    cmd.env(
        "CARGO_HOME",
        crate::manifests::strip_windows_verbatim_prefix(cargo_home),
    );
    let out = cmd
        .arg("-vV")
        .output()
        .with_context(|| format!("failed to execute `{}` -vV", cargo_bin.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "`{}` -vV exited with {}: {}",
            cargo_bin.display(),
            out.status,
            stderr.trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

impl AuthenticToolchain {
    /// Resolves and cross-authenticates the active `rustc`, `cargo`, `cargo-clippy`, and
    /// `clippy-driver` strictly from `<canonical_sysroot>/bin` with ZERO ambient `PATH` lookup.
    pub(crate) fn resolve(workspace_root: &Path, cargo_home: &Path) -> Result<Self> {
        let canonical_ws = fs::canonicalize(workspace_root).with_context(|| {
            format!(
                "failed to canonicalize workspace root `{}`",
                workspace_root.display()
            )
        })?;
        let canonical_cargo_home = fs::canonicalize(cargo_home).with_context(|| {
            format!(
                "failed to canonicalize CARGO_HOME `{}`",
                cargo_home.display()
            )
        })?;

        let rustup_home = resolve_rustup_home(workspace_root)?;
        let toolchains_dir = match rustup_home.as_deref() {
            Some(rh) => resolve_rustup_toolchains_dir(rh)?,
            None => None,
        };
        let (rustup_bin, canonical_cargo_bin) = locate_authentic_rustup_bin_with_home(
            workspace_root,
            &canonical_ws,
            &canonical_cargo_home,
            crate::manifests::resolve_platform_home_dir(),
        )?;

        let suf = env::consts::EXE_SUFFIX;
        let (rustc_raw, cargo_raw, clippy_raw, driver_raw) = if let Some(ref rbin) = rustup_bin {
            let Some(rh) = rustup_home.as_deref() else {
                bail!(
                    "authentic `rustup` found at `{}`, but unable to resolve validated `RUSTUP_HOME` (refusing unauthenticated OS home fallback)",
                    rbin.display()
                );
            };
            (
                rustup_which_strict(workspace_root, rbin, &canonical_cargo_home, rh, "rustc")?,
                rustup_which_strict(workspace_root, rbin, &canonical_cargo_home, rh, "cargo")?,
                rustup_which_strict(
                    workspace_root,
                    rbin,
                    &canonical_cargo_home,
                    rh,
                    "cargo-clippy",
                )?,
                rustup_which_strict(
                    workspace_root,
                    rbin,
                    &canonical_cargo_home,
                    rh,
                    "clippy-driver",
                )?,
            )
        } else if let (Some(rh), Some(tc_dir)) = (rustup_home.as_deref(), toolchains_dir.as_deref())
        {
            let tc_name = env::var("RUSTUP_TOOLCHAIN")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .map(Ok)
                .unwrap_or_else(|| read_rustup_default_toolchain(rh))?;
            if !is_safe_single_path_segment(&tc_name) {
                bail!("invalid toolchain name `{tc_name}`");
            }
            let mut matched_entries: Vec<PathBuf> = Vec::new();
            let tc_exact = tc_dir.join(&tc_name);
            let tc_dash = format!("{tc_name}-");
            let tc_dot = format!("{tc_name}.");
            if let Ok(rd) = fs::read_dir(tc_dir) {
                let mut names = BTreeSet::new();
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    #[cfg(windows)]
                    let matches_tc = name.eq_ignore_ascii_case(&tc_name)
                        || name
                            .to_ascii_lowercase()
                            .starts_with(&tc_dash.to_ascii_lowercase())
                        || name
                            .to_ascii_lowercase()
                            .starts_with(&tc_dot.to_ascii_lowercase());
                    #[cfg(not(windows))]
                    let matches_tc =
                        name == tc_name || name.starts_with(&tc_dash) || name.starts_with(&tc_dot);
                    if matches_tc {
                        names.insert(name);
                    }
                }
                for name in names {
                    matched_entries.push(tc_dir.join(name));
                }
            }
            if matched_entries.is_empty() {
                matched_entries.push(tc_exact.clone());
            }
            for cand in &matched_entries {
                let tc_meta = fs::symlink_metadata(cand).with_context(|| {
                    format!("failed to inspect toolchain directory `{}`", cand.display())
                })?;
                if tc_meta.file_type().is_symlink() || !tc_meta.file_type().is_dir() {
                    bail!(
                        "toolchain entry `{}` must be a real non-symlink directory",
                        cand.display()
                    );
                }
            }
            let tc_entry = if tc_exact.is_dir() {
                tc_exact
            } else {
                matched_entries
                    .into_iter()
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("missing toolchain directory for `{tc_name}`"))?
            };
            let bin_dir = tc_entry.join("bin");
            (
                bin_dir.join(format!("rustc{suf}")),
                bin_dir.join(format!("cargo{suf}")),
                bin_dir.join(format!("cargo-clippy{suf}")),
                bin_dir.join(format!("clippy-driver{suf}")),
            )
        } else {
            #[cfg(unix)]
            {
                let mut found_rustc = None;
                for cand in [
                    Path::new("/usr/bin/rustc"),
                    Path::new("/usr/local/bin/rustc"),
                    Path::new("/opt/homebrew/bin/rustc"),
                ] {
                    if let Ok(meta) = fs::symlink_metadata(cand) {
                        if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                            found_rustc = Some(cand.to_path_buf());
                            break;
                        }
                    }
                }
                let Some(sys_rustc) = found_rustc else {
                    bail!(
                        "unable to locate authentic `rustup` or fixed-path system `rustc` (refusing unauthenticated PATH lookup)"
                    );
                };
                let canonical_sys_rustc = fs::canonicalize(&sys_rustc).with_context(|| {
                    format!(
                        "failed to canonicalize system rustc `{}`",
                        sys_rustc.display()
                    )
                })?;
                if crate::manifests::path_starts_with_platform(&canonical_sys_rustc, &canonical_ws)
                {
                    bail!(
                        "system rustc `{}` resolves inside workspace root",
                        canonical_sys_rustc.display()
                    );
                }
                let mut sys_cmd = Command::new(&canonical_sys_rustc);
                sys_cmd.current_dir(workspace_root);
                apply_sanitized_env(&mut sys_cmd, "", false, true);
                let out = sys_cmd
                    .args(["--print", "sysroot"])
                    .output()
                    .context("failed to execute fixed-path `rustc --print sysroot`")?;
                if !out.status.success() {
                    bail!("`rustc --print sysroot` exited with {}", out.status);
                }
                let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
                let bin_dir = sysroot.join("bin");
                (
                    bin_dir.join(format!("rustc{suf}")),
                    bin_dir.join(format!("cargo{suf}")),
                    bin_dir.join(format!("cargo-clippy{suf}")),
                    bin_dir.join(format!("clippy-driver{suf}")),
                )
            }
            #[cfg(not(unix))]
            {
                bail!(
                    "unable to locate authentic `rustup` in `{}` or rustup toolchains under RUSTUP_HOME (refusing unauthenticated PATH lookup)",
                    canonical_cargo_home.join("bin").display()
                );
            }
        };

        // Pre-validate `rustc_raw`, its parent `bin/`, and its grandparent sysroot strictly BEFORE
        // spawning `rustc --print sysroot` (zero execution of untrusted/symlinked/in-repo binaries).
        let (canonical_sysroot, canonical_sysroot_bin, rustc_bin) =
            prevalidate_rustc_before_exec(&rustc_raw, &canonical_ws, toolchains_dir.as_deref())?;

        let mut sysroot_cmd = Command::new(&rustc_bin);
        sysroot_cmd.current_dir(workspace_root);
        apply_sanitized_env(&mut sysroot_cmd, "", false, true);
        let sysroot_out = sysroot_cmd
            .args(["--print", "sysroot"])
            .output()
            .with_context(|| format!("failed to query sysroot from `{}`", rustc_bin.display()))?;
        if !sysroot_out.status.success() {
            bail!(
                "`{}` --print sysroot exited with {}",
                rustc_bin.display(),
                sysroot_out.status
            );
        }
        let sysroot_path = PathBuf::from(String::from_utf8_lossy(&sysroot_out.stdout).trim());
        let sysroot_meta = fs::symlink_metadata(&sysroot_path)
            .with_context(|| format!("failed to inspect sysroot `{}`", sysroot_path.display()))?;
        if sysroot_meta.file_type().is_symlink() || !sysroot_meta.file_type().is_dir() {
            bail!(
                "active toolchain sysroot `{}` must be a regular non-symlink directory",
                sysroot_path.display()
            );
        }
        let reported_canonical_sysroot = fs::canonicalize(&sysroot_path).with_context(|| {
            format!(
                "failed to canonicalize sysroot `{}`",
                sysroot_path.display()
            )
        })?;
        if reported_canonical_sysroot != canonical_sysroot {
            bail!(
                "active toolchain reported sysroot `{}` does not match prevalidated sysroot `{}`",
                reported_canonical_sysroot.display(),
                canonical_sysroot.display()
            );
        }

        let cargo_bin = verify_binary_in_sysroot_bin("cargo", &cargo_raw, &canonical_sysroot_bin)?;
        let clippy_bin =
            verify_binary_in_sysroot_bin("cargo-clippy", &clippy_raw, &canonical_sysroot_bin)?;
        let driver_bin =
            verify_binary_in_sysroot_bin("clippy-driver", &driver_raw, &canonical_sysroot_bin)?;

        // Verify inherited `CARGO` env (if caller set one) matches authentic sysroot cargo
        // (or authentic rustup proxy in validated `<CARGO_HOME>/bin/cargo`, including sibling
        // `cargo[.exe] -> rustup[.exe]` symlinks directly inside `<CARGO_HOME>/bin`).
        if let Some(raw_cargo) = env::var_os("CARGO") {
            if !raw_cargo.is_empty() {
                let inherited_path = PathBuf::from(&raw_cargo);
                validate_inherited_cargo_path(
                    &inherited_path,
                    &cargo_bin,
                    canonical_cargo_bin.as_deref(),
                    &canonical_ws,
                )?;
            }
        }

        let rustc_vv = query_rustc_vv(workspace_root, &rustc_bin)?;
        let rustc_version_line = rustc_vv.lines().next().unwrap_or("").trim().to_owned();
        let Some(rustc_release) = parse_verbose_version_field(&rustc_vv, "release") else {
            bail!(
                "failed to parse `release:` from `{}` -vV:\n{rustc_vv}",
                rustc_bin.display()
            );
        };
        let Some(rustc_host) = parse_verbose_version_field(&rustc_vv, "host") else {
            bail!(
                "failed to parse `host:` from `{}` -vV:\n{rustc_vv}",
                rustc_bin.display()
            );
        };
        let Some(rustc_commit) = parse_rustc_commit_hash(&rustc_vv) else {
            bail!(
                "failed to parse `commit-hash:` from `{}` -vV:\n{rustc_vv}",
                rustc_bin.display()
            );
        };

        let cargo_vv = query_cargo_vv(
            workspace_root,
            &cargo_bin,
            &rustc_bin,
            &canonical_cargo_home,
        )?;
        verify_cargo_matches_rustc(&cargo_vv, &rustc_release, &rustc_host).with_context(|| {
            format!(
                "authenticity check failed for `cargo` at `{}`",
                cargo_bin.display()
            )
        })?;

        for (label, bin) in [
            ("cargo-clippy", &clippy_bin),
            ("clippy-driver", &driver_bin),
        ] {
            let mut ver_cmd = Command::new(bin);
            ver_cmd.current_dir(workspace_root);
            apply_sanitized_env(&mut ver_cmd, "", false, false);
            ver_cmd.env("RUSTC", &rustc_bin);
            ver_cmd.env("CARGO", &cargo_bin);
            ver_cmd.env(
                "CARGO_HOME",
                crate::manifests::strip_windows_verbatim_prefix(&canonical_cargo_home),
            );
            let out = ver_cmd
                .arg("--version")
                .output()
                .with_context(|| format!("failed to execute `{}` --version", bin.display()))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                bail!(
                    "`{}` ({label}) --version exited with {}: {stderr}",
                    bin.display(),
                    out.status
                );
            }
            let version = String::from_utf8_lossy(&out.stdout);
            verify_clippy_matches_rustc_commit(&version, &rustc_commit).with_context(|| {
                format!(
                    "authenticity check failed for `{label}` at `{}`",
                    bin.display()
                )
            })?;
        }

        Ok(Self {
            cargo_home: canonical_cargo_home,
            rustup_home,
            toolchains_dir,
            rustup_bin,
            rustc_bin,
            cargo_bin,
            clippy_bin,
            rustc_release,
            rustc_version_line,
        })
    }

    /// Builds a sanitized Cargo command executing strictly the authenticated sysroot `cargo`
    /// binary paired with the authenticated sysroot `rustc` binary (zero `PATH` lookup).
    pub(crate) fn cargo_command(&self, workspace_root: &Path, encoded_rustflags: &str) -> Command {
        let mut cmd = Command::new(&self.cargo_bin);
        cmd.current_dir(workspace_root);
        apply_sanitized_env(&mut cmd, encoded_rustflags, true, true);
        cmd.env("RUSTC", &self.rustc_bin);
        cmd.env("CARGO", &self.cargo_bin);
        cmd.env(
            "CARGO_HOME",
            crate::manifests::strip_windows_verbatim_prefix(&self.cargo_home),
        );
        cmd
    }

    /// Builds a sanitized Clippy command executing strictly the authenticated sysroot
    /// `cargo-clippy` binary paired with sysroot `rustc` and `cargo` (zero `PATH` lookup),
    /// with explicit `CARGO_ENCODED_RUSTFLAGS` (e.g. `""` or `"--cfg\x1floom"`).
    pub(crate) fn clippy_command_with_rustflags(
        &self,
        workspace_root: &Path,
        encoded_rustflags: &str,
    ) -> Command {
        let mut cmd = Command::new(&self.clippy_bin);
        cmd.current_dir(workspace_root);
        apply_sanitized_env(&mut cmd, encoded_rustflags, true, false);
        cmd.env("RUSTC", &self.rustc_bin);
        cmd.env("CARGO", &self.cargo_bin);
        cmd.env(
            "CARGO_HOME",
            crate::manifests::strip_windows_verbatim_prefix(&self.cargo_home),
        );
        cmd
    }

    /// Cross-verifies the compile-time toolchain provenance baked into `xtask` by `xtask/build.rs`
    /// (`XTASK_BUILD_{RUSTC,CARGO,SYSROOT}`) against the clean runtime `AuthenticToolchain`
    /// (closes two-step fake `RUSTUP_HOME` build-then-run-clean attacks).
    pub(crate) fn validate_compile_time_toolchain_provenance(
        &self,
        workspace_root: &Path,
    ) -> Result<()> {
        let build_rustc = option_env!("XTASK_BUILD_RUSTC")
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("missing compile-time `XTASK_BUILD_RUSTC` provenance")
            })?;
        let build_cargo = option_env!("XTASK_BUILD_CARGO")
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("missing compile-time `XTASK_BUILD_CARGO` provenance")
            })?;
        let build_sysroot = option_env!("XTASK_BUILD_SYSROOT")
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("missing compile-time `XTASK_BUILD_SYSROOT` provenance")
            })?;
        validate_build_toolchain_provenance(
            workspace_root,
            Path::new(build_rustc),
            Path::new(build_cargo),
            Path::new(build_sysroot),
            &self.rustc_bin,
            &self.cargo_bin,
            self.toolchains_dir.as_deref(),
        )
    }

    /// Builds a sanitized Cargo command for a verified MSRV 1.85 compiler pair (zero `PATH` lookup).
    pub(crate) fn msrv_cargo_command(
        &self,
        workspace_root: &Path,
        pair: &AuthenticCompilerPair,
    ) -> Command {
        self.msrv_cargo_command_with_rustflags(workspace_root, pair, "")
    }

    /// Builds a sanitized Cargo command for a verified MSRV 1.85 compiler pair with explicit
    /// `CARGO_ENCODED_RUSTFLAGS` (e.g. `""` or `"--cfg\x1floom"`).
    pub(crate) fn msrv_cargo_command_with_rustflags(
        &self,
        workspace_root: &Path,
        pair: &AuthenticCompilerPair,
        encoded_rustflags: &str,
    ) -> Command {
        let mut cmd = Command::new(&pair.cargo_bin);
        cmd.current_dir(workspace_root);
        apply_sanitized_env(&mut cmd, encoded_rustflags, true, true);
        cmd.env("RUSTC", &pair.rustc_bin);
        cmd.env("CARGO", &pair.cargo_bin);
        cmd.env(
            "CARGO_HOME",
            crate::manifests::strip_windows_verbatim_prefix(&self.cargo_home),
        );
        cmd
    }

    fn verify_msrv_toolchain_entry(
        &self,
        workspace_root: &Path,
        tc_dir: &Path,
        tc_name: &str,
    ) -> Result<AuthenticCompilerPair> {
        if !is_safe_single_path_segment(tc_name) {
            bail!("invalid MSRV toolchain identifier `{tc_name}`");
        }
        let sysroot_path = tc_dir.join(tc_name);
        let meta = fs::symlink_metadata(&sysroot_path).with_context(|| {
            format!(
                "failed to inspect MSRV toolchain `{tc_name}` at `{}`",
                sysroot_path.display()
            )
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            bail!(
                "MSRV toolchain `{tc_name}` at `{}` must be a regular non-symlink directory",
                sysroot_path.display()
            );
        }
        let canonical_sysroot = fs::canonicalize(&sysroot_path)?;
        if canonical_sysroot.parent() != Some(tc_dir) {
            bail!(
                "MSRV toolchain `{tc_name}` escapes canonical toolchains directory `{}`",
                tc_dir.display()
            );
        }
        let canonical_bin = verify_sysroot_bin_dir(&canonical_sysroot)
            .with_context(|| format!("MSRV toolchain `{tc_name}` has invalid `bin/` directory"))?;
        let suf = env::consts::EXE_SUFFIX;
        let rustc_bin = verify_binary_in_sysroot_bin(
            "msrv rustc",
            &canonical_bin.join(format!("rustc{suf}")),
            &canonical_bin,
        )?;
        let cargo_bin = verify_binary_in_sysroot_bin(
            "msrv cargo",
            &canonical_bin.join(format!("cargo{suf}")),
            &canonical_bin,
        )?;

        let rustc_vv = query_rustc_vv(workspace_root, &rustc_bin)?;
        let rustc_version_line = rustc_vv.lines().next().unwrap_or("").trim().to_owned();
        if !is_verified_msrv_rustc_version(&rustc_version_line) {
            bail!(
                "toolchain `{tc_name}` reported `{rustc_version_line}`, which is not verified stable Rust 1.85.0"
            );
        }
        let Some(rustc_release) = parse_verbose_version_field(&rustc_vv, "release") else {
            bail!("MSRV toolchain `{tc_name}` `rustc -vV` missing `release:`");
        };
        let Some(rustc_host) = parse_verbose_version_field(&rustc_vv, "host") else {
            bail!("MSRV toolchain `{tc_name}` `rustc -vV` missing `host:`");
        };
        let cargo_vv = query_cargo_vv(workspace_root, &cargo_bin, &rustc_bin, &self.cargo_home)?;
        verify_cargo_matches_rustc(&cargo_vv, &rustc_release, &rustc_host).with_context(|| {
            format!("MSRV toolchain `{tc_name}` `cargo` does not match `rustc`")
        })?;

        Ok(AuthenticCompilerPair {
            rustc_bin,
            cargo_bin,
            rustc_version_line,
        })
    }

    fn detect_msrv_candidates(&self, workspace_root: &Path) -> Vec<String> {
        if let (Some(rbin), Some(rh)) = (self.rustup_bin.as_deref(), self.rustup_home.as_deref()) {
            let mut cmd = Command::new(rbin);
            cmd.current_dir(workspace_root);
            apply_sanitized_env(&mut cmd, "", true, true);
            cmd.env(
                "CARGO_HOME",
                crate::manifests::strip_windows_verbatim_prefix(&self.cargo_home),
            );
            cmd.env(
                "RUSTUP_HOME",
                crate::manifests::strip_windows_verbatim_prefix(rh),
            );
            if let Ok(out) = cmd.args(["toolchain", "list"]).output() {
                if out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let candidates = parse_msrv_toolchain_candidates(&stdout);
                    if !candidates.is_empty() {
                        return candidates;
                    }
                }
            }
        }

        if let Some(ref tc_dir) = self.toolchains_dir {
            if let Ok(rd) = fs::read_dir(tc_dir) {
                let mut names = BTreeSet::new();
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if is_msrv_toolchain_name(&name) {
                        names.insert(name);
                    }
                }
                return names.into_iter().collect();
            }
        }

        Vec::new()
    }

    /// Resolves and verifies exact stable Rust `1.85.0` compiler + Cargo pair strictly inside
    /// `<canonical_rustup_home>/toolchains/<tc>/bin` (or accepts the active toolchain itself ONLY
    /// if the active compiler is already verified stable `1.85.0`).
    pub(crate) fn resolve_msrv_185(
        &self,
        workspace_root: &Path,
    ) -> Result<(String, AuthenticCompilerPair)> {
        if let Ok(explicit) = env::var("RX_MSRV_TOOLCHAIN") {
            let tc = explicit.trim();
            if !tc.is_empty() {
                let Some(ref tc_dir) = self.toolchains_dir else {
                    bail!(
                        "RX_MSRV_TOOLCHAIN=`{tc}` was set, but no canonical rustup toolchains directory was found"
                    );
                };
                if tc_dir.join(tc).exists() {
                    let pair = self.verify_msrv_toolchain_entry(workspace_root, tc_dir, tc)?;
                    return Ok((tc.to_owned(), pair));
                }
                // Support short toolchain identifiers (e.g. `RX_MSRV_TOOLCHAIN=1.85.0`) by
                // resolving strictly inside `tc_dir` via `<tc>-*` prefix match.
                if is_safe_single_path_segment(tc) {
                    let prefix = format!("{tc}-");
                    let mut prefix_matches = BTreeSet::new();
                    if let Ok(rd) = fs::read_dir(tc_dir) {
                        for entry in rd.flatten() {
                            let name = entry.file_name().to_string_lossy().into_owned();
                            if name.starts_with(&prefix) {
                                prefix_matches.insert(name);
                            }
                        }
                    }
                    if let Some(full_tc) = prefix_matches.into_iter().next() {
                        let pair =
                            self.verify_msrv_toolchain_entry(workspace_root, tc_dir, &full_tc)?;
                        return Ok((full_tc, pair));
                    }
                }
                let pair = self.verify_msrv_toolchain_entry(workspace_root, tc_dir, tc)?;
                return Ok((tc.to_owned(), pair));
            }
        }

        let mut rejected = Vec::new();
        if let Some(ref tc_dir) = self.toolchains_dir {
            for tc in self.detect_msrv_candidates(workspace_root) {
                match self.verify_msrv_toolchain_entry(workspace_root, tc_dir, &tc) {
                    Ok(pair) => return Ok((tc, pair)),
                    Err(err) => rejected.push(format!("{tc}: {err}")),
                }
            }
        }

        if matches!(
            parse_rust_version_triple(&self.rustc_release),
            Some((1, 85, 0))
        ) {
            return Ok((
                String::from("<active-1.85.0>"),
                AuthenticCompilerPair {
                    rustc_bin: self.rustc_bin.clone(),
                    cargo_bin: self.cargo_bin.clone(),
                    rustc_version_line: self.rustc_version_line.clone(),
                },
            ));
        }

        if rejected.is_empty() {
            bail!(
                "authoritative MSRV 1.85.0 check failed: no verified stable Rust 1.85.0 toolchain is installed (install `rustup toolchain install 1.85.0` or set `RX_MSRV_TOOLCHAIN` to a Rust 1.85.0 toolchain)"
            )
        } else {
            bail!(
                "authoritative MSRV 1.85.0 check failed: all candidate `1.85.0*` toolchains failed verification ({})",
                rejected.join("; ")
            )
        }
    }
}
