use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};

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

const NATIVE_TOOL_PREFIXES: &[&str] = &[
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
];

const STATIC_RERUN_ENV_VARS: &[&str] = &[
    "CARGO",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTDOC",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "RUSTC_BOOTSTRAP",
    "CLIPPY_CONF_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTDOC",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_RUSTDOCFLAGS",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_TARGET_APPLIES_TO_HOST",
    "RUSTUP_TOOLCHAIN",
    "XTASK_BUILD_ENV_VERIFIED",
    "XTASK_BUILD_RUSTC",
    "XTASK_BUILD_CARGO",
    "XTASK_BUILD_SYSROOT",
    "LINK",
    "_LINK_",
    "CL",
    "_CL_",
    "CROSS_COMPILE",
    "RUSTC_LINKER",
    "CRATE_CC_NO_DEFAULTS",
    "COMPILER_PATH",
    "GCC_EXEC_PREFIX",
    "CCC_OVERRIDE_OPTIONS",
    "CC_KNOWN_WRAPPER_CUSTOM",
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_RUN_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_FORCE_FLAT_NAMESPACE",
    "CARGO_REGISTRY_DEFAULT",
    "CARGO_REGISTRY_CREDENTIAL_PROVIDER",
    "CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS",
    "CARGO_REGISTRIES_CRATES_IO_PROTOCOL",
];

fn is_safe_single_path_segment(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if !(bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

fn is_forbidden_native_tool_env(upper_key: &str, value_str: &str) -> bool {
    // Exempt ambient `LD_LIBRARY_PATH` (injected by Cargo/rustup into build scripts even on Windows);
    // `LD_PRELOAD`, `LD_AUDIT`, `LD_RUN_PATH`, `LD_<target>` remain blocked.
    if upper_key == "LD_LIBRARY_PATH" {
        return false;
    }
    if upper_key == "CC_KNOWN_WRAPPER_CUSTOM" {
        return !matches!(value_str.trim(), "" | "kache" | "sccache" | "ccache");
    }
    if NATIVE_TOOL_STEMS.contains(&upper_key)
        || matches!(
            upper_key,
            "LINK"
                | "_LINK_"
                | "CL"
                | "_CL_"
                | "CROSS_COMPILE"
                | "RUSTC_LINKER"
                | "CRATE_CC_NO_DEFAULTS"
                | "COMPILER_PATH"
                | "GCC_EXEC_PREFIX"
                | "CCC_OVERRIDE_OPTIONS"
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
    for prefix in NATIVE_TOOL_PREFIXES {
        if upper_key.starts_with(prefix) {
            return true;
        }
    }
    false
}

fn is_forbidden_compile_time_env(upper_key: &str, value_str: &str) -> bool {
    if value_str.trim().is_empty() {
        return false;
    }
    if is_forbidden_native_tool_env(upper_key, value_str) {
        return true;
    }
    if matches!(
        upper_key,
        "RUSTC_WRAPPER"
            | "CARGO_BUILD_RUSTC_WRAPPER"
            | "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"
            | "CARGO_BUILD_RUSTC"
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
            | "LD_AUDIT"
            | "LD_RUN_PATH"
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
    for prefix in [
        "CARGO_ALIAS_",
        "CARGO_PATCH_",
        "CARGO_SOURCE_",
        "CARGO_ENV_",
        "CARGO_UNSTABLE_",
        "CARGO_PROFILE_",
        "CARGO_CREDENTIAL_ALIAS_",
        "LOOM_",
        "XTASK_BUILD_",
    ] {
        if upper_key.starts_with(prefix) {
            return true;
        }
    }
    if upper_key.starts_with("CARGO_REGISTRIES_") {
        let benign = upper_key == "CARGO_REGISTRIES_CRATES_IO_PROTOCOL"
            && matches!(value_str.trim(), "sparse" | "git");
        return !benign;
    }
    false
}

fn has_parent_dir_component(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn has_windows_device_or_verbatim_prefix(path: &Path) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let raw = path.to_string_lossy();
    let norm = raw.replace('/', "\\");
    norm.starts_with(r"\\?\") || norm.starts_with(r"\\.\") || norm.starts_with(r"\??\")
}

/// Permits exact canonical Windows `\\?\` verbatim prefix (emitted by Cargo 1.85.0 and
/// `fs::canonicalize`) while rejecting `\\.\`, `\??\`, and forward-slash `//?/`.
fn has_forbidden_windows_device_prefix_allowing_canonical_verbatim(path: &Path) -> bool {
    if !has_windows_device_or_verbatim_prefix(path) {
        return false;
    }
    !path.to_string_lossy().starts_with(r"\\?\")
}

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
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

fn path_starts_with_platform(candidate: &Path, base: &Path) -> bool {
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

fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    path_starts_with_platform(a, b) && path_starts_with_platform(b, a)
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

fn path_is_within_or_equal_workspace(
    ws: &Path,
    canon_ws: &Path,
    candidate: &Path,
) -> Result<bool, String> {
    if has_parent_dir_component(candidate) {
        return Err(format!(
            "path `{}` must not contain `..` traversal components",
            candidate.display()
        ));
    }
    let norm_ws = strip_windows_verbatim_prefix(ws);
    let norm_cand = strip_windows_verbatim_prefix(candidate);
    if path_starts_with_platform(&norm_cand, &norm_ws)
        || path_starts_with_platform(&norm_cand, canon_ws)
    {
        return Ok(true);
    }
    for anc in norm_cand.ancestors() {
        if anc.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(anc) {
            Ok(_) => {
                let canon_anc = fs::canonicalize(anc).map_err(|err| {
                    format!(
                        "failed to canonicalize ancestor `{}` of `{}`: {err}",
                        anc.display(),
                        candidate.display()
                    )
                })?;
                let resolved = match norm_cand.strip_prefix(anc) {
                    Ok(tail) if !tail.as_os_str().is_empty() => canon_anc.join(tail),
                    _ => canon_anc,
                };
                return Ok(path_starts_with_platform(&resolved, canon_ws));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!(
                    "failed to inspect ancestor `{}` of `{}`: {err}",
                    anc.display(),
                    candidate.display()
                ));
            }
        }
    }
    Ok(false)
}

fn resolve_platform_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let raw = env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let raw = env::var_os("HOME");
    raw.filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn validate_home_dir_path(
    label: &str,
    ws: &Path,
    canon_ws: &Path,
    candidate: &Path,
) -> Result<Option<PathBuf>, String> {
    if !candidate.is_absolute() {
        return Err(format!(
            "{label} `{}` must be an absolute path",
            candidate.display()
        ));
    }
    if has_windows_device_or_verbatim_prefix(candidate) {
        return Err(format!(
            "{label} `{}` must not use a Windows verbatim or device prefix",
            candidate.display()
        ));
    }
    if has_parent_dir_component(candidate) {
        return Err(format!(
            "{label} `{}` must not contain `..` traversal components",
            candidate.display()
        ));
    }
    if path_is_within_or_equal_workspace(ws, canon_ws, candidate)? {
        return Err(format!(
            "{label} `{}` must not reside inside workspace root `{}`",
            candidate.display(),
            ws.display()
        ));
    }
    match fs::symlink_metadata(candidate) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "{label} `{}` must be a regular non-symlink directory",
                    candidate.display()
                ));
            }
            let canonical = fs::canonicalize(candidate).map_err(|err| {
                format!(
                    "failed to canonicalize {label} `{}`: {err}",
                    candidate.display()
                )
            })?;
            if path_starts_with_platform(&canonical, canon_ws) {
                return Err(format!(
                    "{label} `{}` resolves inside workspace root `{}`",
                    canonical.display(),
                    canon_ws.display()
                ));
            }
            Ok(Some(canonical))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "failed to inspect {label} `{}`: {err}",
            candidate.display()
        )),
    }
}

fn resolve_validated_homes(
    ws: &Path,
    canon_ws: &Path,
    violations: &mut Vec<String>,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let mut valid_cargo_home = None;
    if let Some(ch_os) = env::var_os("CARGO_HOME") {
        if !ch_os.to_string_lossy().trim().is_empty() {
            let ch_path = PathBuf::from(&ch_os);
            match validate_home_dir_path("CARGO_HOME", ws, canon_ws, &ch_path) {
                Ok(canon) => valid_cargo_home = canon,
                Err(err) => violations.push(format!("compile-time {err}")),
            }
        }
    }

    let rustup_home_cand = match env::var_os("RUSTUP_HOME") {
        Some(rh_os) if !rh_os.to_string_lossy().trim().is_empty() => {
            Some(("RUSTUP_HOME", PathBuf::from(rh_os)))
        }
        _ => resolve_platform_home_dir().map(|h| ("default RUSTUP_HOME", h.join(".rustup"))),
    };

    let mut canonical_toolchains_dir = None;
    if let Some((label, rh_path)) = rustup_home_cand {
        match validate_home_dir_path(label, ws, canon_ws, &rh_path) {
            Ok(Some(canon_rh)) => {
                let tc_dir = canon_rh.join("toolchains");
                match fs::symlink_metadata(&tc_dir) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                            violations.push(format!(
                                "compile-time rustup toolchains directory `{}` must be a regular non-symlink directory",
                                tc_dir.display()
                            ));
                        } else {
                            match fs::canonicalize(&tc_dir) {
                                Ok(canon_tc) => {
                                    if path_starts_with_platform(&canon_tc, canon_ws) {
                                        violations.push(format!(
                                            "compile-time rustup toolchains directory `{}` resolves inside workspace root `{}`",
                                            canon_tc.display(),
                                            canon_ws.display()
                                        ));
                                    } else if !canon_tc
                                        .parent()
                                        .is_some_and(|p| paths_equal_platform(p, &canon_rh))
                                    {
                                        violations.push(format!(
                                            "compile-time rustup toolchains directory `{}` escapes validated RUSTUP_HOME `{}`",
                                            canon_tc.display(),
                                            canon_rh.display()
                                        ));
                                    } else {
                                        canonical_toolchains_dir = Some(canon_tc);
                                    }
                                }
                                Err(err) => violations.push(format!(
                                    "failed to canonicalize rustup toolchains directory `{}`: {err}",
                                    tc_dir.display()
                                )),
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => violations.push(format!(
                        "failed to inspect rustup toolchains directory `{}`: {err}",
                        tc_dir.display()
                    )),
                }
            }
            Ok(None) => {}
            Err(err) => violations.push(format!("compile-time {err}")),
        }
    }

    (valid_cargo_home, canonical_toolchains_dir)
}

fn verify_regular_outside_ws_strict(
    label: &str,
    path: &Path,
    canonical_ws: &Path,
) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("{label} `{}` must be absolute", path.display()));
    }
    if has_parent_dir_component(path) {
        return Err(format!(
            "{label} `{}` must not contain `..` traversal components",
            path.display()
        ));
    }
    if has_forbidden_windows_device_prefix_allowing_canonical_verbatim(path) {
        return Err(format!(
            "{label} `{}` must not use a non-canonical Windows device/verbatim prefix",
            path.display()
        ));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("failed to inspect {label} `{}`: {err}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "{label} `{}` must be a regular non-symlink file",
            path.display()
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|err| format!("failed to canonicalize {label} `{}`: {err}", path.display()))?;
    if path_starts_with_platform(&canonical, canonical_ws) {
        return Err(format!(
            "{label} `{}` resolves inside workspace root `{}`",
            canonical.display(),
            canonical_ws.display()
        ));
    }
    Ok(canonical)
}

/// Strictly validates a sysroot toolchain binary (`<sysroot>/bin/<expected_exe>`) BEFORE
/// any execution: rejects relative paths, `..`, non-canonical Windows device prefixes, wrong
/// filenames, symlinks on binary/`bin/`/sysroot, and any resolution inside the workspace.
fn verify_sysroot_binary(
    label: &str,
    raw_path: &Path,
    expected_exe: &str,
    canonical_ws: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    if !raw_path.is_absolute() {
        return Err(format!(
            "{label} `{}` must be an absolute path",
            raw_path.display()
        ));
    }
    if has_parent_dir_component(raw_path) {
        return Err(format!(
            "{label} `{}` must not contain `..` traversal components",
            raw_path.display()
        ));
    }
    if has_forbidden_windows_device_prefix_allowing_canonical_verbatim(raw_path) {
        return Err(format!(
            "{label} `{}` must not use a non-canonical Windows device/verbatim prefix",
            raw_path.display()
        ));
    }
    if !filename_matches_platform(raw_path, expected_exe) {
        return Err(format!(
            "{label} `{}` must be named `{expected_exe}`",
            raw_path.display()
        ));
    }
    let Some(raw_bin) = raw_path.parent() else {
        return Err(format!(
            "{label} `{}` has no parent `bin/` directory",
            raw_path.display()
        ));
    };
    if !filename_matches_platform(raw_bin, "bin") {
        return Err(format!(
            "{label} `{}` must reside directly inside a `bin/` directory",
            raw_path.display()
        ));
    }
    let raw_bin_meta = fs::symlink_metadata(raw_bin).map_err(|err| {
        format!(
            "failed to inspect {label} bin directory `{}`: {err}",
            raw_bin.display()
        )
    })?;
    if raw_bin_meta.file_type().is_symlink() || !raw_bin_meta.file_type().is_dir() {
        return Err(format!(
            "{label} bin directory `{}` must be a regular non-symlink directory",
            raw_bin.display()
        ));
    }
    let Some(raw_sysroot) = raw_bin.parent() else {
        return Err(format!(
            "{label} bin directory `{}` has no parent sysroot directory",
            raw_bin.display()
        ));
    };
    let raw_sysroot_meta = fs::symlink_metadata(raw_sysroot).map_err(|err| {
        format!(
            "failed to inspect {label} sysroot directory `{}`: {err}",
            raw_sysroot.display()
        )
    })?;
    if raw_sysroot_meta.file_type().is_symlink() || !raw_sysroot_meta.file_type().is_dir() {
        return Err(format!(
            "{label} sysroot directory `{}` must be a regular non-symlink directory",
            raw_sysroot.display()
        ));
    }
    let canonical_sysroot = fs::canonicalize(raw_sysroot).map_err(|err| {
        format!(
            "failed to canonicalize {label} sysroot `{}`: {err}",
            raw_sysroot.display()
        )
    })?;
    if path_starts_with_platform(&canonical_sysroot, canonical_ws) {
        return Err(format!(
            "{label} sysroot `{}` resolves inside workspace root `{}`",
            canonical_sysroot.display(),
            canonical_ws.display()
        ));
    }
    let canonical_bin = fs::canonicalize(raw_bin).map_err(|err| {
        format!(
            "failed to canonicalize {label} bin directory `{}`: {err}",
            raw_bin.display()
        )
    })?;
    if path_starts_with_platform(&canonical_bin, canonical_ws) {
        return Err(format!(
            "{label} bin directory `{}` resolves inside workspace root `{}`",
            canonical_bin.display(),
            canonical_ws.display()
        ));
    }
    if !canonical_bin
        .parent()
        .is_some_and(|p| paths_equal_platform(p, &canonical_sysroot))
    {
        return Err(format!(
            "{label} bin `{}` does not match canonical sysroot `{}`",
            canonical_bin.display(),
            canonical_sysroot.display()
        ));
    }
    let canonical_exe = verify_regular_outside_ws_strict(label, raw_path, canonical_ws)?;
    if !canonical_exe
        .parent()
        .is_some_and(|p| paths_equal_platform(p, &canonical_bin))
    {
        return Err(format!(
            "{label} `{}` does not reside in canonical bin `{}`",
            canonical_exe.display(),
            canonical_bin.display()
        ));
    }
    Ok((canonical_sysroot, canonical_bin, canonical_exe))
}

fn toolchain_dir_matches_name(dir_name: &str, tc_name: &str) -> bool {
    let tc_dash = format!("{tc_name}-");
    let tc_dot = format!("{tc_name}.");
    #[cfg(windows)]
    {
        dir_name.eq_ignore_ascii_case(tc_name)
            || dir_name
                .to_ascii_lowercase()
                .starts_with(&tc_dash.to_ascii_lowercase())
            || dir_name
                .to_ascii_lowercase()
                .starts_with(&tc_dot.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        dir_name == tc_name || dir_name.starts_with(&tc_dash) || dir_name.starts_with(&tc_dot)
    }
}

#[cfg(unix)]
fn find_first_bare_rustc_on_path() -> Option<PathBuf> {
    let path_env = env::var_os("PATH")?;
    for dir in env::split_paths(&path_env) {
        if !dir.is_absolute() || has_parent_dir_component(&dir) {
            continue;
        }
        let cand = dir.join("rustc");
        if let Ok(meta) = fs::symlink_metadata(&cand) {
            if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn apply_sanitized_tool_env(cmd: &mut Command, valid_cargo_home: Option<&Path>) {
    for key in [
        "RUSTC",
        "RUSTDOC",
        "CARGO",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTDOCFLAGS",
        "CARGO_ENCODED_RUSTDOCFLAGS",
        "RUSTC_BOOTSTRAP",
        "RUSTUP_TOOLCHAIN",
        "CLIPPY_CONF_DIR",
        "LD_PRELOAD",
        "LD_AUDIT",
        "LD_RUN_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_FORCE_FLAT_NAMESPACE",
    ] {
        cmd.env_remove(key);
    }
    for (k_os, v_os) in env::vars_os() {
        let upper = k_os.to_string_lossy().to_ascii_uppercase();
        let val = v_os.to_string_lossy();
        if is_forbidden_compile_time_env(&upper, &val) {
            cmd.env_remove(&k_os);
        }
    }
    if let Some(ch) = valid_cargo_home {
        cmd.env("CARGO_HOME", strip_windows_verbatim_prefix(ch));
    }
}

fn parse_verbose_version_field(output: &str, field: &str) -> Option<String> {
    let prefix = format!("{field}:");
    for line in output.lines() {
        if let Some(rest) = line.trim().strip_prefix(&prefix) {
            let val = rest.trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn parse_major_minor(release: &str) -> Option<(u64, u64)> {
    let core = release.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    Some((major, minor))
}

fn parse_rustc_commit_hash(output: &str) -> Option<String> {
    let hash = parse_verbose_version_field(output, "commit-hash")?;
    if hash.len() >= 7 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hash)
    } else {
        None
    }
}

fn verify_live_rustc_and_cargo(
    ws: &Path,
    canonical_rustc: &Path,
    canonical_cargo: &Path,
    expected_sysroot: &Path,
    valid_cargo_home: Option<&Path>,
) -> Result<(), String> {
    let mut sys_cmd = Command::new(canonical_rustc);
    sys_cmd.current_dir(ws);
    apply_sanitized_tool_env(&mut sys_cmd, valid_cargo_home);
    let sys_out = sys_cmd
        .args(["--print", "sysroot"])
        .output()
        .map_err(|err| {
            format!(
                "failed to execute `{}` --print sysroot: {err}",
                canonical_rustc.display()
            )
        })?;
    if !sys_out.status.success() {
        return Err(format!(
            "`{}` --print sysroot exited with {}",
            canonical_rustc.display(),
            sys_out.status
        ));
    }
    let reported_raw = PathBuf::from(String::from_utf8_lossy(&sys_out.stdout).trim());
    let reported_meta = fs::symlink_metadata(&reported_raw).map_err(|err| {
        format!(
            "failed to inspect reported sysroot `{}`: {err}",
            reported_raw.display()
        )
    })?;
    if reported_meta.file_type().is_symlink() || !reported_meta.file_type().is_dir() {
        return Err(format!(
            "reported sysroot `{}` must be a regular non-symlink directory",
            reported_raw.display()
        ));
    }
    let reported_canon = fs::canonicalize(&reported_raw).map_err(|err| {
        format!(
            "failed to canonicalize reported sysroot `{}`: {err}",
            reported_raw.display()
        )
    })?;
    if !paths_equal_platform(&reported_canon, expected_sysroot) {
        return Err(format!(
            "`RUSTC` reported sysroot `{}` does not match authenticated sysroot `{}`",
            reported_canon.display(),
            expected_sysroot.display()
        ));
    }

    let mut rustc_vv_cmd = Command::new(canonical_rustc);
    rustc_vv_cmd.current_dir(ws);
    apply_sanitized_tool_env(&mut rustc_vv_cmd, valid_cargo_home);
    let rustc_vv_out = rustc_vv_cmd.arg("-vV").output().map_err(|err| {
        format!(
            "failed to execute `{}` -vV: {err}",
            canonical_rustc.display()
        )
    })?;
    if !rustc_vv_out.status.success() {
        return Err(format!(
            "`{}` -vV exited with {}",
            canonical_rustc.display(),
            rustc_vv_out.status
        ));
    }
    let rustc_vv = String::from_utf8_lossy(&rustc_vv_out.stdout);
    let rustc_release = parse_verbose_version_field(&rustc_vv, "release").ok_or_else(|| {
        format!(
            "failed to parse `release:` from `{}` -vV",
            canonical_rustc.display()
        )
    })?;
    let rustc_host = parse_verbose_version_field(&rustc_vv, "host").ok_or_else(|| {
        format!(
            "failed to parse `host:` from `{}` -vV",
            canonical_rustc.display()
        )
    })?;
    let _rustc_commit = parse_rustc_commit_hash(&rustc_vv).ok_or_else(|| {
        format!(
            "failed to parse valid `commit-hash:` from `{}` -vV",
            canonical_rustc.display()
        )
    })?;
    let rustc_mm = parse_major_minor(&rustc_release).ok_or_else(|| {
        format!(
            "unparseable `rustc` release version `{rustc_release}` from `{}` -vV",
            canonical_rustc.display()
        )
    })?;

    let mut cargo_vv_cmd = Command::new(canonical_cargo);
    cargo_vv_cmd.current_dir(ws);
    apply_sanitized_tool_env(&mut cargo_vv_cmd, valid_cargo_home);
    cargo_vv_cmd.env("RUSTC", canonical_rustc);
    cargo_vv_cmd.env("CARGO", canonical_cargo);
    let cargo_vv_out = cargo_vv_cmd.arg("-vV").output().map_err(|err| {
        format!(
            "failed to execute `{}` -vV: {err}",
            canonical_cargo.display()
        )
    })?;
    if !cargo_vv_out.status.success() {
        return Err(format!(
            "`{}` -vV exited with {}",
            canonical_cargo.display(),
            cargo_vv_out.status
        ));
    }
    let cargo_vv = String::from_utf8_lossy(&cargo_vv_out.stdout);
    let cargo_release = parse_verbose_version_field(&cargo_vv, "release").ok_or_else(|| {
        format!(
            "failed to parse `release:` from `{}` -vV",
            canonical_cargo.display()
        )
    })?;
    let cargo_host = parse_verbose_version_field(&cargo_vv, "host").ok_or_else(|| {
        format!(
            "failed to parse `host:` from `{}` -vV",
            canonical_cargo.display()
        )
    })?;
    let cargo_mm = parse_major_minor(&cargo_release).ok_or_else(|| {
        format!(
            "unparseable `cargo` release version `{cargo_release}` from `{}` -vV",
            canonical_cargo.display()
        )
    })?;
    if cargo_mm != rustc_mm {
        return Err(format!(
            "compile-time `cargo` release `{cargo_release}` does not match `rustc` release `{rustc_release}`"
        ));
    }
    if cargo_host != rustc_host {
        return Err(format!(
            "compile-time `cargo` host `{cargo_host}` does not match `rustc` host `{rustc_host}`"
        ));
    }
    Ok(())
}

fn is_clippy_driver_filename(path: &Path) -> bool {
    let suf = env::consts::EXE_SUFFIX;
    filename_matches_platform(path, &format!("clippy-driver{suf}"))
}

fn is_rustdoc_filename(path: &Path) -> bool {
    let suf = env::consts::EXE_SUFFIX;
    filename_matches_platform(path, &format!("rustdoc{suf}"))
}

fn is_default_cargo_rustdoc_value(val: &str) -> bool {
    if cfg!(windows) {
        val.eq_ignore_ascii_case("rustdoc") || val.eq_ignore_ascii_case("rustdoc.exe")
    } else {
        val == "rustdoc"
    }
}

fn emit_triple_rerun_env_vars(triple: &str) {
    let upper = triple.to_ascii_uppercase().replace('-', "_");
    let lower_u = triple.replace('-', "_");
    for suffix in ["LINKER", "RUSTFLAGS", "RUSTDOCFLAGS", "RUNNER", "AR"] {
        println!("cargo:rerun-if-env-changed=CARGO_TARGET_{upper}_{suffix}");
    }
    for prefix_with_underscore in NATIVE_TOOL_PREFIXES {
        let prefix = prefix_with_underscore.trim_end_matches('_');
        println!("cargo:rerun-if-env-changed={prefix}_{triple}");
        if lower_u != triple {
            println!("cargo:rerun-if-env-changed={prefix}_{lower_u}");
        }
    }
}

fn main() -> ExitCode {
    let mut violations = Vec::new();

    println!("cargo:rerun-if-changed=build.rs");
    // Cargo cannot express wildcard `cargo:rerun-if-env-changed` directives for dynamic prefixes
    // (`CARGO_PROFILE_*`, `CARGO_ENV_*`, `CARGO_UNSTABLE_*`, `CARGO_TARGET_*`, `LD_*`, `LOOM_*`).
    // Point `cargo:rerun-if-changed` at a never-created sentinel inside `OUT_DIR` so every Cargo
    // invocation re-audits the full live process environment before compiling or linking `xtask`.
    match env::var_os("OUT_DIR") {
        Some(out_dir) if !out_dir.is_empty() => {
            let out_str = out_dir.to_string_lossy();
            if out_str.contains('\n') || out_str.contains('\r') {
                violations.push(String::from(
                    "`OUT_DIR` contains forbidden newline character during `xtask/build.rs`",
                ));
            } else {
                let sentinel = PathBuf::from(&out_dir).join(".rx-xtask-always-audit-env.missing");
                if fs::symlink_metadata(&sentinel).is_ok() {
                    violations.push(format!(
                        "unexpected rerun sentinel `{}` exists (must never be created so `xtask/build.rs` cannot be cached across hostile env changes)",
                        sentinel.display()
                    ));
                }
                println!("cargo:rerun-if-changed={}", sentinel.display());
            }
        }
        _ => violations.push(String::from(
            "missing or empty `OUT_DIR` while executing `xtask/build.rs`",
        )),
    }

    // Defense-in-depth explicit rerun declarations generated from single-source-of-truth tables.
    for key in STATIC_RERUN_ENV_VARS {
        println!("cargo:rerun-if-env-changed={key}");
    }
    for stem in NATIVE_TOOL_STEMS {
        println!("cargo:rerun-if-env-changed={stem}");
        println!("cargo:rerun-if-env-changed=HOST_{stem}");
        println!("cargo:rerun-if-env-changed=TARGET_{stem}");
    }
    let host_triple = env::var("HOST").unwrap_or_default();
    let target_triple = env::var("TARGET").unwrap_or_default();
    if !host_triple.is_empty() {
        emit_triple_rerun_env_vars(&host_triple);
    }
    if !target_triple.is_empty() && target_triple != host_triple {
        emit_triple_rerun_env_vars(&target_triple);
    }

    let ws_root_pair = env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .and_then(|d| d.parent().map(Path::to_path_buf))
        .and_then(|ws| fs::canonicalize(&ws).ok().map(|canon| (ws, canon)));
    let Some((ws_root, canonical_ws)) = ws_root_pair else {
        eprintln!(
            "FAIL (xtask/build.rs): unable to resolve or canonicalize workspace root from `CARGO_MANIFEST_DIR`"
        );
        return ExitCode::from(1);
    };

    let (valid_cargo_home, canonical_toolchains_dir) =
        resolve_validated_homes(&ws_root, &canonical_ws, &mut violations);

    let suf = env::consts::EXE_SUFFIX;
    let cargo_exe_name = format!("cargo{suf}");
    let rustc_exe_name = format!("rustc{suf}");
    let rustdoc_exe_name = format!("rustdoc{suf}");

    let rustup_tc_raw = env::var_os("RUSTUP_TOOLCHAIN")
        .map(|v| v.to_string_lossy().trim().to_owned())
        .filter(|s| !s.is_empty());

    // 1. Pre-validate & anchor `CARGO` (Cargo always sets `CARGO` to its own `current_exe()`).
    let mut cargo_anchored: Option<(PathBuf, PathBuf, PathBuf)> = None;
    match env::var_os("CARGO") {
        Some(cargo_os) if !cargo_os.to_string_lossy().trim().is_empty() => {
            let cargo_path = PathBuf::from(&cargo_os);
            match verify_sysroot_binary("CARGO", &cargo_path, &cargo_exe_name, &canonical_ws) {
                Ok((cargo_sysroot, cargo_bin, canonical_cargo)) => {
                    let mut anchor_ok = true;
                    if let Some(tc_dir) = canonical_toolchains_dir.as_deref() {
                        if !cargo_sysroot
                            .parent()
                            .is_some_and(|p| paths_equal_platform(p, tc_dir))
                        {
                            violations.push(format!(
                                "compile-time `CARGO` sysroot `{}` resides outside validated rustup toolchains directory `{}`",
                                cargo_sysroot.display(),
                                tc_dir.display()
                            ));
                            anchor_ok = false;
                        } else if let Some(tc_name) = rustup_tc_raw.as_deref() {
                            if is_safe_single_path_segment(tc_name) {
                                let dir_ok = cargo_sysroot
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .is_some_and(|dn| toolchain_dir_matches_name(dn, tc_name));
                                if !dir_ok {
                                    violations.push(format!(
                                        "compile-time `CARGO` sysroot `{}` does not match active `RUSTUP_TOOLCHAIN={tc_name}`",
                                        cargo_sysroot.display()
                                    ));
                                    anchor_ok = false;
                                }
                            }
                        }
                    } else {
                        #[cfg(unix)]
                        {
                            let mut matches_fixed = false;
                            for cand in [
                                Path::new("/usr/bin/cargo"),
                                Path::new("/usr/local/bin/cargo"),
                                Path::new("/opt/homebrew/bin/cargo"),
                            ] {
                                if let Ok(meta) = fs::symlink_metadata(cand) {
                                    if !meta.file_type().is_symlink() && meta.file_type().is_file()
                                    {
                                        if let Ok(canon_cand) = fs::canonicalize(cand) {
                                            if paths_equal_platform(&canonical_cargo, &canon_cand) {
                                                matches_fixed = true;
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            if !matches_fixed {
                                violations.push(format!(
                                    "compile-time `CARGO` `{}` is neither under a validated rustup toolchains directory nor a fixed system path (`/usr/bin/cargo`, `/usr/local/bin/cargo`, `/opt/homebrew/bin/cargo`)",
                                    canonical_cargo.display()
                                ));
                                anchor_ok = false;
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            violations.push(String::from(
                                "compile-time `CARGO` cannot be anchored because no validated `<RUSTUP_HOME>/toolchains` directory was found",
                            ));
                            anchor_ok = false;
                        }
                    }
                    if anchor_ok {
                        cargo_anchored = Some((cargo_sysroot, cargo_bin, canonical_cargo));
                    }
                }
                Err(err) => violations.push(format!("compile-time `CARGO` invalid: {err}")),
            }
        }
        _ => violations.push(String::from(
            "missing or empty compile-time `CARGO` environment variable",
        )),
    }

    // 2. Pre-validate, sibling-anchor, and live-authenticate `RUSTC` BEFORE linking `xtask`.
    let mut rustc_canonical: Option<PathBuf> = None;
    match env::var_os("RUSTC") {
        Some(rustc_os) if !rustc_os.to_string_lossy().trim().is_empty() => {
            let rustc_str = rustc_os.to_string_lossy();
            let resolved_rustc_path: Result<PathBuf, String> = {
                #[cfg(unix)]
                {
                    if rustc_str == "rustc"
                        && rustup_tc_raw.is_none()
                        && canonical_toolchains_dir.is_none()
                    {
                        find_first_bare_rustc_on_path().ok_or_else(|| {
                            String::from("unable to resolve bare `RUSTC=rustc` to a regular non-symlink executable on PATH")
                        })
                    } else {
                        Ok(PathBuf::from(&rustc_os))
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = &rustc_str;
                    Ok(PathBuf::from(&rustc_os))
                }
            };
            match resolved_rustc_path
                .and_then(|p| verify_sysroot_binary("RUSTC", &p, &rustc_exe_name, &canonical_ws))
            {
                Ok((rustc_sysroot, rustc_bin, canonical_rustc)) => {
                    if let Some((ref cargo_sysroot, ref cargo_bin, ref canonical_cargo)) =
                        cargo_anchored
                    {
                        if !paths_equal_platform(&rustc_bin, cargo_bin)
                            || !paths_equal_platform(&rustc_sysroot, cargo_sysroot)
                        {
                            violations.push(format!(
                                "forbidden compile-time `RUSTC` (`{}`) is not an authentic sibling of `CARGO` (`{}`) in sysroot `{}`",
                                canonical_rustc.display(),
                                canonical_cargo.display(),
                                cargo_sysroot.display()
                            ));
                        } else if let Err(err) = verify_live_rustc_and_cargo(
                            &ws_root,
                            &canonical_rustc,
                            canonical_cargo,
                            cargo_sysroot,
                            valid_cargo_home.as_deref(),
                        ) {
                            violations
                                .push(format!("compile-time `RUSTC` authentication failed: {err}"));
                        } else {
                            rustc_canonical = Some(canonical_rustc);
                        }
                    }
                }
                Err(err) => violations.push(format!("compile-time `RUSTC` invalid: {err}")),
            }
        }
        _ => violations.push(String::from(
            "missing or empty compile-time `RUSTC` environment variable",
        )),
    }

    let trusted_bin_dir = cargo_anchored.as_ref().map(|(_, bin, _)| bin.as_path());

    // 3. Validate `RUSTDOC`: under active `RUSTUP_TOOLCHAIN`, Cargo always sets full sibling
    //    `<sysroot>/bin/rustdoc[.exe]`, so bare `RUSTDOC=rustdoc` indicates an explicit caller override.
    if let Some(rustdoc_os) = env::var_os("RUSTDOC") {
        let rustdoc_str = rustdoc_os.to_string_lossy();
        let trimmed = rustdoc_str.trim();
        if !trimmed.is_empty() {
            if is_default_cargo_rustdoc_value(trimmed) {
                let sibling_rustdoc_exists =
                    trusted_bin_dir.is_some_and(|b| b.join(&rustdoc_exe_name).is_file());
                if rustup_tc_raw.is_some() && sibling_rustdoc_exists {
                    violations.push(format!(
                        "forbidden compile-time `RUSTDOC={trimmed}` override while `RUSTUP_TOOLCHAIN` is active and sibling `{rustdoc_exe_name}` exists in sysroot `bin/`"
                    ));
                }
            } else {
                let rustdoc_path = PathBuf::from(&rustdoc_os);
                match verify_regular_outside_ws_strict("RUSTDOC", &rustdoc_path, &canonical_ws) {
                    Ok(canon_rustdoc) => {
                        let same_sysroot_bin = trusted_bin_dir.is_some_and(|bin_dir| {
                            canon_rustdoc
                                .parent()
                                .is_some_and(|p| paths_equal_platform(p, bin_dir))
                        });
                        if !(is_rustdoc_filename(&canon_rustdoc) && same_sysroot_bin) {
                            violations.push(format!(
                                "forbidden compile-time `RUSTDOC` (`{}`) — only sibling `{rustdoc_exe_name}` in the authenticated sysroot `bin/` is permitted",
                                canon_rustdoc.display()
                            ));
                        }
                    }
                    Err(err) => {
                        violations.push(format!("forbidden compile-time `RUSTDOC`: {err}"));
                    }
                }
            }
        }
    }

    // 4. Validate `RUSTC_WORKSPACE_WRAPPER`: only sibling `clippy-driver` in authenticated sysroot `bin/`.
    let mut is_clippy_wrapper = false;
    if let Some(wrapper_os) = env::var_os("RUSTC_WORKSPACE_WRAPPER") {
        let wrapper_str = wrapper_os.to_string_lossy();
        if !wrapper_str.trim().is_empty() {
            let wrapper_path = PathBuf::from(&wrapper_os);
            match verify_regular_outside_ws_strict(
                "RUSTC_WORKSPACE_WRAPPER",
                &wrapper_path,
                &canonical_ws,
            ) {
                Ok(canon_wrapper) => {
                    let same_sysroot_bin = trusted_bin_dir.is_some_and(|bin_dir| {
                        canon_wrapper
                            .parent()
                            .is_some_and(|p| paths_equal_platform(p, bin_dir))
                    });
                    if is_clippy_driver_filename(&canon_wrapper) && same_sysroot_bin {
                        is_clippy_wrapper = true;
                    } else {
                        violations.push(format!(
                            "forbidden compile-time `RUSTC_WORKSPACE_WRAPPER` (`{}`) — only sibling `clippy-driver` in the authenticated sysroot `bin/` is permitted",
                            canon_wrapper.display()
                        ));
                    }
                }
                Err(err) => violations.push(format!(
                    "forbidden compile-time `RUSTC_WORKSPACE_WRAPPER`: {err}"
                )),
            }
        }
    }

    // 5. Full live process environment sweep for all static and dynamic-prefix overrides.
    for (k_os, v_os) in env::vars_os() {
        let k = k_os.to_string_lossy();
        let v = v_os.to_string_lossy();
        let upper = k.to_ascii_uppercase();
        if upper == "RUSTC_WORKSPACE_WRAPPER" {
            continue;
        }
        if is_forbidden_compile_time_env(&upper, &v) {
            violations.push(format!(
                "forbidden compile-time bootstrap env override `{k}` is set while building `xtask`"
            ));
        }
    }

    // 6. Verify provenance strings cannot inject Cargo directive newlines.
    let provenance_strings = match (&rustc_canonical, &cargo_anchored) {
        (Some(rustc_p), Some((sysroot_p, _, cargo_p))) => {
            let r_s = rustc_p.to_string_lossy().into_owned();
            let c_s = cargo_p.to_string_lossy().into_owned();
            let s_s = sysroot_p.to_string_lossy().into_owned();
            if r_s.contains(['\n', '\r'])
                || c_s.contains(['\n', '\r'])
                || s_s.contains(['\n', '\r'])
            {
                violations.push(String::from(
                    "authenticated compile-time toolchain path contains forbidden newline character",
                ));
                None
            } else {
                Some((r_s, c_s, s_s))
            }
        }
        _ => None,
    };

    if !violations.is_empty() {
        eprintln!(
            "FAIL (xtask/build.rs): aborted `xtask` build due to {} compile-time bootstrap environment violation(s):",
            violations.len()
        );
        for (idx, msg) in violations.iter().enumerate() {
            eprintln!("  {}. {msg}", idx + 1);
        }
        return ExitCode::from(1);
    }

    let Some((build_rustc, build_cargo, build_sysroot)) = provenance_strings else {
        eprintln!(
            "FAIL (xtask/build.rs): aborted `xtask` build due to missing authenticated compile-time toolchain provenance"
        );
        return ExitCode::from(1);
    };

    if is_clippy_wrapper {
        println!("cargo:rustc-env=XTASK_BUILD_ENV_VERIFIED=clippy");
    } else {
        println!("cargo:rustc-env=XTASK_BUILD_ENV_VERIFIED=clean");
    }
    println!("cargo:rustc-env=XTASK_BUILD_RUSTC={build_rustc}");
    println!("cargo:rustc-env=XTASK_BUILD_CARGO={build_cargo}");
    println!("cargo:rustc-env=XTASK_BUILD_SYSROOT={build_sysroot}");
    ExitCode::SUCCESS
}
