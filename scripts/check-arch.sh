#!/usr/bin/env sh
set -eu

# Pre-Cargo bootstrap entrypoint for `cargo xtask check-arch`.
# Audits ambient environment variables, symlink/junction safety, `CARGO_HOME`, `RUSTUP_HOME`,
# `RUSTUP_TOOLCHAIN`, `rust-toolchain{,.toml}` overrides, repo `.cargo/config.toml`,
# `$CARGO_HOME/config{,.toml}`, and every ancestor `<dir>/.cargo/config{,.toml}`
# BEFORE invoking `cargo` at all, preventing hostile Cargo/Rustup config keys or
# in-repo/symlinked toolchains from affecting `xtask` compilation or execution.

SCRIPT_DIR_LOGICAL="$(CDPATH= cd -L -- "$(dirname -- "$0")" && pwd -L)"
REPO_ROOT_LOGICAL="$(CDPATH= cd -L -- "$SCRIPT_DIR_LOGICAL/.." && pwd -L)"
SCRIPT_DIR="$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd -P)"
REPO_ROOT="$(CDPATH= cd -P -- "$SCRIPT_DIR/.." && pwd -P)"
cd -- "$REPO_ROOT"

FAIL_COUNT=0
fail_msg() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '  %d. %s\n' "$FAIL_COUNT" "$1" >&2
}

IS_WINDOWS_SH=0
case "${OS:-}:$(uname -s 2>/dev/null || true)" in
    Windows_NT:*|*:MINGW*|*:MSYS*|*:CYGWIN*) IS_WINDOWS_SH=1 ;;
esac

strip_trailing_slashes() {
    p="$1"
    while [ "${#p}" -gt 1 ]; do
        case "$p" in
            */) p="${p%/}" ;;
            *\\) p="${p%\\}" ;;
            *) break ;;
        esac
    done
    printf '%s' "$p"
}

join_path_sh() {
    base_p="$(strip_trailing_slashes "$1")"
    if [ "$base_p" = "/" ]; then
        printf '/%s' "$2"
    else
        printf '%s/%s' "$base_p" "$2"
    fi
}

has_win_verbatim_sh() {
    if [ "$IS_WINDOWS_SH" -ne 1 ]; then
        return 1
    fi
    norm_v="$(printf '%s' "$1" | tr '/' '\\')"
    case "$norm_v" in
        '\\?\'*|'\\.\'*|'\??\'*) return 0 ;;
        *) return 1 ;;
    esac
}

strip_win_verbatim_sh() {
    if [ "$IS_WINDOWS_SH" -ne 1 ]; then
        printf '%s' "$1"
        return 0
    fi
    norm_v="$(printf '%s' "$1" | tr '/' '\\')"
    low_v="$(printf '%s' "$norm_v" | tr '[:upper:]' '[:lower:]')"
    case "$low_v" in
        '\\?\unc\'*|'\\.\unc\'*|'\??\unc\'*)
            rest_v="${norm_v#????????}"
            printf '//%s' "$(printf '%s' "$rest_v" | tr '\\' '/')"
            return 0
            ;;
        '\\?\'*|'\\.\'*|'\??\'*)
            printf '%s' "${norm_v#????}"
            return 0
            ;;
    esac
    printf '%s' "$1"
}

has_parent_dir_sh() {
    if [ "$IS_WINDOWS_SH" -eq 1 ]; then
        norm_p="$(printf '%s' "$1" | tr '\\' '/')"
    else
        norm_p="$1"
    fi
    case "/$norm_p/" in
        */../*) return 0 ;;
        *) return 1 ;;
    esac
}

to_posix_path_sh() {
    stripped_p="$(strip_win_verbatim_sh "$1")"
    if [ "$IS_WINDOWS_SH" -eq 1 ] && command -v cygpath >/dev/null 2>&1; then
        cygpath -u -- "$stripped_p"
    else
        printf '%s' "$stripped_p"
    fi
}

norm_cmp_path_sh() {
    p="$(strip_trailing_slashes "$1")"
    if [ "$IS_WINDOWS_SH" -eq 1 ]; then
        printf '%s' "$p" | tr '[:upper:]' '[:lower:]'
    else
        printf '%s' "$p"
    fi
}

REPO_ROOT_CMP="$(norm_cmp_path_sh "$REPO_ROOT")"
REPO_ROOT_LOGICAL_CMP="$(norm_cmp_path_sh "$REPO_ROOT_LOGICAL")"

is_within_repo_sh() {
    cand_posix="$(to_posix_path_sh "$1")"
    cand_cmp="$(norm_cmp_path_sh "$cand_posix")"
    case "$cand_cmp" in
        "$REPO_ROOT_CMP"|"$REPO_ROOT_CMP"/*|"$REPO_ROOT_LOGICAL_CMP"|"$REPO_ROOT_LOGICAL_CMP"/*) return 0 ;;
    esac
    # Resolve longest existing ancestor (INCLUDING symlinks & Windows junctions!) + tail.
    probe="$(strip_trailing_slashes "$cand_posix")"
    tail_seg=""
    while [ -n "$probe" ] && [ ! -e "$probe" ] && [ ! -L "$probe" ]; do
        base_part="$(basename -- "$probe")"
        if [ -n "$tail_seg" ]; then
            tail_seg="$base_part/$tail_seg"
        else
            tail_seg="$base_part"
        fi
        next_probe="$(dirname -- "$probe")"
        [ "$next_probe" = "$probe" ] && break
        probe="$next_probe"
    done
    if [ -L "$probe" ] && [ ! -d "$probe" ] && [ ! -f "$probe" ]; then
        # Broken symlink/junction ancestor -> fail closed.
        fail_msg "path \`$1\` traverses broken symlink/junction ancestor \`$probe\`"
        return 0
    fi
    if [ -d "$probe" ]; then
        probe_real="$(CDPATH= cd -P -- "$probe" && pwd -P)"
        if [ -n "$tail_seg" ]; then
            full_real="$(join_path_sh "$probe_real" "$tail_seg")"
        else
            full_real="$probe_real"
        fi
        full_real_cmp="$(norm_cmp_path_sh "$full_real")"
        case "$full_real_cmp" in
            "$REPO_ROOT_CMP"|"$REPO_ROOT_CMP"/*|"$REPO_ROOT_LOGICAL_CMP"|"$REPO_ROOT_LOGICAL_CMP"/*) return 0 ;;
        esac
    elif [ -f "$probe" ]; then
        if [ -L "$probe" ]; then
            if command -v realpath >/dev/null 2>&1; then
                file_real="$(realpath -- "$probe" 2>/dev/null || true)"
            elif command -v readlink >/dev/null 2>&1; then
                file_real="$(readlink -f -- "$probe" 2>/dev/null || true)"
            else
                file_real=""
            fi
            if [ -z "$file_real" ]; then
                fail_msg "unable to resolve symlinked file \`$1\`"
                return 0
            fi
            file_real_cmp="$(norm_cmp_path_sh "$(to_posix_path_sh "$file_real")")"
            case "$file_real_cmp" in
                "$REPO_ROOT_CMP"|"$REPO_ROOT_CMP"/*|"$REPO_ROOT_LOGICAL_CMP"|"$REPO_ROOT_LOGICAL_CMP"/*) return 0 ;;
            esac
        fi
        parent_dir="$(dirname -- "$probe")"
        if [ -d "$parent_dir" ]; then
            parent_real="$(CDPATH= cd -P -- "$parent_dir" && pwd -P)"
            full_real_cmp="$(norm_cmp_path_sh "$(join_path_sh "$parent_real" "$(basename -- "$probe")")")"
            case "$full_real_cmp" in
                "$REPO_ROOT_CMP"|"$REPO_ROOT_CMP"/*|"$REPO_ROOT_LOGICAL_CMP"|"$REPO_ROOT_LOGICAL_CMP"/*) return 0 ;;
            esac
        fi
    fi
    return 1
}

# Locate Python 3.11+ (`tomllib`) using `-I` (isolated mode) so CWD/`PYTHONPATH` cannot shadow stdlib.
# Reject any Python executable resolving inside `REPO_ROOT` BEFORE invoking it.
PY_BIN=""
for cand in python3 python; do
    cand_path="$(command -v "$cand" 2>/dev/null || true)"
    if [ -n "$cand_path" ]; then
        case "$cand_path" in
            *WindowsApps*) continue ;;
        esac
        if is_within_repo_sh "$cand_path"; then
            fail_msg "resolved Python executable \`$cand_path\` must not reside inside workspace root \`$REPO_ROOT\`"
            printf 'FAIL: pre-Cargo bootstrap gate aborted with %d violation(s) (ZERO cargo/rustc invocations)\n' "$FAIL_COUNT" >&2
            exit 1
        fi
        if "$cand_path" -I -c 'import sys, tomllib; assert sys.version_info >= (3, 11)' >/dev/null 2>&1; then
            PY_BIN="$cand_path"
            break
        fi
    fi
done

if [ -n "$PY_BIN" ]; then
    PY_REPO_ROOT="$REPO_ROOT"
    PY_REPO_ROOT_LOGICAL="$REPO_ROOT_LOGICAL"
    if [ "$IS_WINDOWS_SH" -eq 1 ] && command -v cygpath >/dev/null 2>&1; then
        if "$PY_BIN" -I -c 'import os, sys; sys.exit(0 if os.name == "nt" else 1)' >/dev/null 2>&1; then
            PY_REPO_ROOT="$(cygpath -w -- "$REPO_ROOT")"
            PY_REPO_ROOT_LOGICAL="$(cygpath -w -- "$REPO_ROOT_LOGICAL")"
        fi
    fi
    "$PY_BIN" -I - "$PY_REPO_ROOT" "$PY_REPO_ROOT_LOGICAL" <<'PYEOF'
import os, re, shutil, sys, tomllib

def strip_win_verbatim_prefix(path_str):
    if os.name != "nt" or not isinstance(path_str, str):
        return path_str
    norm = path_str.replace("/", "\\")
    low = norm.lower()
    for unc_pfx in ("\\\\?\\unc\\", "\\\\.\\unc\\", "\\??\\unc\\"):
        if low.startswith(unc_pfx):
            return "\\\\" + norm[len(unc_pfx):]
    for dev_pfx in ("\\\\?\\", "\\\\.\\", "\\??\\"):
        if low.startswith(dev_pfx):
            return norm[len(dev_pfx):]
    return path_str

def has_win_verbatim_or_device_prefix(path_str):
    if os.name != "nt" or not isinstance(path_str, str):
        return False
    norm = path_str.replace("/", "\\")
    return norm.startswith("\\\\?\\") or norm.startswith("\\\\.\\") or norm.startswith("\\??\\")

def has_parent_dir_segment(path_str):
    if not isinstance(path_str, str) or not path_str:
        return False
    parts = re.split(r"[\\/]", path_str) if os.name == "nt" else path_str.split("/")
    return ".." in parts

def canonicalize_with_nonexistent_tail(path_str):
    cleaned = strip_win_verbatim_prefix(path_str)
    real = os.path.realpath(cleaned)
    real = strip_win_verbatim_prefix(real)
    return os.path.normcase(real).rstrip("\\/")

repo_root_phys_arg = os.path.abspath(strip_win_verbatim_prefix(sys.argv[1]))
repo_root_raw = (
    os.path.abspath(strip_win_verbatim_prefix(sys.argv[2]))
    if len(sys.argv) > 2 and sys.argv[2]
    else repo_root_phys_arg
)
repo_root = strip_win_verbatim_prefix(os.path.realpath(repo_root_phys_arg))
repo_norms = {
    os.path.normcase(repo_root_phys_arg).rstrip("\\/"),
    os.path.normcase(repo_root_raw).rstrip("\\/"),
    os.path.normcase(repo_root).rstrip("\\/"),
}
violations = []

def is_strict_abs_path(p):
    if not p or not p.strip():
        return False
    if has_parent_dir_segment(p):
        return False
    if os.name == "nt":
        if has_win_verbatim_or_device_prefix(p):
            return False
        return bool(re.match(r"^[A-Za-z]:[\\/]|^\\\\[^\\?.][^\\]*[\\/][^\\]+", p))
    return p.startswith("/")

def is_safe_segment(name):
    return isinstance(name, str) and bool(re.match(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$", name))

def is_reparse_or_symlink(p):
    if not os.path.lexists(p):
        return False
    if os.path.islink(p):
        return True
    isj = getattr(os.path, "isjunction", None)
    if isj is not None and isj(p):
        return True
    if os.name == "nt":
        try:
            st = os.lstat(p)
            if getattr(st, "st_file_attributes", 0) & 0x400:
                return True
        except OSError:
            return True
    return False

def is_within_repo(candidate):
    stripped = strip_win_verbatim_prefix(candidate)
    lex = os.path.normcase(os.path.abspath(stripped)).rstrip("\\/")
    real = canonicalize_with_nonexistent_tail(stripped)
    for base in repo_norms:
        for p in (lex, real):
            if p == base or p.startswith(base + os.sep):
                return True
    return False

def resolve_platform_home(purpose):
    # Matches Cargo & Rustup platform-exact default home resolution:
    # - Windows (`os.name == "nt"`): `USERPROFILE` ONLY (never `HOME`, which Windows Cargo ignores)
    # - Unix: `HOME` ONLY
    if os.name == "nt":
        home = os.environ.get("USERPROFILE", "")
        if not home:
            violations.append(f"unable to resolve {purpose} (neither {purpose} nor USERPROFILE is set on Windows)")
            return None
        if not is_strict_abs_path(home):
            violations.append(f"USERPROFILE `{home}` must be an absolute path to resolve {purpose}")
            return None
        return os.path.abspath(home)
    home = os.environ.get("HOME", "")
    if not home:
        violations.append(f"unable to resolve {purpose} (neither {purpose} nor HOME is set)")
        return None
    if not is_strict_abs_path(home):
        violations.append(f"HOME `{home}` must be an absolute path to resolve {purpose}")
        return None
    return os.path.abspath(home)

ALLOWED_WRAPPERS = {"", "kache", "sccache", "ccache"}
NATIVE_TOOL_STEMS = {
    "CC", "CXX", "AR", "LD", "AS", "RANLIB", "NM", "STRIP", "OBJCOPY", "DLLTOOL",
    "NVCC", "CC_MASM_ASM", "CXXSTDLIB",
    "CFLAGS", "CXXFLAGS", "CPPFLAGS", "ARFLAGS", "RANLIBFLAGS", "LDFLAGS", "ASFLAGS",
}
NATIVE_TOOL_EXACT_EXTRA = {
    "LINK", "_LINK_", "CROSS_COMPILE", "RUSTC_LINKER", "CRATE_CC_NO_DEFAULTS", "COMPILER_PATH",
    "GCC_EXEC_PREFIX", "CCC_OVERRIDE_OPTIONS", "CL", "_CL_",
}
NATIVE_TOOL_PREFIXES = (
    "CC_", "CXX_", "CXXSTDLIB_", "AR_", "LD_", "AS_", "RANLIB_", "NM_", "STRIP_",
    "NVCC_", "DLLTOOL_", "OBJCOPY_",
    "CFLAGS_", "CXXFLAGS_", "CPPFLAGS_", "ARFLAGS_", "RANLIBFLAGS_", "LDFLAGS_", "ASFLAGS_",
)

def extract_env_str(val):
    if isinstance(val, str):
        return val
    if isinstance(val, dict):
        if val.get("relative", False):
            return None
        v = val.get("value")
        return v if isinstance(v, str) else None
    return None

def is_forbidden_native_tool_env(upper_key, val_str):
    if upper_key == "LD_LIBRARY_PATH":
        return False
    if upper_key == "CC_KNOWN_WRAPPER_CUSTOM":
        return not (isinstance(val_str, str) and val_str.strip() in ALLOWED_WRAPPERS)
    if upper_key in NATIVE_TOOL_STEMS or upper_key in NATIVE_TOOL_EXACT_EXTRA:
        return True
    if upper_key.startswith("HOST_") and upper_key[5:] in NATIVE_TOOL_STEMS:
        return True
    if upper_key.startswith("TARGET_") and upper_key[7:] in NATIVE_TOOL_STEMS:
        return True
    for pfx in NATIVE_TOOL_PREFIXES:
        if upper_key.startswith(pfx):
            return True
    return False

FORBIDDEN_ENV_RUNTIME_EXACT = {
    "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "RUSTC", "CARGO_BUILD_RUSTC", "RUSTDOC", "CARGO_BUILD_RUSTDOC",
    "RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS",
    "RUSTDOCFLAGS", "CARGO_BUILD_RUSTDOCFLAGS", "CARGO_ENCODED_RUSTDOCFLAGS",
    "RUSTC_BOOTSTRAP", "CLIPPY_CONF_DIR", "CARGO_BUILD_TARGET",
    "CARGO_REGISTRY_DEFAULT", "CARGO_REGISTRY_CREDENTIAL_PROVIDER",
    "CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS",
    "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "DYLD_FORCE_FLAT_NAMESPACE",
}

def is_forbidden_runtime_env(key, val):
    if not val.strip():
        return False
    u = key.upper()
    if is_forbidden_native_tool_env(u, val):
        return True
    if u in FORBIDDEN_ENV_RUNTIME_EXACT:
        return True
    if u.startswith("CARGO_TARGET_") and u != "CARGO_TARGET_DIR":
        return True
    for pfx in (
        "CARGO_ALIAS_", "CARGO_PATCH_", "CARGO_SOURCE_", "CARGO_ENV_",
        "CARGO_UNSTABLE_", "CARGO_PROFILE_", "CARGO_CREDENTIAL_ALIAS_", "LOOM_",
        "XTASK_BUILD_"
    ):
        if u.startswith(pfx):
            return True
    if u.startswith("CARGO_REGISTRIES_"):
        return not (u == "CARGO_REGISTRIES_CRATES_IO_PROTOCOL" and val.strip() in ("sparse", "git"))
    return False

for k, v in sorted(os.environ.items()):
    if is_forbidden_runtime_env(k, v):
        violations.append(f"forbidden ambient environment variable `{k}` is set before invoking Cargo")

rustup_tc_env = os.environ.get("RUSTUP_TOOLCHAIN", "").strip()
if rustup_tc_env and not is_safe_segment(rustup_tc_env):
    violations.append(
        f"RUSTUP_TOOLCHAIN `{rustup_tc_env}` must be a safe single toolchain name (paths and directory separators are forbidden)"
    )

# Resolve and validate CARGO_HOME.
cargo_home_env = os.environ.get("CARGO_HOME", "")
cargo_home = None
if cargo_home_env:
    if not is_strict_abs_path(cargo_home_env):
        violations.append(
            f"CARGO_HOME `{cargo_home_env}` must be an absolute path (relative or drive-relative CARGO_HOME is forbidden)"
        )
    else:
        cargo_home = os.path.abspath(cargo_home_env)
else:
    home = resolve_platform_home("CARGO_HOME")
    if home is not None:
        cargo_home = os.path.abspath(os.path.join(home, ".cargo"))

def validate_cargo_bin_dir(cargo_dir, source_label):
    bin_dir = os.path.join(cargo_dir, "bin")
    if is_reparse_or_symlink(bin_dir):
        violations.append(f"{source_label} bin directory `{bin_dir}` must not be a symlink or junction")
        return
    if is_within_repo(bin_dir):
        violations.append(f"{source_label} bin directory `{bin_dir}` must not resolve inside workspace root `{repo_root}`")
        return
    if not os.path.lexists(bin_dir):
        return
    if not os.path.isdir(bin_dir):
        violations.append(f"{source_label} bin path `{bin_dir}` must be a directory")
        return
    bin_canon = canonicalize_with_nonexistent_tail(bin_dir)
    for base in repo_norms:
        if bin_canon == base or bin_canon.startswith(base + os.sep):
            violations.append(f"{source_label} bin directory `{bin_dir}` must not resolve inside workspace root `{repo_root}`")
            return

    rustup_names = ("rustup.exe", "rustup") if os.name == "nt" else ("rustup",)
    for rn in rustup_names:
        rp = os.path.join(bin_dir, rn)
        if is_reparse_or_symlink(rp):
            violations.append(f"{source_label} binary `{rp}` must not be a symlink or junction")
        elif os.path.lexists(rp):
            if not os.path.isfile(rp):
                violations.append(f"{source_label} binary `{rp}` must be a regular file")
            elif is_within_repo(rp):
                violations.append(f"{source_label} binary `{rp}` must not resolve inside workspace root `{repo_root}`")

    proxy_names = ("cargo.exe", "cargo", "rustc.exe", "rustc") if os.name == "nt" else ("cargo", "rustc")
    for pn in proxy_names:
        pp = os.path.join(bin_dir, pn)
        if not os.path.lexists(pp):
            continue
        if is_reparse_or_symlink(pp):
            try:
                resolved = strip_win_verbatim_prefix(os.path.realpath(pp, strict=True))
            except OSError as exc:
                violations.append(f"{source_label} proxy `{pp}` is a broken or unresolvable symlink/junction: {exc}")
                continue
            if is_within_repo(resolved):
                violations.append(f"{source_label} proxy `{pp}` must not resolve inside workspace root `{repo_root}`")
                continue
            if not os.path.isfile(resolved) or is_reparse_or_symlink(resolved):
                violations.append(f"{source_label} proxy `{pp}` symlink target `{resolved}` must be an existing regular non-symlink file")
                continue
            target_parent = os.path.normcase(os.path.dirname(resolved)).rstrip("\\/")
            if target_parent != bin_canon:
                violations.append(f"{source_label} proxy `{pp}` symlink escapes `{bin_dir}` (resolves to `{resolved}`)")
        else:
            if not os.path.isfile(pp):
                violations.append(f"{source_label} proxy `{pp}` must be a regular file")
            elif is_within_repo(pp):
                violations.append(f"{source_label} proxy `{pp}` must not resolve inside workspace root `{repo_root}`")

if cargo_home is not None:
    if is_reparse_or_symlink(cargo_home):
        violations.append(f"CARGO_HOME `{cargo_home}` must not be a symlink or junction")
    elif os.path.lexists(cargo_home) and not os.path.isdir(cargo_home):
        violations.append(f"CARGO_HOME `{cargo_home}` is not a directory")
    if is_within_repo(cargo_home):
        violations.append(f"CARGO_HOME `{cargo_home}` must not reside inside workspace root `{repo_root}`")
    elif os.path.isdir(cargo_home) and not is_reparse_or_symlink(cargo_home):
        validate_cargo_bin_dir(cargo_home, "CARGO_HOME")

# Whenever platform home (`USERPROFILE` on Windows, `HOME` on Unix) is set, validate it
# and `<home>/.cargo/bin` unconditionally even when `CARGO_HOME` and `RUSTUP_HOME` are explicit.
platform_home_var = "USERPROFILE" if os.name == "nt" else "HOME"
platform_home_raw = os.environ.get(platform_home_var, "")
if platform_home_raw:
    if not is_strict_abs_path(platform_home_raw):
        violations.append(
            f"{platform_home_var} `{platform_home_raw}` must be an absolute path (relative, '..' or verbatim/device paths are forbidden)"
        )
    else:
        ph_abs = os.path.abspath(platform_home_raw)
        if is_reparse_or_symlink(ph_abs):
            violations.append(f"{platform_home_var} `{ph_abs}` must not be a symlink or junction")
        elif is_within_repo(ph_abs):
            violations.append(f"{platform_home_var} `{ph_abs}` must not reside inside workspace root `{repo_root}`")
        elif os.path.lexists(ph_abs) and not os.path.isdir(ph_abs):
            violations.append(f"{platform_home_var} `{ph_abs}` is not a directory")
        elif os.path.isdir(ph_abs):
            home_dot_cargo = os.path.abspath(os.path.join(ph_abs, ".cargo"))
            same_as_cargo_home = (
                cargo_home is not None
                and os.path.normcase(home_dot_cargo).rstrip("\\/") == os.path.normcase(os.path.abspath(cargo_home)).rstrip("\\/")
            )
            if not same_as_cargo_home:
                if is_reparse_or_symlink(home_dot_cargo):
                    violations.append(f"{platform_home_var} fallback Cargo directory `{home_dot_cargo}` must not be a symlink or junction")
                elif is_within_repo(home_dot_cargo):
                    violations.append(f"{platform_home_var} fallback Cargo directory `{home_dot_cargo}` must not reside inside workspace root `{repo_root}`")
                elif os.path.lexists(home_dot_cargo) and not os.path.isdir(home_dot_cargo):
                    violations.append(f"{platform_home_var} fallback Cargo path `{home_dot_cargo}` is not a directory")
                elif os.path.isdir(home_dot_cargo):
                    validate_cargo_bin_dir(home_dot_cargo, f"{platform_home_var} fallback .cargo")

# Resolve and validate RUSTUP_HOME, toolchains/, settings.toml, default_toolchain, and active [overrides].
rustup_home_env = os.environ.get("RUSTUP_HOME", "")
rustup_home = None
if rustup_home_env:
    if not is_strict_abs_path(rustup_home_env):
        violations.append(
            f"RUSTUP_HOME `{rustup_home_env}` must be an absolute path (relative or drive-relative RUSTUP_HOME is forbidden)"
        )
    else:
        rustup_home = os.path.abspath(rustup_home_env)
else:
    home = resolve_platform_home("RUSTUP_HOME")
    if home is not None:
        rustup_home = os.path.abspath(os.path.join(home, ".rustup"))

def validate_single_rustup_tc_dir(entry, label):
    if is_reparse_or_symlink(entry):
        violations.append(f"rustup toolchain entry `{entry}` (from {label}) must not be a symlink or junction")
        return
    if is_within_repo(entry):
        violations.append(f"rustup toolchain entry `{entry}` (from {label}) must not resolve inside workspace root `{repo_root}`")
        return
    if not os.path.lexists(entry):
        return
    if not os.path.isdir(entry):
        violations.append(f"rustup toolchain entry `{entry}` (from {label}) must be a directory")
        return
    bin_dir = os.path.join(entry, "bin")
    if is_reparse_or_symlink(bin_dir):
        violations.append(f"rustup toolchain bin directory `{bin_dir}` (from {label}) must not be a symlink or junction")
        return
    if is_within_repo(bin_dir):
        violations.append(f"rustup toolchain bin directory `{bin_dir}` (from {label}) must not resolve inside workspace root `{repo_root}`")
        return
    if not os.path.lexists(bin_dir):
        return
    if not os.path.isdir(bin_dir):
        violations.append(f"rustup toolchain bin path `{bin_dir}` (from {label}) must be a directory")
        return
    bin_names = ("cargo.exe", "cargo", "rustc.exe", "rustc") if os.name == "nt" else ("cargo", "rustc")
    for bn in bin_names:
        bp = os.path.join(bin_dir, bn)
        if is_reparse_or_symlink(bp):
            violations.append(f"rustup toolchain binary `{bp}` (from {label}) must not be a symlink or junction")
        elif os.path.lexists(bp):
            if not os.path.isfile(bp):
                violations.append(f"rustup toolchain binary `{bp}` (from {label}) must be a regular file")
            elif is_within_repo(bp):
                violations.append(f"rustup toolchain binary `{bp}` (from {label}) must not resolve inside workspace root `{repo_root}`")

def validate_rustup_tc_entry(tc_dir, tc_name, label):
    if not is_safe_segment(tc_name):
        violations.append(f"{label} `{tc_name}` must be a safe single toolchain name")
        return
    if tc_dir:
        seen_entries = set()
        candidates = []
        exact = os.path.join(tc_dir, tc_name)
        seen_entries.add(os.path.normcase(exact))
        candidates.append(exact)
        if os.path.isdir(tc_dir):
            val_cmp = tc_name.lower() if os.name == "nt" else tc_name
            dash_cmp = val_cmp + "-"
            dot_cmp = val_cmp + "."
            for child in sorted(os.listdir(tc_dir)):
                c_cmp = child.lower() if os.name == "nt" else child
                if c_cmp == val_cmp or c_cmp.startswith(dash_cmp) or c_cmp.startswith(dot_cmp):
                    full = os.path.join(tc_dir, child)
                    k = os.path.normcase(full)
                    if k not in seen_entries:
                        seen_entries.add(k)
                        candidates.append(full)
        for cand in candidates:
            validate_single_rustup_tc_dir(cand, label)

if rustup_home is not None:
    if is_reparse_or_symlink(rustup_home):
        violations.append(f"RUSTUP_HOME `{rustup_home}` must not be a symlink or junction")
    elif os.path.lexists(rustup_home) and not os.path.isdir(rustup_home):
        violations.append(f"RUSTUP_HOME `{rustup_home}` is not a directory")
    if is_within_repo(rustup_home):
        violations.append(f"RUSTUP_HOME `{rustup_home}` must not reside inside workspace root `{repo_root}`")
    elif os.path.isdir(rustup_home) and not is_reparse_or_symlink(rustup_home):
        tc_dir = os.path.join(rustup_home, "toolchains")
        valid_tc_dir = None
        if is_reparse_or_symlink(tc_dir):
            violations.append(f"rustup toolchains directory `{tc_dir}` must not be a symlink or junction")
        elif os.path.lexists(tc_dir) and not os.path.isdir(tc_dir):
            violations.append(f"rustup toolchains path `{tc_dir}` is not a directory")
        elif os.path.isdir(tc_dir):
            valid_tc_dir = tc_dir
            if rustup_tc_env and is_safe_segment(rustup_tc_env):
                validate_rustup_tc_entry(valid_tc_dir, rustup_tc_env, "RUSTUP_TOOLCHAIN")

        settings_path = os.path.join(rustup_home, "settings.toml")
        if is_reparse_or_symlink(settings_path):
            violations.append(f"rustup settings file `{settings_path}` must not be a symlink")
        elif os.path.lexists(settings_path):
            if not os.path.isfile(settings_path):
                violations.append(f"rustup settings path `{settings_path}` must be a regular file")
            else:
                try:
                    with open(settings_path, "rb") as f:
                        sdoc = tomllib.load(f)
                except Exception as e:
                    violations.append(f"invalid TOML in rustup settings `{settings_path}`: {e}")
                    sdoc = None
                if isinstance(sdoc, dict):
                    dht = sdoc.get("default_host_triple")
                    if dht is not None:
                        if not isinstance(dht, str) or (dht.strip() and not is_safe_segment(dht.strip())):
                            violations.append(f"rustup settings `{settings_path}` `default_host_triple` must be a safe single triple name")
                    dt = sdoc.get("default_toolchain")
                    if dt is not None:
                        if not isinstance(dt, str):
                            violations.append(f"rustup settings `{settings_path}` `default_toolchain` must be a string")
                        elif dt.strip():
                            validate_rustup_tc_entry(valid_tc_dir, dt.strip(), "settings.toml default_toolchain")
                    ov = sdoc.get("overrides")
                    if ov is not None:
                        if not isinstance(ov, dict):
                            violations.append(f"rustup settings `{settings_path}` `[overrides]` must be a table")
                        else:
                            for ov_path, ov_tc in ov.items():
                                ov_stripped = strip_win_verbatim_prefix(ov_path)
                                ov_lex = os.path.normcase(os.path.abspath(ov_stripped)).rstrip("\\/")
                                ov_real = canonicalize_with_nonexistent_tail(ov_path)
                                applies = any(
                                    r == ov_p or r.startswith(ov_p + os.sep)
                                    for r in repo_norms
                                    for ov_p in (ov_lex, ov_real)
                                )
                                if applies:
                                    if not isinstance(ov_tc, str):
                                        violations.append(f"rustup settings `{settings_path}` `[overrides]` for `{ov_path}` must be a string")
                                    else:
                                        validate_rustup_tc_entry(valid_tc_dir, ov_tc.strip(), f"settings.toml [overrides] `{ov_path}`")
                elif sdoc is not None:
                    violations.append(f"rustup settings `{settings_path}` must be a TOML table")

REQUIRED_XTASK_ALIAS = "run --locked --package xtask --"
FORBIDDEN_SECTIONS = {
    "include", "source", "patch", "replace", "registries", "unstable", "profile", "target",
    "credential-alias",
}
FORBIDDEN_ALIASES = {
    "clippy", "cargo-clippy", "check", "test", "metadata", "tree", "xtask",
    "build", "run", "rustc", "fmt", "c", "t", "b", "r",
}
FORBIDDEN_BUILD_KEYS = {
    "rustflags", "rustdocflags", "rustc", "rustdoc", "rustc-workspace-wrapper", "target",
}
FORBIDDEN_CONFIG_ENV_EXACT = {
    "PATH", "RUSTUP_HOME", "CARGO_HOME", "RUSTFLAGS", "RUSTDOCFLAGS", "RUSTC", "RUSTDOC",
    "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTC_BOOTSTRAP", "RUSTUP_TOOLCHAIN",
    "CLIPPY_CONF_DIR", "CARGO", "RX_MSRV_TOOLCHAIN",
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "DYLD_FORCE_FLAT_NAMESPACE",
}

def is_forbidden_config_env_key(key, val):
    u = key.upper()
    if is_forbidden_native_tool_env(u, extract_env_str(val)):
        return True
    return (
        u in FORBIDDEN_CONFIG_ENV_EXACT
        or u.startswith("CARGO_")
        or u.startswith("LOOM_")
        or u.startswith("RUSTC_")
        or u.startswith("RUSTUP_")
        or u.startswith("XTASK_BUILD_")
    )

def validate_repo_cfg(path):
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except Exception as e:
        violations.append(f"invalid TOML in repo Cargo config `{path}`: {e}")
        return
    if not isinstance(doc, dict):
        violations.append(f"repo Cargo config `{path}` must be a TOML table")
        return
    for k in doc.keys():
        if k not in ("alias", "build", "target"):
            violations.append(f"repo Cargo config `{path}` contains forbidden top-level section `[{k}]`")
    alias = doc.get("alias")
    if not isinstance(alias, dict):
        violations.append(f"repo Cargo config `{path}` must define `[alias]` table")
    else:
        for k in alias.keys():
            if k != "xtask":
                violations.append(f"repo Cargo config `{path}` `[alias]` must only define `xtask` (found `{k}`)")
        if alias.get("xtask") != REQUIRED_XTASK_ALIAS:
            violations.append(f"repo Cargo config `{path}` must set exact `[alias].xtask = \"{REQUIRED_XTASK_ALIAS}\"`")
    build = doc.get("build")
    if not isinstance(build, dict):
        violations.append(f"repo Cargo config `{path}` must define `[build]` table")
    else:
        req = {"rustc-wrapper", "rustc-workspace-wrapper", "rustflags", "rustdocflags"}
        for k in build.keys():
            if k not in req:
                violations.append(f"repo Cargo config `{path}` `[build]` has unexpected key `{k}`")
        for k in sorted(req):
            if build.get(k) != "":
                violations.append(f"repo Cargo config `{path}` must set exact `[build].{k} = \"\"`")
    target = doc.get("target")
    if not isinstance(target, dict):
        violations.append(f"repo Cargo config `{path}` must define `[target.'cfg(all())']`")
    else:
        for k in target.keys():
            if k != "cfg(all())":
                violations.append(f"repo Cargo config `{path}` `[target]` has forbidden target table `{k}`")
        all_tbl = target.get("cfg(all())")
        if not isinstance(all_tbl, dict):
            violations.append(f"repo Cargo config `{path}` must define `[target.'cfg(all())']` table")
        else:
            for k in all_tbl.keys():
                if k != "rustflags":
                    violations.append(f"repo Cargo config `{path}` `[target.'cfg(all())']` has unexpected key `{k}`")
            if all_tbl.get("rustflags") != "":
                violations.append(f"repo Cargo config `{path}` must set exact `[target.'cfg(all())'].rustflags = \"\"`")

def validate_ambient_cfg(path, is_ancestor):
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except Exception as e:
        violations.append(f"invalid TOML in ambient Cargo config `{path}`: {e}")
        return
    if not isinstance(doc, dict):
        violations.append(f"ambient Cargo config `{path}` must be a TOML table")
        return
    for k in doc.keys():
        if k in FORBIDDEN_SECTIONS:
            violations.append(f"ambient Cargo config `{path}` contains forbidden section `[{k}]`")
    if "registry" in doc:
        if is_ancestor:
            violations.append(f"ancestor Cargo config `{path}` must not define `[registry]`")
        elif isinstance(doc["registry"], dict):
            for k in ("default", "credential-provider", "global-credential-providers"):
                if k in doc["registry"]:
                    violations.append(f"ambient Cargo config `{path}` `[registry].{k}` is forbidden")
        else:
            violations.append(f"ambient Cargo config `{path}` `[registry]` must be a table")
    if "alias" in doc:
        if is_ancestor:
            violations.append(f"ancestor Cargo config `{path}` must not define `[alias]`")
        elif isinstance(doc["alias"], dict):
            for k in doc["alias"].keys():
                if k.lower() in FORBIDDEN_ALIASES:
                    violations.append(f"ambient Cargo config `{path}` `[alias].{k}` shadows protected Cargo subcommand")
        else:
            violations.append(f"ambient Cargo config `{path}` `[alias]` must be a table")
    if "build" in doc:
        if isinstance(doc["build"], dict):
            for k, v in doc["build"].items():
                if k in FORBIDDEN_BUILD_KEYS:
                    violations.append(f"ambient Cargo config `{path}` `[build].{k}` is forbidden")
                elif k == "rustc-wrapper":
                    if is_ancestor:
                        violations.append(f"ancestor Cargo config `{path}` must not define `[build].rustc-wrapper`")
                    elif not (isinstance(v, str) and v in ALLOWED_WRAPPERS):
                        violations.append(f"ambient Cargo config `{path}` `[build].rustc-wrapper` `{v}` is not allowlisted")
        else:
            violations.append(f"ambient Cargo config `{path}` `[build]` must be a table")
    if "env" in doc:
        if is_ancestor:
            violations.append(f"ancestor Cargo config `{path}` must not define `[env]`")
        elif isinstance(doc["env"], dict):
            for k, v in doc["env"].items():
                if is_forbidden_config_env_key(k, v):
                    violations.append(f"ambient Cargo config `{path}` `[env].{k}` is forbidden")
        else:
            violations.append(f"ambient Cargo config `{path}` `[env]` must be a table")

def inspect_rust_toolchain_override_dir(dir_path, scope_label):
    for name in ("rust-toolchain", "rust-toolchain.toml"):
        cand = os.path.join(dir_path, name)
        if os.path.lexists(cand) or is_reparse_or_symlink(cand):
            violations.append(f"{scope_label} `{dir_path}` contains forbidden rustup override file `{name}`")

inspect_rust_toolchain_override_dir(repo_root, "workspace root")
if os.path.normcase(repo_root_raw) != os.path.normcase(repo_root):
    inspect_rust_toolchain_override_dir(repo_root_raw, "workspace root")

repo_cargo_dir = os.path.join(repo_root, ".cargo")
repo_cfg = os.path.join(repo_cargo_dir, "config.toml")
repo_legacy = os.path.join(repo_cargo_dir, "config")
if is_reparse_or_symlink(repo_cargo_dir):
    violations.append(f"repo Cargo config directory `{repo_cargo_dir}` must not be a symlink")
elif os.path.isdir(repo_cargo_dir):
    for name in sorted(os.listdir(repo_cargo_dir)):
        if name != "config.toml":
            violations.append(
                f"repo Cargo config directory `{repo_cargo_dir}` contains unexpected or shadowing entry `{name}` (only exact `config.toml` is permitted)"
            )
if os.path.lexists(repo_legacy):
    violations.append(f"legacy repo Cargo config `{repo_legacy}` is forbidden")
if is_reparse_or_symlink(repo_cfg):
    violations.append(f"repo Cargo config `{repo_cfg}` must not be a symlink")
elif not os.path.lexists(repo_cfg):
    violations.append(f"missing required repo Cargo config `{repo_cfg}`")
else:
    validate_repo_cfg(repo_cfg)

seen = set()
def inspect_dir(dir_path, is_ancestor):
    if not os.path.lexists(dir_path):
        return
    if is_reparse_or_symlink(dir_path):
        kind = "ancestor Cargo config directory" if is_ancestor else "CARGO_HOME"
        violations.append(f"{kind} `{dir_path}` must not be a symlink")
        return
    if not os.path.isdir(dir_path):
        return
    for name in sorted(os.listdir(dir_path)):
        if name.lower() not in ("config.toml", "config"):
            continue
        full = os.path.join(dir_path, name)
        if is_reparse_or_symlink(full):
            violations.append(f"ambient Cargo config `{full}` must not be a symlink")
            continue
        if not os.path.isfile(full):
            continue
        real = os.path.normcase(os.path.realpath(full))
        if real in seen:
            continue
        seen.add(real)
        validate_ambient_cfg(full, is_ancestor)

cargo_home_real = None
cargo_home_norm = None
if cargo_home is not None:
    cargo_home_norm = os.path.normcase(os.path.abspath(cargo_home)).rstrip("\\/")
    if os.path.lexists(cargo_home) and not is_reparse_or_symlink(cargo_home) and os.path.isdir(cargo_home):
        cargo_home_real = os.path.normcase(os.path.realpath(cargo_home)).rstrip("\\/")
    inspect_dir(cargo_home, False)

seen_anc_dirs = set()
for start in (repo_root, repo_root_raw):
    cursor = os.path.dirname(start)
    while cursor:
        cur_key = os.path.normcase(cursor)
        if cur_key not in seen_anc_dirs:
            seen_anc_dirs.add(cur_key)
            inspect_rust_toolchain_override_dir(cursor, "ancestor directory")
            dot_cargo = os.path.join(cursor, ".cargo")
            dot_cargo_norm = os.path.normcase(os.path.abspath(dot_cargo)).rstrip("\\/")
            same_as_home = False
            if cargo_home_norm is not None and dot_cargo_norm == cargo_home_norm:
                same_as_home = True
            elif cargo_home_real is not None and os.path.isdir(dot_cargo) and not is_reparse_or_symlink(dot_cargo):
                if os.path.normcase(os.path.realpath(dot_cargo)).rstrip("\\/") == cargo_home_real:
                    same_as_home = True
            if not same_as_home:
                inspect_dir(dot_cargo, True)
        parent = os.path.dirname(cursor)
        if parent == cursor:
            break
        cursor = parent

cargo_exe = shutil.which("cargo")
if not cargo_exe:
    violations.append("unable to locate `cargo` executable on PATH")
elif is_within_repo(cargo_exe):
    violations.append(f"resolved cargo executable `{cargo_exe}` must not reside inside workspace root `{repo_root}`")

if violations:
    sys.stderr.write(f"FAIL: pre-Cargo bootstrap gate aborted with {len(violations)} violation(s) (ZERO cargo/rustc invocations):\n")
    for idx, msg in enumerate(violations, 1):
        sys.stderr.write(f"  {idx}. {msg}\n")
    sys.exit(1)
PYEOF
else
    # Strict fail-closed POSIX sh + awk fallback when Python 3.11+ is unavailable.
    is_strict_abs_sh() {
        if has_parent_dir_sh "$1"; then
            return 1
        fi
        if [ "$IS_WINDOWS_SH" -eq 1 ]; then
            if has_win_verbatim_sh "$1"; then
                return 1
            fi
            case "$1" in
                [A-Za-z]:/*|[A-Za-z]:\\*|\\\\[!\\?.]*/*|\\\\[!\\?.]*\\*) return 0 ;;
                *) return 1 ;;
            esac
        else
            case "$1" in
                /*) return 0 ;;
                *) return 1 ;;
            esac
        fi
    }

    is_safe_segment_sh() {
        case "$1" in
            ""|[!A-Za-z0-9_]*|*[!A-Za-z0-9._-]*) return 1 ;;
            *) return 0 ;;
        esac
    }

    # 1. Audit ambient runtime environment variables via POSIX awk ENVIRON (no printenv / word-splitting).
    ENV_VIOLATIONS="$(awk 'BEGIN {
        exact["RUSTC_WRAPPER"] = 1
        exact["RUSTC_WORKSPACE_WRAPPER"] = 1
        exact["CARGO_BUILD_RUSTC_WRAPPER"] = 1
        exact["CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"] = 1
        exact["RUSTC"] = 1
        exact["CARGO_BUILD_RUSTC"] = 1
        exact["RUSTDOC"] = 1
        exact["CARGO_BUILD_RUSTDOC"] = 1
        exact["RUSTFLAGS"] = 1
        exact["CARGO_BUILD_RUSTFLAGS"] = 1
        exact["CARGO_ENCODED_RUSTFLAGS"] = 1
        exact["RUSTDOCFLAGS"] = 1
        exact["CARGO_BUILD_RUSTDOCFLAGS"] = 1
        exact["CARGO_ENCODED_RUSTDOCFLAGS"] = 1
        exact["RUSTC_BOOTSTRAP"] = 1
        exact["CLIPPY_CONF_DIR"] = 1
        exact["CARGO_BUILD_TARGET"] = 1
        exact["CARGO_REGISTRY_DEFAULT"] = 1
        exact["CARGO_REGISTRY_CREDENTIAL_PROVIDER"] = 1
        exact["CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS"] = 1
        exact["LD_PRELOAD"] = 1
        exact["DYLD_INSERT_LIBRARIES"] = 1
        exact["DYLD_FORCE_FLAT_NAMESPACE"] = 1

        native_stem["CC"] = 1; native_stem["CXX"] = 1; native_stem["AR"] = 1
        native_stem["LD"] = 1; native_stem["AS"] = 1; native_stem["RANLIB"] = 1
        native_stem["NM"] = 1; native_stem["STRIP"] = 1; native_stem["OBJCOPY"] = 1
        native_stem["DLLTOOL"] = 1; native_stem["NVCC"] = 1; native_stem["CC_MASM_ASM"] = 1
        native_stem["CXXSTDLIB"] = 1
        native_stem["CFLAGS"] = 1; native_stem["CXXFLAGS"] = 1; native_stem["CPPFLAGS"] = 1
        native_stem["ARFLAGS"] = 1; native_stem["RANLIBFLAGS"] = 1
        native_stem["LDFLAGS"] = 1; native_stem["ASFLAGS"] = 1

        native_extra["LINK"] = 1; native_extra["_LINK_"] = 1
        native_extra["CROSS_COMPILE"] = 1; native_extra["RUSTC_LINKER"] = 1
        native_extra["CRATE_CC_NO_DEFAULTS"] = 1; native_extra["COMPILER_PATH"] = 1
        native_extra["GCC_EXEC_PREFIX"] = 1; native_extra["CCC_OVERRIDE_OPTIONS"] = 1
        native_extra["CL"] = 1; native_extra["_CL_"] = 1

        for (k in ENVIRON) {
            v = ENVIRON[k]
            t = v
            sub(/^[ \t\r\n]+/, "", t)
            sub(/[ \t\r\n]+$/, "", t)
            if (t == "") continue
            u = toupper(k)
            bad = 0
            if (u == "LD_LIBRARY_PATH") {
                bad = 0
            } else if (u == "CC_KNOWN_WRAPPER_CUSTOM") {
                if (!(t == "kache" || t == "sccache" || t == "ccache")) {
                    bad = 1
                }
            } else if ((u in exact) || (u in native_stem) || (u in native_extra)) {
                bad = 1
            } else if (u ~ /^HOST_/ && (substr(u, 6) in native_stem)) {
                bad = 1
            } else if (u ~ /^TARGET_/ && (substr(u, 8) in native_stem)) {
                bad = 1
            } else if (u ~ /^(CC_|CXX_|CXXSTDLIB_|AR_|LD_|AS_|RANLIB_|NM_|STRIP_|NVCC_|DLLTOOL_|OBJCOPY_|CFLAGS_|CXXFLAGS_|CPPFLAGS_|ARFLAGS_|RANLIBFLAGS_|LDFLAGS_|ASFLAGS_)/) {
                bad = 1
            } else if (u ~ /^CARGO_TARGET_/ && u != "CARGO_TARGET_DIR") {
                bad = 1
            } else if (u ~ /^(CARGO_ALIAS_|CARGO_PATCH_|CARGO_SOURCE_|CARGO_ENV_|CARGO_UNSTABLE_|CARGO_PROFILE_|CARGO_CREDENTIAL_ALIAS_|LOOM_|XTASK_BUILD_)/) {
                bad = 1
            } else if (u ~ /^CARGO_REGISTRIES_/) {
                if (!(u == "CARGO_REGISTRIES_CRATES_IO_PROTOCOL" && (t == "sparse" || t == "git"))) {
                    bad = 1
                }
            }
            if (bad) {
                printf "forbidden ambient environment variable `%s` is set before invoking Cargo\n", k
            }
        }
    }')"
    if [ -n "$ENV_VIOLATIONS" ]; then
        OLD_IFS="$IFS"
        IFS='
'
        for line in $ENV_VIOLATIONS; do
            [ -n "$line" ] && fail_msg "$line"
        done
        IFS="$OLD_IFS"
    fi

    if [ -n "${RUSTUP_TOOLCHAIN:-}" ]; then
        TC_TRIMMED="$(printf '%s' "$RUSTUP_TOOLCHAIN" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        if [ -n "$TC_TRIMMED" ] && ! is_safe_segment_sh "$TC_TRIMMED"; then
            fail_msg "RUSTUP_TOOLCHAIN \`$RUSTUP_TOOLCHAIN\` must be a safe single toolchain name (paths and directory separators are forbidden)"
        fi
    fi

    # 2. Platform-exact home base resolution (USERPROFILE ONLY on Windows, HOME ONLY on Unix).
    if [ "$IS_WINDOWS_SH" -eq 1 ]; then
        HOME_BASE="${USERPROFILE:-}"
        HOME_VAR_LABEL="USERPROFILE"
    else
        HOME_BASE="${HOME:-}"
        HOME_VAR_LABEL="HOME"
    fi

    resolve_and_validate_home_dir() {
        var_label="$1"
        explicit_val="$2"
        default_sub="$3"
        out_dir=""
        if [ -n "$explicit_val" ]; then
            if ! is_strict_abs_sh "$explicit_val"; then
                fail_msg "$var_label \`$explicit_val\` must be an absolute path (relative or drive-relative $var_label is forbidden)"
                return 0
            fi
            out_dir="$(to_posix_path_sh "$explicit_val")"
        else
            if [ -z "$HOME_BASE" ]; then
                fail_msg "unable to resolve $var_label (neither $var_label nor $HOME_VAR_LABEL is set)"
                return 0
            elif ! is_strict_abs_sh "$HOME_BASE"; then
                fail_msg "$HOME_VAR_LABEL \`$HOME_BASE\` must be an absolute path to resolve $var_label"
                return 0
            fi
            out_dir="$(join_path_sh "$(to_posix_path_sh "$HOME_BASE")" "$default_sub")"
        fi

        if [ -L "$out_dir" ]; then
            fail_msg "$var_label \`$out_dir\` must not be a symlink or junction"
        elif [ -e "$out_dir" ] && [ ! -d "$out_dir" ]; then
            fail_msg "$var_label \`$out_dir\` is not a directory"
        fi
        if is_within_repo_sh "$out_dir"; then
            fail_msg "$var_label \`$out_dir\` must not reside inside workspace root \`$REPO_ROOT\`"
        fi
        RESOLVED_HOME_DIR="$out_dir"
    }

    validate_cargo_bin_dir_sh() {
        c_dir="$1"
        src_l="$2"
        c_bin="$(join_path_sh "$c_dir" "bin")"
        if [ -L "$c_bin" ]; then
            fail_msg "$src_l bin directory \`$c_bin\` must not be a symlink or junction"
            return 0
        fi
        if is_within_repo_sh "$c_bin"; then
            fail_msg "$src_l bin directory \`$c_bin\` must not resolve inside workspace root \`$REPO_ROOT\`"
            return 0
        fi
        if [ ! -e "$c_bin" ]; then
            return 0
        fi
        if [ ! -d "$c_bin" ]; then
            fail_msg "$src_l bin path \`$c_bin\` must be a directory"
            return 0
        fi
        c_bin_real="$(CDPATH= cd -P -- "$c_bin" && pwd -P)"
        c_bin_real_cmp="$(norm_cmp_path_sh "$c_bin_real")"
        if is_within_repo_sh "$c_bin_real"; then
            fail_msg "$src_l bin directory \`$c_bin\` must not resolve inside workspace root \`$REPO_ROOT\`"
            return 0
        fi
        if [ "$IS_WINDOWS_SH" -eq 1 ]; then
            RUSTUP_LIST="rustup.exe rustup"
            PROXY_LIST="cargo.exe cargo rustc.exe rustc"
        else
            RUSTUP_LIST="rustup"
            PROXY_LIST="cargo rustc"
        fi
        for rn in $RUSTUP_LIST; do
            rp="$(join_path_sh "$c_bin" "$rn")"
            if [ -L "$rp" ]; then
                fail_msg "$src_l binary \`$rp\` must not be a symlink or junction"
            elif [ -e "$rp" ]; then
                if [ ! -f "$rp" ]; then
                    fail_msg "$src_l binary \`$rp\` must be a regular file"
                elif is_within_repo_sh "$rp"; then
                    fail_msg "$src_l binary \`$rp\` must not resolve inside workspace root \`$REPO_ROOT\`"
                fi
            fi
        done
        for pn in $PROXY_LIST; do
            pp="$(join_path_sh "$c_bin" "$pn")"
            if [ -L "$pp" ]; then
                if [ ! -e "$pp" ]; then
                    fail_msg "$src_l proxy \`$pp\` is a broken symlink/junction"
                    continue
                fi
                if command -v realpath >/dev/null 2>&1; then
                    pp_real="$(realpath -- "$pp" 2>/dev/null || true)"
                elif command -v readlink >/dev/null 2>&1; then
                    pp_real="$(readlink -f -- "$pp" 2>/dev/null || true)"
                else
                    pp_real=""
                fi
                if [ -z "$pp_real" ]; then
                    fail_msg "$src_l proxy \`$pp\` symlink could not be canonicalized"
                    continue
                fi
                pp_real_posix="$(to_posix_path_sh "$pp_real")"
                if is_within_repo_sh "$pp_real_posix"; then
                    fail_msg "$src_l proxy \`$pp\` must not resolve inside workspace root \`$REPO_ROOT\`"
                    continue
                fi
                if [ ! -f "$pp_real_posix" ] || [ -L "$pp_real_posix" ]; then
                    fail_msg "$src_l proxy \`$pp\` symlink target \`$pp_real_posix\` must be an existing regular non-symlink file"
                    continue
                fi
                pp_parent="$(dirname -- "$pp_real_posix")"
                if [ ! -d "$pp_parent" ]; then
                    fail_msg "$src_l proxy \`$pp\` symlink target parent \`$pp_parent\` is not a directory"
                    continue
                fi
                pp_parent_real="$(CDPATH= cd -P -- "$pp_parent" && pwd -P)"
                if [ "$(norm_cmp_path_sh "$pp_parent_real")" != "$c_bin_real_cmp" ]; then
                    fail_msg "$src_l proxy \`$pp\` symlink escapes \`$c_bin\` (resolves to \`$pp_real_posix\`)"
                fi
            elif [ -e "$pp" ]; then
                if [ ! -f "$pp" ]; then
                    fail_msg "$src_l proxy \`$pp\` must be a regular file"
                elif is_within_repo_sh "$pp"; then
                    fail_msg "$src_l proxy \`$pp\` must not resolve inside workspace root \`$REPO_ROOT\`"
                fi
            fi
        done
    }

    RESOLVED_HOME_DIR=""
    resolve_and_validate_home_dir "CARGO_HOME" "${CARGO_HOME:-}" ".cargo"
    CARGO_HOME_DIR="$RESOLVED_HOME_DIR"
    CARGO_HOME_REAL=""
    if [ -n "$CARGO_HOME_DIR" ] && [ ! -L "$CARGO_HOME_DIR" ] && [ -d "$CARGO_HOME_DIR" ]; then
        CARGO_HOME_REAL="$(CDPATH= cd -P -- "$CARGO_HOME_DIR" && pwd -P)"
        validate_cargo_bin_dir_sh "$CARGO_HOME_DIR" "CARGO_HOME"
    elif [ -n "$CARGO_HOME_DIR" ]; then
        CARGO_HOME_REAL="$(strip_trailing_slashes "$CARGO_HOME_DIR")"
    fi
    CARGO_HOME_CMP="$(norm_cmp_path_sh "$CARGO_HOME_REAL")"

    # Always validate non-empty platform home (`USERPROFILE` on Windows, `HOME` on Unix)
    # and `<home>/.cargo/bin` even when `CARGO_HOME` and `RUSTUP_HOME` are explicitly set.
    if [ -n "$HOME_BASE" ]; then
        if ! is_strict_abs_sh "$HOME_BASE"; then
            fail_msg "$HOME_VAR_LABEL \`$HOME_BASE\` must be an absolute path (relative, '..' or verbatim/device paths are forbidden)"
        else
            PH_POSIX="$(to_posix_path_sh "$HOME_BASE")"
            if [ -L "$PH_POSIX" ]; then
                fail_msg "$HOME_VAR_LABEL \`$PH_POSIX\` must not be a symlink or junction"
            elif is_within_repo_sh "$PH_POSIX"; then
                fail_msg "$HOME_VAR_LABEL \`$PH_POSIX\` must not reside inside workspace root \`$REPO_ROOT\`"
            elif [ -e "$PH_POSIX" ] && [ ! -d "$PH_POSIX" ]; then
                fail_msg "$HOME_VAR_LABEL \`$PH_POSIX\` is not a directory"
            elif [ -d "$PH_POSIX" ]; then
                HOME_DOT_CARGO="$(join_path_sh "$PH_POSIX" ".cargo")"
                HOME_DOT_CARGO_CMP="$(norm_cmp_path_sh "$HOME_DOT_CARGO")"
                CARGO_HOME_DIR_CMP="$(norm_cmp_path_sh "${CARGO_HOME_DIR:-}")"
                if [ "$HOME_DOT_CARGO_CMP" != "$CARGO_HOME_DIR_CMP" ] && [ "$HOME_DOT_CARGO_CMP" != "$CARGO_HOME_CMP" ]; then
                    if [ -L "$HOME_DOT_CARGO" ]; then
                        fail_msg "$HOME_VAR_LABEL fallback Cargo directory \`$HOME_DOT_CARGO\` must not be a symlink or junction"
                    elif is_within_repo_sh "$HOME_DOT_CARGO"; then
                        fail_msg "$HOME_VAR_LABEL fallback Cargo directory \`$HOME_DOT_CARGO\` must not reside inside workspace root \`$REPO_ROOT\`"
                    elif [ -e "$HOME_DOT_CARGO" ] && [ ! -d "$HOME_DOT_CARGO" ]; then
                        fail_msg "$HOME_VAR_LABEL fallback Cargo path \`$HOME_DOT_CARGO\` is not a directory"
                    elif [ -d "$HOME_DOT_CARGO" ]; then
                        validate_cargo_bin_dir_sh "$HOME_DOT_CARGO" "$HOME_VAR_LABEL fallback .cargo"
                    fi
                fi
            fi
        fi
    fi

    RESOLVED_HOME_DIR=""
    resolve_and_validate_home_dir "RUSTUP_HOME" "${RUSTUP_HOME:-}" ".rustup"
    RUSTUP_HOME_DIR="$RESOLVED_HOME_DIR"

    check_single_rustup_tc_dir_sh() {
        tc_entry="$1"
        src_label="$2"
        if [ -L "$tc_entry" ]; then
            fail_msg "rustup toolchain entry \`$tc_entry\` (from $src_label) must not be a symlink or junction"
            return 0
        fi
        if is_within_repo_sh "$tc_entry"; then
            fail_msg "rustup toolchain entry \`$tc_entry\` (from $src_label) must not resolve inside workspace root \`$REPO_ROOT\`"
            return 0
        fi
        if [ ! -e "$tc_entry" ]; then
            return 0
        fi
        if [ ! -d "$tc_entry" ]; then
            fail_msg "rustup toolchain entry \`$tc_entry\` (from $src_label) must be a directory"
            return 0
        fi
        tc_bin="$(join_path_sh "$tc_entry" "bin")"
        if [ -L "$tc_bin" ]; then
            fail_msg "rustup toolchain bin directory \`$tc_bin\` (from $src_label) must not be a symlink or junction"
            return 0
        fi
        if is_within_repo_sh "$tc_bin"; then
            fail_msg "rustup toolchain bin directory \`$tc_bin\` (from $src_label) must not resolve inside workspace root \`$REPO_ROOT\`"
            return 0
        fi
        if [ ! -e "$tc_bin" ]; then
            return 0
        fi
        if [ ! -d "$tc_bin" ]; then
            fail_msg "rustup toolchain bin path \`$tc_bin\` (from $src_label) must be a directory"
            return 0
        fi
        if [ "$IS_WINDOWS_SH" -eq 1 ]; then
            BIN_LIST="cargo.exe cargo rustc.exe rustc"
        else
            BIN_LIST="cargo rustc"
        fi
        for bn in $BIN_LIST; do
            bp="$(join_path_sh "$tc_bin" "$bn")"
            if [ -L "$bp" ]; then
                fail_msg "rustup toolchain binary \`$bp\` (from $src_label) must not be a symlink or junction"
            elif [ -e "$bp" ]; then
                if [ ! -f "$bp" ]; then
                    fail_msg "rustup toolchain binary \`$bp\` (from $src_label) must be a regular file"
                elif is_within_repo_sh "$bp"; then
                    fail_msg "rustup toolchain binary \`$bp\` (from $src_label) must not resolve inside workspace root \`$REPO_ROOT\`"
                fi
            fi
        done
    }

    check_rustup_tc_entry_sh() {
        tc_dir="$1"
        tc_name="$2"
        src_label="$3"
        if ! is_safe_segment_sh "$tc_name"; then
            fail_msg "$src_label \`$tc_name\` must be a safe single toolchain name"
            return 0
        fi
        if [ -n "$tc_dir" ]; then
            tc_exact="$(join_path_sh "$tc_dir" "$tc_name")"
            check_single_rustup_tc_dir_sh "$tc_exact" "$src_label"
            if [ -d "$tc_dir" ]; then
                if [ "$IS_WINDOWS_SH" -eq 1 ]; then
                    tc_cmp="$(printf '%s' "$tc_name" | tr '[:upper:]' '[:lower:]')"
                else
                    tc_cmp="$tc_name"
                fi
                for child in "$tc_dir"/*; do
                    [ -e "$child" ] || [ -L "$child" ] || continue
                    c_base="$(basename -- "$child")"
                    if [ "$IS_WINDOWS_SH" -eq 1 ]; then
                        c_cmp="$(printf '%s' "$c_base" | tr '[:upper:]' '[:lower:]')"
                    else
                        c_cmp="$c_base"
                    fi
                    case "$c_cmp" in
                        "$tc_cmp"-*|"$tc_cmp".*)
                            check_single_rustup_tc_dir_sh "$child" "$src_label"
                            ;;
                    esac
                done
            fi
        fi
    }

    if [ -n "$RUSTUP_HOME_DIR" ] && [ ! -L "$RUSTUP_HOME_DIR" ] && [ -d "$RUSTUP_HOME_DIR" ]; then
        TC_DIR="$(join_path_sh "$RUSTUP_HOME_DIR" "toolchains")"
        VALID_TC_DIR=""
        if [ -L "$TC_DIR" ]; then
            fail_msg "rustup toolchains directory \`$TC_DIR\` must not be a symlink or junction"
        elif [ -e "$TC_DIR" ] && [ ! -d "$TC_DIR" ]; then
            fail_msg "rustup toolchains path \`$TC_DIR\` is not a directory"
        elif [ -d "$TC_DIR" ]; then
            VALID_TC_DIR="$TC_DIR"
            if [ -n "${RUSTUP_TOOLCHAIN:-}" ]; then
                TC_TRIMMED="$(printf '%s' "$RUSTUP_TOOLCHAIN" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
                if [ -n "$TC_TRIMMED" ] && is_safe_segment_sh "$TC_TRIMMED"; then
                    check_rustup_tc_entry_sh "$VALID_TC_DIR" "$TC_TRIMMED" "RUSTUP_TOOLCHAIN"
                fi
            fi
        fi
        SETTINGS_FILE="$(join_path_sh "$RUSTUP_HOME_DIR" "settings.toml")"
        if [ -L "$SETTINGS_FILE" ]; then
            fail_msg "rustup settings file \`$SETTINGS_FILE\` must not be a symlink"
        elif [ -e "$SETTINGS_FILE" ] && [ ! -f "$SETTINGS_FILE" ]; then
            fail_msg "rustup settings path \`$SETTINGS_FILE\` must be a regular file"
        elif [ -f "$SETTINGS_FILE" ]; then
            # Strict fail-closed positive closed grammar for rustup `settings.toml` under no-Python fallback.
            SETTINGS_TCS="$(awk '
            BEGIN { sec = ""; bad = 0 }
            {
                line = $0
                sub(/\r$/, "", line)
                sub(/^[ \t]+/, "", line)
                sub(/[ \t]+$/, "", line)
                if (line == "" || substr(line, 1, 1) == "#") next
                if (line ~ /^\[[ \t]*(overrides|telemetry)[ \t]*\]([ \t]*#.*)?$/) {
                    sec = line
                    sub(/^\[[ \t]*/, "", sec)
                    sub(/[ \t]*\].*$/, "", sec)
                    next
                }
                if (sec == "") {
                    if (line ~ /^default_toolchain[ \t]*=[ \t]*("[^"\\#]*"|\047[^\047#]*\047)([ \t]*#.*)?$/) {
                        v = line
                        sub(/^default_toolchain[ \t]*=[ \t]*/, "", v)
                        hash = index(v, "#")
                        if (hash > 0) v = substr(v, 1, hash - 1)
                        sub(/[ \t]+$/, "", v)
                        val = substr(v, 2, length(v) - 2)
                        if (val != "") printf "default_toolchain|%s\n", val
                        next
                    }
                    if (line ~ /^default_host_triple[ \t]*=[ \t]*("[^"\\#]*"|\047[^\047#]*\047)([ \t]*#.*)?$/) {
                        v = line
                        sub(/^default_host_triple[ \t]*=[ \t]*/, "", v)
                        hash = index(v, "#")
                        if (hash > 0) v = substr(v, 1, hash - 1)
                        sub(/[ \t]+$/, "", v)
                        val = substr(v, 2, length(v) - 2)
                        if (val != "") printf "default_host_triple|%s\n", val
                        next
                    }
                    if (line ~ /^(version|profile|auto_self_update)[ \t]*=[ \t]*("[^"\\#]*"|\047[^\047#]*\047)([ \t]*#.*)?$/) {
                        next
                    }
                    if (line ~ /^telemetry[ \t]*=[ \t]*(true|false)([ \t]*#.*)?$/) {
                        next
                    }
                } else if (sec == "overrides") {
                    if (line ~ /^(\047[^\047]+\047|"([^"\\]|\\\\)+")[ \t]*=[ \t]*("[^"\\#]*"|\047[^\047#]*\047)([ \t]*#.*)?$/) {
                        v = line
                        sub(/^(\047[^\047]+\047|"([^"\\]|\\\\)+")[ \t]*=[ \t]*/, "", v)
                        hash = index(v, "#")
                        if (hash > 0) v = substr(v, 1, hash - 1)
                        sub(/[ \t]+$/, "", v)
                        val = substr(v, 2, length(v) - 2)
                        printf "overrides|%s\n", val
                        next
                    }
                } else if (sec == "telemetry") {
                    if (line ~ /^[A-Za-z0-9_-]+[ \t]*=[ \t]*("[^"\\#]*"|\047[^\047#]*\047|true|false|[0-9]+)([ \t]*#.*)?$/) {
                        next
                    }
                }
                printf "ERR|contains forbidden or unsupported TOML syntax under no-Python fallback (install Python 3.11+ for full TOML parsing): `%s`\n", line
                bad = 1
                exit 0
            }
            ' "$SETTINGS_FILE")"
            if [ -n "$SETTINGS_TCS" ]; then
                OLD_IFS="$IFS"
                IFS='
'
                for rec in $SETTINGS_TCS; do
                    tag="${rec%%|*}"
                    val="${rec#*|}"
                    if [ "$tag" = "ERR" ]; then
                        fail_msg "rustup settings \`$SETTINGS_FILE\` $val"
                    elif [ "$tag" = "default_host_triple" ]; then
                        if ! is_safe_segment_sh "$val"; then
                            fail_msg "rustup settings \`$SETTINGS_FILE\` default_host_triple \`$val\` must be a safe single triple name"
                        fi
                    else
                        check_rustup_tc_entry_sh "$VALID_TC_DIR" "$val" "settings.toml $tag"
                    fi
                done
                IFS="$OLD_IFS"
            fi
        fi
    fi

    inspect_rust_toolchain_override_dir_sh() {
        dir_p="$1"
        scope_l="$2"
        for rt_name in rust-toolchain rust-toolchain.toml; do
            cand="$(join_path_sh "$dir_p" "$rt_name")"
            if [ -e "$cand" ] || [ -L "$cand" ]; then
                fail_msg "$scope_l \`$dir_p\` contains forbidden rustup override file \`$rt_name\`"
            fi
        done
    }

    inspect_rust_toolchain_override_dir_sh "$REPO_ROOT" "workspace root"
    if [ "$REPO_ROOT_LOGICAL_CMP" != "$REPO_ROOT_CMP" ]; then
        inspect_rust_toolchain_override_dir_sh "$REPO_ROOT_LOGICAL" "logical workspace root"
    fi

    # 3. Validate repo `.cargo/` directory, exact single entry `config.toml`, and exact canonical template.
    if [ -L "$REPO_ROOT/.cargo" ] || [ ! -d "$REPO_ROOT/.cargo" ]; then
        fail_msg "repo Cargo config directory \`$REPO_ROOT/.cargo\` is missing or is a symlink"
    else
        for entry in "$REPO_ROOT/.cargo"/* "$REPO_ROOT/.cargo"/.[!.]* "$REPO_ROOT/.cargo"/..?*; do
            [ -e "$entry" ] || [ -L "$entry" ] || continue
            base="$(basename -- "$entry")"
            if [ "$base" != "config.toml" ]; then
                fail_msg "repo Cargo config directory \`$REPO_ROOT/.cargo\` contains unexpected or shadowing entry \`$base\` (only exact \`config.toml\` is permitted)"
            fi
        done
    fi
    if [ -L "$REPO_ROOT/.cargo/config.toml" ] || [ ! -f "$REPO_ROOT/.cargo/config.toml" ] || [ -e "$REPO_ROOT/.cargo/config" ] || [ -L "$REPO_ROOT/.cargo/config" ]; then
        fail_msg "repo .cargo/config.toml missing, symlinked, or shadowed by legacy .cargo/config"
    else
        EXPECTED_REPO_CFG='[alias]
xtask = "run --locked --package xtask --"

[build]
rustc-wrapper = ""
rustc-workspace-wrapper = ""
rustflags = ""
rustdocflags = ""

[target.'\''cfg(all())'\'']
rustflags = ""'
        ACTUAL_REPO_CFG="$(tr -d '\r' < "$REPO_ROOT/.cargo/config.toml")"
        if [ "$ACTUAL_REPO_CFG" != "$EXPECTED_REPO_CFG" ]; then
            fail_msg "repo Cargo config \`$REPO_ROOT/.cargo/config.toml\` does not match required lock template (install Python 3.11+ or restore exact \`.cargo/config.toml\`)"
        fi
    fi

    # 4. Validate `$CARGO_HOME/config{,.toml}` using the strict 3-form positive closed grammar in POSIX awk.
    validate_ambient_toml_fallback() {
        cfg_file="$1"
        err_out="$(awk -v cfg_path="$cfg_file" '
        BEGIN {
            allowed_sec["build"] = 1
            allowed_sec["env"] = 1
            allowed_sec["net"] = 1
            allowed_sec["term"] = 1
            allowed_sec["http"] = 1
            allowed_sec["alias"] = 1

            allowed_wrap["\"\""] = 1
            allowed_wrap["\"kache\""] = 1
            allowed_wrap["\"sccache\""] = 1
            allowed_wrap["\"ccache\""] = 1
            allowed_wrap["\047\047"] = 1
            allowed_wrap["\047kache\047"] = 1
            allowed_wrap["\047sccache\047"] = 1
            allowed_wrap["\047ccache\047"] = 1

            forb_alias["clippy"] = 1
            forb_alias["cargo-clippy"] = 1
            forb_alias["check"] = 1
            forb_alias["test"] = 1
            forb_alias["metadata"] = 1
            forb_alias["tree"] = 1
            forb_alias["xtask"] = 1
            forb_alias["build"] = 1
            forb_alias["run"] = 1
            forb_alias["rustc"] = 1
            forb_alias["fmt"] = 1
            forb_alias["c"] = 1
            forb_alias["t"] = 1
            forb_alias["b"] = 1
            forb_alias["r"] = 1

            forb_env["PATH"] = 1
            forb_env["RUSTUP_HOME"] = 1
            forb_env["CARGO_HOME"] = 1
            forb_env["RUSTFLAGS"] = 1
            forb_env["RUSTDOCFLAGS"] = 1
            forb_env["RUSTC"] = 1
            forb_env["RUSTDOC"] = 1
            forb_env["RUSTC_WRAPPER"] = 1
            forb_env["RUSTC_WORKSPACE_WRAPPER"] = 1
            forb_env["RUSTC_BOOTSTRAP"] = 1
            forb_env["RUSTUP_TOOLCHAIN"] = 1
            forb_env["CLIPPY_CONF_DIR"] = 1
            forb_env["CARGO"] = 1
            forb_env["RX_MSRV_TOOLCHAIN"] = 1
            forb_env["LD_PRELOAD"] = 1
            forb_env["LD_LIBRARY_PATH"] = 1
            forb_env["DYLD_INSERT_LIBRARIES"] = 1
            forb_env["DYLD_LIBRARY_PATH"] = 1
            forb_env["DYLD_FORCE_FLAT_NAMESPACE"] = 1

            native_stem["CC"] = 1; native_stem["CXX"] = 1; native_stem["AR"] = 1
            native_stem["LD"] = 1; native_stem["AS"] = 1; native_stem["RANLIB"] = 1
            native_stem["NM"] = 1; native_stem["STRIP"] = 1; native_stem["OBJCOPY"] = 1
            native_stem["DLLTOOL"] = 1; native_stem["NVCC"] = 1; native_stem["CC_MASM_ASM"] = 1
            native_stem["CXXSTDLIB"] = 1
            native_stem["CFLAGS"] = 1; native_stem["CXXFLAGS"] = 1; native_stem["CPPFLAGS"] = 1
            native_stem["ARFLAGS"] = 1; native_stem["RANLIBFLAGS"] = 1
            native_stem["LDFLAGS"] = 1; native_stem["ASFLAGS"] = 1

            native_extra["LINK"] = 1; native_extra["_LINK_"] = 1
            native_extra["CROSS_COMPILE"] = 1; native_extra["RUSTC_LINKER"] = 1
            native_extra["CRATE_CC_NO_DEFAULTS"] = 1; native_extra["COMPILER_PATH"] = 1
            native_extra["GCC_EXEC_PREFIX"] = 1; native_extra["CCC_OVERRIDE_OPTIONS"] = 1
            native_extra["CL"] = 1; native_extra["_CL_"] = 1

            section = ""
            bad = 0
        }
        {
            line = $0
            sub(/\r$/, "", line)
            sub(/^[ \t]+/, "", line)
            sub(/[ \t]+$/, "", line)
            if (line == "" || substr(line, 1, 1) == "#") next

            if (line ~ /^\[[ \t]*[A-Za-z0-9_-]+[ \t]*\]([ \t]*#.*)?$/) {
                sec = line
                sub(/^\[[ \t]*/, "", sec)
                sub(/[ \t]*\].*$/, "", sec)
                if (!(sec in allowed_sec)) {
                    printf "ambient Cargo config `%s` contains forbidden or unsupported section `[%s]` under no-Python fallback\n", cfg_path, sec
                    bad = 1
                    exit 1
                }
                section = sec
                next
            }

            if (section != "" && line ~ /^[A-Za-z0-9_-]+[ \t]*=[ \t]*("[^"\\#]*"|\047[^\047#]*\047|true|false|[0-9]+)([ \t]*#.*)?$/) {
                eq = index(line, "=")
                k = substr(line, 1, eq - 1)
                sub(/[ \t]+$/, "", k)
                v = substr(line, eq + 1)
                sub(/^[ \t]+/, "", v)
                hash = index(v, "#")
                if (hash > 0) {
                    v = substr(v, 1, hash - 1)
                }
                sub(/[ \t]+$/, "", v)
                q = substr(v, 1, 1)
                is_str = (q == "\"" || q == "\047")

                if (section == "build") {
                    if (k == "rustc-wrapper") {
                        if (!(v in allowed_wrap)) {
                            printf "ambient Cargo config `%s` `[build].rustc-wrapper` value `%s` is not allowlisted\n", cfg_path, v
                            bad = 1
                            exit 1
                        }
                    } else if (k == "jobs" && v ~ /^[0-9]+$/) {
                        next
                    } else if ((k == "incremental" || k == "pipelining") && (v == "true" || v == "false")) {
                        next
                    } else if (k == "target-dir" && is_str) {
                        next
                    } else {
                        printf "ambient Cargo config `%s` `[build].%s` is forbidden or unsupported under no-Python fallback\n", cfg_path, k
                        bad = 1
                        exit 1
                    }
                } else if (section == "env") {
                    u = toupper(k)
                    if (!is_str) {
                        printf "ambient Cargo config `%s` `[env].%s` must be a simple string under no-Python fallback\n", cfg_path, k
                        bad = 1
                        exit 1
                    }
                    unq = substr(v, 2, length(v) - 2)
                    sub(/^[ \t]+/, "", unq)
                    sub(/[ \t]+$/, "", unq)
                    env_bad = 0
                    if (u == "CC_KNOWN_WRAPPER_CUSTOM") {
                        if (!(unq == "" || unq == "kache" || unq == "sccache" || unq == "ccache")) {
                            env_bad = 1
                        }
                    } else if ((u in forb_env) || (u in native_stem) || (u in native_extra)) {
                        env_bad = 1
                    } else if (u ~ /^HOST_/ && (substr(u, 6) in native_stem)) {
                        env_bad = 1
                    } else if (u ~ /^TARGET_/ && (substr(u, 8) in native_stem)) {
                        env_bad = 1
                    } else if (u ~ /^(CARGO_|LOOM_|RUSTC_|RUSTUP_|XTASK_BUILD_|CC_|CXX_|CXXSTDLIB_|AR_|LD_|AS_|RANLIB_|NM_|STRIP_|NVCC_|DLLTOOL_|OBJCOPY_|CFLAGS_|CXXFLAGS_|CPPFLAGS_|ARFLAGS_|RANLIBFLAGS_|LDFLAGS_|ASFLAGS_)/) {
                        env_bad = 1
                    }
                    if (env_bad) {
                        printf "ambient Cargo config `%s` `[env].%s` is forbidden\n", cfg_path, k
                        bad = 1
                        exit 1
                    }
                } else if (section == "alias") {
                    if (!is_str) {
                        printf "ambient Cargo config `%s` `[alias].%s` must be a simple string under no-Python fallback\n", cfg_path, k
                        bad = 1
                        exit 1
                    } else if (tolower(k) in forb_alias) {
                        printf "ambient Cargo config `%s` `[alias].%s` shadows protected Cargo subcommand\n", cfg_path, k
                        bad = 1
                        exit 1
                    }
                }
                next
            }

            printf "ambient Cargo config `%s` contains forbidden or unsupported TOML syntax under no-Python fallback (install Python 3.11+ for full TOML parsing): `%s`\n", cfg_path, line
            bad = 1
            exit 1
        }
        END {
            if (bad) exit 1
        }
        ' "$cfg_file")" || {
            if [ -n "$err_out" ]; then
                fail_msg "$err_out"
            else
                fail_msg "ambient Cargo config \`$cfg_file\` failed no-Python fallback validation"
            fi
        }
    }

    if [ -n "$CARGO_HOME_DIR" ] && [ ! -L "$CARGO_HOME_DIR" ] && [ -d "$CARGO_HOME_DIR" ]; then
        for entry in "$CARGO_HOME_DIR"/*; do
            [ -e "$entry" ] || [ -L "$entry" ] || continue
            base="$(basename -- "$entry")"
            lower="$(printf '%s' "$base" | tr '[:upper:]' '[:lower:]')"
            if [ "$lower" != "config.toml" ] && [ "$lower" != "config" ]; then
                continue
            fi
            if [ -L "$entry" ]; then
                fail_msg "ambient Cargo config \`$entry\` must not be a symlink"
            elif [ -f "$entry" ]; then
                validate_ambient_toml_fallback "$entry"
            fi
        done
    fi

    # 5. Reject any ancestor `rust-toolchain{,.toml}` and `.cargo/config{,.toml}` strictly above
    #    BOTH canonical `REPO_ROOT` and logical `REPO_ROOT_LOGICAL`.
    SEEN_ANC_DIRS="|"
    walk_ancestors_sh() {
        CURSOR="$(dirname -- "$1")"
        while [ -n "$CURSOR" ]; do
            CUR_CMP="$(norm_cmp_path_sh "$CURSOR")"
            case "$SEEN_ANC_DIRS" in
                *"|$CUR_CMP|"*) ;;
                *)
                    SEEN_ANC_DIRS="${SEEN_ANC_DIRS}${CUR_CMP}|"
                    inspect_rust_toolchain_override_dir_sh "$CURSOR" "ancestor directory"
                    DOT_CARGO="$(join_path_sh "$CURSOR" ".cargo")"
                    SAME_AS_HOME=0
                    if [ -n "$CARGO_HOME_CMP" ]; then
                        if [ -d "$DOT_CARGO" ] && [ ! -L "$DOT_CARGO" ]; then
                            DOT_CARGO_REAL="$(CDPATH= cd -P -- "$DOT_CARGO" && pwd -P)"
                            [ "$(norm_cmp_path_sh "$DOT_CARGO_REAL")" = "$CARGO_HOME_CMP" ] && SAME_AS_HOME=1
                        elif [ "$(norm_cmp_path_sh "$DOT_CARGO")" = "$CARGO_HOME_CMP" ]; then
                            SAME_AS_HOME=1
                        fi
                    fi
                    if [ "$SAME_AS_HOME" -eq 0 ]; then
                        if [ -L "$DOT_CARGO" ]; then
                            fail_msg "ancestor Cargo config directory \`$DOT_CARGO\` must not be a symlink"
                        elif [ -d "$DOT_CARGO" ]; then
                            for entry in "$DOT_CARGO"/*; do
                                [ -e "$entry" ] || [ -L "$entry" ] || continue
                                base="$(basename -- "$entry")"
                                lower="$(printf '%s' "$base" | tr '[:upper:]' '[:lower:]')"
                                if [ "$lower" = "config.toml" ] || [ "$lower" = "config" ]; then
                                    fail_msg "ancestor Cargo config \`$entry\` is forbidden (install Python 3.11+ or remove ancestor config)"
                                fi
                            done
                        fi
                    fi
                    ;;
            esac
            PARENT="$(dirname -- "$CURSOR")"
            [ "$PARENT" = "$CURSOR" ] && break
            CURSOR="$PARENT"
        done
    }
    walk_ancestors_sh "$REPO_ROOT"
    if [ "$REPO_ROOT_LOGICAL_CMP" != "$REPO_ROOT_CMP" ]; then
        walk_ancestors_sh "$REPO_ROOT_LOGICAL"
    fi

    # 6. Verify resolved `cargo` executable does not reside inside workspace root.
    CARGO_BIN="$(command -v cargo 2>/dev/null || true)"
    if [ -z "$CARGO_BIN" ]; then
        fail_msg "unable to locate \`cargo\` executable on PATH"
    elif is_within_repo_sh "$CARGO_BIN"; then
        fail_msg "resolved cargo executable \`$CARGO_BIN\` must not reside inside workspace root \`$REPO_ROOT\`"
    fi

    if [ "$FAIL_COUNT" -gt 0 ]; then
        printf 'FAIL: pre-Cargo bootstrap gate aborted with %d violation(s) (ZERO cargo/rustc invocations)\n' "$FAIL_COUNT" >&2
        exit 1
    fi
fi

exec cargo run --locked --package xtask -- check-arch
