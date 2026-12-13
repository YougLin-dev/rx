use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Summary of host platform properties gathered offline without any network I/O.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformEnvironment {
    pub os: &'static str,
    pub arch: &'static str,
    pub cpu_count: usize,
    pub rx_home: Option<PathBuf>,
    pub shell: Option<ShellCandidate>,
    pub proxy_env_keys: Vec<String>,
    pub kernel_sandbox_v0_status: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellCandidate {
    pub name: String,
    pub path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryHealth {
    Ready(PathBuf),
    MissingWillCreate(PathBuf),
    NotADirectory(PathBuf),
    BrokenSymlink(PathBuf),
    Inaccessible { path: PathBuf, reason: String },
    Unresolvable,
}

impl PlatformEnvironment {
    pub fn probe_offline() -> Self {
        let cpu_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Self {
            os: env::consts::OS,
            arch: env::consts::ARCH,
            cpu_count,
            rx_home: resolve_rx_home(),
            shell: detect_default_shell(),
            proxy_env_keys: detect_proxy_env_keys(),
            kernel_sandbox_v0_status: "V0 Fail-Closed policy gate active (OS kernel sandbox enforcement ships in V1)",
        }
    }
}

fn non_empty_env_os(key: &str) -> Option<OsString> {
    match env::var_os(key) {
        Some(val) if !val.is_empty() => Some(val),
        _ => None,
    }
}

/// Resolves the `rx` home directory offline:
/// 1. `RX_HOME` environment variable (if set and non-empty)
/// 2. `$HOME/.rx` on Unix or `%USERPROFILE%\.rx` (fallback `%HOME%\.rx`) on Windows.
pub fn resolve_rx_home() -> Option<PathBuf> {
    if let Some(explicit) = non_empty_env_os("RX_HOME") {
        return Some(PathBuf::from(explicit));
    }

    #[cfg(windows)]
    {
        if let Some(profile) = non_empty_env_os("USERPROFILE") {
            return Some(PathBuf::from(profile).join(".rx"));
        }
        if let Some(home) = non_empty_env_os("HOME") {
            return Some(PathBuf::from(home).join(".rx"));
        }
        None
    }

    #[cfg(not(windows))]
    {
        if let Some(home) = non_empty_env_os("HOME") {
            return Some(PathBuf::from(home).join(".rx"));
        }
        None
    }
}

/// Walks existing ancestors of a missing `RX_HOME` path to ensure creation is actually possible.
/// Rejects paths beneath a regular file, symlink-to-file, broken symlink, inaccessible parent, or
/// nonexistent absolute root/volume (e.g. `<regular-file>/child` returns `NotFound` on Windows).
fn inspect_missing_path_ancestors(path: &Path) -> DirectoryHealth {
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            return DirectoryHealth::MissingWillCreate(path.to_path_buf());
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return match std::fs::metadata(ancestor) {
                        Ok(target_meta) if target_meta.is_dir() => {
                            DirectoryHealth::MissingWillCreate(path.to_path_buf())
                        }
                        Ok(_) => DirectoryHealth::NotADirectory(path.to_path_buf()),
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            DirectoryHealth::BrokenSymlink(path.to_path_buf())
                        }
                        Err(err) => DirectoryHealth::Inaccessible {
                            path: path.to_path_buf(),
                            reason: err.to_string(),
                        },
                    };
                }
                return if meta.is_dir() {
                    DirectoryHealth::MissingWillCreate(path.to_path_buf())
                } else {
                    DirectoryHealth::NotADirectory(path.to_path_buf())
                };
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
                return DirectoryHealth::NotADirectory(path.to_path_buf());
            }
            Err(err) => {
                return DirectoryHealth::Inaccessible {
                    path: path.to_path_buf(),
                    reason: err.to_string(),
                };
            }
        }
    }

    if path.is_absolute() {
        DirectoryHealth::Inaccessible {
            path: path.to_path_buf(),
            reason: String::from("no existing parent directory or volume root found"),
        }
    } else {
        DirectoryHealth::MissingWillCreate(path.to_path_buf())
    }
}

/// Inspects the resolved data directory strictly read-only without mutating disk state.
pub fn inspect_data_dir(rx_home: Option<&Path>) -> DirectoryHealth {
    let Some(path) = rx_home else {
        return DirectoryHealth::Unresolvable;
    };

    let lmeta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotADirectory => {
            return DirectoryHealth::NotADirectory(path.to_path_buf());
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return inspect_missing_path_ancestors(path);
        }
        Err(err) => {
            return DirectoryHealth::Inaccessible {
                path: path.to_path_buf(),
                reason: err.to_string(),
            };
        }
    };

    if lmeta.file_type().is_symlink() {
        match std::fs::metadata(path) {
            Ok(target_meta) if target_meta.is_dir() => {}
            Ok(_) => return DirectoryHealth::NotADirectory(path.to_path_buf()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return DirectoryHealth::BrokenSymlink(path.to_path_buf());
            }
            Err(err) => {
                return DirectoryHealth::Inaccessible {
                    path: path.to_path_buf(),
                    reason: err.to_string(),
                };
            }
        }
    } else if !lmeta.is_dir() {
        return DirectoryHealth::NotADirectory(path.to_path_buf());
    }

    match std::fs::read_dir(path) {
        Ok(_) => DirectoryHealth::Ready(path.to_path_buf()),
        Err(err) => DirectoryHealth::Inaccessible {
            path: path.to_path_buf(),
            reason: err.to_string(),
        },
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Searches absolute entries of `PATH` for an executable candidate without spawning subprocesses
/// and without ever resolving relative/empty entries against CWD.
pub fn find_executable_on_path(candidates: &[&str]) -> Option<ShellCandidate> {
    let path_var = env::var_os("PATH")?;
    find_executable_in_path_var(&path_var, candidates)
}

fn find_executable_in_path_var(path_var: &OsString, candidates: &[&str]) -> Option<ShellCandidate> {
    for candidate in candidates {
        for dir in env::split_paths(path_var) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            let full = dir.join(candidate);
            if is_executable_file(&full) {
                return Some(ShellCandidate {
                    name: String::from(*candidate),
                    path: full,
                });
            }
        }
    }
    None
}

/// Detects the default shell candidate on `PATH` without spawning any child process.
pub fn detect_default_shell() -> Option<ShellCandidate> {
    #[cfg(windows)]
    let candidates: &[&str] = &["pwsh.exe", "powershell.exe", "cmd.exe"];

    #[cfg(not(windows))]
    let candidates: &[&str] = &["sh", "bash", "zsh"];

    #[cfg(not(windows))]
    if let Some(shell_env) = non_empty_env_os("SHELL") {
        let p = PathBuf::from(&shell_env);
        if p.is_absolute() && is_executable_file(&p) {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| String::from("sh"));
            return Some(ShellCandidate { name, path: p });
        }
    }

    find_executable_on_path(candidates)
}

/// Lists names (NEVER values!) of configured proxy environment variables.
/// Deduplicates case-insensitively on Windows (retaining a deterministic display spelling)
/// and preserves exact case-sensitive variable names on Unix without copying values.
pub fn detect_proxy_env_keys() -> Vec<String> {
    extract_proxy_keys(env::vars_os())
}

fn extract_proxy_keys<I>(vars: I) -> Vec<String>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    extract_proxy_keys_with_mode(vars, cfg!(windows))
}

fn extract_proxy_keys_with_mode<I>(vars: I, case_insensitive: bool) -> Vec<String>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    if case_insensitive {
        let mut by_lower: BTreeMap<String, String> = BTreeMap::new();
        for (key, val) in vars {
            if val.is_empty() {
                continue;
            }
            let Some(key_str) = key.to_str() else {
                continue;
            };
            let lower = key_str.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "https_proxy" | "http_proxy" | "all_proxy" | "no_proxy"
            ) {
                let candidate = key_str.to_owned();
                by_lower
                    .entry(lower)
                    .and_modify(|existing| {
                        if candidate < *existing {
                            *existing = candidate.clone();
                        }
                    })
                    .or_insert(candidate);
            }
        }
        let mut keys: Vec<String> = by_lower.into_values().collect();
        keys.sort();
        keys
    } else {
        let mut keys = BTreeSet::new();
        for (key, val) in vars {
            if val.is_empty() {
                continue;
            }
            let Some(key_str) = key.to_str() else {
                continue;
            };
            if matches!(
                key_str,
                "https_proxy"
                    | "HTTPS_PROXY"
                    | "http_proxy"
                    | "HTTP_PROXY"
                    | "all_proxy"
                    | "ALL_PROXY"
                    | "no_proxy"
                    | "NO_PROXY"
            ) {
                keys.insert(key_str.to_owned());
            }
        }
        keys.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::{
        DirectoryHealth, extract_proxy_keys, extract_proxy_keys_with_mode,
        find_executable_in_path_var, inspect_data_dir,
    };

    #[test]
    fn extract_proxy_keys_ignores_empty_values_and_deduplicates_deterministically() {
        let vars = vec![
            (
                OsString::from("https_proxy"),
                OsString::from("http://secret1@127.0.0.1:8080"),
            ),
            (
                OsString::from("HTTPS_PROXY"),
                OsString::from("http://secret2@127.0.0.1:8080"),
            ),
            (OsString::from("HTTP_PROXY"), OsString::from("")),
            (OsString::from("NO_PROXY"), OsString::from("localhost")),
            (OsString::from("UNRELATED"), OsString::from("abc")),
        ];

        // Windows case-insensitive mode deduplicates regardless of input order, preferring uppercase.
        assert_eq!(
            extract_proxy_keys_with_mode(vars.clone(), true),
            vec![String::from("HTTPS_PROXY"), String::from("NO_PROXY")]
        );
        let reversed: Vec<_> = vars.iter().rev().cloned().collect();
        assert_eq!(
            extract_proxy_keys_with_mode(reversed, true),
            vec![String::from("HTTPS_PROXY"), String::from("NO_PROXY")]
        );

        // Unix case-sensitive mode preserves distinct-case proxy keys.
        assert_eq!(
            extract_proxy_keys_with_mode(vars.clone(), false),
            vec![
                String::from("HTTPS_PROXY"),
                String::from("NO_PROXY"),
                String::from("https_proxy"),
            ]
        );

        // Unix case-sensitive mode ignores non-standard mixed-case spellings (`HtTp_PrOxY`,
        // `Http_Proxy`), while Windows case-insensitive mode recognizes and deduplicates them.
        let mixed_case = vec![
            (
                OsString::from("HtTp_PrOxY"),
                OsString::from("http://127.0.0.1:8080"),
            ),
            (
                OsString::from("Http_Proxy"),
                OsString::from("http://127.0.0.1:8081"),
            ),
            (
                OsString::from("http_proxy"),
                OsString::from("http://127.0.0.1:8082"),
            ),
            (
                OsString::from("HTTPS_PROXY"),
                OsString::from("http://127.0.0.1:8443"),
            ),
        ];
        assert_eq!(
            extract_proxy_keys_with_mode(mixed_case.clone(), false),
            vec![String::from("HTTPS_PROXY"), String::from("http_proxy")]
        );
        assert_eq!(
            extract_proxy_keys_with_mode(mixed_case, true),
            vec![String::from("HTTPS_PROXY"), String::from("HtTp_PrOxY")]
        );

        // Default host mode matches `cfg!(windows)`.
        let host_keys = extract_proxy_keys(vars);
        if cfg!(windows) {
            assert_eq!(
                host_keys,
                vec![String::from("HTTPS_PROXY"), String::from("NO_PROXY")]
            );
        } else {
            assert_eq!(
                host_keys,
                vec![
                    String::from("HTTPS_PROXY"),
                    String::from("NO_PROXY"),
                    String::from("https_proxy"),
                ]
            );
        }
    }

    #[test]
    fn find_executable_skips_empty_and_relative_path_segments() {
        let relative = OsString::from(".;relative_dir;");
        assert!(find_executable_in_path_var(&relative, &["Cargo.toml"]).is_none());
    }

    #[test]
    fn inspect_data_dir_distinguishes_missing_file_and_unresolvable() {
        assert_eq!(inspect_data_dir(None), DirectoryHealth::Unresolvable);

        let missing = PathBuf::from(if cfg!(windows) {
            r"C:\rx-definitely-nonexistent-dir-987654321"
        } else {
            "/rx-definitely-nonexistent-dir-987654321"
        });
        assert_eq!(
            inspect_data_dir(Some(&missing)),
            DirectoryHealth::MissingWillCreate(missing)
        );

        // Paths nested beneath a regular file (`<file>/child` and `<file>/child/grandchild`)
        // cannot be created and MUST report `NotADirectory`, never `MissingWillCreate`.
        let unique = format!(
            "rx-platform-env-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let parent_file = dir.join("parent-file");
        assert!(std::fs::write(&parent_file, b"not-a-dir").is_ok());
        let child = parent_file.join("child");
        let grandchild = child.join("grandchild");
        assert_eq!(
            inspect_data_dir(Some(&child)),
            DirectoryHealth::NotADirectory(child)
        );
        assert_eq!(
            inspect_data_dir(Some(&grandchild)),
            DirectoryHealth::NotADirectory(grandchild)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
