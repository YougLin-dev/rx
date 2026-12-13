use std::path::{Path, PathBuf};

/// Hard safety limits for hierarchical `AGENTS.md` loading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkspaceLimits {
    pub agents_file_max_bytes: usize,
    pub agents_total_max_bytes: usize,
}

pub const DEFAULT_WORKSPACE_LIMITS: WorkspaceLimits = WorkspaceLimits {
    agents_file_max_bytes: 64 * 1024,
    agents_total_max_bytes: 128 * 1024,
};

/// Resolves the workspace root offline by walking ancestors for `.git`, falling back to `cwd`.
pub fn resolve_workspace_root(cwd: &Path) -> PathBuf {
    for ancestor in cwd.ancestors() {
        if ancestor.join(".git").exists() {
            return ancestor.to_path_buf();
        }
    }
    cwd.to_path_buf()
}
