use rx_ir::PermissionMode;

/// Stage 0 paths hard-denied even under `PermissionMode::AllowAll`.
pub const STAGE0_PROTECTED_TARGETS: &[&str] = &[
    "~/.rx/trust.json",
    "~/.rx/credentials",
    ".git/hooks",
    ".git/config",
    "~/.ssh",
];

/// Returns the Fail-Closed default permission mode for interactive (`Ask`) vs headless (`Deny`) runs.
pub const fn default_permission_mode(interactive: bool) -> PermissionMode {
    if interactive {
        PermissionMode::Ask
    } else {
        PermissionMode::Deny
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermissionPosture {
    pub interactive_default: PermissionMode,
    pub headless_default: PermissionMode,
    pub stage0_protected_count: usize,
    pub fail_closed_sandbox: bool,
}

pub const V0_PERMISSION_POSTURE: PermissionPosture = PermissionPosture {
    interactive_default: default_permission_mode(true),
    headless_default: default_permission_mode(false),
    stage0_protected_count: STAGE0_PROTECTED_TARGETS.len(),
    fail_closed_sandbox: true,
};
