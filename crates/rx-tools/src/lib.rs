/// Model-family-adaptive edit protocol (never exposed simultaneously for the same model).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditProtocolKind {
    EditFile,
    ApplyPatch,
}

/// Core V0 builtin tool catalog (excluding mutually exclusive edit tool variant).
pub const V0_COMMON_TOOL_NAMES: &[&str] = &[
    "read_file",
    "glob_files",
    "grep_files",
    "write_file",
    "shell",
    "read_tool_result",
];

pub const fn edit_tool_name(kind: EditProtocolKind) -> &'static str {
    match kind {
        EditProtocolKind::EditFile => "edit_file",
        EditProtocolKind::ApplyPatch => "apply_patch",
    }
}
