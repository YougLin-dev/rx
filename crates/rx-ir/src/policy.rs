use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PermissionMode {
    Deny,
    Ask,
    Auto,
    AllowAll,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionPlacement {
    LocalHost,
    LocalSandbox,
    RemoteSandbox,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxRequirement {
    Disabled,
    BestEffort,
    Enforced,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkPolicy {
    DenyAll,
    LoopbackOnly,
    AllowList(Vec<String>),
    Unrestricted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub requirement: SandboxRequirement,
    pub writable_roots: Vec<String>,
    pub readable_roots: Vec<String>,
    pub network: NetworkPolicy,
}
