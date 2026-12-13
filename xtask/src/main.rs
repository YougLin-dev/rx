use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Result, bail};

mod ast_audit;
mod check_arch;
mod manifests;
mod metadata;
mod toolchain;

fn workspace_root() -> Result<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    match manifest_dir.parent() {
        Some(root) => Ok(root.to_path_buf()),
        None => bail!("unable to resolve workspace root from CARGO_MANIFEST_DIR"),
    }
}

fn run() -> Result<()> {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        bail!("usage: cargo xtask <check-arch>");
    };

    let root = workspace_root()?;
    match cmd.as_str() {
        "check-arch" => check_arch::run_check_arch(&root),
        other => bail!("unknown xtask command `{other}` (expected: check-arch)"),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask error: {err:#}");
            ExitCode::from(1)
        }
    }
}
