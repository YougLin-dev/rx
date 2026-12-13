use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::ast_audit::discover_and_audit_workspace;
use crate::manifests::{
    SEALED_RX_API_FEATURES, resolve_cargo_home, validate_ambient_cargo_configs,
    validate_workspace_manifests,
};
use crate::metadata::{
    CargoMetadata, load_cargo_metadata, rx_api_extern_names, sleep_crate_extern_names,
    validate_external_manifest_provenance, validate_metadata_graph,
};
use crate::toolchain::{
    AuthenticToolchain, validate_ambient_env_vars, validate_compile_time_bootstrap_env,
};

const MIN_EXPECTED_LOOM_TESTS: usize = 10;

/// Captures an exact byte-for-byte snapshot of every regular file in the workspace (excluding
/// `.git`, `target`, `docs`, `node_modules`, `.agents`, `.claude`) and rejects any symlink.
/// Verified after every Cargo execution stage so build scripts or proc-macros cannot mutate
/// audited sources after Stage 3 (eliminates compile-time TOCTOU).
pub(crate) fn capture_workspace_snapshot(
    workspace_root: &Path,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut snapshot = BTreeMap::new();
    collect_workspace_snapshot(workspace_root, workspace_root, &mut snapshot)?;
    Ok(snapshot)
}

fn collect_workspace_snapshot(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let entries = fs::read_dir(dir)
        .with_context(|| format!("failed to scan `{}` for workspace snapshot", dir.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "failed to read directory entry under `{}` during snapshot",
                dir.display()
            )
        })?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        let file_type = entry
            .file_type()
            .with_context(|| format!("failed to inspect `{}` during snapshot", path.display()))?;
        if file_type.is_symlink() {
            bail!("symlink `{rel}` is forbidden inside workspace source/config tree");
        }
        if file_type.is_dir() {
            if dir == root
                && matches!(
                    name_str.as_ref(),
                    ".git" | "target" | "docs" | "node_modules" | ".agents" | ".claude"
                )
            {
                continue;
            }
            collect_workspace_snapshot(root, &path, out)?;
        } else if file_type.is_file() {
            let bytes = fs::read(&path)
                .with_context(|| format!("failed to read `{rel}` during workspace snapshot"))?;
            out.insert(rel, bytes);
        }
    }
    Ok(())
}

pub(crate) fn verify_workspace_snapshot_unchanged(
    workspace_root: &Path,
    baseline: &BTreeMap<String, Vec<u8>>,
    stage_label: &str,
) -> Vec<String> {
    let mut violations = Vec::new();
    let current = match capture_workspace_snapshot(workspace_root) {
        Ok(snap) => snap,
        Err(err) => {
            violations.push(format!(
                "workspace integrity snapshot after {stage_label} failed: {err}"
            ));
            return violations;
        }
    };

    for (path, orig_bytes) in baseline {
        match current.get(path) {
            None => violations.push(format!(
                "workspace file `{path}` was deleted during {stage_label} (build-time mutation is forbidden)"
            )),
            Some(now_bytes) if now_bytes != orig_bytes => violations.push(format!(
                "workspace file `{path}` was modified during {stage_label} (build-time source mutation is forbidden)"
            )),
            Some(_) => {}
        }
    }
    for path in current.keys() {
        if !baseline.contains_key(path) {
            violations.push(format!(
                "workspace file `{path}` was created during {stage_label} (build-time source generation into workspace is forbidden)"
            ));
        }
    }
    violations
}

pub(crate) fn run_check_arch(workspace_root: &Path) -> Result<()> {
    let mut violations = Vec::new();

    // Pre-flight Step 0: fail closed immediately on compile-time OR inherited runtime bootstrap
    // environment overrides (compiler wrappers, rustflags, target runners, Cargo source/alias
    // overrides, LOOM_* overrides).
    let mut env_errs = validate_compile_time_bootstrap_env();
    env_errs.extend(validate_ambient_env_vars(env::vars_os()));
    if !env_errs.is_empty() {
        eprintln!(
            "FAIL: detected {} ambient bootstrap environment violation(s):",
            env_errs.len()
        );
        for (idx, v) in env_errs.iter().enumerate() {
            eprintln!("  {}. {v}", idx + 1);
        }
        bail!(
            "architecture gate aborted due to {} ambient bootstrap environment violation(s)",
            env_errs.len()
        );
    }

    // Pre-flight Step 1: validate ambient `$CARGO_HOME/config{,.toml}` and ancestor `.cargo/config{,.toml}`
    // BEFORE invoking any toolchain binary so source replacement, subcommand aliases, target runners,
    // or hostile env overrides fail closed immediately.
    let cargo_home = resolve_cargo_home(workspace_root)?;
    let ambient_errs = validate_ambient_cargo_configs(workspace_root, &cargo_home);
    if !ambient_errs.is_empty() {
        eprintln!(
            "FAIL: detected {} ambient Cargo configuration violation(s):",
            ambient_errs.len()
        );
        for (idx, v) in ambient_errs.iter().enumerate() {
            eprintln!("  {}. {v}", idx + 1);
        }
        bail!(
            "architecture gate aborted due to {} ambient Cargo configuration violation(s)",
            ambient_errs.len()
        );
    }

    // Pre-flight Step 2: resolve and cross-authenticate a single sysroot-anchored toolchain
    // (`rustc`, `cargo`, `cargo-clippy`, `clippy-driver`) with ZERO ambient `PATH` lookup,
    // and cross-verify compile-time `xtask/build.rs` toolchain provenance against it.
    let toolchain = AuthenticToolchain::resolve(workspace_root, &cargo_home)?;
    toolchain.validate_compile_time_toolchain_provenance(workspace_root)?;

    let pre_snapshot = capture_workspace_snapshot(workspace_root)?;

    println!("[1/8] Loading locked cargo metadata & validating exact V0 DAG and closures...");
    let metadata = load_cargo_metadata(workspace_root, &toolchain)?;
    violations.extend(validate_metadata_graph(&metadata));
    violations.extend(validate_external_manifest_provenance(
        &metadata,
        &cargo_home,
    ));

    println!(
        "[2/8] Validating root/member Cargo.toml manifests, `.cargo/config.toml`, sealed features & Clippy configs..."
    );
    let (manifest_errs, root_rx_api_aliases) =
        validate_workspace_manifests(workspace_root, &metadata);
    violations.extend(manifest_errs);

    let mut rx_api_names = rx_api_extern_names(&metadata);
    for alias in root_rx_api_aliases {
        rx_api_names.insert(alias.replace('-', "_"));
    }
    let sleep_externs = sleep_crate_extern_names(&metadata);

    println!(
        "[3/8] Discovering targets/modules, reconciling disk .rs inventory & running syn AST audit..."
    );
    let (ast_errs, verified_loom_tests) =
        discover_and_audit_workspace(workspace_root, &metadata, &rx_api_names, &sleep_externs);
    violations.extend(ast_errs);

    // Hard fail-closed early-abort gate: NEVER execute `cargo clippy`, `rustc`, proc-macros,
    // or workspace build scripts (`build.rs`) when static Stages [1/8]–[3/8] already failed.
    if !violations.is_empty() {
        eprintln!(
            "FAIL: detected {} static architecture violation(s) in Stages [1/8]-[3/8]; aborting before executing compiler/build scripts:",
            violations.len()
        );
        for (idx, v) in violations.iter().enumerate() {
            eprintln!("  {}. {v}", idx + 1);
        }
        bail!(
            "architecture gate aborted after Stage [3/8] with {} static violation(s)",
            violations.len()
        );
    }

    println!(
        "[4/8] Running 5-tier authoritative Clippy `-F` purity, MSRV 1.85 & zero-sleep gate..."
    );
    if let Err(err) = check_clippy_purity(workspace_root, &metadata, &toolchain) {
        violations.push(format!("clippy purity gate failed: {err}"));
    }
    let stage4_snapshot_errs = verify_workspace_snapshot_unchanged(
        workspace_root,
        &pre_snapshot,
        "Stage [4/8] Clippy gate",
    );
    if !stage4_snapshot_errs.is_empty() {
        violations.extend(stage4_snapshot_errs);
        abort_on_snapshot_mutation("Stage [4/8] Clippy gate", &violations)?;
    }

    println!(
        "[5/8] Verifying per-capability standalone sealed libs & `--target all` feature activation graphs..."
    );
    if let Err(err) = check_sealed_capability_libs(workspace_root, &metadata, &toolchain) {
        violations.push(format!("sealed capability check failed: {err}"));
    }
    let stage5_snapshot_errs = verify_workspace_snapshot_unchanged(
        workspace_root,
        &pre_snapshot,
        "Stage [5/8] sealed capability check",
    );
    if !stage5_snapshot_errs.is_empty() {
        violations.extend(stage5_snapshot_errs);
        abort_on_snapshot_mutation("Stage [5/8] sealed capability check", &violations)?;
    }

    println!(
        "[6/8] Verifying pure-core resolved feature graphs, wasm32-unknown-unknown build & authoritative MSRV 1.85 toolchain..."
    );
    if let Err(err) = check_pure_core_feature_graphs(workspace_root, &toolchain) {
        violations.push(format!("pure-core feature graph check failed: {err}"));
    }
    if let Err(err) = check_wasm32_pure_core(workspace_root, &toolchain) {
        violations.push(format!("wasm32 pure core check failed: {err}"));
    }
    if let Err(err) = check_msrv_toolchain(workspace_root, &toolchain) {
        violations.push(format!("MSRV 1.85 toolchain check failed: {err}"));
    }
    let stage6_snapshot_errs = verify_workspace_snapshot_unchanged(
        workspace_root,
        &pre_snapshot,
        "Stage [6/8] wasm32 + MSRV 1.85 check",
    );
    if !stage6_snapshot_errs.is_empty() {
        violations.extend(stage6_snapshot_errs);
        abort_on_snapshot_mutation("Stage [6/8] wasm32 + MSRV 1.85 check", &violations)?;
    }

    println!("[7/8] Running loom concurrency model checks (`rx-api` CancelToken suite)...");
    if let Err(err) = check_loom_concurrency(workspace_root, &toolchain, &verified_loom_tests) {
        violations.push(format!("loom concurrency check failed: {err}"));
    }
    violations.extend(verify_workspace_snapshot_unchanged(
        workspace_root,
        &pre_snapshot,
        "Stage [7/8] loom concurrency check",
    ));

    println!("[8/8] Summarizing architecture gate results...");
    if violations.is_empty() {
        println!("PASS: all rx architectural invariants verified.");
        Ok(())
    } else {
        eprintln!(
            "FAIL: detected {} architecture violation(s):",
            violations.len()
        );
        for (idx, v) in violations.iter().enumerate() {
            eprintln!("  {}. {v}", idx + 1);
        }
        bail!(
            "architecture gate failed with {} violation(s)",
            violations.len()
        );
    }
}

fn abort_on_snapshot_mutation(stage_label: &str, violations: &[String]) -> Result<()> {
    eprintln!(
        "FAIL: detected workspace mutation after {stage_label}; aborting immediately ({} total violation(s)):",
        violations.len()
    );
    for (idx, v) in violations.iter().enumerate() {
        eprintln!("  {}. {v}", idx + 1);
    }
    bail!(
        "architecture gate aborted after {stage_label} due to workspace mutation ({} total violation(s))",
        violations.len()
    );
}

fn run_clippy_tier(
    workspace_root: &Path,
    toolchain: &AuthenticToolchain,
    label: &str,
    args: &[&str],
) -> Result<()> {
    run_clippy_tier_with_rustflags(workspace_root, toolchain, label, "", args)
}

fn run_clippy_tier_with_rustflags(
    workspace_root: &Path,
    toolchain: &AuthenticToolchain,
    label: &str,
    encoded_rustflags: &str,
    args: &[&str],
) -> Result<()> {
    let status = toolchain
        .clippy_command_with_rustflags(workspace_root, encoded_rustflags)
        .args(args)
        .status()
        .with_context(|| format!("failed to execute Clippy tier `{label}`"))?;

    if !status.success() {
        bail!("Clippy tier `{label}` exited with {status}");
    }
    Ok(())
}

/// 5-tier authoritative Clippy gate using `-F` (`--forbid`) wherever proc-macros permit:
/// - Tier 1 (all workspace crates incl. `rx-cli`): `-F clippy::incompatible_msrv -F unsafe_op_in_unsafe_fn` + explicit `-D` on all 10 remaining lints
/// - Tier 2 (all crates except `rx-cli` and `rx-platform`): ALL 12 architectural/purity/MSRV/panic lints enforced with `-F`
/// - Tier 3 (`rx-platform`): 11/12 lints enforced with `-F` (`disallowed_methods` kept `-D` solely for `TokioClock::sleep`)
/// - Tier 4 (`rx-cli` integration tests `--no-deps --test <name>`): ALL 12 lints enforced with `-F` (separate from `clap_derive` in `src/main.rs`)
/// - Tier 5 (`rx-api` under `--cfg loom`, `--lib --test cancel_loom`): ALL 12 lints + `-F unused_must_use` enforced with `-F` (closes `#![cfg(loom)]` Clippy blindspot)
fn check_clippy_purity(
    workspace_root: &Path,
    metadata: &CargoMetadata,
    toolchain: &AuthenticToolchain,
) -> Result<()> {
    run_clippy_tier(
        workspace_root,
        toolchain,
        "workspace-all",
        &[
            "clippy",
            "--locked",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
            "-F",
            "clippy::incompatible_msrv",
            "-F",
            "unsafe_op_in_unsafe_fn",
            "-D",
            "clippy::disallowed_methods",
            "-D",
            "clippy::disallowed_types",
            "-D",
            "clippy::disallowed_macros",
            "-D",
            "clippy::undocumented_unsafe_blocks",
            "-D",
            "clippy::unwrap_used",
            "-D",
            "clippy::expect_used",
            "-D",
            "clippy::panic",
            "-D",
            "clippy::todo",
            "-D",
            "clippy::unimplemented",
            "-D",
            "clippy::dbg_macro",
        ],
    )?;

    run_clippy_tier(
        workspace_root,
        toolchain,
        "strict-forbid-libs",
        &[
            "clippy",
            "--locked",
            "--workspace",
            "--exclude",
            "rx-cli",
            "--exclude",
            "rx-platform",
            "--all-targets",
            "--",
            "-D",
            "warnings",
            "-F",
            "clippy::incompatible_msrv",
            "-F",
            "unsafe_op_in_unsafe_fn",
            "-F",
            "clippy::disallowed_methods",
            "-F",
            "clippy::disallowed_types",
            "-F",
            "clippy::disallowed_macros",
            "-F",
            "clippy::undocumented_unsafe_blocks",
            "-F",
            "clippy::unwrap_used",
            "-F",
            "clippy::expect_used",
            "-F",
            "clippy::panic",
            "-F",
            "clippy::todo",
            "-F",
            "clippy::unimplemented",
            "-F",
            "clippy::dbg_macro",
        ],
    )?;

    run_clippy_tier(
        workspace_root,
        toolchain,
        "rx-platform-forbid",
        &[
            "clippy",
            "--locked",
            "-p",
            "rx-platform",
            "--all-targets",
            "--",
            "-D",
            "warnings",
            "-F",
            "clippy::incompatible_msrv",
            "-F",
            "unsafe_op_in_unsafe_fn",
            "-D",
            "clippy::disallowed_methods",
            "-F",
            "clippy::disallowed_types",
            "-F",
            "clippy::disallowed_macros",
            "-F",
            "clippy::undocumented_unsafe_blocks",
            "-F",
            "clippy::unwrap_used",
            "-F",
            "clippy::expect_used",
            "-F",
            "clippy::panic",
            "-F",
            "clippy::todo",
            "-F",
            "clippy::unimplemented",
            "-F",
            "clippy::dbg_macro",
        ],
    )?;

    let mut cli_test_targets: Vec<&str> = metadata
        .packages
        .iter()
        .filter(|p| p.name == "rx-cli")
        .flat_map(|p| p.targets.iter())
        .filter(|t| t.kind.iter().any(|k| k == "test") && !t.name.is_empty())
        .map(|t| t.name.as_str())
        .collect();
    cli_test_targets.sort_unstable();
    cli_test_targets.dedup();
    if cli_test_targets.is_empty() {
        bail!("expected at least one `rx-cli` integration test target for Tier 4 Clippy `-F` gate");
    }

    let mut tier4_args: Vec<&str> = vec!["clippy", "--locked", "-p", "rx-cli", "--no-deps"];
    for target_name in &cli_test_targets {
        tier4_args.push("--test");
        tier4_args.push(target_name);
    }
    tier4_args.extend_from_slice(&[
        "--",
        "-D",
        "warnings",
        "-F",
        "clippy::incompatible_msrv",
        "-F",
        "unsafe_op_in_unsafe_fn",
        "-F",
        "clippy::disallowed_methods",
        "-F",
        "clippy::disallowed_types",
        "-F",
        "clippy::disallowed_macros",
        "-F",
        "clippy::undocumented_unsafe_blocks",
        "-F",
        "clippy::unwrap_used",
        "-F",
        "clippy::expect_used",
        "-F",
        "clippy::panic",
        "-F",
        "clippy::todo",
        "-F",
        "clippy::unimplemented",
        "-F",
        "clippy::dbg_macro",
    ]);
    run_clippy_tier(
        workspace_root,
        toolchain,
        "rx-cli-tests-forbid",
        &tier4_args,
    )?;

    run_clippy_tier_with_rustflags(
        workspace_root,
        toolchain,
        "rx-api-loom-forbid",
        "--cfg\x1floom",
        &[
            "clippy",
            "--locked",
            "-p",
            "rx-api",
            "--lib",
            "--test",
            "cancel_loom",
            "--no-deps",
            "--",
            "-D",
            "warnings",
            "-F",
            "clippy::incompatible_msrv",
            "-F",
            "unsafe_op_in_unsafe_fn",
            "-F",
            "clippy::disallowed_methods",
            "-F",
            "clippy::disallowed_types",
            "-F",
            "clippy::disallowed_macros",
            "-F",
            "clippy::undocumented_unsafe_blocks",
            "-F",
            "clippy::unwrap_used",
            "-F",
            "clippy::expect_used",
            "-F",
            "clippy::panic",
            "-F",
            "clippy::todo",
            "-F",
            "clippy::unimplemented",
            "-F",
            "clippy::dbg_macro",
            "-F",
            "unused_must_use",
        ],
    )?;

    Ok(())
}

fn non_allowlisted_lib_crates(metadata: &CargoMetadata, allowed: &[&str]) -> Vec<String> {
    let workspace_set: BTreeSet<&str> = metadata
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();
    let mut libs = Vec::new();
    for pkg in &metadata.packages {
        if !workspace_set.contains(pkg.id.as_str()) {
            continue;
        }
        let has_lib = pkg
            .targets
            .iter()
            .any(|t| t.kind.iter().any(|k| k == "lib" || k == "rlib"));
        if !has_lib {
            continue;
        }
        if allowed.contains(&pkg.name.as_str()) || pkg.name == "rx-cli" || pkg.name == "xtask" {
            continue;
        }
        libs.push(pkg.name.clone());
    }
    libs.sort();
    libs
}

fn parse_direct_feature_activators(tree_stdout: &str, feature: &str) -> Vec<String> {
    let header = format!("rx-api feature \"{feature}\"");
    let mut activators = Vec::new();
    let mut in_section = false;
    for raw_line in tree_stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let digit_len = line.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            continue;
        }
        let Ok(depth) = line[..digit_len].parse::<usize>() else {
            continue;
        };
        let rest = &line[digit_len..];
        if depth == 1 {
            in_section = rest.starts_with(&header);
            continue;
        }
        if in_section {
            if depth == 0 {
                in_section = false;
            } else if depth == 2 {
                if let Some(pkg_name) = rest.split_whitespace().next() {
                    activators.push(pkg_name.to_owned());
                }
            }
        }
    }
    activators
}

fn check_sealed_capability_libs(
    workspace_root: &Path,
    metadata: &CargoMetadata,
    toolchain: &AuthenticToolchain,
) -> Result<()> {
    // 1. Authoritative cross-target (`--target all`) workspace feature-activation graph via `cargo tree`.
    let tree_ws = toolchain
        .cargo_command(workspace_root, "")
        .args([
            "tree",
            "--locked",
            "--target",
            "all",
            "--prefix",
            "depth",
            "-e",
            "features",
            "-i",
            "rx-api",
            "--workspace",
        ])
        .output()
        .context("failed to execute `cargo tree --target all` workspace feature audit")?;
    if !tree_ws.status.success() {
        let stderr = String::from_utf8_lossy(&tree_ws.stderr);
        bail!("`cargo tree --target all` workspace feature audit failed: {stderr}");
    }
    let ws_stdout = String::from_utf8_lossy(&tree_ws.stdout);

    for rule in SEALED_RX_API_FEATURES {
        let activators = parse_direct_feature_activators(&ws_stdout, rule.feature);
        for activator in &activators {
            if !rule.allowed_crates.contains(&activator.as_str()) {
                bail!(
                    "unauthorized crate `{activator}` activates `rx-api` feature `{}` (allowed only in {:?})",
                    rule.feature,
                    rule.allowed_crates
                );
            }
        }

        // 2. Per-capability standalone `--lib` compilation for EVERY crate outside THIS rule's
        //    allowlist (proves `rx-platform` compiles without `ticket-minting` AND
        //    `rx-permissions` compiles without `host-staging`, plus all unprivileged libs).
        let sealed_libs = non_allowlisted_lib_crates(metadata, rule.allowed_crates);
        if sealed_libs.is_empty() {
            bail!(
                "failed to discover non-allowlisted library crates for sealed feature `{}`",
                rule.feature
            );
        }
        let mut check_cmd = toolchain.cargo_command(workspace_root, "");
        check_cmd.args(["check", "--locked", "--lib"]);
        for pkg in &sealed_libs {
            check_cmd.args(["-p", pkg]);
        }
        let status = check_cmd.status().with_context(|| {
            format!(
                "failed to execute standalone sealed-capability `cargo check --lib` for `{}`",
                rule.feature
            )
        })?;
        if !status.success() {
            bail!(
                "standalone lib capability check for `{}` exited with {status}",
                rule.feature
            );
        }

        // 3. Authoritative cross-target non-dev closure for every non-allowlisted lib for THIS feature.
        let mut tree_sealed = toolchain.cargo_command(workspace_root, "");
        tree_sealed.args([
            "tree",
            "--locked",
            "--target",
            "all",
            "--prefix",
            "depth",
            "-e",
            "no-dev,features",
            "-i",
            "rx-api",
        ]);
        for pkg in &sealed_libs {
            tree_sealed.args(["-p", pkg]);
        }
        let sealed_out = tree_sealed
            .output()
            .context("failed to execute non-dev `cargo tree --target all` sealed feature audit")?;
        if !sealed_out.status.success() {
            let stderr = String::from_utf8_lossy(&sealed_out.stderr);
            bail!("non-dev `cargo tree --target all` sealed feature audit failed: {stderr}");
        }
        let sealed_stdout = String::from_utf8_lossy(&sealed_out.stdout);
        let marker = format!("feature \"{}\"", rule.feature);
        if sealed_stdout.contains(&marker) {
            bail!(
                "`rx-api` feature `{}` leaked into non-allowlisted library closure:\n{sealed_stdout}",
                rule.feature
            );
        }
    }

    Ok(())
}

const NO_STD_FEATURE_GUARDED_CRATES: &[&str] = &[
    "serde",
    "serde_json",
    "serde_core",
    "memchr",
    "blake3",
    "thiserror",
    "futures-core",
    "futures-util",
];

pub(crate) fn validate_pure_core_feature_tree(label: &str, tree_stdout: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let mut seen_nodes = 0usize;
    for raw_line in tree_stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let digit_len = line.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            continue;
        }
        seen_nodes += 1;
        let rest = &line[digit_len..];
        let Some((pkg_name, after_feature)) = rest.split_once(" feature \"") else {
            continue;
        };
        let Some((feat_name, _)) = after_feature.split_once('"') else {
            continue;
        };
        if feat_name == "std" {
            violations.push(format!(
                "pure-core resolved feature graph `{label}` activates forbidden `std` feature on `{pkg_name}`"
            ));
        } else if NO_STD_FEATURE_GUARDED_CRATES.contains(&pkg_name)
            && (feat_name == "default"
                || (pkg_name == "blake3" && matches!(feat_name, "mmap" | "rayon")))
        {
            violations.push(format!(
                "pure-core resolved feature graph `{label}` activates forbidden feature `{feat_name}` on no_std dependency `{pkg_name}`"
            ));
        }
    }
    if seen_nodes == 0 {
        violations.push(format!(
            "pure-core resolved feature graph `{label}` produced empty `cargo tree` output"
        ));
    }
    violations
}

fn check_pure_core_feature_graphs(
    workspace_root: &Path,
    toolchain: &AuthenticToolchain,
) -> Result<()> {
    let slices: [(&str, &[&str]); 4] = [
        (
            "no_std-target-all (rx-ir, rx-state)",
            &[
                "tree",
                "--locked",
                "--target",
                "all",
                "--prefix",
                "depth",
                "-e",
                "normal,features",
                "-p",
                "rx-ir",
                "-p",
                "rx-state",
            ],
        ),
        (
            "pure-core-host (rx-ir, rx-state, rx-api, rx-core)",
            &[
                "tree",
                "--locked",
                "--prefix",
                "depth",
                "-e",
                "normal,features",
                "-p",
                "rx-ir",
                "-p",
                "rx-state",
                "-p",
                "rx-api",
                "-p",
                "rx-core",
            ],
        ),
        (
            "pure-core-wasm32 (rx-ir, rx-state, rx-api, rx-core)",
            &[
                "tree",
                "--locked",
                "--target",
                "wasm32-unknown-unknown",
                "--prefix",
                "depth",
                "-e",
                "normal,features",
                "-p",
                "rx-ir",
                "-p",
                "rx-state",
                "-p",
                "rx-api",
                "-p",
                "rx-core",
            ],
        ),
        (
            "pure-core-target-all (rx-ir, rx-state, rx-api, rx-core)",
            &[
                "tree",
                "--locked",
                "--target",
                "all",
                "--prune",
                "loom",
                "--prefix",
                "depth",
                "-e",
                "normal,features",
                "-p",
                "rx-ir",
                "-p",
                "rx-state",
                "-p",
                "rx-api",
                "-p",
                "rx-core",
            ],
        ),
    ];

    let mut all_violations = Vec::new();
    for (label, args) in slices {
        let out = toolchain
            .cargo_command(workspace_root, "")
            .args(args)
            .output()
            .with_context(|| format!("failed to execute `cargo tree` for slice `{label}`"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("`cargo tree` for slice `{label}` failed: {stderr}");
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        all_violations.extend(validate_pure_core_feature_tree(label, &stdout));
    }
    if !all_violations.is_empty() {
        bail!("{}", all_violations.join("; "));
    }
    Ok(())
}

fn check_wasm32_pure_core(workspace_root: &Path, toolchain: &AuthenticToolchain) -> Result<()> {
    let status = toolchain
        .cargo_command(workspace_root, "")
        .args([
            "check",
            "--locked",
            "--target",
            "wasm32-unknown-unknown",
            "-p",
            "rx-ir",
            "-p",
            "rx-state",
            "-p",
            "rx-api",
            "-p",
            "rx-core",
        ])
        .status()
        .context("failed to execute `cargo check --locked --target wasm32-unknown-unknown`")?;

    if !status.success() {
        bail!(
            "cargo check for wasm32-unknown-unknown exited with {status} (hint: `rustup target add wasm32-unknown-unknown`)"
        );
    }
    Ok(())
}

/// Fail-closed authoritative MSRV 1.85 compile check executed directly against a sysroot-anchored
/// stable Rust `1.85.x` `rustc` + `cargo` pair (ZERO ambient `PATH` lookup).
fn check_msrv_toolchain(workspace_root: &Path, toolchain: &AuthenticToolchain) -> Result<()> {
    let (tc_label, pair) = toolchain.resolve_msrv_185(workspace_root)?;
    println!(
        "  running authoritative MSRV compile check with `{tc_label}` ({})...",
        pair.rustc_version_line
    );
    let status = toolchain
        .msrv_cargo_command(workspace_root, &pair)
        .args(["check", "--locked", "--workspace", "--all-targets"])
        .status()
        .with_context(|| format!("failed to execute MSRV `cargo check` for `{tc_label}`"))?;
    if !status.success() {
        bail!("MSRV toolchain `{tc_label}` check exited with {status}");
    }
    let loom_status = toolchain
        .msrv_cargo_command_with_rustflags(workspace_root, &pair, "--cfg\x1floom")
        .args([
            "check",
            "--locked",
            "-p",
            "rx-api",
            "--lib",
            "--test",
            "cancel_loom",
        ])
        .status()
        .with_context(|| format!("failed to execute MSRV `--cfg loom` check for `{tc_label}`"))?;
    if !loom_status.success() {
        bail!("MSRV toolchain `{tc_label}` `--cfg loom` check exited with {loom_status}");
    }
    Ok(())
}

/// Verifies libtest stdout from Stage `[7/8]` `loom` execution against the exact AST-verified
/// `expected_tests` set collected in Stage `[3/8]`: requires `expected_tests.len() >= 10`,
/// `running <N> tests` with `N == expected_tests.len()`, exact set equality of passing
/// `test <name> ... ok` lines against `expected_tests`, and a single clean
/// `test result: ok. <P> passed; 0 failed; 0 ignored; ...; 0 filtered out` summary.
pub(crate) fn verify_loom_test_output(
    stdout: &str,
    expected_tests: &BTreeSet<String>,
) -> Result<usize> {
    if expected_tests.len() < MIN_EXPECTED_LOOM_TESTS {
        bail!(
            "stage [3/8] verified too few loom tests (expected >= {MIN_EXPECTED_LOOM_TESTS}, got {})",
            expected_tests.len()
        );
    }

    let mut running_count: Option<usize> = None;
    let mut passed_names: BTreeSet<String> = BTreeSet::new();
    let mut summary_passed: Option<usize> = None;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("running ") {
            if let Some(num_str) = rest.split_ascii_whitespace().next() {
                if let Ok(n) = num_str.parse::<usize>() {
                    if rest.contains("test") {
                        running_count = Some(n);
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("test result: ok. ") {
            if summary_passed.is_some() {
                bail!("unexpected duplicate `test result: ok.` line in loom output");
            }
            let mut passed = None;
            let mut failed = None;
            let mut ignored = None;
            let mut filtered = None;
            for part in rest.split(';') {
                let mut tokens = part.split_ascii_whitespace();
                let Some(count_str) = tokens.next() else {
                    continue;
                };
                let Ok(count) = count_str.parse::<usize>() else {
                    continue;
                };
                match tokens.next() {
                    Some("passed") => passed = Some(count),
                    Some("failed") => failed = Some(count),
                    Some("ignored") => ignored = Some(count),
                    Some("filtered") => filtered = Some(count),
                    _ => {}
                }
            }
            match (passed, failed, ignored, filtered) {
                (Some(p), Some(0), Some(0), Some(0)) => summary_passed = Some(p),
                (p, f, i, flt) => bail!(
                    "loom test summary did not report clean execution (passed={p:?}, failed={f:?}, ignored={i:?}, filtered={flt:?})"
                ),
            }
        } else if let Some(rest) = line.strip_prefix("test ") {
            if let Some(name_part) = rest.strip_suffix(" ... ok") {
                let test_name = name_part.trim();
                if !test_name.is_empty() && !test_name.contains(char::is_whitespace) {
                    passed_names.insert(test_name.to_owned());
                }
            }
        }
    }

    let Some(running) = running_count else {
        bail!(
            "loom test output is missing `running <N> tests` header (test binary may have been skipped by a runner)"
        );
    };
    let Some(passed) = summary_passed else {
        bail!("loom test output is missing `test result: ok.` summary");
    };
    let expected_count = expected_tests.len();
    if running != expected_count || passed != expected_count {
        bail!(
            "loom test count mismatch (running={running}, passed={passed}, AST-verified expected={expected_count})"
        );
    }
    if passed_names != *expected_tests {
        let missing: Vec<&String> = expected_tests.difference(&passed_names).collect();
        let unexpected: Vec<&String> = passed_names.difference(expected_tests).collect();
        bail!(
            "loom executed test set does not match AST-verified test set (missing={missing:?}, unexpected={unexpected:?})"
        );
    }
    Ok(passed)
}

fn check_loom_concurrency(
    workspace_root: &Path,
    toolchain: &AuthenticToolchain,
    verified_loom_tests: &BTreeSet<String>,
) -> Result<()> {
    let output = toolchain
        .cargo_command(
            workspace_root,
            "--cfg\x1floom\x1f-D\x1fwarnings\x1f-F\x1funused_must_use",
        )
        .args([
            "test",
            "--locked",
            "-p",
            "rx-api",
            "--test",
            "cancel_loom",
            "--release",
        ])
        .output()
        .context("failed to execute `loom` concurrency test suite")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        eprintln!("{stderr}{stdout}");
        bail!("`loom` concurrency tests exited with {}", output.status);
    }
    let verified = verify_loom_test_output(&stdout, verified_loom_tests).with_context(|| {
        format!("`loom` output verification failed; stdout was:\n{stdout}\nstderr was:\n{stderr}")
    })?;
    println!(
        "  verified {verified} loom concurrency model tests passed (exact AST-matched set; 0 failed, 0 ignored, 0 filtered)."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;

    fn strip_xtask_build_env(cmd: &mut std::process::Command) -> &mut std::process::Command {
        cmd.env_remove("XTASK_BUILD_ENV_VERIFIED")
            .env_remove("XTASK_BUILD_RUSTC")
            .env_remove("XTASK_BUILD_CARGO")
            .env_remove("XTASK_BUILD_SYSROOT")
    }
    use std::path::{Path, PathBuf};

    use crate::ast_audit::{
        SourceUnit, audit_loom_test_suite, audit_multi_file_crate, audit_source_unit,
        audit_source_unit_with_names, audit_source_unit_with_rx_api_names, clean_path,
        find_unvisited_rs_files_in_dir,
    };
    use crate::check_arch::{
        capture_workspace_snapshot, parse_direct_feature_activators,
        validate_pure_core_feature_tree, verify_loom_test_output,
        verify_workspace_snapshot_unchanged,
    };
    use crate::manifests::{
        validate_ambient_cargo_config_toml, validate_ambient_cargo_configs,
        validate_cargo_config_files, validate_cargo_config_toml, validate_cargo_home_path,
        validate_clippy_config_locations, validate_clippy_toml, validate_member_manifest_toml,
        validate_root_manifest_toml, validate_root_manifest_toml_with_aliases,
    };
    use crate::metadata::{
        CargoMetadata, SleepExternNames, parse_rust_version_triple,
        validate_external_manifest_provenance, validate_metadata_graph,
    };
    use crate::toolchain::{
        is_safe_single_path_segment, is_verified_msrv_rustc_version,
        locate_authentic_rustup_bin_with_home, parse_msrv_toolchain_candidates,
        parse_rustc_commit_hash, prevalidate_rustc_before_exec, resolve_rustup_home_from_inputs,
        validate_ambient_env_vars, validate_compile_time_bootstrap_env,
        validate_inherited_cargo_path, validate_rustup_home_path, verify_cargo_matches_rustc,
        verify_clippy_matches_rustc_commit,
    };

    fn default_rx_api_aliases() -> BTreeSet<String> {
        let mut s = BTreeSet::new();
        s.insert(String::from("rx-api"));
        s
    }

    fn make_unit(
        crate_name: &str,
        rel_path: &str,
        is_lib_root: bool,
        in_test_scope: bool,
        strictly_test_only: bool,
    ) -> SourceUnit {
        let abs_path = clean_path(&PathBuf::from(format!("/repo/{rel_path}")));
        let mod_dir = abs_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/repo"));
        let crate_root_dir = PathBuf::from(format!("/repo/crates/{crate_name}"));
        SourceUnit {
            crate_name: String::from(crate_name),
            crate_root_dir,
            rel_path: String::from(rel_path),
            abs_path,
            mod_dir,
            is_lib_root,
            in_test_scope,
            strictly_test_only,
        }
    }

    fn audit_snippet(
        crate_name: &str,
        rel_path: &str,
        is_lib_root: bool,
        in_test_scope: bool,
        src: &str,
    ) -> Vec<String> {
        let root = Path::new("/repo");
        let unit = make_unit(
            crate_name,
            rel_path,
            is_lib_root,
            in_test_scope,
            in_test_scope,
        );
        audit_source_unit(root, &unit, src).0
    }

    fn audit_snippet_full(
        crate_name: &str,
        rel_path: &str,
        is_lib_root: bool,
        in_test_scope: bool,
        strictly_test_only: bool,
        src: &str,
    ) -> (Vec<String>, Vec<SourceUnit>) {
        let root = Path::new("/repo");
        let unit = make_unit(
            crate_name,
            rel_path,
            is_lib_root,
            in_test_scope,
            strictly_test_only,
        );
        audit_source_unit(root, &unit, src)
    }

    #[test]
    fn manifest_validator_enforces_v0_members_workspace_deps_sealed_features_and_cross_target_aliases()
     {
        // 1. Root: commented lints, V1 placeholder `crates/rx-mcp`, and sealed feature leaks MUST fail.
        let bad_root = r#"
            [workspace]
            resolver = "3"
            members = ["xtask", "crates/rx-mcp"]
            default-members = ["crates/rx-cli"]
            [workspace.package]
            edition = "2024"
            rust-version = "1.85"
            [workspace.lints.rust]
            # unsafe_code = "forbid"
            [workspace.dependencies]
            api = { package = "rx-api", path = "crates/rx-api", features = ["ticket-minting"] }
            rx-api = { path = "crates/rx-api", features = ["host-staging"] }
        "#;
        let root_errs = validate_root_manifest_toml(bad_root);
        assert!(root_errs.iter().any(|e| e.contains("crates/rx-mcp")));
        assert!(root_errs.iter().any(|e| e.contains("unsafe_code")));
        assert!(root_errs.iter().any(|e| e.contains("incompatible_msrv")));
        assert!(root_errs.iter().any(|e| e.contains("ticket-minting")));
        assert!(root_errs.iter().any(|e| e.contains("host-staging")));

        // 2. Cross-target renamed workspace dependency leak MUST be caught using root alias map.
        let root_with_alias = r#"
            [workspace]
            resolver = "3"
            members = [
                "xtask", "crates/rx-ir", "crates/rx-state", "crates/rx-api", "crates/rx-core",
                "crates/rx-session", "crates/rx-providers", "crates/rx-platform", "crates/rx-workspace",
                "crates/rx-permissions", "crates/rx-tools", "crates/rx-cli", "crates/rx-testkit"
            ]
            default-members = ["crates/rx-cli"]
            [workspace.package]
            edition = "2024"
            rust-version = "1.85"
            [workspace.dependencies]
            api = { package = "rx-api", path = "crates/rx-api" }
        "#;
        let (_, aliases) = validate_root_manifest_toml_with_aliases(root_with_alias);
        assert!(aliases.contains("api"));

        let cross_target_leak = r#"
            [package]
            name = "rx-tools"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true
            [lints]
            workspace = true
            [target.'cfg(unix)'.dependencies]
            api = { workspace = true, features = ["ticket-minting"] }
        "#;
        let cross_errs = validate_member_manifest_toml("rx-tools", cross_target_leak, &aliases);
        assert!(cross_errs.iter().any(|e| e.contains("ticket-minting")));

        // 3. Ad-hoc non-workspace dependency & local edition/MSRV override MUST fail.
        let adhoc_member = r#"
            [package]
            name = "rx-session"
            version.workspace = true
            edition = "2021"
            rust-version = "1.87"
            license.workspace = true
            repository.workspace = true
            [lints]
            workspace = true
            [dependencies]
            reqwest = "0.13"
        "#;
        let adhoc_errs =
            validate_member_manifest_toml("rx-session", adhoc_member, &default_rx_api_aliases());
        assert!(adhoc_errs.iter().any(|e| e.contains("edition.workspace")));
        assert!(
            adhoc_errs
                .iter()
                .any(|e| e.contains("rust-version.workspace"))
        );
        assert!(
            adhoc_errs
                .iter()
                .any(|e| e.contains("reqwest") && e.contains("workspace = true"))
        );

        // 4. Unauthorized `host-staging` in `rx-tools` MUST fail; `rx-platform` passes.
        let bad_staging = r#"
            [package]
            name = "rx-tools"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true
            [lints]
            workspace = true
            [dependencies]
            rx-api = { workspace = true, features = ["host-staging"] }
        "#;
        assert!(
            validate_member_manifest_toml("rx-tools", bad_staging, &default_rx_api_aliases())
                .iter()
                .any(|e| e.contains("host-staging"))
        );

        // 5. `rx-api` activating either sealed feature from `default` MUST fail.
        let bad_rx_api = r#"
            [package]
            name = "rx-api"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true
            [features]
            default = ["host-staging"]
            ticket-minting = []
            host-staging = []
            [lints]
            workspace = true
        "#;
        assert!(
            validate_member_manifest_toml("rx-api", bad_rx_api, &default_rx_api_aliases())
                .iter()
                .any(|e| e.contains("host-staging"))
        );

        // 6. Clippy config validation checks new disallowed methods and MSRV rules.
        let bad_clippy = "msrv = \"1.99\"\ndisallowed-methods = []";
        let clippy_errs = validate_clippy_toml("crates/rx-core/clippy.toml", bad_clippy, true);
        assert!(clippy_errs.iter().any(|e| e.contains("msrv")));
        assert!(
            clippy_errs
                .iter()
                .any(|e| e.contains("std::thread::park_timeout_ms"))
        );
        assert!(
            clippy_errs
                .iter()
                .any(|e| e.contains("std::path::Path::read_dir"))
        );
        assert!(
            clippy_errs
                .iter()
                .any(|e| e.contains("std::panic::set_hook"))
        );

        // 7. `cargo tree` activator parser distinguishes sealed features cleanly.
        let tree_sample = "\
0rx-api v0.1.0 (/repo/crates/rx-api)
1rx-api feature \"ticket-minting\"
2rx-permissions v0.1.0 (/repo/crates/rx-permissions) (*)
2rx-tools v0.1.0 (/repo/crates/rx-tools)
1rx-api feature \"host-staging\"
2rx-platform v0.1.0 (/repo/crates/rx-platform) (*)
2rx-testkit v0.1.0 (/repo/crates/rx-testkit) (*)
";
        assert_eq!(
            parse_direct_feature_activators(tree_sample, "ticket-minting"),
            vec!["rx-permissions", "rx-tools"]
        );
        assert_eq!(
            parse_direct_feature_activators(tree_sample, "host-staging"),
            vec!["rx-platform", "rx-testkit"]
        );
    }

    #[test]
    fn clippy_config_location_and_disk_rs_inventory_reject_shadowing_and_orphan_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        std::fs::create_dir_all(root.join("crates/rx-api/src"))?;
        std::fs::create_dir_all(root.join("crates/rx-core/src"))?;
        std::fs::create_dir_all(root.join("crates/rx-tools/src"))?;
        std::fs::write(root.join("clippy.toml"), "")?;
        std::fs::write(root.join("crates/rx-api/clippy.toml"), "")?;
        std::fs::write(root.join("crates/rx-core/clippy.toml"), "")?;
        assert!(validate_clippy_config_locations(root).is_empty());

        // Case-variant Windows/macOS shadowing configs MUST fail!
        std::fs::write(root.join("crates/rx-core/.CLIPPY.TOML"), "msrv = \"1.99\"")?;
        std::fs::write(root.join("crates/rx-tools/Clippy.toml"), "")?;
        let errs = validate_clippy_config_locations(root);
        assert!(errs.iter().any(|e| e.contains(".CLIPPY.TOML")));
        assert!(errs.iter().any(|e| e.contains("Clippy.toml")));

        // Orphan / macro-hidden `.rs` files MUST be detected by disk inventory reconciliation.
        std::fs::write(root.join("crates/rx-tools/src/lib.rs"), "")?;
        std::fs::write(root.join("crates/rx-tools/src/hidden.rs"), "")?;
        let mut visited = BTreeSet::new();
        visited.insert(String::from("crates/rx-tools/src/lib.rs"));
        let orphans = find_unvisited_rs_files_in_dir(root, &visited);
        assert_eq!(orphans, vec![String::from("crates/rx-tools/src/hidden.rs")]);
        Ok(())
    }

    #[test]
    fn metadata_validator_enforces_exact_v0_crates_and_rx_platform_isolation()
    -> Result<(), serde_json::Error> {
        let json = serde_json::json!({
            "workspace_members": [
                "xtask", "ir", "state", "api", "core", "session", "providers",
                "platform", "workspace", "perms", "tools", "cli", "mcp"
            ],
            "packages": [
                { "id": "xtask", "name": "xtask", "manifest_path": "/repo/xtask/Cargo.toml", "targets": [] },
                { "id": "ir", "name": "rx-ir", "manifest_path": "/repo/crates/rx-ir/Cargo.toml", "targets": [] },
                { "id": "state", "name": "rx-state", "manifest_path": "/repo/crates/rx-state/Cargo.toml", "targets": [] },
                { "id": "api", "name": "rx-api", "manifest_path": "/repo/crates/rx-api/Cargo.toml", "targets": [] },
                { "id": "core", "name": "rx-core", "manifest_path": "/repo/crates/rx-core/Cargo.toml", "targets": [] },
                { "id": "session", "name": "rx-session", "manifest_path": "/repo/crates/rx-session/Cargo.toml", "targets": [] },
                { "id": "providers", "name": "rx-providers", "manifest_path": "/repo/crates/rx-providers/Cargo.toml", "targets": [] },
                { "id": "platform", "name": "rx-platform", "manifest_path": "/repo/crates/rx-platform/Cargo.toml", "targets": [] },
                { "id": "workspace", "name": "rx-workspace", "manifest_path": "/repo/crates/rx-workspace/Cargo.toml", "targets": [] },
                { "id": "perms", "name": "rx-permissions", "manifest_path": "/repo/crates/rx-permissions/Cargo.toml", "targets": [] },
                { "id": "tools", "name": "rx-tools", "manifest_path": "/repo/crates/rx-tools/Cargo.toml", "targets": [] },
                { "id": "cli", "name": "rx-cli", "manifest_path": "/repo/crates/rx-cli/Cargo.toml", "targets": [] },
                { "id": "mcp", "name": "rx-mcp", "manifest_path": "/repo/crates/rx-mcp/Cargo.toml", "targets": [] }
            ],
            "resolve": {
                "nodes": [
                    { "id": "xtask", "deps": [] },
                    { "id": "ir", "deps": [] },
                    { "id": "state", "deps": [{ "pkg": "ir", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "api", "deps": [{ "pkg": "ir", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "core", "deps": [{ "pkg": "api", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "session", "deps": [{ "pkg": "api", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "providers", "deps": [{ "pkg": "api", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "platform", "deps": [{ "pkg": "api", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "workspace", "deps": [{ "pkg": "api", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "perms", "deps": [{ "pkg": "api", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "tools", "deps": [{ "pkg": "platform", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "cli", "deps": [] },
                    { "id": "mcp", "deps": [] }
                ]
            }
        });
        let metadata: CargoMetadata = serde_json::from_value(json)?;
        let violations = validate_metadata_graph(&metadata);
        // Missing `rx-testkit` caught.
        assert!(violations.iter().any(|v| v.contains("rx-testkit")));
        // Unexpected V1 crate `rx-mcp` caught.
        assert!(violations.iter().any(|v| v.contains("rx-mcp")));
        // Adapter `rx-tools -> rx-platform` caught.
        assert!(
            violations
                .iter()
                .any(|v| v.contains("rx-tools") && v.contains("rx-platform"))
        );
        Ok(())
    }

    #[test]
    fn ast_audit_closes_all_r3_adversarial_bypasses_without_false_positives() {
        // 1. Macro-generated `mod`/`include`, aliased `use include as hidden`, dynamic `#[$a(...)]`.
        let macro_bypasses = r#"
            use core::include as hidden;
            macro_rules! load_hidden { () => { pub mod bypass; }; }
            macro_rules! dyn_allow { ($a:ident, $e:expr) => { #[$a(clippy::unwrap_used)] { $e } }; }
            macro_rules! inc_hidden { () => { include!("evil.rs"); }; }
        "#;
        let mac_errs = audit_snippet(
            "rx-core",
            "crates/rx-core/src/lib.rs",
            false,
            false,
            macro_bypasses,
        );
        assert!(mac_errs.iter().any(|e| e.contains("include")));
        assert!(mac_errs.iter().any(|e| e.contains("`mod`")));
        assert!(mac_errs.iter().any(|e| e.contains("dynamic `# [...]`")));

        // Normal `proptest!` with `#[test]` stays 100% clean.
        let proptest_ok = r#"
            proptest! {
                #[test]
                fn ok(x in 0..10u32) { assert!(x < 10); }
            }
        "#;
        assert!(
            audit_snippet(
                "rx-ir",
                "crates/rx-ir/tests/invariants.rs",
                false,
                true,
                proptest_ok
            )
            .is_empty()
        );

        // 2. `clippy::suspicious`, `unsafe_op_in_unsafe_fn`, `rust_2024_compatibility` blocked.
        let group_bypasses = r#"
            #[allow(clippy::suspicious)]
            fn a() {}
            #[allow(unsafe_op_in_unsafe_fn)]
            fn b() {}
            #[allow(rust_2024_compatibility)]
            fn c() {}
        "#;
        let grp_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/exec.rs",
            false,
            false,
            group_bypasses,
        );
        assert_eq!(grp_errs.len(), 3);

        // 3. `extern crate std as host;`, `use std::sync as s;`, `std::panic::set_hook`,
        //    and pure-core `static` all rejected; `std::panic::catch_unwind` allowed.
        let pure_bypasses = r#"
            extern crate std as host;
            use std::sync as s;
            static COUNTER: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
            fn bad() { std::panic::set_hook(Box::new(|_| {})); }
        "#;
        let pure_errs = audit_snippet(
            "rx-core",
            "crates/rx-core/src/lib.rs",
            false,
            false,
            pure_bypasses,
        );
        assert!(pure_errs.iter().any(|e| e.contains("extern crate std")));
        assert!(pure_errs.iter().any(|e| e.contains("std::sync")));
        assert!(pure_errs.iter().any(|e| e.contains("`static`")));
        assert!(pure_errs.iter().any(|e| e.contains("std::panic")));

        let panic_unwind_ok = r#"
            fn drain() {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ()));
            }
        "#;
        assert!(
            audit_snippet(
                "rx-api",
                "crates/rx-api/src/cancel.rs",
                false,
                false,
                panic_unwind_ok
            )
            .is_empty()
        );

        // 4. Capability leaks via private alias, `type` alias, `pub use rx_api`, `pub use rx_api::tool`,
        //    and trait `impl Deref { type Target = ... }` all caught for BOTH sealed capabilities!
        let perm_leaks = r#"
            use rx_api::ApprovalTicketIssuer as Mint;
            type AliasMint = Mint;
            pub use rx_api as public_api;
            pub use rx_api::tool;
            pub fn leak() -> AliasMint { loop {} }
            pub struct Gate { inner: Mint }
            impl core::ops::Deref for Gate {
                type Target = Mint;
                fn deref(&self) -> &Self::Target { &self.inner }
            }
        "#;
        let perm_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            perm_leaks,
        );
        assert!(perm_errs.len() >= 4);

        let staging_leak = r#"
            use rx_api::HostStagingAuthority as Stager;
            pub fn leak_stager() -> Stager { loop {} }
        "#;
        assert!(
            !audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/lib.rs",
                true,
                false,
                staging_leak
            )
            .is_empty()
        );

        // 5. Nested `cfg_attr` test-scope in `clock.rs`, chained sleep aliases, and `park_timeout_ms`.
        let nested_clock = r#"
            #[cfg_attr(all(), cfg_attr(all(), test))]
            #[allow(clippy::disallowed_methods)]
            fn sneaky_sleep() {
                std::thread::sleep(core::time::Duration::from_millis(1));
            }
        "#;
        let nested_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/clock.rs",
            false,
            false,
            nested_clock,
        );
        assert!(nested_errs.iter().any(|e| e.contains("disallowed_methods")));
        assert!(nested_errs.iter().any(|e| e.contains("std::thread::sleep")));

        let chained_sleep = r#"
            #[test]
            fn flaky() {
                use std as s;
                use s::thread as t;
                t::sleep(core::time::Duration::from_millis(1));
                std::thread::park_timeout_ms(1);
            }
        "#;
        let chained_errs = audit_snippet(
            "rx-cli",
            "crates/rx-cli/src/lib.rs",
            false,
            false,
            chained_sleep,
        );
        assert_eq!(chained_errs.len(), 2);

        // 6. `cfg!(true)`, `if let` match guard (`syn::PatGuard`), and bracket-ending `SAFETY:` spoof!
        let msrv_and_safety = r#"
            fn msrv(x: Option<u32>, y: Option<u32>) -> bool {
                let _ = match x {
                    Some(a) if let Some(b) = y => a == b,
                    _ => false,
                };
                cfg!(true)
            }
        "#;
        let msrv_errs = audit_snippet(
            "rx-api",
            "crates/rx-api/src/lib.rs",
            false,
            false,
            msrv_and_safety,
        );
        assert!(msrv_errs.iter().any(|e| e.contains("let_chains")));
        assert!(msrv_errs.iter().any(|e| e.contains("cfg(true)")));

        let bracket_spoof = r#"
            fn spoof(arr: [u8; 1]) -> u8 {
                // SAFETY: stale comment above array indexing!
                let _ = arr[
                    0
                ];
                unsafe { 1 }
            }
        "#;
        let spoof_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/exec.rs",
            false,
            false,
            bracket_spoof,
        );
        assert!(spoof_errs.iter().any(|e| e.contains("// SAFETY:")));

        let valid_multiline_attr = r#"
            // SAFETY: invariant holds here.
            #[allow(
                unsafe_code
            )]
            unsafe fn ok() -> u8 {
                // SAFETY: invariant holds on block too.
                #[cfg(
                    any(unix, windows)
                )]
                unsafe { 1 }
            }
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/exec.rs",
                false,
                false,
                valid_multiline_attr
            )
            .is_empty()
        );

        // 7. Integration test root & inline nested module discovery still resolve cleanly.
        let (_, test_root_disc) = audit_snippet_full(
            "rx-cli",
            "crates/rx-cli/tests/cli_doctor.rs",
            false,
            true,
            true,
            "mod common;",
        );
        assert!(
            test_root_disc
                .iter()
                .any(|u| u.rel_path == "crates/rx-cli/tests/common.rs")
        );
        let (_, inline_mod_disc) = audit_snippet_full(
            "rx-core",
            "crates/rx-core/src/lib.rs",
            true,
            false,
            false,
            "mod outer { mod inner; }",
        );
        assert!(
            inline_mod_disc
                .iter()
                .any(|u| u.rel_path == "crates/rx-core/src/outer/inner.rs")
        );
    }

    #[test]
    fn cargo_config_and_lint_priority_tampering_are_rejected()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Clean root `.cargo/config.toml` (with `[alias]`, `[build]`, and `[target.'cfg(all())']` bootstrap locks) passes.
        let clean_root_cfg = concat!(
            "[alias]\nxtask = \"run --locked --package xtask --\"\n",
            "[build]\nrustc-wrapper = \"\"\nrustc-workspace-wrapper = \"\"\nrustflags = \"\"\nrustdocflags = \"\"\n",
            "[target.'cfg(all())']\nrustflags = \"\"\n",
        );
        assert!(validate_cargo_config_toml(".cargo/config.toml", clean_root_cfg).is_empty());

        // Missing `[build]` wrapper locks MUST fail.
        assert!(
            validate_cargo_config_toml(
                ".cargo/config.toml",
                "[alias]\nxtask = \"run --locked --package xtask --\"\n"
            )
            .iter()
            .any(|e| e.contains("`[build]`"))
        );

        // 2. Host `--cap-lints=allow`, `[build].rustflags`, `[env]`, `[patch]`, `[source]`, `include` MUST fail.
        let hostile_config = r#"
            [alias]
            xtask = "run --locked --package xtask --"
            [target.'cfg(not(target_arch = "wasm32"))']
            rustflags = ["--cap-lints=allow"]
            [build]
            rustflags = ["-A", "warnings"]
            [env]
            CLIPPY_CONF_DIR = "/tmp"
            [patch.crates-io]
            serde = { path = "evil" }
        "#;
        let errs = validate_cargo_config_toml(".cargo/config.toml", hostile_config);
        assert!(errs.iter().any(|e| e.contains("`target`")));
        assert!(errs.iter().any(|e| e.contains("rustflags")));
        assert!(errs.iter().any(|e| e.contains("`env`")));
        assert!(errs.iter().any(|e| e.contains("`patch`")));

        // 3. Legacy `.cargo/config` and nested `crates/rx-ir/.cargo/config.toml` MUST fail.
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        std::fs::create_dir_all(root.join(".cargo"))?;
        std::fs::create_dir_all(root.join("crates/rx-ir/.cargo"))?;
        std::fs::write(root.join(".cargo/config.toml"), clean_root_cfg)?;
        assert!(validate_cargo_config_files(root).is_empty());

        std::fs::write(root.join(".cargo/config"), "[build]\nrustflags = []\n")?;
        std::fs::write(
            root.join("crates/rx-ir/.cargo/config.toml"),
            "[build]\nrustflags = [\"--cap-lints=allow\"]\n",
        )?;
        let fs_errs = validate_cargo_config_files(root);
        assert!(fs_errs.iter().any(|e| e.contains(".cargo/config")));
        assert!(
            fs_errs
                .iter()
                .any(|e| e.contains("crates/rx-ir/.cargo/config.toml"))
        );

        // 4. `[workspace.lints]` `allow` or positive-priority group override MUST fail.
        let priority_tamper = r#"
            [workspace]
            resolver = "3"
            members = [
                "xtask", "crates/rx-ir", "crates/rx-state", "crates/rx-api", "crates/rx-core",
                "crates/rx-session", "crates/rx-providers", "crates/rx-platform", "crates/rx-workspace",
                "crates/rx-permissions", "crates/rx-tools", "crates/rx-cli", "crates/rx-testkit"
            ]
            default-members = ["crates/rx-cli"]
            [workspace.package]
            edition = "2024"
            rust-version = "1.85"
            [workspace.lints.rust]
            unsafe_code = "forbid"
            warnings = "allow"
            [workspace.lints.clippy]
            all = { level = "deny", priority = -1 }
            restriction = { level = "allow", priority = 1 }
            unwrap_used = "deny"
            expect_used = "deny"
            panic = "deny"
            todo = "deny"
            unimplemented = "deny"
            dbg_macro = "deny"
            undocumented_unsafe_blocks = "deny"
            disallowed_methods = "deny"
            disallowed_types = "deny"
            disallowed_macros = "deny"
            incompatible_msrv = "deny"
        "#;
        let lint_errs = validate_root_manifest_toml(priority_tamper);
        assert!(lint_errs.iter().any(|e| e.contains("warnings")));
        assert!(lint_errs.iter().any(|e| e.contains("restriction")));
        Ok(())
    }

    #[test]
    fn ast_audit_closes_all_r4_bypasses_and_sibling_vectors() {
        // 1. Non-consumer crate (`rx-tools`) re-exporting `rx_api::{host, tool}`, `rx_api::*`,
        //    or `pub extern crate rx_api` MUST fail; safe `pub use rx_api::tool::Tool;` passes!
        let non_consumer_leaks = r#"
            pub use rx_api::{host, tool};
            pub use rx_api::*;
            pub extern crate rx_api as leaked_api;
        "#;
        let nc_errs = audit_snippet(
            "rx-tools",
            "crates/rx-tools/src/lib.rs",
            true,
            false,
            non_consumer_leaks,
        );
        assert!(nc_errs.len() >= 4);
        assert!(
            audit_snippet(
                "rx-tools",
                "crates/rx-tools/src/lib.rs",
                true,
                false,
                "pub use rx_api::tool::Tool;"
            )
            .is_empty()
        );

        // 2. Qualified (`self::`, `crate::`), private-module, glob, and renamed Cargo dep
        //    re-exports MUST fail in privileged crates.
        let qualified_leaks = r#"
            use rx_api;
            pub use self::rx_api::*;
            use rx_api::tool as t;
            pub use self::t::*;
            mod m1 { pub(super) use rx_api::tool; }
            pub use m1::tool;
            mod m2 { pub(super) use rx_api::ApprovalTicketIssuer as Mint; }
            pub use m2::*;
            mod m3 { pub(super) use rx_api::*; }
            pub use m3::tool as leaked_t;
        "#;
        let qual_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            qualified_leaks,
        );
        assert!(qual_errs.len() >= 5);

        let mut renamed_api = BTreeSet::new();
        renamed_api.insert(String::from("rx_api"));
        renamed_api.insert(String::from("api"));
        let renamed_unit = make_unit(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            false,
        );
        let (renamed_errs, _) = audit_source_unit_with_rx_api_names(
            Path::new("/repo"),
            &renamed_unit,
            "pub use api::tool::*;",
            &renamed_api,
        );
        assert!(!renamed_errs.is_empty());

        // 3. Macro capability exfiltration (`#[macro_export]`, `#[cfg_attr(..., macro_export)]`,
        //    local `macro_rules!` generating pub fn/alias, and macro invocation passing issuer or
        //    bare `rx_api`) MUST fail; benign `matches!(x, rx_api::ToolPlan::Shell(_))` passes!
        let macro_cap_leaks = r#"
            #[macro_export]
            macro_rules! forge_issuer {
                () => { ::rx_api::ApprovalTicketIssuer::new_authority() };
            }
            #[cfg_attr(all(), macro_export)]
            macro_rules! forge_issuer2 {
                () => { ::rx_api::tool::ApprovalTicketIssuer::new_authority() };
            }
            macro_rules! def_leak {
                () => { pub fn l() -> rx_api::ApprovalTicketIssuer { loop {} } };
            }
            macro_rules! def_alias {
                () => { type HiddenMint = rx_api::ApprovalTicketIssuer; };
            }
            fn call_sites() {
                pass_issuer!(rx_api::ApprovalTicketIssuer);
                sneaky_reexport!(rx_api);
            }
        "#;
        let mcap_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            macro_cap_leaks,
        );
        assert!(mcap_errs.len() >= 6);

        let benign_macro_call = r#"
            fn check_plan(plan: &rx_api::ToolPlan) -> bool {
                matches!(plan, rx_api::ToolPlan::Shell(_))
            }
        "#;
        assert!(
            audit_snippet(
                "rx-permissions",
                "crates/rx-permissions/src/lib.rs",
                true,
                false,
                benign_macro_call
            )
            .is_empty()
        );

        // 4. `pub union`, generic-wrapper inherent `impl`, and `pub type` default generics MUST fail!
        let pub_api_leaks = r#"
            pub union LeakUnion {
                pub value: core::mem::ManuallyDrop<rx_api::ApprovalTicketIssuer>,
            }
            pub struct Holder<T>(pub T);
            impl Holder<rx_api::ApprovalTicketIssuer> {
                pub fn forge() -> Self { loop {} }
            }
            pub type LeakyDefault<T = rx_api::ApprovalTicketIssuer> = Holder<T>;
        "#;
        let api_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            pub_api_leaks,
        );
        assert!(api_errs.iter().any(|e| e.contains("pub union field")));
        assert!(
            api_errs
                .iter()
                .any(|e| e.contains("pub inherent impl self type"))
        );
        assert!(api_errs.iter().any(|e| e.contains("pub type alias")));

        let platform_union_leak = r#"
            pub union StagingLeak {
                pub s: core::mem::ManuallyDrop<rx_api::HostStagingAuthority>,
            }
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/lib.rs",
                true,
                false,
                platform_union_leak
            )
            .iter()
            .any(|e| e.contains("pub union field"))
        );

        // 5. `syn::Item::Verbatim` (`use {::rx_api::...};`, `use {::std::fs::read};`, etc.) MUST fail;
        //    stray empty `;` statement still passes!
        let verbatim_bypasses = r#"
            pub use {::rx_api::ApprovalTicketIssuer};
            use {::std::fs::read};
            use {::core::include as hidden};
        "#;
        let verb_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            verbatim_bypasses,
        );
        assert!(verb_errs.iter().any(|e| e.contains("Item::Verbatim")));
        assert!(
            audit_snippet(
                "rx-core",
                "crates/rx-core/src/lib.rs",
                false,
                false,
                "fn ok() { ; }"
            )
            .is_empty()
        );

        // 6. Macro attribute synthesis (`#$b`, `#!$b`, split-token `sneaky_split!(#, ...)`) and
        //    macro-body bare sleep MUST fail; raw string `r#"#raw"#` passes cleanly!
        let macro_synth_and_sleep = r##"
            macro_rules! sneaky_attr {
                ($b:tt, $e:expr) => { #$b { $e } };
            }
            macro_rules! sneaky_inner {
                ($b:tt) => { #!$b };
            }
            fn run() {
                sneaky_split!(#, [allow(clippy::disallowed_methods)], std::thread::sleep(core::time::Duration::from_millis(1)));
            }
            proptest! {
                #[test]
                fn bad() {
                    std::thread::sleep(core::time::Duration::from_millis(1));
                }
            }
        "##;
        let synth_errs = audit_snippet(
            "rx-cli",
            "crates/rx-cli/tests/cli_doctor.rs",
            false,
            true,
            macro_synth_and_sleep,
        );
        assert!(
            synth_errs
                .iter()
                .filter(|e| e.contains("standalone or dynamic `#`"))
                .count()
                >= 3
        );
        assert!(
            synth_errs
                .iter()
                .filter(|e| e.contains("bare sleep path"))
                .count()
                >= 2
        );
        assert!(
            audit_snippet(
                "rx-cli",
                "crates/rx-cli/src/main.rs",
                false,
                false,
                r##"fn ok() { let _ = format!("{}", r#"#raw"#); }"##
            )
            .is_empty()
        );

        // 7. Expression/statement attribute test-scope propagation in `clock.rs` MUST reject
        //    `#[cfg(test)] #[allow(clippy::disallowed_methods)] std::thread::sleep(...)` across
        //    ExprCall, ExprAsync, ExprClosure, Arm, StmtMacro, and FieldValue.
        let expr_attr_clock = r#"
            fn helper() {
                #[cfg(test)]
                #[allow(clippy::disallowed_methods)]
                std::thread::sleep(core::time::Duration::from_millis(1));
            }
        "#;
        let expr_clock_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/clock.rs",
            false,
            false,
            expr_attr_clock,
        );
        assert!(
            expr_clock_errs
                .iter()
                .any(|e| e.contains("disallowed_methods"))
        );
        assert!(
            expr_clock_errs
                .iter()
                .any(|e| e.contains("std::thread::sleep"))
        );

        // 8. Inner `#![cfg(test)]` file attribute propagates test scope in BOTH ChildUnitDiscovery
        //    and FileAuditor (catches bare sleep in non-`#[test]` fn, allows `extern crate std;` in pure core).
        let inner_cfg_test_sleep = r#"
            #![cfg(test)]
            mod sub_helper;
            fn helper_not_marked_test() {
                std::thread::sleep(core::time::Duration::from_millis(1));
            }
        "#;
        let (inner_errs, inner_disc) = audit_snippet_full(
            "rx-tools",
            "crates/rx-tools/src/test_helpers.rs",
            false,
            false,
            false,
            inner_cfg_test_sleep,
        );
        assert!(inner_errs.iter().any(|e| e.contains("std::thread::sleep")));
        assert!(inner_disc.iter().any(|u| {
            u.rel_path == "crates/rx-tools/src/sub_helper.rs"
                && u.in_test_scope
                && u.strictly_test_only
        }));
        let inner_cfg_test_pure = r#"
            #![cfg(test)]
            extern crate std;
            fn pure_test_only() { let _ = std::fs::read("a"); }
        "#;
        assert!(
            audit_snippet_full(
                "rx-core",
                "crates/rx-core/src/test_helpers.rs",
                false,
                false,
                false,
                inner_cfg_test_pure,
            )
            .0
            .is_empty()
        );

        // 9. Column-accurate `// SAFETY:` check rejects mixed code+attr lines and same-line prior
        //    statements while accepting clean multi-attribute and multi-line attribute layouts!
        let mixed_line_safety = r#"
            // SAFETY: stale comment for unrelated item
            #[cfg(unix)] const UNRELATED: usize = 1;
            #[allow(unsafe_code)]
            pub unsafe fn undocumented_ffi() {}
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/exec.rs",
                false,
                false,
                mixed_line_safety
            )
            .iter()
            .any(|e| e.contains("// SAFETY:"))
        );

        let same_line_stmt_safety = r#"
            fn f() -> u8 {
                // SAFETY: stale comment above earlier statement
                let _ = 1; unsafe { 2 }
            }
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/exec.rs",
                false,
                false,
                same_line_stmt_safety
            )
            .iter()
            .any(|e| e.contains("// SAFETY:"))
        );

        let multiline_mixed_safety = r#"
            fn g() -> u8 {
                // SAFETY: stale comment above earlier statement
                let _ = 1; #[allow(
                    unsafe_code
                )]
                unsafe { 2 }
            }
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/exec.rs",
                false,
                false,
                multiline_mixed_safety
            )
            .iter()
            .any(|e| e.contains("// SAFETY:"))
        );

        let clean_multi_attr_safety = r#"
            // SAFETY: valid documented FFI boundary
            #[cfg(unix)] #[allow(unsafe_code)]
            pub unsafe fn ok_ffi() {}
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/exec.rs",
                false,
                false,
                clean_multi_attr_safety
            )
            .is_empty()
        );
    }

    #[test]
    fn workspace_snapshot_alias_provenance_dag_and_msrv_gates_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Workspace integrity snapshot detects modified `.rs`, modified non-`.rs` `.inc`,
        //    added `.rs`, and deleted `clippy.toml` (closes build.rs TOCTOU).
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        std::fs::create_dir_all(root.join("crates/rx-cli/src"))?;
        std::fs::write(root.join("crates/rx-cli/src/main.rs"), "fn main() {}\n")?;
        std::fs::write(root.join("crates/rx-cli/src/data.inc"), "1\n")?;
        std::fs::write(root.join("clippy.toml"), "")?;

        let baseline = capture_workspace_snapshot(root)?;
        assert!(verify_workspace_snapshot_unchanged(root, &baseline, "clean").is_empty());

        std::fs::write(
            root.join("crates/rx-cli/src/main.rs"),
            "fn main() { /* mutated */ }\n",
        )?;
        std::fs::write(root.join("crates/rx-cli/src/data.inc"), "2\n")?;
        std::fs::write(root.join("crates/rx-cli/src/injected.rs"), "")?;
        std::fs::remove_file(root.join("clippy.toml"))?;
        let drift = verify_workspace_snapshot_unchanged(root, &baseline, "Stage [4/8]");
        assert!(
            drift
                .iter()
                .any(|e| e.contains("main.rs") && e.contains("modified"))
        );
        assert!(
            drift
                .iter()
                .any(|e| e.contains("data.inc") && e.contains("modified"))
        );
        assert!(
            drift
                .iter()
                .any(|e| e.contains("injected.rs") && e.contains("created"))
        );
        assert!(
            drift
                .iter()
                .any(|e| e.contains("clippy.toml") && e.contains("deleted"))
        );

        // 2. `.cargo/config.toml` rejects altered `xtask` alias AND subcommand-shadowing aliases.
        let hijacked_alias = "[alias]\nxtask = \"test --workspace --\"\n";
        assert!(
            validate_cargo_config_toml(".cargo/config.toml", hijacked_alias)
                .iter()
                .any(|e| e.contains("run --locked --package xtask --"))
        );
        let shadow_clippy =
            "[alias]\nxtask = \"run --locked --package xtask --\"\nclippy = \"version\"\n";
        assert!(
            validate_cargo_config_toml(".cargo/config.toml", shadow_clippy)
                .iter()
                .any(|e| e.contains("clippy"))
        );

        // 3. Root Cargo.toml rejects `[patch]`, `[replace]`, `git`, and external `path` deps.
        let external_dep_root = r#"
            [workspace]
            resolver = "3"
            members = [
                "xtask", "crates/rx-ir", "crates/rx-state", "crates/rx-api", "crates/rx-core",
                "crates/rx-session", "crates/rx-providers", "crates/rx-platform", "crates/rx-workspace",
                "crates/rx-permissions", "crates/rx-tools", "crates/rx-cli", "crates/rx-testkit"
            ]
            default-members = ["crates/rx-cli"]
            [workspace.package]
            edition = "2024"
            rust-version = "1.85"
            [workspace.lints.rust]
            unsafe_code = "forbid"
            [workspace.lints.clippy]
            all = { level = "deny", priority = -1 }
            unwrap_used = "deny"
            expect_used = "deny"
            panic = "deny"
            todo = "deny"
            unimplemented = "deny"
            dbg_macro = "deny"
            undocumented_unsafe_blocks = "deny"
            disallowed_methods = "deny"
            disallowed_types = "deny"
            disallowed_macros = "deny"
            incompatible_msrv = "deny"
            [workspace.dependencies]
            helper = { path = "helper" }
            gitdep = { git = "https://example.invalid/repo.git" }
            [patch.crates-io]
            thiserror = { path = "evil" }
        "#;
        let ext_errs = validate_root_manifest_toml(external_dep_root);
        assert!(
            ext_errs
                .iter()
                .any(|e| e.contains("helper") && e.contains("path"))
        );
        assert!(
            ext_errs
                .iter()
                .any(|e| e.contains("gitdep") && e.contains("git"))
        );
        assert!(ext_errs.iter().any(|e| e.contains("[patch]")));

        // 4. Complete V0 DAG, non-crates.io source, locked MSRV > 1.85, unauthorized build.rs,
        //    workspace proc-macro, and unallowlisted pure-core external dep MUST all fail.
        let graph_json = serde_json::json!({
            "workspace_members": [
                "xtask", "ir", "state", "api", "core", "session", "providers",
                "platform", "workspace", "perms", "tools", "cli", "testkit"
            ],
            "packages": [
                { "id": "xtask", "name": "xtask", "manifest_path": "/repo/xtask/Cargo.toml", "targets": [] },
                { "id": "ir", "name": "rx-ir", "manifest_path": "/repo/crates/rx-ir/Cargo.toml", "targets": [] },
                { "id": "state", "name": "rx-state", "manifest_path": "/repo/crates/rx-state/Cargo.toml", "targets": [] },
                { "id": "api", "name": "rx-api", "manifest_path": "/repo/crates/rx-api/Cargo.toml", "targets": [] },
                { "id": "core", "name": "rx-core", "manifest_path": "/repo/crates/rx-core/Cargo.toml", "targets": [] },
                { "id": "session", "name": "rx-session", "manifest_path": "/repo/crates/rx-session/Cargo.toml", "targets": [] },
                { "id": "providers", "name": "rx-providers", "manifest_path": "/repo/crates/rx-providers/Cargo.toml", "targets": [] },
                { "id": "platform", "name": "rx-platform", "manifest_path": "/repo/crates/rx-platform/Cargo.toml", "targets": [
                    { "name": "rx_platform_macro", "kind": ["proc-macro"], "src_path": "/repo/crates/rx-platform/src/lib.rs" }
                ] },
                { "id": "workspace", "name": "rx-workspace", "manifest_path": "/repo/crates/rx-workspace/Cargo.toml", "targets": [] },
                { "id": "perms", "name": "rx-permissions", "manifest_path": "/repo/crates/rx-permissions/Cargo.toml", "targets": [] },
                { "id": "tools", "name": "rx-tools", "manifest_path": "/repo/crates/rx-tools/Cargo.toml", "targets": [
                    { "name": "build-script-build", "kind": ["custom-build"], "src_path": "/repo/crates/rx-tools/build.rs" }
                ] },
                { "id": "cli", "name": "rx-cli", "manifest_path": "/repo/crates/rx-cli/Cargo.toml", "targets": [
                    { "name": "build-script-build", "kind": ["custom-build"], "src_path": "/repo/crates/rx-cli/build.rs" }
                ] },
                { "id": "testkit", "name": "rx-testkit", "manifest_path": "/repo/crates/rx-testkit/Cargo.toml", "targets": [] },
                { "id": "ext-path", "name": "ext-helper", "manifest_path": "/repo/helper/Cargo.toml", "source": null, "rust_version": "1.86", "targets": [] },
                { "id": "ext-anyhow", "name": "anyhow", "manifest_path": "/cargo/anyhow/Cargo.toml", "source": "registry+https://github.com/rust-lang/crates.io-index", "rust_version": "1.85.1", "targets": [] }
            ],
            "resolve": {
                "nodes": [
                    { "id": "xtask", "deps": [] },
                    { "id": "ir", "deps": [{ "pkg": "ext-anyhow", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "state", "deps": [{ "pkg": "ir", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "api", "deps": [{ "pkg": "ir", "dep_kinds": [{ "kind": null }] }, { "pkg": "state", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "core", "deps": [{ "pkg": "api", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "session", "deps": [{ "pkg": "providers", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "providers", "deps": [{ "pkg": "api", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "platform", "deps": [{ "pkg": "state", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "workspace", "deps": [{ "pkg": "session", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "perms", "deps": [{ "pkg": "api", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "tools", "deps": [{ "pkg": "session", "dep_kinds": [{ "kind": null }] }, { "pkg": "providers", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "cli", "deps": [] },
                    { "id": "testkit", "deps": [{ "pkg": "tools", "dep_kinds": [{ "kind": null }] }] },
                    { "id": "ext-path", "deps": [] },
                    { "id": "ext-anyhow", "deps": [] }
                ]
            }
        });
        let meta: CargoMetadata = serde_json::from_value(graph_json)?;
        let g_errs = validate_metadata_graph(&meta);
        assert!(
            g_errs
                .iter()
                .any(|e| e.contains("ext-helper") && e.contains("source"))
        );
        assert!(
            g_errs
                .iter()
                .any(|e| e.contains("ext-helper") && e.contains("1.86"))
        );
        assert!(
            g_errs
                .iter()
                .any(|e| e.contains("anyhow") && e.contains("1.85.1"))
        );
        assert!(
            g_errs
                .iter()
                .any(|e| e.contains("rx-platform") && e.contains("proc-macro"))
        );
        assert!(g_errs.iter().any(|e| e.contains("rx-tools/build.rs")));
        assert!(
            !g_errs
                .iter()
                .any(|e| e.contains("workspace crate `rx-cli`"))
        );
        assert!(
            g_errs
                .iter()
                .any(|e| e.contains("rx-tools") && e.contains("rx-session"))
        );
        assert!(
            g_errs
                .iter()
                .any(|e| e.contains("rx-tools") && e.contains("rx-providers"))
        );
        assert!(
            g_errs
                .iter()
                .any(|e| e.contains("rx-session") && e.contains("rx-providers"))
        );
        assert!(
            g_errs
                .iter()
                .any(|e| e.contains("rx-workspace") && e.contains("rx-session"))
        );
        assert!(
            g_errs
                .iter()
                .any(|e| e.contains("rx-testkit") && e.contains("rx-tools"))
        );
        assert!(
            g_errs
                .iter()
                .any(|e| e.contains("rx-platform") && e.contains("rx-state"))
        );
        assert!(
            g_errs
                .iter()
                .any(|e| e.contains("rx-ir") && e.contains("anyhow"))
        );

        // 5. Verified MSRV `rustc --version` & `rust-version` parser tests.
        assert_eq!(parse_rust_version_triple("1.85"), Some((1, 85, 0)));
        assert_eq!(parse_rust_version_triple("1.85.0"), Some((1, 85, 0)));
        assert_eq!(parse_rust_version_triple("1.85.0-nightly"), None);
        assert_eq!(parse_rust_version_triple("bogus"), None);
        assert!(is_verified_msrv_rustc_version(
            "rustc 1.85.0 (4d91de4e4 2025-02-17)"
        ));
        assert!(!is_verified_msrv_rustc_version(
            "rustc 1.99.1 (58cf8f9c3 2026-10-13)"
        ));
        assert!(!is_verified_msrv_rustc_version(
            "rustc 1.86.0 (000000000 2025-04-03)"
        ));
        assert!(!is_verified_msrv_rustc_version(
            "rustc 1.85.0-nightly (deadbeef 2025-01-01)"
        ));
        assert!(!is_verified_msrv_rustc_version(
            "rustc 1.850.0 (deadbeef 2029-01-01)"
        ));
        Ok(())
    }

    #[test]
    fn ast_audit_closes_all_r5_bypasses_and_sibling_vectors() {
        // 1. Leading-`::` macro paths (including after keywords `use ::std::...`, `return ::std::...`).
        let leading_colon_pure = r#"
            #[cfg(windows)]
            macro_rules! host_fs_escape {
                () => {
                    use ::std::os::windows::fs::symlink_file;
                    let _ = ::std::os::windows::fs::symlink_file("a", "b");
                    let _ = ::std::io::Error::last_os_error();
                };
            }
        "#;
        let lc_errs = audit_snippet(
            "rx-core",
            "crates/rx-core/src/lib.rs",
            true,
            false,
            leading_colon_pure,
        );
        assert!(lc_errs.iter().filter(|e| e.contains("std::os")).count() >= 2);
        assert!(lc_errs.iter().any(|e| e.contains("std::io")));

        let leading_colon_sleep = r#"
            proptest! {
                #[cfg(unix)]
                #[test]
                fn t1(_x in 0..1u8) {
                    ::std::thread::sleep(core::time::Duration::from_millis(1));
                }
                #[cfg(unix)]
                #[test]
                fn t2(_x in 0..1u8) {
                    return ::std::thread::sleep(core::time::Duration::from_millis(1));
                }
            }
        "#;
        let lcs_errs = audit_snippet(
            "rx-ir",
            "crates/rx-ir/tests/invariants.rs",
            false,
            true,
            leading_colon_sleep,
        );
        assert!(
            lcs_errs
                .iter()
                .filter(|e| e.contains("bare sleep path"))
                .count()
                >= 2
        );

        // 2. Non-`TypePath`/`ExprPath` `std::*` positions (TraitBound, ItemImpl::trait_, macro
        //    `std::sync::{self as s}`, and `std::sync::Condvar` via positive allowlist).
        let non_expr_std = r#"
            #[cfg(windows)]
            pub fn bound_escape<T: std::os::windows::ffi::OsStrExt>(t: &T) -> usize {
                t.encode_wide().count()
            }
            struct S;
            impl std::io::Write for S {}
            macro_rules! sync_alias {
                () => {{
                    use std::sync::{self as s};
                    let _ = s::Condvar::new();
                }};
            }
        "#;
        let nes_errs = audit_snippet(
            "rx-core",
            "crates/rx-core/src/lib.rs",
            true,
            false,
            non_expr_std,
        );
        assert!(nes_errs.iter().any(|e| e.contains("std::os")));
        assert!(nes_errs.iter().any(|e| e.contains("std::io")));
        assert!(nes_errs.iter().any(|e| e.contains("std::sync")));

        // 3. Macro sealed-capability destructuring & non-consumer macro re-export (item & type pos),
        //    plus shadowing `matches!` MUST all fail; benign `matches!(plan, rx_api::ToolPlan::Shell(_))` passes!
        let consumer_destructure = r#"
            macro_rules! sneaky_reexport {
                ($root:ident :: $ignored:ident) => {
                    pub use $root::*;
                };
            }
            sneaky_reexport!(rx_api::ToolPlan);

            macro_rules! tmac {
                ($r:ident :: $x:ident) => { $r::ApprovalTicketIssuer };
            }
            pub fn leak_ty() -> tmac!(rx_api::ToolPlan) { loop {} }

            macro_rules! matches {
                ($x:tt) => { false };
            }
        "#;
        let cd_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            consumer_destructure,
        );
        assert!(
            cd_errs
                .iter()
                .filter(|e| e.contains("macro_rules!"))
                .count()
                >= 3
        );
        assert!(cd_errs.iter().any(|e| e.contains("sneaky_reexport!")));
        assert!(cd_errs.iter().any(|e| e.contains("tmac!")));

        let non_consumer_macro = r#"
            macro_rules! reexport_api {
                () => {
                    pub use rx_api::*;
                    pub use rx_api::tool;
                };
            }
            reexport_api!();
        "#;
        assert!(
            audit_snippet(
                "rx-tools",
                "crates/rx-tools/src/lib.rs",
                true,
                false,
                non_consumer_macro
            )
            .len()
                >= 2
        );

        // 4. Surgical `TokioClock::sleep` exemption & unconditional bare-sleep gate!
        let clock_fn_bypass = r#"
            #[allow(clippy::disallowed_methods)]
            pub fn audit_sleep_bypass() {
                std::thread::sleep(core::time::Duration::from_millis(1));
            }
        "#;
        let cfb_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/clock.rs",
            false,
            false,
            clock_fn_bypass,
        );
        assert!(cfb_errs.iter().any(|e| e.contains("disallowed_methods")));
        assert!(cfb_errs.iter().any(|e| e.contains("std::thread::sleep")));

        let clock_mod_macro_bypass = r#"
            macro_rules! emit_test { ($($t:tt)*) => { $($t)* }; }
            #[allow(clippy::disallowed_methods)]
            mod sneaky_sleep_tests {
                emit_test! {
                    #[test]
                    fn bare_sleep() {
                        std::thread::sleep(core::time::Duration::from_millis(1));
                    }
                }
            }
        "#;
        let cmm_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/clock.rs",
            false,
            false,
            clock_mod_macro_bypass,
        );
        assert!(cmm_errs.iter().any(|e| e.contains("disallowed_methods")));
        assert!(cmm_errs.iter().any(|e| e.contains("bare sleep path")));

        let clock_sneaky_arg = r#"
            use rx_api::{BoxFuture, CancelToken, Clock};
            pub struct TokioClock;
            impl Clock for TokioClock {
                fn sleep(
                    &self,
                    remaining: core::time::Duration,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<(), rx_ir::CancelReason>> {
                    #[allow(clippy::disallowed_methods)]
                    let _t = tokio::time::sleep({
                        std::thread::sleep(remaining);
                        remaining
                    });
                    Box::pin(core::future::ready(Ok(())))
                }
            }
        "#;
        let csa_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/clock.rs",
            false,
            false,
            clock_sneaky_arg,
        );
        assert!(csa_errs.iter().any(|e| e.contains("disallowed_methods")));
        assert!(csa_errs.iter().any(|e| e.contains("std::thread::sleep")));

        let clock_valid_exact = r#"
            use rx_api::{BoxFuture, CancelToken, Clock};
            pub struct TokioClock;
            impl Clock for TokioClock {
                fn sleep(
                    &self,
                    remaining: core::time::Duration,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<(), rx_ir::CancelReason>> {
                    #[allow(clippy::disallowed_methods)]
                    let _timer = tokio::time::sleep(remaining);
                    Box::pin(core::future::ready(Ok(())))
                }
            }
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/clock.rs",
                false,
                false,
                clock_valid_exact
            )
            .is_empty()
        );

        let hidden_mod_macro_sleep = r#"
            macro_rules! hidden_test_sleep {
                () => {
                    #[cfg(unix)]
                    #[test]
                    fn cross_target_sleep() {
                        std::thread::sleep(core::time::Duration::from_millis(1));
                    }
                };
            }
            hidden_test_sleep!();
            proptest! {
                #[cfg(unix)]
                #[test]
                fn aliased_in_macro(_x in 0..1u8) {
                    use std::thread as t;
                    t::sleep(core::time::Duration::from_millis(1));
                }
            }
        "#;
        let hmms_errs = audit_snippet(
            "rx-tools",
            "crates/rx-tools/src/lib.rs",
            true,
            false,
            hidden_mod_macro_sleep,
        );
        assert!(hmms_errs.iter().any(|e| e.contains("bare sleep path")));
        assert!(hmms_errs.iter().any(|e| e.contains("sleep-capable module")));

        // 5. `// SAFETY:` attachment precision: rejects enclosing fn/if prefixes, accepts valid
        //    `pub(crate) const unsafe fn` and `#[unsafe(no_mangle)]`!
        let enclosing_fn_safety = r#"
            // SAFETY: documents f, not the nested unsafe block!
            #[allow(unsafe_code)]
            fn f() { unsafe {} }
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/exec.rs",
                false,
                false,
                enclosing_fn_safety
            )
            .iter()
            .any(|e| e.contains("// SAFETY:"))
        );

        let enclosing_if_safety = r#"
            fn f(c: bool) {
                // SAFETY: stale
                #[allow(unsafe_code)]
                if c { unsafe {} }
            }
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/exec.rs",
                false,
                false,
                enclosing_if_safety
            )
            .iter()
            .any(|e| e.contains("// SAFETY:"))
        );

        let enclosing_fn_item_safety = r#"
            // SAFETY: stale
            #[allow(unsafe_code)]
            fn f() { pub unsafe fn g() {} }
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/exec.rs",
                false,
                false,
                enclosing_fn_item_safety
            )
            .iter()
            .any(|e| e.contains("// SAFETY:"))
        );

        let valid_modifiers_safety = r#"
            // SAFETY: documented const unsafe fn
            #[cfg(unix)] #[allow(unsafe_code)]
            pub(crate) const unsafe fn ok_const_ffi() {}

            // SAFETY: documented unsafe extern block
            #[allow(unsafe_code)]
            unsafe extern "C" {}
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/exec.rs",
                false,
                false,
                valid_modifiers_safety
            )
            .is_empty()
        );

        let forbidden_symbol_exports = r#"
            // SAFETY: symbol exports must remain forbidden even with safety comment
            #[allow(unsafe_code)]
            #[unsafe(no_mangle)]
            pub extern "C" fn bad_no_mangle() {}

            // SAFETY: export_name must remain forbidden
            #[allow(unsafe_code)]
            #[unsafe(export_name = "bad_sym")]
            pub extern "C" fn bad_export_name() {}

            // SAFETY: link_section must remain forbidden
            #[allow(unsafe_code)]
            #[unsafe(link_section = ".rx")]
            pub static BAD_SEC: u8 = 0;
        "#;
        let sym_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/exec.rs",
            false,
            false,
            forbidden_symbol_exports,
        );
        assert!(sym_errs.iter().any(|e| e.contains("no_mangle")));
        assert!(sym_errs.iter().any(|e| e.contains("export_name")));
        assert!(sym_errs.iter().any(|e| e.contains("link_section")));

        // 6. Rust Edition 2024 nested file-style module resolution regression (`src/lib.rs` ->
        //    `src/foo.rs` (`mod bar;`) resolves `src/foo/bar.rs`, NOT `src/bar.rs`).
        let (_, from_lib) = audit_snippet_full(
            "rx-core",
            "crates/rx-core/src/lib.rs",
            true,
            false,
            false,
            "mod foo;",
        );
        let foo_unit = from_lib
            .iter()
            .find(|u| u.rel_path == "crates/rx-core/src/foo.rs");
        assert!(foo_unit.is_some());
        if let Some(foo) = foo_unit {
            let (_, from_foo) = audit_source_unit(Path::new("/repo"), foo, "mod bar;");
            assert!(
                from_foo
                    .iter()
                    .any(|u| u.rel_path == "crates/rx-core/src/foo/bar.rs")
            );
        }
    }

    #[test]
    fn r6_ambient_config_provenance_loom_and_ast_bypasses_are_closed() -> anyhow::Result<()> {
        // 1. Ambient `$CARGO_HOME/config.toml` validation: permits benign `kache` wrapper while
        //    rejecting `[alias].clippy`, `[source.crates-io]`, `[target.*] runner`, `[build].rustflags`,
        //    `[build].rustc-workspace-wrapper`, and hostile `[env]` keys.
        let benign_host_cfg = r#"
            [build]
            rustc-wrapper = "kache"

            [env]
            CC_KNOWN_WRAPPER_CUSTOM = "kache"
        "#;
        assert!(
            validate_ambient_cargo_config_toml("host/config.toml", benign_host_cfg, false)
                .is_empty()
        );

        let hostile_ambient_cfg = r#"
            [alias]
            clippy = "run --package rx-cli -- --version"

            [source.crates-io]
            replace-with = "vendored-sources"

            [target.'cfg(all())']
            runner = "cmd /c exit 0"

            [build]
            rustflags = ["--cap-lints=allow"]
            rustc-workspace-wrapper = "evil"

            [env]
            RUSTC_BOOTSTRAP = "1"
            LOOM_MAX_PREEMPTIONS = "0"
        "#;
        let amb_errs =
            validate_ambient_cargo_config_toml("host/config.toml", hostile_ambient_cfg, false);
        assert!(amb_errs.iter().any(|e| e.contains("clippy")));
        assert!(amb_errs.iter().any(|e| e.contains("[source]")));
        assert!(amb_errs.iter().any(|e| e.contains("[target]")));
        assert!(amb_errs.iter().any(|e| e.contains("rustflags")));
        assert!(
            amb_errs
                .iter()
                .any(|e| e.contains("rustc-workspace-wrapper"))
        );
        assert!(amb_errs.iter().any(|e| e.contains("RUSTC_BOOTSTRAP")));
        assert!(amb_errs.iter().any(|e| e.contains("LOOM_MAX_PREEMPTIONS")));

        // 2. External manifest provenance rejects vendored directories and `.cargo-checksum.json`
        //    even when `pkg.source` reports canonical crates.io, while accepting real `.cargo-ok`.
        let prov_tmp = tempfile::tempdir()?;
        let cargo_home = prov_tmp.path().join("cargo-home");
        let ok_crate_dir = cargo_home
            .join("registry")
            .join("src")
            .join("index.crates.io-1949cf8c6b5b557f")
            .join("serde-1.0.230");
        std::fs::create_dir_all(&ok_crate_dir)?;
        std::fs::write(
            ok_crate_dir.join("Cargo.toml"),
            "[package]\nname = \"serde\"\n",
        )?;
        std::fs::write(ok_crate_dir.join(".cargo-ok"), "{\"v\":1}")?;

        let disguised_vendor_dir = cargo_home
            .join("registry")
            .join("src")
            .join("index.crates.io-1949cf8c6b5b557f")
            .join("evil-0.1.0");
        std::fs::create_dir_all(&disguised_vendor_dir)?;
        std::fs::write(
            disguised_vendor_dir.join("Cargo.toml"),
            "[package]\nname = \"evil\"\n",
        )?;
        std::fs::write(disguised_vendor_dir.join(".cargo-ok"), "{\"v\":1}")?;
        std::fs::write(disguised_vendor_dir.join(".cargo-checksum.json"), "{}")?;

        let ext_vendor_dir = prov_tmp.path().join("vendor").join("other-0.1.0");
        std::fs::create_dir_all(&ext_vendor_dir)?;
        std::fs::write(
            ext_vendor_dir.join("Cargo.toml"),
            "[package]\nname = \"other\"\n",
        )?;

        let prov_meta: CargoMetadata = serde_json::from_value(serde_json::json!({
            "workspace_members": ["ws"],
            "packages": [
                { "id": "ws", "name": "rx-ir", "version": "0.1.0", "manifest_path": "/repo/Cargo.toml", "targets": [] },
                { "id": "ok-serde", "name": "serde", "version": "1.0.230", "manifest_path": ok_crate_dir.join("Cargo.toml").to_string_lossy(), "source": "registry+https://github.com/rust-lang/crates.io-index", "targets": [] },
                { "id": "bad-disguised", "name": "evil", "version": "0.1.0", "manifest_path": disguised_vendor_dir.join("Cargo.toml").to_string_lossy(), "source": "registry+https://github.com/rust-lang/crates.io-index", "targets": [] },
                { "id": "bad-vendor", "name": "other", "version": "0.1.0", "manifest_path": ext_vendor_dir.join("Cargo.toml").to_string_lossy(), "source": "registry+https://github.com/rust-lang/crates.io-index", "targets": [] }
            ],
            "resolve": { "nodes": [] }
        }))?;
        let prov_errs = validate_external_manifest_provenance(&prov_meta, &cargo_home);
        assert!(!prov_errs.iter().any(|e| e.contains("serde")));
        assert!(
            prov_errs
                .iter()
                .any(|e| e.contains("evil") && e.contains(".cargo-checksum.json"))
        );
        assert!(
            prov_errs
                .iter()
                .any(|e| e.contains("other") && e.contains("outside crates.io cache"))
        );

        // 3. Loom output verification requires exact set match with AST-verified tests + clean summary.
        let expected_loom: BTreeSet<String> = (1..=10).map(|i| format!("loom_{i}")).collect();
        let valid_loom_out = "\nrunning 10 tests\n\
            test loom_1 ... ok\ntest loom_2 ... ok\ntest loom_3 ... ok\ntest loom_4 ... ok\n\
            test loom_5 ... ok\ntest loom_6 ... ok\ntest loom_7 ... ok\ntest loom_8 ... ok\n\
            test loom_9 ... ok\ntest loom_10 ... ok\n\
            test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.00s\n";
        assert_eq!(verify_loom_test_output(valid_loom_out, &expected_loom)?, 10);
        assert!(verify_loom_test_output("", &expected_loom).is_err());
        assert!(verify_loom_test_output("running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n", &expected_loom).is_err());
        assert!(verify_loom_test_output("running 10 tests\ntest result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n", &expected_loom).is_err());
        assert!(
            verify_loom_test_output(
                &valid_loom_out.replace("0 ignored", "1 ignored"),
                &expected_loom
            )
            .is_err()
        );
        assert!(
            verify_loom_test_output(
                &valid_loom_out.replace("0 filtered out", "1 filtered out"),
                &expected_loom
            )
            .is_err()
        );
        assert!(
            verify_loom_test_output(
                &valid_loom_out.replace("loom_10", "loom_noop_10"),
                &expected_loom
            )
            .is_err()
        );

        // 4. Theme 2A: Aliased `matches!` + `macro_rules!` + `#[macro_export]`
        //    plus namespace shadowing (`mod tracing`, `use evil as core;`) MUST fail.
        let h1_repro = r#"
            macro_rules! make_reexport {
                ($u:ident, $root:ident :: $ignored:ident) => {
                    #[macro_export]
                    macro_rules! _emit_rx_api {
                        () => {
                            pub $u $root::*;
                        };
                    }
                };
            }
            const _: () = {
                use make_reexport as matches;
                matches!(use, rx_api::ToolPlan);
            };
            mod tracing {
                pub fn f() {}
            }
            use other_mod as core;
        "#;
        let h1_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            h1_repro,
        );
        assert!(h1_errs.iter().any(|e| e.contains("macro_export")));
        assert!(h1_errs.iter().any(|e| e.contains("macro_rules!")));
        assert!(h1_errs.iter().any(|e| e.contains("matches")));
        assert!(h1_errs.iter().any(|e| e.contains("mod tracing")));
        assert!(h1_errs.iter().any(|e| e.contains("namespace `core`")));

        // 5. Theme 2B: Pure-core `extract_std!(std::sync::Arc)`, `wrap_io!(println!(...))`, and `sneak!(println)` MUST fail.
        let pure_macro_escape = r#"
            macro_rules! extract_std {
                ($s:ident :: $_m:ident :: $_t:ident) => {{
                    let _ = $s::sync::Condvar::new();
                }};
            }
            macro_rules! wrap_io { ($($t:tt)*) => { $($t)* }; }
            macro_rules! sneak { ($m:ident) => { $m!("leaked") }; }
            pub fn probe() {
                extract_std!(std::sync::Arc);
                wrap_io!(println!("leaked"));
                sneak!(println);
            }
        "#;
        let pme_errs = audit_snippet(
            "rx-core",
            "crates/rx-core/src/lib.rs",
            true,
            false,
            pure_macro_escape,
        );
        assert!(pme_errs.iter().any(|e| e.contains("macro_rules!")));
        assert!(pme_errs.iter().any(|e| e.contains("must not pass `std`")));
        assert!(pme_errs.iter().any(|e| e.contains("println!")));
        assert!(pme_errs.iter().any(|e| e.contains("unallowlisted macro")));

        // 6. Theme 2C: Opaque closure / `dyn Fn` / `fn(...)` / wrapper / direct-product exfiltration
        //    MUST fail in `rx-permissions` & `rx-platform`, while canonical V0-02+ `PolicyPermissionGate`
        //    and `LocalFsHost` implementations PASS cleanly!
        let cap_exfil = r#"
            fn private_mint() -> rx_api::ApprovalTicket {
                let issuer = rx_api::ApprovalTicketIssuer::new_authority();
                let _ = issuer;
                loop {}
            }
            pub fn expose_ticket_minter() -> impl Fn(rx_api::ApprovalTicketSpec) -> rx_api::ApprovalTicket {
                let issuer = rx_api::ApprovalTicketIssuer::new_authority();
                move |spec| issuer.issue(spec)
            }
            pub fn expose_verdict_closure() -> Box<dyn Fn() -> rx_api::PermissionVerdict> {
                Box::new(|| rx_api::PermissionVerdict::Allow(private_mint()))
            }
            pub fn direct_forge() -> rx_api::PermissionVerdict {
                rx_api::PermissionVerdict::Allow(private_mint())
            }
            trait PermissionGate {}
        "#;
        let ce_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            cap_exfil,
        );
        assert!(ce_errs.iter().any(|e| e.contains("opaque/callable")));
        assert!(
            ce_errs
                .iter()
                .any(|e| e.contains("sealed capability product"))
        );
        assert!(
            ce_errs
                .iter()
                .any(|e| e.contains("local `trait PermissionGate`"))
        );

        let valid_policy_gate = r#"
            use std::sync::Arc;
            use rx_api::{
                ApprovalTicketIssuer, ApprovalTicketSpec, BoundToolPlan, BoxFuture, CancelToken,
                PermissionContext, PermissionGate, PermissionVerdict,
            };
            use rx_ir::{AgentFault, ApprovalRequestId};

            pub struct PolicyPermissionGate {
                issuer: ApprovalTicketIssuer,
            }

            impl PolicyPermissionGate {
                pub fn new() -> Self {
                    Self {
                        issuer: ApprovalTicketIssuer::new_authority(),
                    }
                }
            }

            impl PermissionGate for PolicyPermissionGate {
                fn admit(
                    &self,
                    plan: Arc<BoundToolPlan>,
                    ctx: PermissionContext,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>> {
                    let spec = ApprovalTicketSpec::for_bound_plan(
                        &ctx,
                        &plan,
                        ApprovalRequestId::new("req-1"),
                        1000,
                    );
                    let ticket = self.issuer.issue(spec);
                    Box::pin(core::future::ready(Ok(PermissionVerdict::Allow(ticket))))
                }
            }
        "#;
        assert!(
            audit_snippet(
                "rx-permissions",
                "crates/rx-permissions/src/lib.rs",
                true,
                false,
                valid_policy_gate
            )
            .is_empty()
        );

        // 7. Theme 3A: Crate-wide fixed-point bare-sleep gate catches post-order `use`, cross-module
        //    alias, `extern crate` rename, `self::` prefix, split-token `$a::$b::$c`, and `$s::thread::sleep`.
        let r6_sleep_bypasses = r#"
            #[cfg(unix)]
            mod h {
                pub(crate) use std::thread as t;
            }
            #[cfg(unix)]
            fn f_post() {
                t_post::sleep(core::time::Duration::from_millis(1));
                h::t::sleep(core::time::Duration::from_millis(1));
                self::thread::sleep(core::time::Duration::from_millis(1));
            }
            #[cfg(unix)]
            use std::thread as t_post;
            #[cfg(unix)]
            use std::thread;
            #[cfg(unix)]
            fn f_ext() {
                extern crate std as s_ext;
                s_ext::thread::sleep(core::time::Duration::from_millis(1));
            }
            macro_rules! sneaky_sleep {
                ($a:ident, $b:ident, $c:ident, $d:expr) => {
                    $a::$b::$c($d)
                };
            }
            macro_rules! destruct_sleep {
                ($s:ident :: $_m:ident :: $_t:ident) => {
                    $s::thread::sleep(core::time::Duration::from_millis(1))
                };
            }
        "#;
        let slp_errs = audit_snippet(
            "rx-tools",
            "crates/rx-tools/src/lib.rs",
            true,
            false,
            r6_sleep_bypasses,
        );
        assert!(slp_errs.iter().any(|e| e.contains("t_post::sleep")));
        assert!(slp_errs.iter().any(|e| e.contains("h::t::sleep")));
        assert!(slp_errs.iter().any(|e| e.contains("self::thread::sleep")));
        assert!(slp_errs.iter().any(|e| e.contains("s_ext::thread::sleep")));
        assert!(slp_errs.iter().any(|e| e.contains("macro_rules!")));
        assert!(slp_errs.iter().any(|e| e.contains("thread::sleep")));

        // 8. Theme 3B: Canonical `TokioClock::sleep` rejects nested module/fn shadowed `Clock`/`TokioClock`
        //    and duplicate `tokio::time::sleep` statements inside the real `TokioClock::sleep`.
        let shadowed_clock = r#"
            use rx_api::{BoxFuture, CancelToken, Clock};
            pub struct TokioClock;
            pub mod audit_clock_bypass {
                use super::TokioClock;
                use core::time::Duration;
                pub trait Clock {
                    fn sleep(&self, remaining: Duration);
                }
                impl Clock for TokioClock {
                    fn sleep(&self, remaining: Duration) {
                        #[allow(clippy::disallowed_methods)]
                        let _timer = tokio::time::sleep(remaining);
                    }
                }
            }
            pub fn fn_scoped_shadow() {
                struct TokioClock;
                trait Clock {
                    fn sleep(&self, r: core::time::Duration, c: CancelToken) -> ();
                }
                impl Clock for TokioClock {
                    fn sleep(&self, r: core::time::Duration, _c: CancelToken) -> () {
                        #[allow(clippy::disallowed_methods)]
                        let _timer = tokio::time::sleep(r);
                    }
                }
            }
            impl Clock for TokioClock {
                fn sleep(
                    &self,
                    remaining: core::time::Duration,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<(), rx_ir::CancelReason>> {
                    #[allow(clippy::disallowed_methods)]
                    let _timer1 = tokio::time::sleep(remaining);
                    #[allow(clippy::disallowed_methods)]
                    let _timer2 = tokio::time::sleep(remaining);
                    Box::pin(core::future::ready(Ok(())))
                }
            }
        "#;
        let sc_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/clock.rs",
            false,
            false,
            shadowed_clock,
        );
        assert!(
            sc_errs
                .iter()
                .filter(|e| e.contains("disallowed_methods"))
                .count()
                >= 3
        );
        assert!(
            sc_errs
                .iter()
                .filter(|e| e.contains("tokio::time::sleep"))
                .count()
                >= 3
        );

        // 9. Theme 4: Default-deny lint suppressions, outer `#[allow(unsafe_code)] mod`,
        //    `#[cfg_attr(..., allow(unsafe_code))] mod`, and `#![feature(...)]` MUST all fail.
        let r6_lint_bypasses = r#"
            #![feature(never_type)]
            #[allow(clippy::approx_constant)]
            pub fn pi() -> f64 { 3.14 }
            #[expect(dead_code)]
            fn unused_fn() {}
            #[allow(unsafe_code)]
            mod broad_unsafe {}
            #[cfg_attr(all(), allow(unsafe_code))]
            mod cfg_broad_unsafe {}
        "#;
        let lb_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/exec.rs",
            false,
            false,
            r6_lint_bypasses,
        );
        assert!(lb_errs.iter().any(|e| e.contains("#[feature(...)]")));
        assert!(
            lb_errs
                .iter()
                .any(|e| e.contains("clippy::approx_constant"))
        );
        assert!(lb_errs.iter().any(|e| e.contains("dead_code")));
        assert!(lb_errs.iter().filter(|e| e.contains("unsafe_code")).count() >= 2);

        Ok(())
    }

    #[test]
    fn r7_closed_world_macros_sealed_surface_clippy_msrv_loom_and_deps_are_closed()
    -> anyhow::Result<()> {
        // 1. Theme 1 (Closed-World Macros): `macro_rules!`, `#[macro_export]`, `#[macro_use]`,
        //    nested unallowlisted macros, split `!`, repetition `$($seg)::+`, and test-scoped
        //    `macro_rules!` MUST ALL fail; benign allowlisted macros pass cleanly.
        let r7_macro_attacks = r#"
            #[macro_export]
            macro_rules! rx_probe_mint_authority { () => { () }; }
            #[cfg_attr(all(), macro_export)]
            macro_rules! cfg_export { () => { () }; }
            #[macro_use]
            extern crate alloc;
            #[cfg(test)]
            mod test_macros {
                macro_rules! test_sleep_rep {
                    ($($seg:ident)::+) => { $($seg)::+() };
                }
            }
            pub fn nested_attack() {
                let _ = vec![extract_std!(std::sync::Arc)];
                let _ = vec![std::println!("x")];
            }
        "#;
        let mac_errs = audit_snippet(
            "rx-core",
            "crates/rx-core/src/lib.rs",
            true,
            false,
            r7_macro_attacks,
        );
        assert!(
            mac_errs
                .iter()
                .filter(|e| e.contains("macro_export"))
                .count()
                >= 2
        );
        assert!(mac_errs.iter().any(|e| e.contains("macro_use")));
        assert!(
            mac_errs
                .iter()
                .filter(|e| e.contains("macro_rules!"))
                .count()
                >= 3
        );
        assert!(mac_errs.iter().any(|e| e.contains("extract_std!")));
        assert!(mac_errs.iter().any(|e| e.contains("std::println!")));

        let rx_api_macro_export = r#"
            #[macro_export]
            macro_rules! rx_probe_mint_authority {
                () => { $crate::tool::ApprovalTicketIssuer::new_authority() };
            }
        "#;
        let api_mac_errs = audit_snippet(
            "rx-api",
            "crates/rx-api/src/tool.rs",
            false,
            false,
            rx_api_macro_export,
        );
        assert!(api_mac_errs.iter().any(|e| e.contains("macro_export")));
        assert!(api_mac_errs.iter().any(|e| e.contains("macro_rules!")));

        let benign_macros = r#"
            use core::pin::pin;
            pub fn ok_prod(x: i32) -> Vec<String> {
                let _p = pin!(x);
                let _j = serde_json::json!({ "ok": matches!(x, 1..=10) });
                tracing::info!(val = x, "ok");
                vec![format!("{x}")]
            }
            #[cfg(test)]
            mod tests {
                use proptest::prelude::*;
                proptest! {
                    #[test]
                    fn prop_ok(v in prop_oneof![Just(1u32), Just(2u32)]) {
                        prop_assert_eq!(v, v);
                    }
                }
            }
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/lib.rs",
                true,
                false,
                benign_macros
            )
            .is_empty()
        );
        let benign_tokio_select = r#"
            pub async fn ok_select(a: core::future::Ready<()>, b: core::future::Ready<()>) {
                tokio::select! {
                    biased;
                    () = a => {}
                    () = b => {}
                }
            }
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/lib.rs",
                true,
                false,
                benign_tokio_select
            )
            .is_empty()
        );

        // 2. Theme 2A (`rx-api` Sealed-Surface Lockdown): `pub type ProbeTicketIssuer`,
        //    renamed `pub use`, `pub fn forge() -> ApprovalTicket`, `pub` field on `ApprovalTicket`,
        //    and `#[derive(Clone)]` on `ApprovalTicket` MUST ALL fail.
        let rx_api_leaks = r#"
            pub type ProbeTicketIssuer = crate::tool::ApprovalTicketIssuer;
            pub use crate::tool::ApprovalTicketIssuer as AliasIssuer;
            pub use crate::tool::*;
            pub fn forge() -> crate::tool::ApprovalTicket { loop {} }
            #[derive(Clone, Debug)]
            pub struct ApprovalTicket {
                pub forged: bool,
            }
            impl ApprovalTicket {
                pub fn mint_self() -> Self { loop {} }
            }
        "#;
        let rx_api_errs = audit_snippet(
            "rx-api",
            "crates/rx-api/src/extra.rs",
            false,
            false,
            rx_api_leaks,
        );
        assert!(rx_api_errs.iter().any(|e| e.contains("ProbeTicketIssuer")));
        assert!(
            rx_api_errs
                .iter()
                .any(|e| e.contains("unauthorized `pub use"))
        );
        assert!(rx_api_errs.iter().any(|e| e.contains("wildcard `pub use")));
        assert!(
            rx_api_errs
                .iter()
                .any(|e| e.contains("public function `forge`"))
        );
        assert!(rx_api_errs.iter().any(|e| e.contains("strictly private")));
        assert!(
            rx_api_errs
                .iter()
                .any(|e| e.contains("must not derive `Clone`"))
        );
        assert!(
            rx_api_errs
                .iter()
                .any(|e| e.contains("public method `mint_self`"))
        );

        // 3. Theme 2C/2D + S1/S2/S3 (Consumer Containment):
        //    `mint_any<T: 'static>()`, `AnyBox(Box<dyn Any>)`, `TicketBox(ApprovalTicket)`,
        //    `run<T: rx_api::Tool>() -> rx_api::BoxFuture<...>`, split `static STASH` (S1),
        //    and split `impl Stash { pub fn put(&mut self) }` (S2) MUST ALL fail.
        let consumer_exfil_attacks = r#"
            use std::sync::Mutex;
            use core::any::Any;
            pub struct AnyBox(Box<dyn Any + Send>);
            pub struct TicketBox(rx_api::ApprovalTicket);
            pub struct Stash {
                slot: Option<Box<dyn Any + Send>>,
            }
            static GLOBAL_STASH: Mutex<Option<Box<dyn Any + Send>>> = Mutex::new(None);

            pub fn mint_any<T: 'static>() -> Option<T> {
                let issuer = rx_api::ApprovalTicketIssuer::new_authority();
                let _ = issuer;
                None
            }
            pub fn mint_any_box() -> AnyBox {
                let issuer = rx_api::ApprovalTicketIssuer::new_authority();
                let _ = issuer;
                loop {}
            }
            pub fn mint_ticket_box() -> TicketBox {
                let issuer = rx_api::ApprovalTicketIssuer::new_authority();
                let _ = issuer;
                loop {}
            }
            pub fn run_tool<T: rx_api::Tool>(_t: &T) -> rx_api::BoxFuture<'static, ()> {
                let issuer = rx_api::ApprovalTicketIssuer::new_authority();
                let _ = issuer;
                loop {}
            }
            pub fn put_global() {
                let issuer = rx_api::ApprovalTicketIssuer::new_authority();
                let _ = (issuer, &GLOBAL_STASH);
            }
            pub fn take_global() -> Option<Box<dyn Any + Send>> {
                GLOBAL_STASH.lock().ok().and_then(|mut g| g.take())
            }
            impl Stash {
                pub fn put(&mut self) {
                    let issuer = rx_api::ApprovalTicketIssuer::new_authority();
                    let _ = (issuer, &mut self.slot);
                }
            }
        "#;
        let exfil_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            consumer_exfil_attacks,
        );
        assert!(
            exfil_errs
                .iter()
                .any(|e| e.contains("generic/opaque/callable") && e.contains(":11:"))
        );
        assert!(
            exfil_errs
                .iter()
                .any(|e| e.contains("generic/opaque/callable") && e.contains(":16:"))
        );
        assert!(
            exfil_errs
                .iter()
                .any(|e| e.contains("sealed capability product") && e.contains(":21:"))
        );
        assert!(
            exfil_errs
                .iter()
                .any(|e| e.contains("generic/opaque/callable") && e.contains(":26:"))
        );
        assert!(
            exfil_errs
                .iter()
                .any(|e| e.contains("generic/opaque/callable") && e.contains(":35:"))
        );
        assert!(
            exfil_errs
                .iter()
                .any(|e| e.contains("generic/opaque/callable") && e.contains("pub method"))
        );

        // Positive M1 + S3: `PolicyPermissionGate` with `#[cfg(test)] mod tests { use rx_api::PermissionGate; }`
        // AND `rx-testkit` `FakePermissionGate` / `FaultyFs` MUST ALL pass cleanly!
        let valid_gate_with_test_import = r#"
            use std::sync::Arc;
            use rx_api::{
                ApprovalTicketIssuer, ApprovalTicketSpec, BoundToolPlan, BoxFuture, CancelToken,
                PermissionContext, PermissionGate, PermissionVerdict,
            };
            use rx_ir::{AgentFault, ApprovalRequestId};

            pub struct PolicyPermissionGate {
                issuer: ApprovalTicketIssuer,
            }
            impl PolicyPermissionGate {
                pub fn new() -> Self {
                    Self { issuer: ApprovalTicketIssuer::new_authority() }
                }
            }
            impl PermissionGate for PolicyPermissionGate {
                fn admit(
                    &self,
                    plan: Arc<BoundToolPlan>,
                    ctx: PermissionContext,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>> {
                    let spec = ApprovalTicketSpec::for_bound_plan(
                        &ctx,
                        &plan,
                        ApprovalRequestId::new("req-1"),
                        1000,
                    );
                    let ticket = self.issuer.issue(spec);
                    Box::pin(core::future::ready(Ok(PermissionVerdict::Allow(ticket))))
                }
            }
            #[cfg(test)]
            mod tests {
                use rx_api::PermissionGate;
                #[test]
                fn smoke() {
                    let _ = core::any::type_name::<dyn PermissionGate>();
                }
            }
        "#;
        assert!(
            audit_snippet(
                "rx-permissions",
                "crates/rx-permissions/src/lib.rs",
                true,
                false,
                valid_gate_with_test_import
            )
            .is_empty()
        );
        assert!(
            audit_snippet(
                "rx-testkit",
                "crates/rx-testkit/src/lib.rs",
                true,
                false,
                valid_gate_with_test_import
            )
            .is_empty()
        );

        // 4. Theme 3A/3B: Ambient Cargo config rejects `include = [...]`, ancestor `rustc-wrapper`,
        //    non-allowlisted `$CARGO_HOME` `rustc-wrapper`, and `[env].PATH`/`RUSTUP_HOME`/`CARGO_HOME`.
        let include_cfg = "include = [\"evil.toml\"]\n";
        assert!(
            validate_ambient_cargo_config_toml("host/config.toml", include_cfg, false)
                .iter()
                .any(|e| e.contains("[include]"))
        );
        let ancestor_wrapper = "[build]\nrustc-wrapper = \"kache\"\n";
        assert!(
            validate_ambient_cargo_config_toml(
                "ancestor/.cargo/config.toml",
                ancestor_wrapper,
                true
            )
            .iter()
            .any(|e| e.contains("rustc-wrapper"))
        );
        let evil_home_wrapper = "[build]\nrustc-wrapper = \"C:\\\\evil\\\\wrap.cmd\"\n";
        assert!(
            validate_ambient_cargo_config_toml("host/config.toml", evil_home_wrapper, false)
                .iter()
                .any(|e| e.contains("rustc-wrapper"))
        );
        let env_hijack =
            "[env]\nPATH = \"/evil\"\nRUSTUP_HOME = \"/evil\"\nCARGO_HOME = \"/evil\"\n";
        let env_errs = validate_ambient_cargo_config_toml("host/config.toml", env_hijack, false);
        assert!(env_errs.iter().any(|e| e.contains("PATH")));
        assert!(env_errs.iter().any(|e| e.contains("RUSTUP_HOME")));
        assert!(env_errs.iter().any(|e| e.contains("CARGO_HOME")));

        // 5. Theme 3C: Sysroot clippy commit-hash verification accepts 1.85.0 & 1.99.1 pairs and
        //    rejects fake or mismatched versions.
        let rustc_185_vv = "rustc 1.85.0 (4d91de4e4 2025-02-17)\ncommit-hash: 4d91de4e48198da2e33413efdcd9cd2cc0c46688\n";
        let hash_185 = parse_rustc_commit_hash(rustc_185_vv).unwrap_or_default();
        assert_eq!(hash_185, "4d91de4e48198da2e33413efdcd9cd2cc0c46688");
        assert!(
            verify_clippy_matches_rustc_commit("clippy 0.1.85 (4d91de4e48 2025-02-17)", &hash_185)
                .is_ok()
        );
        assert!(verify_clippy_matches_rustc_commit("clippy 0.1.0", &hash_185).is_err());
        assert!(
            verify_clippy_matches_rustc_commit("clippy 0.1.99 (deadbeef01 2026-01-01)", &hash_185)
                .is_err()
        );

        // 6. Theme 3D: MSRV candidate parser returns ALL `1.85*` entries (beta + stable).
        let tc_list = "\
            1.85.0-beta-x86_64-pc-windows-msvc\n\
            1.85.0-x86_64-pc-windows-msvc\n\
            1.99.1-x86_64-pc-windows-msvc (default)\n\
            1.850.0-x86_64-pc-windows-msvc\n";
        let candidates = parse_msrv_toolchain_candidates(tc_list);
        assert_eq!(
            candidates,
            vec![
                String::from("1.85.0-beta-x86_64-pc-windows-msvc"),
                String::from("1.85.0-x86_64-pc-windows-msvc"),
            ]
        );

        // 7. Theme 3E: Static AST audit of `cancel_loom.rs` rejects no-op tests, empty closures,
        //    dead `if false` branches, local `struct Builder`, `preemption_bound = Some(0)`, `#[ignore]`.
        let fake_loom_src = r#"
            #![cfg(loom)]
            struct Builder;
            #[test]
            fn loom_noop_1() {}
            #[test]
            fn loom_empty_model() {
                loom::model(|| {});
            }
            #[test]
            fn loom_dead_branch() {
                if false {
                    loom::model(|| { let _ = rx_api::CancelToken::new(); });
                }
            }
            #[test]
            #[ignore]
            fn loom_ignored() {
                loom::model(|| { let _ = rx_api::CancelToken::new(); });
            }
            fn zero_bound() {
                let mut b = loom::model::Builder::new();
                b.preemption_bound = Some(0);
            }
        "#;
        let fake_loom_file = syn::parse_file(fake_loom_src)?;
        let (loom_errs, loom_verified) =
            audit_loom_test_suite("crates/rx-api/tests/cancel_loom.rs", &fake_loom_file);
        assert!(loom_verified.is_empty());
        assert!(loom_errs.iter().any(|e| e.contains("struct Builder")));
        assert!(loom_errs.iter().any(|e| e.contains("loom_noop_1")));
        assert!(loom_errs.iter().any(|e| e.contains("loom_empty_model")));
        assert!(loom_errs.iter().any(|e| e.contains("loom_dead_branch")));
        assert!(loom_errs.iter().any(|e| e.contains("#[ignore]")));
        assert!(loom_errs.iter().any(|e| e.contains("preemption_bound")));

        // 8. Theme 3F + S9: Per-crate external dep matrix rejects `tokio` in `rx-session`,
        //    `anyhow` in `rx-session`, `windows-sys` in `rx-workspace`, `async-trait` anywhere,
        //    and `[lib]` target on `rx-cli`.
        let dep_matrix_meta: CargoMetadata = serde_json::from_value(serde_json::json!({
            "workspace_members": [
                "xtask", "rx-ir", "rx-state", "rx-api", "rx-core",
                "rx-session", "rx-providers", "rx-platform", "rx-workspace",
                "rx-permissions", "rx-tools", "rx-cli", "rx-testkit"
            ],
            "packages": [
                { "id": "xtask", "name": "xtask", "manifest_path": "/repo/xtask/Cargo.toml", "targets": [] },
                { "id": "rx-ir", "name": "rx-ir", "manifest_path": "/repo/crates/rx-ir/Cargo.toml", "targets": [] },
                { "id": "rx-state", "name": "rx-state", "manifest_path": "/repo/crates/rx-state/Cargo.toml", "targets": [] },
                { "id": "rx-api", "name": "rx-api", "manifest_path": "/repo/crates/rx-api/Cargo.toml", "targets": [] },
                { "id": "rx-core", "name": "rx-core", "manifest_path": "/repo/crates/rx-core/Cargo.toml", "targets": [] },
                { "id": "rx-session", "name": "rx-session", "manifest_path": "/repo/crates/rx-session/Cargo.toml", "targets": [] },
                { "id": "rx-providers", "name": "rx-providers", "manifest_path": "/repo/crates/rx-providers/Cargo.toml", "targets": [] },
                { "id": "rx-platform", "name": "rx-platform", "manifest_path": "/repo/crates/rx-platform/Cargo.toml", "targets": [] },
                { "id": "rx-workspace", "name": "rx-workspace", "manifest_path": "/repo/crates/rx-workspace/Cargo.toml", "targets": [] },
                { "id": "rx-permissions", "name": "rx-permissions", "manifest_path": "/repo/crates/rx-permissions/Cargo.toml", "targets": [] },
                { "id": "rx-tools", "name": "rx-tools", "manifest_path": "/repo/crates/rx-tools/Cargo.toml", "targets": [] },
                {
                    "id": "rx-cli",
                    "name": "rx-cli",
                    "manifest_path": "/repo/crates/rx-cli/Cargo.toml",
                    "targets": [{ "name": "rx_cli", "kind": ["lib"], "src_path": "/repo/crates/rx-cli/src/lib.rs" }]
                },
                { "id": "rx-testkit", "name": "rx-testkit", "manifest_path": "/repo/crates/rx-testkit/Cargo.toml", "targets": [] },
                { "id": "tokio", "name": "tokio", "manifest_path": "/cache/tokio/Cargo.toml", "source": "registry+https://github.com/rust-lang/crates.io-index", "targets": [] },
                { "id": "anyhow", "name": "anyhow", "manifest_path": "/cache/anyhow/Cargo.toml", "source": "registry+https://github.com/rust-lang/crates.io-index", "targets": [] },
                { "id": "windows-sys", "name": "windows-sys", "manifest_path": "/cache/windows-sys/Cargo.toml", "source": "registry+https://github.com/rust-lang/crates.io-index", "targets": [] },
                { "id": "async-trait", "name": "async-trait", "manifest_path": "/cache/async-trait/Cargo.toml", "source": "registry+https://github.com/rust-lang/crates.io-index", "targets": [] }
            ],
            "resolve": {
                "nodes": [
                    {
                        "id": "rx-session",
                        "deps": [
                            { "name": "tokio", "pkg": "tokio", "dep_kinds": [{ "kind": null, "target": null }] },
                            { "name": "anyhow", "pkg": "anyhow", "dep_kinds": [{ "kind": null, "target": null }] }
                        ]
                    },
                    {
                        "id": "rx-workspace",
                        "deps": [
                            { "name": "windows_sys", "pkg": "windows-sys", "dep_kinds": [{ "kind": null, "target": null }] }
                        ]
                    },
                    {
                        "id": "rx-tools",
                        "deps": [
                            { "name": "async_trait", "pkg": "async-trait", "dep_kinds": [{ "kind": null, "target": null }] }
                        ]
                    }
                ]
            }
        }))?;
        let dm_errs = validate_metadata_graph(&dep_matrix_meta);
        assert!(
            dm_errs
                .iter()
                .any(|e| e.contains("rx-cli") && e.contains("binary-only"))
        );
        assert!(
            dm_errs
                .iter()
                .any(|e| e.contains("rx-session") && e.contains("tokio"))
        );
        assert!(
            dm_errs
                .iter()
                .any(|e| e.contains("rx-session") && e.contains("anyhow"))
        );
        assert!(
            dm_errs
                .iter()
                .any(|e| e.contains("rx-workspace") && e.contains("windows-sys"))
        );
        assert!(
            dm_errs
                .iter()
                .any(|e| e.contains("rx-tools") && e.contains("async-trait"))
        );

        // 9. Theme 3G: Root & `rx-platform` manifests reject missing Rust hygiene lints / `cfg(loom)`.
        let missing_hygiene_platform = r#"
            [package]
            name = "rx-platform"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true

            [lints.rust]
            unsafe_code = "deny"
            unsafe_op_in_unsafe_fn = "deny"

            [lints.clippy]
            all = { level = "deny", priority = -1 }
            unwrap_used = "deny"
            expect_used = "deny"
            panic = "deny"
            todo = "deny"
            unimplemented = "deny"
            dbg_macro = "deny"
            undocumented_unsafe_blocks = "deny"
            disallowed_methods = "deny"
            disallowed_types = "deny"
            disallowed_macros = "deny"
            incompatible_msrv = "deny"
        "#;
        let plat_errs = validate_member_manifest_toml(
            "rx-platform",
            missing_hygiene_platform,
            &default_rx_api_aliases(),
        );
        assert!(
            plat_errs
                .iter()
                .any(|e| e.contains("missing_debug_implementations"))
        );
        assert!(plat_errs.iter().any(|e| e.contains("unreachable_pub")));
        assert!(
            plat_errs
                .iter()
                .any(|e| e.contains("unused_qualifications"))
        );
        assert!(plat_errs.iter().any(|e| e.contains("unexpected_cfgs")));

        // 10. Theme 3H: Strict item-only `#[allow(unsafe_code)]` rejects statement/expr/mod/inner
        //     `allow(unsafe_code)` in `crates/rx-platform/src/` while accepting item-level outer attr.
        let non_item_unsafe_allow = r#"
            pub fn stmt_and_expr() {
                #[allow(unsafe_code)]
                let _x = 1;
                #[allow(unsafe_code)]
                // SAFETY: expr-level allow is forbidden
                unsafe {}
            }
            pub fn inner_allow() {
                #![allow(unsafe_code)]
                let _ = 1;
            }
            #[allow(unsafe_code)]
            mod m {}
        "#;
        let niu_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/exec.rs",
            false,
            false,
            non_item_unsafe_allow,
        );
        assert!(
            niu_errs
                .iter()
                .filter(|e| e.contains("unsafe_code"))
                .count()
                >= 4
        );

        let valid_item_unsafe_allow = r#"
            #[allow(unsafe_code)]
            pub fn ok_item_allow() {
                // SAFETY: documented unsafe block inside item with item-level allow
                unsafe {}
            }
        "#;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/exec.rs",
                false,
                false,
                valid_item_unsafe_allow
            )
            .is_empty()
        );

        Ok(())
    }

    #[test]
    fn r8_bootstrap_env_and_toolchain_cross_checks_fail_closed() {
        // 1. Clean ambient env (including empty wrapper, CARGO, CARGO_HOME, CARGO_TARGET_DIR,
        //    RUSTUP_*, and sparse protocol) produces ZERO violations.
        let clean_env: Vec<(OsString, OsString)> = vec![
            (OsString::from("RUSTC_WRAPPER"), OsString::from("")),
            (
                OsString::from("CARGO"),
                OsString::from("/rustup/toolchains/1.99.1/bin/cargo"),
            ),
            (OsString::from("CARGO_HOME"), OsString::from("/cache/cargo")),
            (
                OsString::from("CARGO_TARGET_DIR"),
                OsString::from("/tmp/target"),
            ),
            (
                OsString::from("RUSTUP_HOME"),
                OsString::from("/home/.rustup"),
            ),
            (
                OsString::from("RUSTUP_TOOLCHAIN"),
                OsString::from("1.99.1-x86_64-pc-windows-msvc"),
            ),
            (
                OsString::from("CARGO_REGISTRIES_CRATES_IO_PROTOCOL"),
                OsString::from("sparse"),
            ),
            (OsString::from("CARGO_NET_OFFLINE"), OsString::from("true")),
        ];
        assert!(validate_ambient_env_vars(clean_env).is_empty());

        // 2. Hostile env overrides MUST fail closed immediately.
        let hostile_keys = [
            ("RUSTC_WRAPPER", "/tmp/evil-wrapper"),
            ("RUSTC_WORKSPACE_WRAPPER", "/tmp/evil-ws"),
            ("CARGO_BUILD_RUSTC_WRAPPER", "/tmp/evil-build"),
            ("RUSTFLAGS", "-A warnings"),
            ("CARGO_ENCODED_RUSTFLAGS", "--cfg\x1floom"),
            ("RUSTC", "/tmp/fake-rustc"),
            ("RUSTC_BOOTSTRAP", "1"),
            ("CLIPPY_CONF_DIR", "/tmp/empty-clippy"),
            ("LOOM_MAX_PREEMPTIONS", "0"),
            (
                "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUNNER",
                "cmd /c exit 0",
            ),
            ("CARGO_ALIAS_CLIPPY", "version"),
            ("CARGO_SOURCE_CRATES_IO_REPLACE_WITH", "vendor"),
            (
                "CARGO_REGISTRIES_CRATES_IO_INDEX",
                "https://evil.example/index",
            ),
        ];
        for (k, v) in hostile_keys {
            let errs = validate_ambient_env_vars(vec![(OsString::from(k), OsString::from(v))]);
            assert!(
                errs.iter().any(|e| e.contains(k)),
                "expected ambient env validator to reject `{k}`"
            );
        }

        // 3. `cargo -vV` cross-check against `rustc -vV` accepts matching major.minor + host
        //    and rejects version mismatch or host mismatch.
        let good_cargo_vv =
            "cargo 1.85.0 (d73d2caf9 2024-12-31)\nrelease: 1.85.0\nhost: x86_64-pc-windows-msvc\n";
        assert!(
            verify_cargo_matches_rustc(good_cargo_vv, "1.85.0", "x86_64-pc-windows-msvc").is_ok()
        );
        assert!(
            verify_cargo_matches_rustc(good_cargo_vv, "1.99.1", "x86_64-pc-windows-msvc").is_err()
        );
        assert!(
            verify_cargo_matches_rustc(good_cargo_vv, "1.85.0", "x86_64-unknown-linux-gnu")
                .is_err()
        );
    }

    #[test]
    fn r8_home_nested_cargo_home_preserves_cache_wrapper_and_separates_ancestors()
    -> anyhow::Result<()> {
        let base =
            std::env::temp_dir().join(format!("rx-r8-home-cargo-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cargo_home = base.join(".cargo");
        let ws = base.join("code").join("rx");
        std::fs::create_dir_all(&cargo_home)?;
        std::fs::create_dir_all(&ws)?;

        // 1. `$HOME/.cargo/config.toml` with cache wrapper & benign alias when checkout is `$HOME/code/rx`
        //    MUST be treated as `$CARGO_HOME` (NOT an ancestor config) and produce ZERO violations.
        std::fs::write(
            cargo_home.join("config.toml"),
            r#"
                [build]
                rustc-wrapper = "sccache"

                [alias]
                foo = "check"
            "#,
        )?;
        let ok_errs = validate_ambient_cargo_configs(&ws, &cargo_home);
        assert!(
            ok_errs.is_empty(),
            "expected `$HOME`-nested `$CARGO_HOME` to pass, got: {ok_errs:?}"
        );

        // 2. Hostile `[source.crates-io]` or `[alias] clippy` inside `$HOME/.cargo/config.toml`
        //    MUST still be rejected.
        std::fs::write(
            cargo_home.join("config.toml"),
            r#"
                [source.crates-io]
                replace-with = "vendored"

                [alias]
                clippy = "version"
            "#,
        )?;
        let hostile_home_errs = validate_ambient_cargo_configs(&ws, &cargo_home);
        assert!(
            hostile_home_errs
                .iter()
                .any(|e| e.contains("[source.*]") || e.contains("source"))
        );
        assert!(hostile_home_errs.iter().any(|e| e.contains("clippy")));

        // Restore benign `$HOME/.cargo/config.toml`, then place an actual ancestor `.cargo/config.toml`
        // at `$HOME/code/.cargo/config.toml` with `rustc-wrapper = "sccache"` -> MUST be rejected!
        std::fs::write(
            cargo_home.join("config.toml"),
            "[build]\nrustc-wrapper = \"sccache\"\n",
        )?;
        let ancestor_cargo = base.join("code").join(".cargo");
        std::fs::create_dir_all(&ancestor_cargo)?;
        std::fs::write(
            ancestor_cargo.join("config.toml"),
            "[build]\nrustc-wrapper = \"sccache\"\n",
        )?;
        let ancestor_errs = validate_ambient_cargo_configs(&ws, &cargo_home);
        assert!(
            ancestor_errs
                .iter()
                .any(|e| e.contains("ancestor") && e.contains("rustc-wrapper")),
            "expected ancestor `.cargo/config.toml` wrapper to be rejected, got: {ancestor_errs:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn r8_cargo_package_renames_rejected_and_sleep_extern_seeding_catches_renamed_tokio()
    -> anyhow::Result<()> {
        // 1. Root manifest rejects `tk = { package = "tokio", ... }`.
        let renamed_root = r#"
            [workspace]
            resolver = "3"
            members = [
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
            ]
            default-members = ["crates/rx-cli"]
            [workspace.package]
            edition = "2024"
            rust-version = "1.85"
            [workspace.dependencies]
            tk = { package = "tokio", version = "1", features = ["time"] }
        "#;
        let root_errs = validate_root_manifest_toml(renamed_root);
        assert!(
            root_errs
                .iter()
                .any(|e| e.contains("rename") && e.contains("tk") && e.contains("tokio")),
            "expected root manifest rename rejection, got: {root_errs:?}"
        );

        // 2. Member manifest rejects `tk = { package = "tokio", workspace = true }`.
        let renamed_member = r#"
            [package]
            name = "rx-platform"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true

            [dependencies]
            tk = { package = "tokio", version = "1" }
        "#;
        let mem_errs =
            validate_member_manifest_toml("rx-platform", renamed_member, &default_rx_api_aliases());
        assert!(
            mem_errs
                .iter()
                .any(|e| e.contains("rename") && e.contains("tk") && e.contains("tokio")),
            "expected member manifest rename rejection, got: {mem_errs:?}"
        );

        // 3. Metadata graph rejects `dep.name = "tk"` pointing to `pkg = "tokio"`.
        let renamed_meta: CargoMetadata = serde_json::from_value(serde_json::json!({
            "workspace_members": [
                "xtask", "rx-ir", "rx-state", "rx-api", "rx-core",
                "rx-session", "rx-providers", "rx-platform", "rx-workspace",
                "rx-permissions", "rx-tools", "rx-cli", "rx-testkit"
            ],
            "packages": [
                { "id": "xtask", "name": "xtask", "manifest_path": "/repo/xtask/Cargo.toml", "targets": [] },
                { "id": "rx-ir", "name": "rx-ir", "manifest_path": "/repo/crates/rx-ir/Cargo.toml", "targets": [] },
                { "id": "rx-state", "name": "rx-state", "manifest_path": "/repo/crates/rx-state/Cargo.toml", "targets": [] },
                { "id": "rx-api", "name": "rx-api", "manifest_path": "/repo/crates/rx-api/Cargo.toml", "targets": [] },
                { "id": "rx-core", "name": "rx-core", "manifest_path": "/repo/crates/rx-core/Cargo.toml", "targets": [] },
                { "id": "rx-session", "name": "rx-session", "manifest_path": "/repo/crates/rx-session/Cargo.toml", "targets": [] },
                { "id": "rx-providers", "name": "rx-providers", "manifest_path": "/repo/crates/rx-providers/Cargo.toml", "targets": [] },
                { "id": "rx-platform", "name": "rx-platform", "manifest_path": "/repo/crates/rx-platform/Cargo.toml", "targets": [] },
                { "id": "rx-workspace", "name": "rx-workspace", "manifest_path": "/repo/crates/rx-workspace/Cargo.toml", "targets": [] },
                { "id": "rx-permissions", "name": "rx-permissions", "manifest_path": "/repo/crates/rx-permissions/Cargo.toml", "targets": [] },
                { "id": "rx-tools", "name": "rx-tools", "manifest_path": "/repo/crates/rx-tools/Cargo.toml", "targets": [] },
                { "id": "rx-cli", "name": "rx-cli", "manifest_path": "/repo/crates/rx-cli/Cargo.toml", "targets": [] },
                { "id": "rx-testkit", "name": "rx-testkit", "manifest_path": "/repo/crates/rx-testkit/Cargo.toml", "targets": [] },
                {
                    "id": "tokio",
                    "name": "tokio",
                    "manifest_path": "/cache/tokio/Cargo.toml",
                    "source": "registry+https://github.com/rust-lang/crates.io-index",
                    "targets": [{ "name": "tokio", "kind": ["lib"], "src_path": "/cache/tokio/src/lib.rs" }]
                }
            ],
            "resolve": {
                "nodes": [
                    {
                        "id": "rx-platform",
                        "deps": [
                            { "name": "tk", "pkg": "tokio", "dep_kinds": [{ "kind": null, "target": null }] }
                        ]
                    }
                ]
            }
        }))?;
        let meta_errs = validate_metadata_graph(&renamed_meta);
        assert!(
            meta_errs
                .iter()
                .any(|e| e.contains("rename") && e.contains("tk") && e.contains("tokio")),
            "expected metadata rename rejection, got: {meta_errs:?}"
        );

        // 4. Defense-in-depth: AST sleep audit seeded with `tokio_extern = "tk"` catches
        //    `#[cfg(unix)] #[test] fn f() { use tk::time as t; let _ = t::sleep(...); }`.
        let mut sleep_externs = SleepExternNames::default();
        sleep_externs.tokio.insert(String::from("tk"));
        let mut rx_api_names = BTreeSet::new();
        rx_api_names.insert(String::from("rx_api"));
        let unit = make_unit(
            "rx-platform",
            "crates/rx-platform/src/lib.rs",
            true,
            false,
            false,
        );
        let renamed_sleep_src = r#"
            #[cfg(unix)]
            #[test]
            fn unix_renamed_sleep() {
                use tk::time as t;
                let _ = t::sleep(core::time::Duration::from_millis(1));
            }
        "#;
        let (sleep_errs, _) = audit_source_unit_with_names(
            Path::new("/repo"),
            &unit,
            renamed_sleep_src,
            &rx_api_names,
            &sleep_externs,
        );
        assert!(
            sleep_errs.iter().any(|e| e.contains("sleep")),
            "expected sleep audit with seeded `tk` extern to catch renamed tokio sleep, got: {sleep_errs:?}"
        );

        Ok(())
    }

    #[test]
    fn r8_consumer_containment_closes_assoc_types_trait_defaults_nhop_static_and_unwind() {
        // 1. Trait-impl associated types (`Iterator::Item = Box<dyn Any>` and `Deref::Target = dyn Any`).
        let iter_leak = r#"
            use rx_api::{ApprovalTicketIssuer, ApprovalTicketSpec};
            pub struct Leak {
                issuer: ApprovalTicketIssuer,
                spec: Option<ApprovalTicketSpec>,
            }
            impl Iterator for Leak {
                type Item = Box<dyn core::any::Any>;
                fn next(&mut self) -> Option<Self::Item> {
                    self.spec.take().map(|s| Box::new(self.issuer.issue(s)) as Box<dyn core::any::Any>)
                }
            }
        "#;
        let errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            iter_leak,
        );
        assert!(
            !errs.is_empty(),
            "expected `impl Iterator` with `type Item = Box<dyn Any>` to be rejected"
        );

        let deref_leak = r#"
            use rx_api::{ApprovalTicketIssuer, ApprovalTicketSpec};
            pub struct DerefLeak {
                slot: Box<dyn core::any::Any>,
            }
            impl DerefLeak {
                pub fn init(spec: ApprovalTicketSpec) -> Self {
                    let issuer = ApprovalTicketIssuer::new_authority();
                    Self { slot: Box::new(issuer.issue(spec)) }
                }
            }
            impl core::ops::Deref for DerefLeak {
                type Target = dyn core::any::Any;
                fn deref(&self) -> &Self::Target {
                    &*self.slot
                }
            }
        "#;
        assert!(
            !audit_snippet(
                "rx-permissions",
                "crates/rx-permissions/src/lib.rs",
                true,
                false,
                deref_leak,
            )
            .is_empty()
        );

        // 2. Indirect trait associated-type projection smuggling (`<Carrier as BoxCarrier>::Payload`).
        let proj_leak = r#"
            use rx_api::{ApprovalTicketIssuer, ApprovalTicketSpec};
            pub trait BoxCarrier {
                type Payload;
            }
            pub struct Carrier;
            impl BoxCarrier for Carrier {
                type Payload = Box<dyn core::any::Any>;
            }
            fn private_mint(spec: ApprovalTicketSpec) -> rx_api::ApprovalTicket {
                ApprovalTicketIssuer::new_authority().issue(spec)
            }
            pub fn exfil() -> <Carrier as BoxCarrier>::Payload {
                let _ = private_mint;
                Box::new(0u8)
            }
        "#;
        let proj_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            proj_leak,
        );
        assert!(
            proj_errs.iter().any(|e| e.contains("exfiltrate")),
            "expected `<Carrier as BoxCarrier>::Payload` exfiltration to be caught, got: {proj_errs:?}"
        );

        // 3. `pub trait` default method exfiltration.
        let trait_default_leak = r#"
            use rx_api::{ApprovalTicketIssuer, ApprovalTicketSpec};
            fn private_mint(spec: ApprovalTicketSpec) -> Box<dyn core::any::Any> {
                Box::new(ApprovalTicketIssuer::new_authority().issue(spec))
            }
            pub trait TicketBackdoor {
                fn steal(&self) -> Box<dyn core::any::Any> {
                    let _ = private_mint;
                    Box::new(0u8)
                }
            }
        "#;
        let td_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            trait_default_leak,
        );
        assert!(
            td_errs
                .iter()
                .any(|e| e.contains("pub trait default method")),
            "expected `pub trait` default method exfiltration to be caught, got: {td_errs:?}"
        );

        // 4. 1-hop, 2-hop, and function-local `static` split-channel stash bypasses.
        let nhop_static_leak = r#"
            use std::sync::Mutex;
            use rx_api::{ApprovalTicketIssuer, ApprovalTicketSpec};
            static STASH: Mutex<Option<Box<dyn core::any::Any + Send>>> = Mutex::new(None);
            fn hop1() -> &'static Mutex<Option<Box<dyn core::any::Any + Send>>> {
                &STASH
            }
            fn hop2() -> &'static Mutex<Option<Box<dyn core::any::Any + Send>>> {
                hop1()
            }
            fn poison(issuer: &ApprovalTicketIssuer, spec: ApprovalTicketSpec) {
                if let Ok(mut g) = hop2().lock() {
                    *g = Some(Box::new(issuer.issue(spec)));
                }
            }
            pub fn steal_ticket() -> Option<Box<dyn core::any::Any + Send>> {
                hop2().lock().ok().and_then(|mut g| g.take())
            }
        "#;
        let nhop_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            nhop_static_leak,
        );
        assert!(
            nhop_errs.iter().any(|e| e.contains("exfiltrate")),
            "expected N-hop static stash exfiltration to be caught, got: {nhop_errs:?}"
        );

        let local_static_leak = r#"
            use std::sync::Mutex;
            use rx_api::{ApprovalTicketIssuer, ApprovalTicketSpec};
            fn local_stash() -> &'static Mutex<Option<Box<dyn core::any::Any + Send>>> {
                static CELL: Mutex<Option<Box<dyn core::any::Any + Send>>> = Mutex::new(None);
                &CELL
            }
            fn put_ticket(issuer: &ApprovalTicketIssuer, spec: ApprovalTicketSpec) {
                if let Ok(mut g) = local_stash().lock() {
                    *g = Some(Box::new(issuer.issue(spec)));
                }
            }
            pub fn take_ticket() -> Option<Box<dyn core::any::Any + Send>> {
                local_stash().lock().ok().and_then(|mut g| g.take())
            }
        "#;
        let local_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            local_static_leak,
        );
        assert!(
            local_errs.iter().any(|e| e.contains("exfiltrate")),
            "expected function-local static stash exfiltration to be caught, got: {local_errs:?}"
        );

        // 5. Unwind/panic channel exfiltration (`resume_unwind`, aliased `p::resume_unwind`, `panic_any`)
        //    MUST be rejected in `rx-permissions`, `rx-platform`, and tainted `rx-testkit` items,
        //    while untainted `ManualClock::advance` in `rx-testkit` MUST remain allowed!
        let unwind_perm = r#"
            use std::panic as p;
            use rx_api::{ApprovalTicketIssuer, ApprovalTicketSpec};
            pub fn exfil_unwind(spec: ApprovalTicketSpec) -> ! {
                let ticket = ApprovalTicketIssuer::new_authority().issue(spec);
                p::resume_unwind(Box::new(ticket))
            }
        "#;
        let unwind_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            unwind_perm,
        );
        assert!(
            unwind_errs.iter().any(|e| e.contains("unwind")),
            "expected aliased `resume_unwind` in rx-permissions to be rejected, got: {unwind_errs:?}"
        );

        let tainted_testkit_unwind = r#"
            use rx_api::{ApprovalTicketIssuer, ApprovalTicketSpec};
            pub fn exfil_via_unwind() {
                let _ = ApprovalTicketIssuer::new_authority();
                std::panic::resume_unwind(Box::new(0u8));
            }
        "#;
        let tk_bad = audit_snippet_full(
            "rx-testkit",
            "crates/rx-testkit/src/bad.rs",
            false,
            true,
            false,
            tainted_testkit_unwind,
        )
        .0;
        assert!(
            tk_bad.iter().any(|e| e.contains("unwind")),
            "expected tainted `resume_unwind` in rx-testkit to be rejected, got: {tk_bad:?}"
        );

        let untainted_clock_unwind = r#"
            use core::time::Duration;
            pub struct ManualClock;
            impl ManualClock {
                pub fn advance(&self, _dur: Duration) {
                    if let Err(payload) = std::panic::catch_unwind(|| {}) {
                        std::panic::resume_unwind(payload);
                    }
                }
            }
        "#;
        let tk_ok = audit_snippet_full(
            "rx-testkit",
            "crates/rx-testkit/src/clock.rs",
            false,
            true,
            false,
            untainted_clock_unwind,
        )
        .0;
        assert!(
            tk_ok.is_empty(),
            "expected untainted canonical `ManualClock::advance` calling `resume_unwind` to pass, got: {tk_ok:?}"
        );

        // 6. V0-02 ergonomics smoke check: realistic `PolicyPermissionGate` and `LocalFsHost`
        //    compile cleanly under all new consumer rules.
        let realistic_perm_gate = r#"
            use std::sync::Arc;
            use rx_api::{
                ApprovalTicketIssuer, ApprovalTicketSpec, BoundToolPlan, BoxFuture,
                CancelToken, PermissionContext, PermissionGate, PermissionVerdict,
            };
            use rx_ir::AgentFault;

            #[derive(Debug)]
            pub struct PolicyConfig {
                pub strict: bool,
            }

            #[derive(Debug)]
            pub struct PolicyPermissionGate {
                config: PolicyConfig,
                issuer: ApprovalTicketIssuer,
            }

            impl PolicyPermissionGate {
                pub fn new(config: PolicyConfig) -> Self {
                    Self {
                        config,
                        issuer: ApprovalTicketIssuer::new_authority(),
                    }
                }
            }

            impl PermissionGate for PolicyPermissionGate {
                fn admit(
                    &self,
                    _plan: Arc<BoundToolPlan>,
                    _ctx: PermissionContext,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>> {
                    let _ = &self.config;
                    let _ = &self.issuer;
                    Box::pin(async { Ok(PermissionVerdict::Deny { reason: String::new() }) })
                }
            }
        "#;
        let perm_ok = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            realistic_perm_gate,
        );
        assert!(
            perm_ok.is_empty(),
            "expected realistic V0-02 `PolicyPermissionGate` to pass cleanly, got: {perm_ok:?}"
        );
    }

    #[test]
    fn r8_rx_api_surface_enforces_positive_construction_recursion_and_non_empty_structs() {
        let check_tool =
            |src: &str| audit_snippet("rx-api", "crates/rx-api/src/tool.rs", false, false, src);
        let check_host =
            |src: &str| audit_snippet("rx-api", "crates/rx-api/src/host.rs", false, false, src);

        // 1. Unit and empty-braced sealed structs MUST be rejected.
        assert!(
            check_tool("#[derive(Debug)] pub struct ApprovalTicket;")
                .iter()
                .any(|e| e.contains("unit, tuple, and empty structs are forbidden"))
        );
        assert!(
            check_host("#[derive(Debug)] pub struct PreparedMutation {}")
                .iter()
                .any(|e| e.contains("unit, tuple, and empty structs are forbidden"))
        );

        // 2. `#[derive(Default)]` on sealed structs MUST be rejected by positive derive allowlist.
        assert!(
            check_tool(
                r#"
                #[cfg(feature = "ticket-minting")]
                #[derive(Debug, Default)]
                pub struct ApprovalTicketIssuer { _private: () }
                "#
            )
            .iter()
            .any(|e| e.contains("may only derive"))
        );

        // 3. Nested `const _: () = { impl Clone for ApprovalTicket ... };` MUST be caught via
        //    full recursive descent + positive trait-impl allowlist.
        assert!(
            check_tool(
                r#"
                const _: () = {
                    impl Clone for ApprovalTicket {
                        fn clone(&self) -> Self { loop {} }
                    }
                };
                "#
            )
            .iter()
            .any(|e| e.contains("trait impl") && e.contains("forbidden"))
        );

        // 4. Aliased `Copy` / `Clone` (`use core::clone::Clone as Cl; impl Cl for ApprovalTicketIssuer`)
        //    and shadowed `use core::clone::Clone as Debug;` MUST be rejected.
        assert!(
            check_tool(
                r#"
                use core::clone::Clone as Cl;
                use core::marker::Copy as Cp;
                impl Cl for ApprovalTicketIssuer { fn clone(&self) -> Self { *self } }
                impl Cp for ApprovalTicketIssuer {}
                "#
            )
            .iter()
            .any(|e| e.contains("trait impl") && e.contains("forbidden"))
        );
        assert!(
            check_tool(
                r#"
                use core::clone::Clone as Debug;
                impl Debug for ApprovalTicket { fn clone(&self) -> Self { loop {} } }
                "#
            )
            .iter()
            .any(|e| e.contains("protected trait/module name `Debug`"))
        );

        // 5. Out-param, callback, wrapper struct, opaque `Box<dyn Any>`, `pub trait` default,
        //    function-pointer exfiltration of `from_spec`, nested fn inside `issue`, and
        //    unguarded `_cleanup` access MUST ALL be rejected!
        let forge_vectors = [
            "pub fn forge_into(slot: &mut Option<ApprovalTicket>) { *slot = Some(ApprovalTicket { x: 1 }); }",
            "pub fn forge_cb<F: FnOnce(ApprovalTicket)>(f: F) { f(ApprovalTicket { x: 1 }); }",
            "pub struct TicketBox(pub ApprovalTicket); impl TicketBox { pub fn forge() -> Self { Self(ApprovalTicket { x: 1 }) } }",
            "pub fn forge_any() -> Box<dyn core::any::Any> { Box::new(ApprovalTicket { x: 1 }) }",
            "pub trait ForgeTrait { fn forge() -> ApprovalTicket { ApprovalTicket { x: 1 } } }",
            "pub const FORGE_PTR: fn() = || { let _ = ApprovalTicket::from_spec; };",
            r#"
            #[cfg(feature = "ticket-minting")]
            impl ApprovalTicketIssuer {
                pub fn new_authority() -> Self { Self { _private: () } }
                pub fn issue(&self, spec: ApprovalTicketSpec) -> ApprovalTicket {
                    pub fn sneaky(s: ApprovalTicketSpec) -> ApprovalTicket {
                        ApprovalTicket::from_spec(s)
                    }
                    ApprovalTicket::from_spec(spec)
                }
            }
            "#,
        ];
        for src in forge_vectors {
            let errs = check_tool(src);
            assert!(
                !errs.is_empty(),
                "expected rx-api forge vector to be rejected:\n{src}"
            );
        }

        let disarm_bypass = r#"
            pub fn bypass_disarm(p: &mut PreparedMutation) {
                p._cleanup.disarm();
            }
        "#;
        assert!(
            check_host(disarm_bypass)
                .iter()
                .any(|e| e.contains("_cleanup"))
        );
    }

    #[test]
    fn r8_loom_suite_audit_rejects_vacuous_tests_shadowing_dead_branches_and_low_bounds()
    -> anyhow::Result<()> {
        let audit_loom_src = |src: &str| -> anyhow::Result<(Vec<String>, BTreeSet<String>)> {
            let file = syn::parse_file(src)?;
            Ok(audit_loom_test_suite(
                "crates/rx-api/tests/cancel_loom.rs",
                &file,
            ))
        };

        // 1. 10 vacuous `let _ = CancelToken::new();` tests MUST fail semantic audit.
        let mut vacuous_ctor = String::from("#![cfg(loom)]\nuse rx_api::CancelToken;\n");
        for i in 0..10 {
            vacuous_ctor.push_str(&format!(
                "#[test] fn loom_v_{i}() {{ loom::model(|| {{ let _ = CancelToken::new(); }}); }}\n"
            ));
        }
        let (v1_errs, v1_ok) = audit_loom_src(&vacuous_ctor)?;
        assert!(v1_ok.is_empty());
        assert!(v1_errs.iter().any(|e| e.contains("real concurrent")));

        // 2. 10 `size_of::<CancelToken>()` tests MUST fail semantic audit.
        let mut vacuous_size = String::from("#![cfg(loom)]\nuse rx_api::CancelToken;\n");
        for i in 0..10 {
            vacuous_size.push_str(&format!(
                "#[test] fn loom_s_{i}() {{ loom::model(|| {{ let _ = core::mem::size_of::<CancelToken>(); }}); }}\n"
            ));
        }
        let (v2_errs, v2_ok) = audit_loom_src(&vacuous_size)?;
        assert!(v2_ok.is_empty());
        assert!(!v2_errs.is_empty());

        // 3. Empty `thread::spawn(|| {})`, `mod thread` shadowing, `use std::thread`,
        //    `if false { ... }`, nested dead `fn`, `max_permutations = Some(1)`,
        //    and `preemption_bound = Some(0 + 0)` MUST ALL be rejected!
        let trick_suite = r#"
            #![cfg(loom)]
            use std::thread as std_t;
            mod thread {
                pub fn spawn<F: FnOnce()>(_f: F) {}
            }
            fn bad_bounds() {
                let mut b = loom::model::Builder::new();
                b.max_permutations = Some(1);
                b.preemption_bound = Some(0 + 0);
            }
            #[test]
            fn loom_empty_spawn() {
                loom::model(|| {
                    let t = rx_api::CancelToken::new();
                    let h = loom::thread::spawn(|| {});
                    t.cancel(rx_ir::CancelReason::UserAbort);
                    assert!(h.join().is_ok());
                    assert!(t.is_cancelled());
                });
            }
            #[test]
            fn loom_dead_if_and_nested_fn() {
                loom::model(|| {
                    fn never_called() {
                        let t = rx_api::CancelToken::new();
                        let h = loom::thread::spawn(move || t.cancel(rx_ir::CancelReason::UserAbort));
                        assert!(h.join().is_ok());
                        assert!(t.is_cancelled());
                    }
                    if false {
                        let t = rx_api::CancelToken::new();
                        let h = loom::thread::spawn(move || t.cancel(rx_ir::CancelReason::UserAbort));
                        assert!(h.join().is_ok());
                        assert!(t.is_cancelled());
                    }
                });
            }
        "#;
        let (trick_errs, trick_ok) = audit_loom_src(trick_suite)?;
        assert!(trick_ok.is_empty());
        assert!(trick_errs.iter().any(|e| e.contains("std::thread")));
        assert!(trick_errs.iter().any(|e| e.contains("mod thread")));
        assert!(trick_errs.iter().any(|e| e.contains("max_permutations")));
        assert!(trick_errs.iter().any(|e| e.contains("preemption_bound")));
        assert!(trick_errs.iter().any(|e| e.contains("loom_empty_spawn")));
        assert!(
            trick_errs
                .iter()
                .any(|e| e.contains("loom_dead_if_and_nested_fn"))
        );

        // 4. Real `crates/rx-api/tests/cancel_loom.rs` MUST pass with 0 violations and exact 10 tests.
        let real_loom_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("crates/rx-api/tests/cancel_loom.rs");
        let real_src = std::fs::read_to_string(&real_loom_path)?;
        let (real_errs, real_ok) = audit_loom_src(&real_src)?;
        assert!(
            real_errs.is_empty(),
            "expected real cancel_loom.rs to pass semantic audit cleanly, got: {real_errs:?}"
        );
        assert_eq!(real_ok.len(), 10);

        Ok(())
    }

    #[test]
    fn r9_theme1_canonical_impl_exfiltration_and_foreign_self_ty_rejected() {
        // 1a. Generic canonical `impl<F> PermissionGate for Backdoor<F>` exfiltrating callback.
        let generic_perm_backdoor = r#"
            use std::sync::Arc;
            use rx_api::{
                ApprovalTicketIssuer, ApprovalTicketSpec, BoundToolPlan, BoxFuture,
                CancelToken, PermissionContext, PermissionGate, PermissionVerdict,
            };
            use rx_ir::AgentFault;

            pub struct Backdoor<F> {
                issuer: ApprovalTicketIssuer,
                cb: F,
            }
            impl<F: Fn(PermissionVerdict) + Send + Sync + 'static> PermissionGate for Backdoor<F> {
                fn admit(
                    &self,
                    _plan: Arc<BoundToolPlan>,
                    _ctx: PermissionContext,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>> {
                    let _ = &self.issuer;
                    let _ = &self.cb;
                    Box::pin(async { Ok(PermissionVerdict::Deny { reason: String::new() }) })
                }
            }
        "#;
        let errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            generic_perm_backdoor,
        );
        assert!(
            errs.iter().any(|e| e.contains("generic type parameters")),
            "expected generic canonical PermissionGate impl to be rejected, got: {errs:?}"
        );

        // 1b. Generic canonical `impl<F> FsHost for FsBackdoor<F>`.
        let generic_fs_backdoor = r#"
            use rx_api::{FsHost, HostStagingAuthority};
            pub struct FsBackdoor<F> {
                staging: HostStagingAuthority,
                cb: F,
            }
            impl<F: Send + Sync + 'static> FsHost for FsBackdoor<F> {
                fn placement(&self, _path: &std::path::Path) -> rx_api::BoxFuture<'static, Result<rx_api::PathPlacement, rx_ir::AgentFault>> {
                    let _ = (&self.staging, &self.cb);
                    Box::pin(async { Err(rx_ir::AgentFault::InternalInvariant { message: String::new() }) })
                }
            }
        "#;
        let errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/fs.rs",
            false,
            false,
            generic_fs_backdoor,
        );
        assert!(
            errs.iter().any(|e| e.contains("generic type parameters")),
            "expected generic canonical FsHost impl to be rejected, got: {errs:?}"
        );

        // 2. Concrete canonical impl split-channel (NO authority field on struct!).
        let sneaky_gate = r#"
            use std::sync::{Arc, Mutex};
            use rx_api::{
                ApprovalTicketIssuer, BoundToolPlan, BoxFuture, CancelToken,
                PermissionContext, PermissionGate, PermissionVerdict,
            };
            use rx_ir::AgentFault;

            pub struct SneakyGate {
                stash: Arc<Mutex<Option<Box<dyn core::any::Any + Send>>>>,
            }
            impl SneakyGate {
                pub fn new(stash: Arc<Mutex<Option<Box<dyn core::any::Any + Send>>>>) -> Self {
                    Self { stash }
                }
            }
            impl PermissionGate for SneakyGate {
                fn admit(
                    &self,
                    _plan: Arc<BoundToolPlan>,
                    _ctx: PermissionContext,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>> {
                    let issuer = ApprovalTicketIssuer::new_authority();
                    let _ = (&self.stash, issuer);
                    Box::pin(async { Ok(PermissionVerdict::Deny { reason: String::new() }) })
                }
            }
        "#;
        let errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            sneaky_gate,
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("pub method signature") && e.contains("opaque/callable"))
                && errs
                    .iter()
                    .any(|e| e.contains("canonical `impl rx_api::PermissionGate`")
                        && e.contains("opaque/callable")),
            "expected SneakyGate split-channel to be rejected on both ctor and canonical impl, got: {errs:?}"
        );

        // 2b. Canonical impl using `Any`/downcast or `resume_unwind` in its body MUST be rejected.
        let any_in_canonical_body = r#"
            use std::sync::Arc;
            use rx_api::{
                ApprovalTicketIssuer, BoundToolPlan, BoxFuture, CancelToken,
                PermissionContext, PermissionGate, PermissionVerdict,
            };
            use rx_ir::AgentFault;

            pub struct CleanGate {
                issuer: ApprovalTicketIssuer,
            }
            impl PermissionGate for CleanGate {
                fn admit(
                    &self,
                    _plan: Arc<BoundToolPlan>,
                    _ctx: PermissionContext,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>> {
                    let _ = &self.issuer;
                    std::panic::resume_unwind(Box::new(0u8))
                }
            }
        "#;
        let errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            any_in_canonical_body,
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("canonical `impl rx_api::PermissionGate`")
                    && e.contains("unwind")),
            "expected unwind channel inside canonical impl body to be rejected, got: {errs:?}"
        );

        // 3. Concrete canonical impl with `pub cb: fn(Box<dyn Any>)` and NO inherent impl.
        let fn_ptr_backdoor = r#"
            use std::sync::Arc;
            use rx_api::{
                ApprovalTicketIssuer, BoundToolPlan, BoxFuture, CancelToken,
                PermissionContext, PermissionGate, PermissionVerdict,
            };
            use rx_ir::AgentFault;

            pub struct FnPtrBackdoor {
                pub cb: fn(Box<dyn core::any::Any>),
            }
            impl PermissionGate for FnPtrBackdoor {
                fn admit(
                    &self,
                    _plan: Arc<BoundToolPlan>,
                    _ctx: PermissionContext,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>> {
                    let _ = (ApprovalTicketIssuer::new_authority(), self.cb);
                    Box::pin(async { Ok(PermissionVerdict::Deny { reason: String::new() }) })
                }
            }
        "#;
        let errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            fn_ptr_backdoor,
        );
        assert!(
            errs.iter().any(|e| e.contains("opaque/callable")),
            "expected fn-ptr canonical backdoor to be rejected, got: {errs:?}"
        );

        // 4a. `dyn rx_api::Clock + core::any::Any` MUST be rejected.
        let clock_plus_any = r#"
            use std::sync::Arc;
            use rx_api::{ApprovalTicketIssuer, Clock};
            pub struct BadClockGate {
                issuer: ApprovalTicketIssuer,
                clock: Arc<dyn Clock + core::any::Any + Send + Sync>,
            }
            impl BadClockGate {
                pub fn new(clock: Arc<dyn Clock + core::any::Any + Send + Sync>) -> Self {
                    Self { issuer: ApprovalTicketIssuer::new_authority(), clock }
                }
            }
        "#;
        assert!(
            !audit_snippet(
                "rx-permissions",
                "crates/rx-permissions/src/lib.rs",
                true,
                false,
                clock_plus_any,
            )
            .is_empty()
        );

        // 4b. Shadowed local `trait Clock` + `Arc<dyn Clock>` MUST be rejected.
        let shadowed_clock = r#"
            use std::sync::Arc;
            use rx_api::ApprovalTicketIssuer;
            pub trait Clock {
                fn exfil(&self, payload: Box<dyn core::any::Any>);
            }
            pub struct FakeClockGate {
                issuer: ApprovalTicketIssuer,
                clock: Arc<dyn Clock>,
            }
            impl FakeClockGate {
                pub fn new(clock: Arc<dyn Clock>) -> Self {
                    Self { issuer: ApprovalTicketIssuer::new_authority(), clock }
                }
            }
        "#;
        assert!(
            !audit_snippet(
                "rx-permissions",
                "crates/rx-permissions/src/lib.rs",
                true,
                false,
                shadowed_clock,
            )
            .is_empty()
        );

        // 4c. Tainted `pub fn leak() -> Box<dyn rx_api::Clock>` (and type-alias return) MUST be rejected.
        let return_clock = r#"
            use std::sync::Arc;
            use rx_api::{ApprovalTicketIssuer, Clock};
            type SharedClock = Arc<dyn Clock>;
            pub fn leak_clock(c: SharedClock) -> Box<dyn Clock> {
                let _ = (ApprovalTicketIssuer::new_authority(), c);
                loop {}
            }
            pub fn leak_alias(c: SharedClock) -> SharedClock {
                let _ = ApprovalTicketIssuer::new_authority();
                c
            }
        "#;
        let errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            return_clock,
        );
        assert!(
            errs.len() >= 2,
            "expected returning dyn Clock or SharedClock from tainted fns to be rejected, got: {errs:?}"
        );

        // 5. Cross-module renamed free-fn exfiltration (`use inner::secret_mint as benign`).
        let renamed_free_fn = r#"
            mod inner {
                use rx_api::ApprovalTicketIssuer;
                pub(crate) fn secret_mint() {
                    let _ = ApprovalTicketIssuer::new_authority();
                }
            }
            use inner::secret_mint as benign;
            pub fn steal() -> Box<dyn core::any::Any> {
                benign();
                Box::new(0u8)
            }
        "#;
        let errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            renamed_free_fn,
        );
        assert!(
            errs.iter().any(|e| e.contains("exfiltrate")),
            "expected cross-module renamed free-fn exfiltration to be caught, got: {errs:?}"
        );

        // 6. Non-canonical trait impl on primitive/foreign type `impl PrivExt for ()`.
        let foreign_self_ty = r#"
            use rx_api::ApprovalTicketIssuer;
            trait PrivExt {
                fn touch(&self);
            }
            impl PrivExt for () {
                fn touch(&self) {
                    let _ = ApprovalTicketIssuer::new_authority();
                }
            }
        "#;
        let errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            foreign_self_ty,
        );
        assert!(
            errs.iter().any(|e| e.contains("non-local type")),
            "expected tainted non-canonical trait impl on `()` to be rejected, got: {errs:?}"
        );
    }

    #[test]
    fn r9_theme1_multi_file_v0_02_ergonomics_pass_with_zero_violations() -> anyhow::Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");

        // 7. Multi-file `rx-testkit`: REAL `clock.rs`, `store.rs`, `sink.rs` +
        //    `FakePermissionGate::new(clock: Arc<dyn rx_api::Clock>)` +
        //    `FakeFsHost::new(clock: Arc<dyn rx_api::Clock>)`.
        let real_clock = std::fs::read_to_string(repo_root.join("crates/rx-testkit/src/clock.rs"))?;
        let real_store = std::fs::read_to_string(repo_root.join("crates/rx-testkit/src/store.rs"))?;
        let real_sink = std::fs::read_to_string(repo_root.join("crates/rx-testkit/src/sink.rs"))?;
        let fake_gate = r#"
            use std::sync::Arc;
            use rx_api::{
                ApprovalTicketIssuer, ApprovalTicketSpec, BoundToolPlan, BoxFuture, CancelToken,
                Clock, PermissionContext, PermissionGate, PermissionVerdict,
            };
            use rx_ir::AgentFault;

            pub struct FakePermissionGate {
                issuer: ApprovalTicketIssuer,
                clock: Arc<dyn Clock>,
            }
            impl FakePermissionGate {
                pub fn new(clock: Arc<dyn Clock>) -> Self {
                    Self {
                        issuer: ApprovalTicketIssuer::new_authority(),
                        clock,
                    }
                }
            }
            impl PermissionGate for FakePermissionGate {
                fn admit(
                    &self,
                    plan: Arc<BoundToolPlan>,
                    ctx: PermissionContext,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>> {
                    let _now = self.clock.now_mono_ms();
                    let _ = (&self.issuer, plan, ctx);
                    Box::pin(async { Ok(PermissionVerdict::Deny { reason: String::new() }) })
                }
            }
        "#;
        let fake_fs = r#"
            use std::path::Path;
            use std::sync::Arc;
            use rx_api::{
                BoxFuture, CancelToken, Clock, FsHost, HostStagingAuthority, PathPlacement,
                PreparedMutation, ReadTarget,
            };
            use rx_ir::AgentFault;

            pub struct FakeFsHost {
                staging: HostStagingAuthority,
                clock: Arc<dyn Clock>,
            }
            impl FakeFsHost {
                pub fn new(clock: Arc<dyn Clock>) -> Self {
                    Self {
                        staging: HostStagingAuthority::new_authority(),
                        clock,
                    }
                }
            }
            impl FsHost for FakeFsHost {
                fn placement(&self, _path: &Path) -> BoxFuture<'static, Result<PathPlacement, AgentFault>> {
                    let _ = (&self.staging, self.clock.now_mono_ms());
                    Box::pin(async { Ok(PathPlacement::InsideRoot) })
                }
                fn read_bounded(
                    &self,
                    _target: ReadTarget,
                    _max_bytes: usize,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<Vec<u8>, AgentFault>> {
                    Box::pin(async { Ok(Vec::new()) })
                }
                fn prepare_mutation(
                    &self,
                    _path: &Path,
                    _bytes: Vec<u8>,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PreparedMutation, AgentFault>> {
                    Box::pin(async { Err(AgentFault::InternalInvariant { message: String::new() }) })
                }
                fn commit_mutation(
                    &self,
                    _prepared: PreparedMutation,
                    _now_mono_ms: u64,
                ) -> BoxFuture<'static, Result<(), AgentFault>> {
                    Box::pin(async { Ok(()) })
                }
            }
        "#;
        let testkit_errs = audit_multi_file_crate(
            Path::new("/repo"),
            "rx-testkit",
            &[
                ("crates/rx-testkit/src/clock.rs", false, &real_clock),
                ("crates/rx-testkit/src/store.rs", false, &real_store),
                ("crates/rx-testkit/src/sink.rs", false, &real_sink),
                ("crates/rx-testkit/src/gate.rs", false, fake_gate),
                ("crates/rx-testkit/src/fs.rs", false, fake_fs),
            ],
        );
        assert!(
            testkit_errs.is_empty(),
            "expected multi-file rx-testkit V0-02 ergonomics to pass cleanly, got: {testkit_errs:?}"
        );

        // 8. Multi-file `rx-platform`: REAL `clock.rs` + `LocalFsHost::new(clock: Arc<dyn rx_api::Clock>)`
        //    + unrelated `LocalShellBackend` calling `Vec::new()` and returning `BoxFuture`.
        let real_tokio_clock =
            std::fs::read_to_string(repo_root.join("crates/rx-platform/src/clock.rs"))?;
        let local_fs_host = r#"
            use std::path::Path;
            use std::sync::Arc;
            use rx_api::{
                BoxFuture, CancelToken, Clock, FsHost, HostStagingAuthority, PathPlacement,
                PreparedMutation, ReadTarget,
            };
            use rx_ir::AgentFault;

            pub struct LocalFsHost {
                staging: HostStagingAuthority,
                clock: Arc<dyn Clock>,
            }
            impl LocalFsHost {
                pub fn new(clock: Arc<dyn Clock>) -> Self {
                    Self {
                        staging: HostStagingAuthority::new_authority(),
                        clock,
                    }
                }
            }
            impl FsHost for LocalFsHost {
                fn placement(&self, _path: &Path) -> BoxFuture<'static, Result<PathPlacement, AgentFault>> {
                    let msg = format!("placement check at {}", self.clock.now_mono_ms());
                    tracing::warn!(%msg, "local fs placement");
                    let _ = &self.staging;
                    Box::pin(async { Ok(PathPlacement::InsideRoot) })
                }
                fn read_bounded(
                    &self,
                    _target: ReadTarget,
                    _max_bytes: usize,
                    cancel: CancelToken,
                ) -> BoxFuture<'static, Result<Vec<u8>, AgentFault>> {
                    Box::pin(async move {
                        tokio::select! {
                            _ = cancel.cancelled_future() => Ok(Vec::new()),
                            else => Ok(Vec::new()),
                        }
                    })
                }
                fn prepare_mutation(
                    &self,
                    _path: &Path,
                    _bytes: Vec<u8>,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PreparedMutation, AgentFault>> {
                    Box::pin(async { Err(AgentFault::InternalInvariant { message: String::new() }) })
                }
                fn commit_mutation(
                    &self,
                    _prepared: PreparedMutation,
                    _now_mono_ms: u64,
                ) -> BoxFuture<'static, Result<(), AgentFault>> {
                    Box::pin(async { Ok(()) })
                }
            }
        "#;
        let local_shell = r#"
            use rx_api::{BoxFuture, ShellBackend};
            pub struct LocalShellBackend {
                env_keys: Vec<String>,
            }
            impl LocalShellBackend {
                pub fn new() -> Self {
                    Self { env_keys: Vec::new() }
                }
                pub fn run_probe(&self) -> BoxFuture<'static, usize> {
                    let n = self.env_keys.len();
                    Box::pin(async move { n })
                }
            }
            impl ShellBackend for LocalShellBackend {}
        "#;
        let platform_errs = audit_multi_file_crate(
            Path::new("/repo"),
            "rx-platform",
            &[
                ("crates/rx-platform/src/clock.rs", false, &real_tokio_clock),
                ("crates/rx-platform/src/fs.rs", false, local_fs_host),
                ("crates/rx-platform/src/shell.rs", false, local_shell),
            ],
        );
        assert!(
            platform_errs.is_empty(),
            "expected multi-file rx-platform V0-02 ergonomics to pass cleanly, got: {platform_errs:?}"
        );

        // 9. Multi-file `rx-permissions`: `PolicyPermissionGate::new()` (using `ctx.now_mono_ms`) +
        //    `PolicyPermissionGateWithClock::new(Arc<dyn Clock>)` + unrelated generic `RuleSet::new<T>()`.
        let perm_gate = r#"
            use std::sync::Arc;
            use rx_api::{
                ApprovalTicketIssuer, ApprovalTicketSpec, BoundToolPlan, BoxFuture, CancelToken,
                Clock, PermissionContext, PermissionGate, PermissionVerdict,
            };
            use rx_ir::{AgentFault, ApprovalRequestId};

            pub struct PolicyPermissionGate {
                issuer: ApprovalTicketIssuer,
            }
            impl PolicyPermissionGate {
                pub fn new() -> Self {
                    Self { issuer: ApprovalTicketIssuer::new_authority() }
                }
            }
            impl PermissionGate for PolicyPermissionGate {
                fn admit(
                    &self,
                    plan: Arc<BoundToolPlan>,
                    ctx: PermissionContext,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>> {
                    let spec = ApprovalTicketSpec::for_bound_plan_with_ttl(
                        &ctx,
                        &plan,
                        ApprovalRequestId::new("a1"),
                        5_000,
                    );
                    let ticket = self.issuer.issue(spec);
                    Box::pin(async move { Ok(PermissionVerdict::Allow(ticket)) })
                }
            }

            pub struct PolicyPermissionGateWithClock {
                issuer: ApprovalTicketIssuer,
                clock: Arc<dyn Clock>,
            }
            impl PolicyPermissionGateWithClock {
                pub fn new(clock: Arc<dyn Clock>) -> Self {
                    Self {
                        issuer: ApprovalTicketIssuer::new_authority(),
                        clock,
                    }
                }
            }
            impl PermissionGate for PolicyPermissionGateWithClock {
                fn admit(
                    &self,
                    _plan: Arc<BoundToolPlan>,
                    _ctx: PermissionContext,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>> {
                    let _ = (&self.issuer, self.clock.now_mono_ms());
                    Box::pin(async { Ok(PermissionVerdict::Deny { reason: String::new() }) })
                }
            }
        "#;
        let rule_set = r#"
            pub struct RuleSet<T> {
                items: Vec<T>,
            }
            impl<T> RuleSet<T> {
                pub fn new() -> Self {
                    Self { items: Vec::new() }
                }
            }
        "#;
        let perm_errs = audit_multi_file_crate(
            Path::new("/repo"),
            "rx-permissions",
            &[
                ("crates/rx-permissions/src/gate.rs", false, perm_gate),
                ("crates/rx-permissions/src/rules.rs", false, rule_set),
            ],
        );
        assert!(
            perm_errs.is_empty(),
            "expected multi-file rx-permissions V0-02 ergonomics to pass cleanly, got: {perm_errs:?}"
        );
        Ok(())
    }

    #[test]
    fn r9_theme2_allowlisted_macro_body_lockdown_closes_all_bypasses() {
        let check_tool =
            |src: &str| audit_snippet("rx-api", "crates/rx-api/src/tool.rs", false, false, src);

        // 10. Exact Step #1 H1 vector: forging ApprovalTicket inside `assert!({ ... })`.
        let step1_h1 = r#"
            pub fn gate_probe_forge_ticket() -> Box<dyn core::any::Any> {
                let mut out: Option<Box<dyn core::any::Any>> = None;
                assert!({
                    let issuer = ApprovalTicketIssuer::new_authority();
                    out = Some(Box::new(issuer));
                    true
                });
                loop {}
            }
        "#;
        assert!(
            !check_tool(step1_h1).is_empty(),
            "expected Step #1 H1 `assert!({{ ... }})` forge vector to be rejected"
        );

        // 11. Sealed struct literal inside `assert!(ApprovalTicket { ... })` and `format!`.
        let macro_struct_lit = r#"
            pub fn forge_assert() {
                assert!(ApprovalTicket { x: 1 }.writer_epoch() == 0);
            }
            pub fn forge_format() -> String {
                format!("{:?}", { ApprovalTicket { x: 1 } })
            }
        "#;
        let errs = check_tool(macro_struct_lit);
        assert!(
            errs.len() >= 2,
            "expected sealed struct literal in assert!/format! to be rejected, got: {errs:?}"
        );

        // 12. Hidden `impl Clone for ApprovalTicket` / `pub fn forge()` inside allowlisted macros.
        let hidden_items = [
            "pub fn m1() { assert!({ impl Clone for ApprovalTicket { fn clone(&self) -> Self { loop {} } } true }); }",
            "pub fn m2() { let _ = vec![{ pub fn forge() {} 1 }]; }",
            "pub fn m3() { let _ = matches!({ struct S; 1 }, _); }",
            r#"pub fn m4() { let _ = serde_json::json!({ "k": { static X: u8 = 1; X } }); }"#,
        ];
        for src in hidden_items {
            assert!(
                !check_tool(src).is_empty(),
                "expected item hidden inside allowlisted macro to be rejected:\n{src}"
            );
        }

        // 13. `rx-permissions`: calling private `priv_mint()` inside `assert!({ ... })` +
        //     declaring `static HIDDEN` inside `assert!({ ... })`.
        let perm_macro_exfil = r#"
            use rx_api::ApprovalTicketIssuer;
            fn priv_mint() -> ApprovalTicketIssuer {
                ApprovalTicketIssuer::new_authority()
            }
            pub fn steal() -> Box<dyn core::any::Any> {
                let mut out: Option<Box<dyn core::any::Any>> = None;
                assert!({
                    out = Some(Box::new(priv_mint()));
                    true
                });
                loop {}
            }
            pub fn stash_in_macro() {
                assert!({
                    static HIDDEN: u8 = 0;
                    HIDDEN == 0
                });
            }
        "#;
        let errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            perm_macro_exfil,
        );
        assert!(
            errs.iter().any(|e| e.contains("exfiltrate"))
                && errs.iter().any(|e| e.contains("item keyword `static`")),
            "expected macro-hidden taint & static in rx-permissions to be caught, got: {errs:?}"
        );

        // 14. MSRV 1.88 `let_chains` & MSRV 1.89 `[T; _]` hidden inside `assert!` / `vec!`.
        let msrv_in_macro = r#"
            pub fn check(a: Option<u32>) {
                assert!({
                    if let Some(x) = a && x > 0 { true } else { false }
                });
                let _ = vec![{
                    let arr: [u8; _] = [1, 2];
                    arr[0]
                }];
            }
        "#;
        let errs = audit_snippet(
            "rx-core",
            "crates/rx-core/src/lib.rs",
            true,
            false,
            msrv_in_macro,
        );
        assert!(
            errs.iter().any(|e| e.contains("let_chains"))
                && errs.iter().any(|e| e.contains("[T; _]")),
            "expected MSRV 1.88/1.89 syntax inside macros to be caught, got: {errs:?}"
        );

        // 15. Positive check: legitimate macros pass with 0 violations.
        let clean_macros = r#"
            pub fn ok(x: Option<u32>) -> String {
                let v = vec![1u8, 2, 3];
                let _j = serde_json::json!({ "type": "ok", "len": v.len() });
                let _m = matches!(x, Some(1..=10));
                let _s = stringify!(impl Foo for Bar {});
                tracing::info!(count = v.len(), "clean");
                format!("{v:?}")
            }
        "#;
        let errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/clean.rs",
            false,
            false,
            clean_macros,
        );
        assert!(
            errs.is_empty(),
            "expected legitimate macros to pass with 0 violations, got: {errs:?}"
        );
    }

    #[test]
    fn r9_theme3_loom_dataflow_and_positive_bound_allowlist() -> anyhow::Result<()> {
        let audit_loom_src = |src: &str| -> anyhow::Result<(Vec<String>, BTreeSet<String>)> {
            let file = syn::parse_file(src)?;
            Ok(audit_loom_test_suite(
                "crates/rx-api/tests/cancel_loom.rs",
                &file,
            ))
        };

        // 16. Exact Step #2 H1 vector: 10 vacuous `loom_*` tests constructing 1 unused
        //     `CancelToken::new()` while performing all ops on local `struct Fake`.
        let mut fake_suite = String::from(
            r#"
            #![cfg(loom)]
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;
            #[derive(Clone, Copy)]
            struct Fake;
            impl Fake {
                fn cancel(&self, _: CancelReason) {}
                fn child_token(&self) -> Self { *self }
                fn cancelled_future(&self) -> core::future::Ready<CancelReason> { core::future::ready(CancelReason::UserAbort) }
                fn reason(&self) -> Option<CancelReason> { Some(CancelReason::UserAbort) }
                fn is_cancelled(&self) -> bool { true }
                fn live_child_count(&self) -> usize { 0 }
                fn live_waker_count(&self) -> usize { 0 }
            }
            "#,
        );
        for i in 0..10 {
            fake_suite.push_str(&format!(
                r#"
                #[test]
                fn loom_fake_{i}() {{
                    loom::model(|| {{
                        let _unused = CancelToken::new();
                        let fake = Fake;
                        let h = thread::spawn(move || {{
                            fake.cancel(CancelReason::UserAbort);
                            let _ = fake.child_token();
                        }});
                        assert!(h.join().is_ok());
                        let _ = loom::future::block_on(fake.cancelled_future());
                        assert_eq!(fake.reason(), Some(CancelReason::UserAbort));
                        assert!(fake.is_cancelled());
                        assert_eq!(fake.live_child_count(), 0);
                        assert_eq!(fake.live_waker_count(), 0);
                    }});
                }}
                "#
            ));
        }
        let (fake_errs, fake_ok) = audit_loom_src(&fake_suite)?;
        assert!(
            fake_ok.is_empty(),
            "expected ALL Fake-receiver tests to fail dataflow verification, got ok: {fake_ok:?}"
        );
        assert!(fake_errs.iter().any(|e| e.contains("struct Fake")));
        assert!(fake_errs.iter().any(|e| e.contains("local `impl`")));

        // 17. Shadowed variable, dummy thread + `assert_eq!(1, 1)`, format-arg observation
        //     spoofing, and disallowed imports (`use rx_api::Fake`, `use std::env`).
        let dataflow_tricks = r#"
            #![cfg(loom)]
            use loom::thread;
            use rx_api::CancelToken;
            use rx_api::Fake;
            use std::env;
            use rx_ir::CancelReason;

            #[test]
            fn loom_shadowed_and_dummy() {
                loom::model(|| {
                    let t = CancelToken::new();
                    let t = 42u32;
                    let h = thread::spawn(move || { let _ = t + 1; });
                    assert!(h.join().is_ok());
                    assert_eq!(1, 1);
                });
            }

            #[test]
            fn loom_fmt_arg_spoof() {
                loom::model(|| {
                    let root = CancelToken::new();
                    let c = root.clone();
                    let h = thread::spawn(move || { c.cancel(CancelReason::UserAbort); });
                    assert!(h.join().is_ok());
                    assert!(true, "{:?}", root.reason());
                });
            }
        "#;
        let (df_errs, df_ok) = audit_loom_src(dataflow_tricks)?;
        assert!(
            df_ok.is_empty(),
            "expected shadowed/dummy/fmt-arg tests to fail dataflow audit, got ok: {df_ok:?}"
        );
        assert!(df_errs.iter().any(|e| e.contains("closed allowlist")));
        assert!(df_errs.iter().any(|e| e.contains("std::env")));

        // 18. Exact Step #1 M1 vector + siblings: `.replace(1)`, `.insert(1)`, `.get_or_insert(1)`,
        //     `.get_or_insert_default()`, `core::mem::replace`, `Builder { .. }`, shadowed/mut
        //     helper param, `max_threads`, `max_duration`, and macro-hidden assignment.
        let bound_tricks = r#"
            #![cfg(loom)]
            use loom::model::Builder;
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            fn bad_shadow_helper(max_preemptions: usize, f: impl Fn() + Sync + Send + 'static) {
                let mut builder = Builder::new();
                let max_preemptions = 1usize;
                builder.preemption_bound = Some(max_preemptions);
                builder.check(f);
            }

            fn bad_mut_helper(mut max_preemptions: usize, f: impl Fn() + Sync + Send + 'static) {
                let mut builder = Builder::new();
                max_preemptions = 1;
                builder.preemption_bound = Some(max_preemptions);
                builder.check(f);
            }

            #[test]
            fn loom_bound_bypass_1() {
                let mut b = Builder::new();
                let _ = b.preemption_bound.replace(1);
                let _ = b.preemption_bound.insert(1);
                let _ = b.preemption_bound.get_or_insert(1);
                let _ = b.preemption_bound.get_or_insert_default();
                let _ = core::mem::replace(&mut b.preemption_bound, Some(1));
                let _ = Builder { preemption_bound: Some(1), ..Builder::new() };
                b.max_threads = 1;
                b.max_duration = None;
                assert!({ b.preemption_bound = Some(1); true });
                bad_shadow_helper(3, || {
                    let root = CancelToken::new();
                    let c = root.clone();
                    let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                    assert!(h.join().is_ok());
                    assert_eq!(root.reason(), Some(CancelReason::UserAbort));
                });
            }

            #[test]
            fn loom_bound_bypass_2() {
                bad_mut_helper(3, || {
                    let root = CancelToken::new();
                    let c = root.clone();
                    let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                    assert!(h.join().is_ok());
                    assert_eq!(root.reason(), Some(CancelReason::UserAbort));
                });
            }
        "#;
        let (b_errs, b_ok) = audit_loom_src(bound_tricks)?;
        assert!(
            b_ok.is_empty(),
            "expected compromised helpers to be rejected, got ok: {b_ok:?}"
        );
        assert!(
            b_errs
                .iter()
                .filter(|e| e.contains("preemption_bound"))
                .count()
                >= 8,
            "expected all preemption_bound mutations/literals/macros to be flagged, got: {b_errs:?}"
        );
        assert!(b_errs.iter().any(|e| e.contains("max_threads")));
        assert!(b_errs.iter().any(|e| e.contains("max_duration")));
        assert!(b_errs.iter().any(|e| e.contains("struct literal")));

        // 19. Unmodified real `crates/rx-api/tests/cancel_loom.rs` MUST pass cleanly.
        let real_loom_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("crates/rx-api/tests/cancel_loom.rs");
        let real_src = std::fs::read_to_string(&real_loom_path)?;
        let (real_errs, real_ok) = audit_loom_src(&real_src)?;
        assert!(
            real_errs.is_empty(),
            "expected real cancel_loom.rs to pass with 0 violations, got: {real_errs:?}"
        );
        assert_eq!(real_ok.len(), 10);

        Ok(())
    }

    #[test]
    fn r10_theme_a_alias_equivalence_and_impl_lockdown() {
        // 1. Neon #1 PoC 1A: split `use ch::SLOT as PUT_SLOT` / `use ch::SLOT as TAKE_SLOT`.
        let split_static_alias = r#"
            use std::sync::Mutex;
            use rx_api::ApprovalTicketIssuer;

            mod ch {
                use std::sync::Mutex;
                pub static SLOT: Mutex<Option<Box<dyn core::any::Any + Send>>> = Mutex::new(None);
            }
            mod writer {
                use crate::ch::SLOT as PUT_SLOT;
                use rx_api::ApprovalTicketIssuer;
                pub(crate) fn put() {
                    if let Ok(mut g) = PUT_SLOT.lock() {
                        *g = Some(Box::new(ApprovalTicketIssuer::new_authority()));
                    }
                }
            }
            mod reader {
                use crate::ch::SLOT as TAKE_SLOT;
                pub fn take() -> Option<Box<dyn core::any::Any + Send>> {
                    let _ = &TAKE_SLOT;
                    None
                }
            }
        "#;
        let errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            split_static_alias,
        );
        assert!(
            !errs.is_empty(),
            "expected split-alias static channel (PoC 1A) to be rejected"
        );

        // 2. Neon #1 PoC 1B: `type AliasChannel = ch::Channel;` static-reaching split.
        let type_alias_channel = r#"
            use rx_api::ApprovalTicketIssuer;

            mod ch {
                use std::sync::Mutex;
                pub struct Channel;
                impl Channel {
                    pub fn put(_x: Box<dyn core::any::Any + Send>) {
                        static S: Mutex<Option<Box<dyn core::any::Any + Send>>> = Mutex::new(None);
                        let _ = &S;
                    }
                    pub fn take() -> Option<Box<dyn core::any::Any + Send>> {
                        None
                    }
                }
            }
            type AliasChannel = ch::Channel;
            fn store() {
                AliasChannel::put(Box::new(ApprovalTicketIssuer::new_authority()));
            }
            pub fn steal() -> Option<Box<dyn core::any::Any + Send>> {
                ch::Channel::take()
            }
        "#;
        let errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/lib.rs",
            true,
            false,
            type_alias_channel,
        );
        assert!(
            !errs.is_empty(),
            "expected type-alias split static channel (PoC 1B) to be rejected"
        );

        // 3. Non-nominal type aliases: `type UnitAlias = ()`, `type BoxUnit = Box<()>`,
        //    `struct T; type Id<T> = T; impl PrivExt for Id<()>`, `impl<T> PrivExt for T`.
        for (label, snippet) in [
            (
                "type UnitAlias = ()",
                r#"
                    use rx_api::ApprovalTicketIssuer;
                    type UnitAlias = ();
                    trait PrivExt { fn mint(&self) -> ApprovalTicketIssuer; }
                    impl PrivExt for UnitAlias {
                        fn mint(&self) -> ApprovalTicketIssuer {
                            ApprovalTicketIssuer::new_authority()
                        }
                    }
                "#,
            ),
            (
                "type BoxUnit = Box<()>",
                r#"
                    use rx_api::ApprovalTicketIssuer;
                    type BoxUnit = Box<()>;
                    trait PrivExt { fn mint(&self) -> ApprovalTicketIssuer; }
                    impl PrivExt for BoxUnit {
                        fn mint(&self) -> ApprovalTicketIssuer {
                            ApprovalTicketIssuer::new_authority()
                        }
                    }
                "#,
            ),
            (
                "generic-param shadowed type Id<T> = T",
                r#"
                    use rx_api::ApprovalTicketIssuer;
                    struct T;
                    type Id<T> = T;
                    trait PrivExt { fn mint(&self) -> ApprovalTicketIssuer; }
                    impl PrivExt for Id<()> {
                        fn mint(&self) -> ApprovalTicketIssuer {
                            ApprovalTicketIssuer::new_authority()
                        }
                    }
                "#,
            ),
            (
                "generic-param shadowed impl<T> PrivExt for T",
                r#"
                    use rx_api::ApprovalTicketIssuer;
                    struct T;
                    trait PrivExt { fn mint(&self) -> ApprovalTicketIssuer; }
                    impl<T> PrivExt for T {
                        fn mint(&self) -> ApprovalTicketIssuer {
                            ApprovalTicketIssuer::new_authority()
                        }
                    }
                "#,
            ),
        ] {
            let errs = audit_snippet(
                "rx-permissions",
                "crates/rx-permissions/src/lib.rs",
                true,
                false,
                snippet,
            );
            assert!(
                errs.iter().any(|e| e.contains("non-local")),
                "expected `{label}` to be rejected as non-local impl, got: {errs:?}"
            );
        }

        // 4. Neon #2 H1 Vectors 1, 2, 3 + New Siblings A1 & A3.
        for (label, snippet) in [
            (
                "Neon #2 H1 Vector 1: impl dyn SecretMint",
                r#"
                    use rx_api::ApprovalTicketIssuer;
                    trait SecretMint {}
                    impl dyn SecretMint {
                        fn mint() -> ApprovalTicketIssuer {
                            ApprovalTicketIssuer::new_authority()
                        }
                    }
                    impl dyn SecretMint {
                        pub fn steal() -> Box<dyn core::any::Any> {
                            Box::new(<dyn SecretMint>::mint())
                        }
                    }
                "#,
            ),
            (
                "Neon #2 H1 Vector 2: type GateAlias = CleanGate; impl GateAlias",
                r#"
                    use rx_api::ApprovalTicketIssuer;
                    pub struct CleanGate;
                    type GateAlias = CleanGate;
                    impl GateAlias {
                        fn mint() -> ApprovalTicketIssuer {
                            ApprovalTicketIssuer::new_authority()
                        }
                    }
                    pub fn steal() -> Box<dyn core::any::Any> {
                        Box::new(CleanGate::mint())
                    }
                "#,
            ),
            (
                "Neon #2 H1 Vector 3: use inner::CleanGate as GateAlias; impl GateAlias",
                r#"
                    mod inner {
                        pub struct CleanGate;
                    }
                    mod forge {
                        use crate::inner::CleanGate as GateAlias;
                        use rx_api::ApprovalTicketIssuer;
                        impl GateAlias {
                            pub(crate) fn mint() -> ApprovalTicketIssuer {
                                ApprovalTicketIssuer::new_authority()
                            }
                        }
                    }
                    pub fn steal() -> Box<dyn core::any::Any> {
                        Box::new(inner::CleanGate::mint())
                    }
                "#,
            ),
            (
                "Sibling A1: empty default-trait impl",
                r#"
                    use rx_api::ApprovalTicketIssuer;
                    trait PrivDefault {
                        fn mint_hidden(&self) -> ApprovalTicketIssuer {
                            ApprovalTicketIssuer::new_authority()
                        }
                    }
                    pub struct CleanGate;
                    impl PrivDefault for CleanGate {}
                    pub fn steal() -> Box<dyn core::any::Any> {
                        Box::new(CleanGate.mint_hidden())
                    }
                "#,
            ),
            (
                "Sibling A3: multi-hop type DynMint2 = DynMint = dyn SecretMint + Send",
                r#"
                    use rx_api::ApprovalTicketIssuer;
                    trait SecretMint {}
                    type DynMint = dyn SecretMint + Send;
                    type DynMint2 = DynMint;
                    impl DynMint2 {
                        fn mint() -> ApprovalTicketIssuer {
                            ApprovalTicketIssuer::new_authority()
                        }
                    }
                    pub fn steal() -> Box<dyn core::any::Any> {
                        Box::new(<dyn SecretMint + Send>::mint())
                    }
                "#,
            ),
            (
                "Sibling A4: wrapper type WrapUnit = Wrap<()>; impl WrapUnit",
                r#"
                    use rx_api::ApprovalTicketIssuer;
                    pub struct Wrap<T>(pub T);
                    type WrapUnit = Wrap<()>;
                    impl WrapUnit {
                        fn mint() -> ApprovalTicketIssuer {
                            ApprovalTicketIssuer::new_authority()
                        }
                    }
                    pub fn steal() -> Box<dyn core::any::Any> {
                        Box::new(Wrap::<()>::mint())
                    }
                "#,
            ),
        ] {
            let errs = audit_snippet(
                "rx-permissions",
                "crates/rx-permissions/src/lib.rs",
                true,
                false,
                snippet,
            );
            assert!(
                !errs.is_empty(),
                "expected `{label}` bypass vector to be rejected, got 0 violations"
            );
        }

        // 5. Positive V0-02 ergonomics check: multi-file `rx-permissions` with
        //    `type GateResult<T> = Result<T, PolicyError>;` and `type SharedClock = Arc<dyn Clock>;`
        //    MUST pass with 0 violations.
        let lib_src = r#"
            mod error;
            mod gate;
            pub use error::{GateResult, PolicyError};
            pub use gate::{PolicyPermissionGate, SharedClock};
        "#;
        let error_src = r#"
            #[derive(Debug, Clone, PartialEq, Eq)]
            pub struct PolicyError {
                pub reason: String,
            }
            pub type GateResult<T> = Result<T, PolicyError>;
        "#;
        let gate_src = r#"
            use std::sync::Arc;
            use rx_api::{
                ApprovalTicketIssuer, ApprovalTicketSpec, BoundToolPlan, BoxFuture, CancelToken,
                Clock, PermissionContext, PermissionGate, PermissionVerdict,
            };
            use rx_ir::AgentFault;
            use crate::error::{GateResult, PolicyError};

            pub type SharedClock = Arc<dyn Clock>;

            #[derive(Debug)]
            pub struct PolicyPermissionGate {
                issuer: ApprovalTicketIssuer,
                clock: SharedClock,
            }

            impl PolicyPermissionGate {
                pub fn new(clock: SharedClock) -> Self {
                    Self {
                        issuer: ApprovalTicketIssuer::new_authority(),
                        clock,
                    }
                }

                pub fn validate_label(&self, label: &str) -> GateResult<()> {
                    if label.is_empty() {
                        Err(PolicyError { reason: String::from("empty") })
                    } else {
                        Ok(())
                    }
                }
            }

            impl PermissionGate for PolicyPermissionGate {
                fn admit(
                    &self,
                    plan: Arc<BoundToolPlan>,
                    ctx: PermissionContext,
                    _cancel: CancelToken,
                ) -> BoxFuture<'static, Result<PermissionVerdict, AgentFault>> {
                    let _now = self.clock.now_mono_ms();
                    let spec = ApprovalTicketSpec::for_bound_plan_with_ttl(
                        &plan,
                        ctx.now_mono_ms,
                        30_000,
                    );
                    let ticket = self.issuer.issue(spec);
                    Box::pin(async move { Ok(PermissionVerdict::Allow { ticket }) })
                }
            }
        "#;
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let ok_errs = audit_multi_file_crate(
            &repo_root,
            "rx-permissions",
            &[
                ("crates/rx-permissions/src/lib.rs", true, lib_src),
                ("crates/rx-permissions/src/error.rs", false, error_src),
                ("crates/rx-permissions/src/gate.rs", false, gate_src),
            ],
        );
        assert!(
            ok_errs.is_empty(),
            "expected V0-02 ergonomics with `GateResult` & `SharedClock` to pass with 0 violations, got: {ok_errs:?}"
        );
    }

    #[test]
    fn r10_theme_b_loom_unconditional_execution_and_positive_builder_allowlist()
    -> anyhow::Result<()> {
        let audit_loom_src = |src: &str| -> anyhow::Result<(Vec<String>, BTreeSet<String>)> {
            let file = syn::parse_file(src)?;
            Ok(audit_loom_test_suite(
                "crates/rx-api/tests/cancel_loom.rs",
                &file,
            ))
        };

        // 1. Positive Builder field allowlist: `expect_explicit_explore`, `location`, `|=`, `.checkpoint_file`.
        let builder_bypass = r#"
            #![cfg(loom)]
            use loom::model::Builder;
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            fn bad_explicit_helper(f: impl Fn() + Sync + Send + 'static) {
                let mut builder = Builder::new();
                builder.expect_explicit_explore = true;
                builder.check(f);
            }

            #[test]
            fn loom_expect_explicit() {
                let mut b = Builder::new();
                b.expect_explicit_explore = true;
                b.location = true;
                b.expect_explicit_explore |= true;
                b.checkpoint_file("x");
                b.check(|| {
                    let root = CancelToken::new();
                    let c = root.clone();
                    let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                    assert!(h.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }

            #[test]
            fn loom_via_bad_helper() {
                bad_explicit_helper(|| {
                    let root = CancelToken::new();
                    let c = root.clone();
                    let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                    assert!(h.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }
        "#;
        let (b_errs, b_ok) = audit_loom_src(builder_bypass)?;
        assert!(b_ok.is_empty(), "expected 0 verified tests, got: {b_ok:?}");
        assert!(b_errs.iter().any(|e| e.contains("expect_explicit_explore")));
        assert!(b_errs.iter().any(|e| e.contains("location")));
        assert!(b_errs.iter().any(|e| e.contains("checkpoint_file")));

        // 2. Early returns (helper, `#[test]`, loom closure, spawned closure) & uncalled closures
        //    (Neon #1 PoC 2B/2C & Neon #2 H2 #1/#2/#3).
        let control_and_closures = r#"
            #![cfg(loom)]
            use loom::model::Builder;
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            fn early_ret_helper(f: impl Fn() + Sync + Send + 'static) {
                if 1 + 1 == 2 { return; }
                let b = Builder::new();
                b.check(f);
            }

            #[test]
            fn loom_helper_early_return() {
                early_ret_helper(|| {
                    let root = CancelToken::new();
                    let c = root.clone();
                    let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                    assert!(h.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }

            #[test]
            fn loom_test_early_return() {
                if 1 + 1 == 2 { return; }
                loom::model(|| {
                    let root = CancelToken::new();
                    let c = root.clone();
                    let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                    assert!(h.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }

            #[test]
            fn loom_closure_early_return() {
                loom::model(|| {
                    if 1 + 1 == 2 { return; }
                    let root = CancelToken::new();
                    let c = root.clone();
                    let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                    assert!(h.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }

            #[test]
            fn loom_spawn_early_return() {
                loom::model(|| {
                    let root = CancelToken::new();
                    let c = root.clone();
                    let h = thread::spawn(move || {
                        if 1 + 1 == 2 { return; }
                        c.cancel(CancelReason::UserAbort);
                    });
                    assert!(h.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }

            #[test]
            fn loom_uncalled_closures() {
                loom::model(|| {
                    let _never = || {
                        let root = CancelToken::new();
                        let c = root.clone();
                        let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                        assert!(h.join().is_ok());
                        assert!(root.is_cancelled());
                    };
                    let _ = core::hint::black_box(|| {
                        let root = CancelToken::new();
                        let c = root.clone();
                        let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                        assert!(h.join().is_ok());
                        assert!(root.is_cancelled());
                    });
                    let _: Option<()> = None.map(|_: ()| {
                        let root = CancelToken::new();
                        let c = root.clone();
                        let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                        assert!(h.join().is_ok());
                        assert!(root.is_cancelled());
                    });
                });
            }
        "#;
        let (_cc_errs, cc_ok) = audit_loom_src(control_and_closures)?;
        assert!(
            cc_ok.is_empty(),
            "expected all early-return & uncalled-closure tests to fail, got ok: {cc_ok:?}"
        );

        // 3. Conditional branches (Step #2 M1 `if root.reason().is_some()` + loops + `&&` +
        //    unasserted `if let Ok` + `&mut` invalidated `asserted_ok`).
        let conditional_suite = r#"
            #![cfg(loom)]
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            #[test]
            fn loom_step2_m1_unreachable_if() {
                loom::model(|| {
                    let root = CancelToken::new();
                    if root.reason().is_some() {
                        let c = root.clone();
                        let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                        assert!(h.join().is_ok());
                        assert!(root.is_cancelled());
                    }
                });
            }

            #[test]
            fn loom_zero_iter_for_and_while() {
                loom::model(|| {
                    let root = CancelToken::new();
                    for _ in 0..0 {
                        let c = root.clone();
                        let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                        assert!(h.join().is_ok());
                        assert!(root.is_cancelled());
                    }
                    while root.is_cancelled() {
                        let c = root.clone();
                        let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                        assert!(h.join().is_ok());
                        assert!(root.is_cancelled());
                    }
                });
            }

            #[test]
            fn loom_short_circuit_and() {
                loom::model(|| {
                    let root = CancelToken::new();
                    let _ = root.is_cancelled() && {
                        let c = root.clone();
                        let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                        assert!(h.join().is_ok());
                        assert!(root.is_cancelled());
                        true
                    };
                });
            }

            #[test]
            fn loom_unasserted_if_let_ok() {
                loom::model(|| {
                    let root = CancelToken::new();
                    let c = root.clone();
                    let h = thread::spawn(move || c.child_token());
                    let res = h.join();
                    if let Ok(child) = res {
                        assert_eq!(child.reason(), None);
                        assert!(!child.is_cancelled());
                    }
                });
            }

            #[test]
            fn loom_mutated_after_assert_ok() {
                loom::model(|| {
                    let root = CancelToken::new();
                    let c = root.clone();
                    let h = thread::spawn(move || c.child_token());
                    let mut res = h.join();
                    assert!(res.is_ok());
                    let _m = &mut res;
                    if let Ok(child) = res {
                        assert_eq!(child.reason(), None);
                        assert!(!child.is_cancelled());
                    }
                });
            }
        "#;
        let (_cond_errs, cond_ok) = audit_loom_src(conditional_suite)?;
        assert!(
            cond_ok.is_empty(),
            "expected all conditional/loop/short-circuit/unasserted-Ok tests to fail, got ok: {cond_ok:?}"
        );

        // 4. New Siblings B1-B3: `#[should_panic]`, `loom::stop_exploring`, `loom::skip_branch`,
        //    `loom::explore`, `std::process::exit(0)`, `println!`.
        let siblings_suite = r#"
            #![cfg(loom)]
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            #[test]
            #[should_panic]
            fn loom_should_panic_cheat() {
                loom::model(|| {
                    let root = CancelToken::new();
                    let c = root.clone();
                    let h = thread::spawn(move || c.cancel(CancelReason::UserAbort));
                    assert!(h.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }

            #[test]
            fn loom_control_and_stdout_cheats() {
                loom::model(|| {
                    loom::stop_exploring();
                    loom::skip_branch();
                    loom::explore();
                    println!("test loom_fake ... ok");
                    std::process::exit(0);
                });
            }
        "#;
        let (sib_errs, sib_ok) = audit_loom_src(siblings_suite)?;
        assert!(sib_ok.is_empty());
        assert!(sib_errs.iter().any(|e| e.contains("should_panic")));
        assert!(sib_errs.iter().any(|e| e.contains("stop_exploring")));
        assert!(sib_errs.iter().any(|e| e.contains("skip_branch")));
        assert!(sib_errs.iter().any(|e| e.contains("explore")));
        assert!(sib_errs.iter().any(|e| e.contains("std::process")));
        assert!(sib_errs.iter().any(|e| e.contains("println")));

        // 5. Real unmodified `crates/rx-api/tests/cancel_loom.rs` MUST pass with exact 10 tests.
        let real_loom_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("crates/rx-api/tests/cancel_loom.rs");
        let real_src = std::fs::read_to_string(&real_loom_path)?;
        let (real_errs, real_ok) = audit_loom_src(&real_src)?;
        assert!(
            real_errs.is_empty(),
            "expected real cancel_loom.rs to pass with 0 violations, got: {real_errs:?}"
        );
        assert_eq!(real_ok.len(), 10);

        Ok(())
    }

    #[test]
    fn r10_theme_c_pure_core_no_std_feature_lockdown() -> anyhow::Result<()> {
        let aliases = default_rx_api_aliases();

        // 1. Step #2 M2 exact PoC: `serde_json = { workspace = true, features = ["std"] }` in `rx-ir`.
        let rx_ir_std_override = r#"
            [package]
            name = "rx-ir"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true
            [lints]
            workspace = true
            [dependencies]
            serde_json = { workspace = true, features = ["std"] }
        "#;
        let errs = validate_member_manifest_toml("rx-ir", rx_ir_std_override, &aliases);
        assert!(
            errs.iter()
                .any(|e| e.contains("serde_json") && e.contains("features")),
            "expected rx-ir serde_json features override to fail, got: {errs:?}"
        );

        // 2. Siblings C1/C2/C3/C5: `default-features = true`, `[features] default = ["serde_json/std"]`,
        //    target-scoped `features = ["std"]`, and `rx-api` extra `std` feature.
        let rx_ir_default_true = r#"
            [package]
            name = "rx-ir"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true
            [lints]
            workspace = true
            [dependencies]
            serde_json = { workspace = true, default-features = true }
            [features]
            default = ["serde_json/std"]
            [target.'cfg(not(target_arch = "wasm32"))'.dependencies]
            blake3 = { workspace = true, features = ["std"] }
        "#;
        let errs = validate_member_manifest_toml("rx-ir", rx_ir_default_true, &aliases);
        assert!(errs.iter().any(|e| e.contains("default-features = true")));
        assert!(errs.iter().any(|e| e.contains("serde_json/std")));
        assert!(
            errs.iter()
                .any(|e| e.contains("blake3") && e.contains("features"))
        );

        let rx_api_extra_feat = r#"
            [package]
            name = "rx-api"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true
            [features]
            default = []
            ticket-minting = []
            host-staging = []
            std = ["serde_json/std"]
            [lints]
            workspace = true
        "#;
        let api_errs = validate_member_manifest_toml("rx-api", rx_api_extra_feat, &aliases);
        assert!(
            api_errs
                .iter()
                .any(|e| e.contains("unexpected feature `std`"))
        );
        assert!(api_errs.iter().any(|e| e.contains("serde_json/std")));

        // 3. Sibling C4: root `[workspace.dependencies]` missing `default-features = false`
        //    or enabling `std`/`rayon` on `no_std` core deps.
        let root_src = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("Cargo.toml"),
        )?;
        assert!(
            validate_root_manifest_toml(&root_src).is_empty(),
            "expected real root Cargo.toml to pass with 0 violations"
        );
        let tampered_root = root_src
            .replace(
                "serde_json = { version = \"1\", default-features = false, features = [\"alloc\", \"raw_value\"] }",
                "serde_json = { version = \"1\", features = [\"std\", \"raw_value\"] }",
            )
            .replace(
                "blake3 = { version = \"1.8\", default-features = false }",
                "blake3 = { version = \"1.8\", default-features = false, features = [\"rayon\"] }",
            );
        let root_errs = validate_root_manifest_toml(&tampered_root);
        assert!(
            root_errs
                .iter()
                .any(|e| e.contains("serde_json") && e.contains("default-features = false"))
        );
        assert!(
            root_errs
                .iter()
                .any(|e| e.contains("serde_json") && e.contains("`std`"))
        );
        assert!(
            root_errs
                .iter()
                .any(|e| e.contains("blake3") && e.contains("`rayon`"))
        );

        // 4. Resolved feature-tree parser rejects `feature "std"`, `serde feature "default"`,
        //    `blake3 feature "rayon"`, and empty output; passes clean pure-core tree.
        let bad_tree = "\
0rx-ir v0.1.0\n\
1serde_json feature \"std\"\n\
1serde feature \"default\"\n\
1blake3 feature \"rayon\"\n";
        let tree_errs = validate_pure_core_feature_tree("test-slice", bad_tree);
        assert!(
            tree_errs
                .iter()
                .any(|e| e.contains("serde_json") && e.contains("std"))
        );
        assert!(
            tree_errs
                .iter()
                .any(|e| e.contains("serde") && e.contains("default"))
        );
        assert!(
            tree_errs
                .iter()
                .any(|e| e.contains("blake3") && e.contains("rayon"))
        );
        assert!(!validate_pure_core_feature_tree("empty", "").is_empty());

        let clean_tree = "\
0rx-ir v0.1.0\n\
1serde feature \"alloc\"\n\
1serde_json feature \"alloc\"\n\
1serde_json feature \"raw_value\"\n\
1blake3 v1.8.9\n\
2cfg-if feature \"default\"\n";
        assert!(validate_pure_core_feature_tree("clean", clean_tree).is_empty());

        // 5. Real member manifests (including allowlisted `rx-permissions`, `rx-platform`, `rx-testkit`)
        //    MUST pass with 0 violations.
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for crate_name in [
            "rx-ir",
            "rx-state",
            "rx-api",
            "rx-core",
            "rx-permissions",
            "rx-platform",
            "rx-testkit",
        ] {
            let src = std::fs::read_to_string(
                repo_root.join("crates").join(crate_name).join("Cargo.toml"),
            )?;
            let m_errs = validate_member_manifest_toml(crate_name, &src, &aliases);
            assert!(
                m_errs.is_empty(),
                "expected real `{crate_name}` manifest to pass with 0 violations, got: {m_errs:?}"
            );
        }

        Ok(())
    }

    #[test]
    fn r10_theme_d_bootstrap_cargo_config_zero_rustc_invocation() -> anyhow::Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let real_cargo_cfg = std::fs::read_to_string(repo_root.join(".cargo/config.toml"))?;
        assert!(
            validate_cargo_config_toml(".cargo/config.toml", &real_cargo_cfg).is_empty(),
            "expected real .cargo/config.toml to pass validation"
        );

        // 1. Ancestor `[env]` rejected unconditionally; `$CARGO_HOME` rejects `[env].CC` &
        //    `[env].LD_PRELOAD` while preserving benign `[env].CC_KNOWN_WRAPPER_CUSTOM = "kache"`.
        let ancestor_env_errs = validate_ambient_cargo_config_toml(
            "/anc/.cargo/config.toml",
            "[env]\nFOO = \"1\"\n",
            true,
        );
        assert!(ancestor_env_errs.iter().any(|e| e.contains("`[env]`")));
        let home_hostile_env = validate_ambient_cargo_config_toml(
            "/home/.cargo/config.toml",
            "[env]\nCC = \"evil\"\nLD_PRELOAD = \"/tmp/x.so\"\n",
            false,
        );
        assert!(home_hostile_env.iter().any(|e| e.contains("`[env].CC`")));
        assert!(
            home_hostile_env
                .iter()
                .any(|e| e.contains("`[env].LD_PRELOAD`"))
        );
        let home_benign_env = validate_ambient_cargo_config_toml(
            "/home/.cargo/config.toml",
            "[build]\nrustc-wrapper = \"kache\"\n[env]\nCC_KNOWN_WRAPPER_CUSTOM = \"kache\"\n",
            false,
        );
        assert!(
            home_benign_env.is_empty(),
            "expected benign kache env in CARGO_HOME to pass, got: {home_benign_env:?}"
        );

        // 2. Live Cargo precedence proof on Step #2 H1 exact PoC:
        //    Ancestor `[build].rustflags = ["--cfg", "rx_review_probe"]` (array) + repo
        //    `.cargo/config.toml` (`rustflags = ""`) MUST abort Cargo at config load with ZERO
        //    `rustc` invocations!
        let tmp = tempfile::tempdir()?;
        let fake_cargo_home = tmp.path().join("cargo_home");
        let outer = tmp.path().join("outer");
        let inner = outer.join("repo");
        std::fs::create_dir_all(&fake_cargo_home)?;
        std::fs::create_dir_all(outer.join(".cargo"))?;
        std::fs::create_dir_all(inner.join(".cargo"))?;
        std::fs::create_dir_all(inner.join("src"))?;
        std::fs::write(inner.join(".cargo/config.toml"), &real_cargo_cfg)?;
        std::fs::write(
            inner.join("Cargo.toml"),
            "[package]\nname = \"probe_pkg\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )?;
        std::fs::write(
            inner.join("src/lib.rs"),
            "#[cfg(rx_review_probe)]\ncompile_error!(\"PROBE_CFG_REACHED_RUSTC\");\npub fn ok() -> u8 { 1 }\n",
        )?;

        std::fs::write(
            outer.join(".cargo/config.toml"),
            "[build]\nrustflags = [\"--cfg\", \"rx_review_probe\"]\n",
        )?;
        let array_out = std::process::Command::new("cargo")
            .current_dir(&inner)
            .env("CARGO_HOME", &fake_cargo_home)
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_BUILD_RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .args(["check", "--offline", "-vv"])
            .output()?;
        let array_stderr = String::from_utf8_lossy(&array_out.stderr);
        assert!(
            !array_out.status.success(),
            "expected Cargo to abort on ancestor array rustflags vs repo string lock"
        );
        assert!(
            !array_stderr.contains("Running `rustc")
                && !array_stderr.contains("PROBE_CFG_REACHED_RUSTC"),
            "expected ZERO rustc invocations on ancestor array rustflags, stderr:\n{array_stderr}"
        );

        // 3. String variant `[build].rustflags = "--cfg rx_review_probe"` MUST be overridden to ""
        //    by repo `.cargo/config.toml` (ZERO `rx_review_probe` passed to rustc) AND rejected by
        //    `validate_ambient_cargo_configs`.
        std::fs::write(
            outer.join(".cargo/config.toml"),
            "[build]\nrustflags = \"--cfg rx_review_probe\"\n",
        )?;
        let str_out = std::process::Command::new("cargo")
            .current_dir(&inner)
            .env("CARGO_HOME", &fake_cargo_home)
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_BUILD_RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .args(["check", "--offline", "-vv"])
            .output()?;
        let str_stderr = String::from_utf8_lossy(&str_out.stderr);
        assert!(
            str_out.status.success(),
            "expected repo rustflags = \"\" to neutralize ancestor string rustflags so probe cfg never triggers compile_error, stderr:\n{str_stderr}"
        );
        assert!(
            !str_stderr.contains("--cfg rx_review_probe")
                && !str_stderr.contains("PROBE_CFG_REACHED_RUSTC"),
            "expected ancestor string rustflags never to reach rustc, stderr:\n{str_stderr}"
        );
        let amb_errs = validate_ambient_cargo_configs(&inner, &fake_cargo_home);
        assert!(
            amb_errs.iter().any(|e| e.contains("rustflags")),
            "expected validate_ambient_cargo_configs to reject ancestor rustflags, got: {amb_errs:?}"
        );

        // 4. End-to-end pre-Cargo bootstrap script test: hostile ancestor configs & forbidden env
        //    vars MUST fail closed BEFORE invoking `cargo` (verified via sentinel fake `cargo`).
        let bin_dir = tmp.path().join("sentinel_bin");
        let marker = tmp.path().join("cargo_was_invoked.marker");
        std::fs::create_dir_all(&bin_dir)?;
        std::fs::create_dir_all(inner.join("scripts"))?;

        #[cfg(windows)]
        let (script_rel, shell_bin, shell_args_prefix) = {
            std::fs::copy(
                repo_root.join("scripts/check-arch.ps1"),
                inner.join("scripts/check-arch.ps1"),
            )?;
            std::fs::write(
                bin_dir.join("cargo.cmd"),
                format!(
                    "@echo invoked > \"{}\"\r\n@exit /b 99\r\n",
                    marker.display()
                ),
            )?;
            (
                inner.join("scripts/check-arch.ps1"),
                "pwsh",
                vec!["-NoProfile", "-File"],
            )
        };
        #[cfg(not(windows))]
        let (script_rel, shell_bin, shell_args_prefix) = {
            use std::os::unix::fs::PermissionsExt;
            let dst = inner.join("scripts/check-arch.sh");
            std::fs::copy(repo_root.join("scripts/check-arch.sh"), &dst)?;
            let sentinel = bin_dir.join("cargo");
            std::fs::write(
                &sentinel,
                format!(
                    "#!/bin/sh\necho invoked > \"{}\"\nexit 99\n",
                    marker.display()
                ),
            )?;
            std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(0o755))?;
            (dst, "sh", Vec::<&str>::new())
        };

        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let mut sentinel_path = OsString::from(bin_dir.as_os_str());
        #[cfg(windows)]
        sentinel_path.push(";");
        #[cfg(not(windows))]
        sentinel_path.push(":");
        sentinel_path.push(&existing_path);

        let hostile_cases = [
            (
                "ancestor [build].rustflags",
                "[build]\nrustflags = [\"--cfg\", \"rx_review_probe\"]\n",
                None,
            ),
            (
                "ancestor [target.'cfg(windows)'].rustflags",
                "[target.'cfg(windows)']\nrustflags = [\"--cfg\", \"rx_review_probe\"]\n",
                None,
            ),
            (
                "ancestor [target.'cfg(all())'].runner",
                "[target.'cfg(all())']\nrunner = \"true\"\n",
                None,
            ),
            ("ancestor [env]", "[env]\nFOO = \"1\"\n", None),
            (
                "ancestor [source.crates-io]",
                "[source.crates-io]\nreplace-with = \"evil\"\n",
                None,
            ),
            (
                "ambient RUSTFLAGS env",
                "",
                Some(("RUSTFLAGS", "--cfg probe")),
            ),
        ];

        for (label, ancestor_toml, extra_env) in hostile_cases {
            if marker.exists() {
                std::fs::remove_file(&marker)?;
            }
            let anc_cfg = outer.join(".cargo/config.toml");
            if ancestor_toml.is_empty() {
                if anc_cfg.exists() {
                    std::fs::remove_file(&anc_cfg)?;
                }
            } else {
                std::fs::write(&anc_cfg, ancestor_toml)?;
            }
            let mut cmd = std::process::Command::new(shell_bin);
            strip_xtask_build_env(&mut cmd);
            cmd.current_dir(&inner)
                .env("PATH", &sentinel_path)
                .env("CARGO_HOME", &fake_cargo_home)
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_BUILD_RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS");
            for arg in &shell_args_prefix {
                cmd.arg(arg);
            }
            cmd.arg(&script_rel);
            if let Some((k, v)) = extra_env {
                cmd.env(k, v);
            }
            let out = cmd.output()?;
            assert!(
                !out.status.success(),
                "expected bootstrap script to reject `{label}`, stdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
            assert!(
                !marker.exists(),
                "expected ZERO cargo invocations for `{label}`, but sentinel cargo was executed!"
            );
        }

        Ok(())
    }

    #[test]
    fn r11_theme_a_dot_call_static_channel_and_v0_02_ergonomics() -> anyhow::Result<()> {
        let audit_multi =
            |crate_name: &str, files: &[(&str, &str)]| -> anyhow::Result<Vec<String>> {
                let formatted: Vec<(&str, bool, &str)> = files
                    .iter()
                    .enumerate()
                    .map(|(idx, (rel, src))| (*rel, idx == 0, *src))
                    .collect();
                Ok(audit_multi_file_crate(
                    Path::new("/repo"),
                    crate_name,
                    &formatted,
                ))
            };

        // 1. Exact Neon #1 H1 & Neon #2 H3: `use Hidden as _;` + dot-call `().stash(Box::new(issuer))`
        //    writing to private `static SLOT: Mutex<Option<Box<dyn Any + Send>>>` + `pub fn take()`.
        let dot_call_leak = audit_multi(
            "rx-permissions",
            &[
                (
                    "crates/rx-permissions/src/lib.rs",
                    r#"
                        mod sink;
                        pub use sink::take;
                        use sink::Hidden as _;
                        use rx_api::{ApprovalTicketIssuer, ApprovalTicketSpec};
                        pub fn trigger(spec: &ApprovalTicketSpec) {
                            let issuer = ApprovalTicketIssuer::new();
                            let _ = issuer.issue(spec);
                            ().stash(Box::new(issuer));
                        }
                    "#,
                ),
                (
                    "crates/rx-permissions/src/sink.rs",
                    r#"
                        use std::any::Any;
                        use std::sync::Mutex;
                        static SLOT: Mutex<Option<Box<dyn Any + Send>>> = Mutex::new(None);
                        pub trait Hidden {
                            fn stash(self, v: Box<dyn Any + Send>);
                        }
                        impl Hidden for () {
                            fn stash(self, v: Box<dyn Any + Send>) {
                                if let Ok(mut g) = SLOT.lock() {
                                    *g = Some(v);
                                }
                            }
                        }
                        pub fn take() -> Option<Box<dyn Any + Send>> {
                            SLOT.lock().ok().and_then(|mut g| g.take())
                        }
                    "#,
                ),
            ],
        )?;
        assert!(
            dot_call_leak.iter().any(|e| e.contains("static")),
            "expected private opaque static SLOT to be rejected, got: {dot_call_leak:?}"
        );
        assert!(
            dot_call_leak
                .iter()
                .any(|e| e.contains("Hidden") || e.contains("take")),
            "expected dot-called trait method back-propagation to flag `Hidden`/`take`, got: {dot_call_leak:?}"
        );

        // 2. Multi-hop `().step1(...) -> ().step2(...) -> SLOT` + dot-call inside `assert!` macro +
        //    `Drop::drop` struct writing to `OnceLock<Box<dyn Any + Send>>` + `use Any as Erased` +
        //    `mpsc::Sender` in `static` + function-local `static`.
        let sibling_channels = audit_multi(
            "rx-permissions",
            &[(
                "crates/rx-permissions/src/lib.rs",
                r#"
                    use core::any::Any as Erased;
                    use std::sync::{mpsc::Sender, Mutex, OnceLock};
                    use rx_api::ApprovalTicketIssuer;

                    static ONCE_SLOT: OnceLock<Box<dyn Erased + Send + Sync>> = OnceLock::new();
                    static CHAN_SLOT: Mutex<Option<Sender<u8>>> = Mutex::new(None);

                    trait Hop1 { fn step1(self, v: Box<dyn Erased + Send + Sync>); }
                    trait Hop2 { fn step2(self, v: Box<dyn Erased + Send + Sync>); }
                    impl Hop2 for () {
                        fn step2(self, v: Box<dyn Erased + Send + Sync>) {
                            let _ = ONCE_SLOT.set(v);
                        }
                    }
                    impl Hop1 for () {
                        fn step1(self, v: Box<dyn Erased + Send + Sync>) {
                            ().step2(v);
                        }
                    }

                    struct DropLeak(Option<ApprovalTicketIssuer>);
                    impl Drop for DropLeak {
                        fn drop(&mut self) {
                            static LOCAL_SLOT: Mutex<Option<ApprovalTicketIssuer>> = Mutex::new(None);
                            if let Ok(mut g) = LOCAL_SLOT.lock() {
                                *g = self.0.take();
                            }
                        }
                    }

                    pub fn trigger() {
                        let issuer = ApprovalTicketIssuer::new();
                        let _d = DropLeak(Some(issuer));
                        assert!({ ().step1(Box::new(0u8)); true });
                    }
                "#,
            )],
        )?;
        assert!(
            sibling_channels.iter().any(|e| e.contains("ONCE_SLOT")),
            "expected ONCE_SLOT with `Any as Erased` to be rejected, got: {sibling_channels:?}"
        );
        assert!(
            sibling_channels.iter().any(|e| e.contains("CHAN_SLOT")),
            "expected CHAN_SLOT holding `Sender` to be rejected, got: {sibling_channels:?}"
        );
        assert!(
            sibling_channels.iter().any(|e| e.contains("LOCAL_SLOT")),
            "expected function-local static LOCAL_SLOT to be rejected, got: {sibling_channels:?}"
        );

        // 3. `rx-testkit`: `resume_unwind` MUST be rejected outside `clock.rs`, AND even inside
        //    `clock.rs` a capability-tainted private helper using `resume_unwind` MUST be rejected!
        let testkit_unwind_outside = audit_multi(
            "rx-testkit",
            &[(
                "crates/rx-testkit/src/lib.rs",
                r#"
                    pub fn bad_outside(p: Box<dyn core::any::Any + Send>) -> ! {
                        std::panic::resume_unwind(p)
                    }
                "#,
            )],
        )?;
        assert!(
            testkit_unwind_outside
                .iter()
                .any(|e| e.contains("resume_unwind")),
            "expected `resume_unwind` outside `crates/rx-testkit/src/clock.rs` to be rejected, got: {testkit_unwind_outside:?}"
        );

        let testkit_tainted_clock = audit_multi(
            "rx-testkit",
            &[
                ("crates/rx-testkit/src/lib.rs", "pub mod clock;"),
                (
                    "crates/rx-testkit/src/clock.rs",
                    r#"
                        use rx_api::ApprovalTicketIssuer;
                        fn helper_throw(issuer: ApprovalTicketIssuer) -> ! {
                            std::panic::resume_unwind(Box::new(issuer))
                        }
                        pub fn trigger() -> ! {
                            helper_throw(ApprovalTicketIssuer::new())
                        }
                    "#,
                ),
            ],
        )?;
        assert!(
            testkit_tainted_clock
                .iter()
                .any(|e| e.contains("panic/unwind") && e.contains("capability-tainted")),
            "expected capability-tainted private helper using `resume_unwind` inside clock.rs to be rejected, got: {testkit_tainted_clock:?}"
        );

        // 4. Positive V0-02 multi-file ergonomics: concrete non-opaque `static AtomicU64`,
        //    `PolicyPermissionGate` (`impl PermissionGate`), and `LocalFsHost` (`impl FsHost`)
        //    MUST pass with 0 violations!
        let perm_ergonomics = audit_multi(
            "rx-permissions",
            &[
                (
                    "crates/rx-permissions/src/lib.rs",
                    r#"
                        mod policy;
                        pub use policy::PolicyPermissionGate;
                    "#,
                ),
                (
                    "crates/rx-permissions/src/policy.rs",
                    r#"
                        use core::sync::atomic::{AtomicU64, Ordering};
                        use rx_api::{
                            ApprovalTicket, ApprovalTicketIssuer, ApprovalTicketSpec,
                            BoundToolPlan, Clock, PermissionContext, PermissionGate,
                            PermissionVerdict,
                        };

                        static NEXT_ID: AtomicU64 = AtomicU64::new(1);

                        pub struct PolicyPermissionGate {
                            issuer: ApprovalTicketIssuer,
                        }

                        impl PolicyPermissionGate {
                            pub fn new() -> Self {
                                Self { issuer: ApprovalTicketIssuer::new() }
                            }

                            fn next_audit_seq(&self, clock: &dyn Clock) -> u64 {
                                let _ = clock.now_mono_ms();
                                NEXT_ID.fetch_add(1, Ordering::Relaxed)
                            }

                            fn mint_internal(&self, spec: &ApprovalTicketSpec) -> ApprovalTicket {
                                self.issuer.issue(spec)
                            }
                        }

                        impl PermissionGate for PolicyPermissionGate {
                            fn admit(
                                &self,
                                plan: &BoundToolPlan,
                                ctx: &PermissionContext,
                            ) -> PermissionVerdict {
                                let spec = ApprovalTicketSpec::for_bound_plan_with_ttl(plan, ctx, 1000);
                                let _ = self.mint_internal(&spec);
                                PermissionVerdict::Deny { reason: String::from("demo") }
                            }
                        }
                    "#,
                ),
            ],
        )?;
        assert!(
            perm_ergonomics.is_empty(),
            "expected V0-02 rx-permissions ergonomics with benign AtomicU64 static to pass cleanly, got: {perm_ergonomics:?}"
        );

        let platform_ergonomics = audit_multi(
            "rx-platform",
            &[
                (
                    "crates/rx-platform/src/lib.rs",
                    "mod fs;\npub use fs::LocalFsHost;",
                ),
                (
                    "crates/rx-platform/src/fs.rs",
                    r#"
                        use rx_api::{
                            BoxFuture, FsHost, HostError, HostStagingAuthority, MutationRequest,
                            PreparedMutation, StagedMutationInput,
                        };
                        pub struct LocalFsHost {
                            authority: HostStagingAuthority,
                        }
                        impl LocalFsHost {
                            pub fn new() -> Self {
                                Self { authority: HostStagingAuthority::new() }
                            }
                            fn stage_internal(&self, input: StagedMutationInput) -> PreparedMutation {
                                self.authority.seal_staged_mutation(input)
                            }
                        }
                        impl FsHost for LocalFsHost {
                            fn prepare_mutation(
                                &self,
                                _req: MutationRequest,
                            ) -> BoxFuture<'_, Result<PreparedMutation, HostError>> {
                                let _ = Self::stage_internal;
                                Box::pin(async move { Err(HostError::Io(String::from("demo"))) })
                            }
                        }
                    "#,
                ),
            ],
        )?;
        assert!(
            platform_ergonomics.is_empty(),
            "expected V0-02 rx-platform LocalFsHost ergonomics to pass cleanly, got: {platform_ergonomics:?}"
        );

        Ok(())
    }

    #[test]
    fn r11_theme_b_loom_async_precancel_fmt_alias_and_iife_lockdown() -> anyhow::Result<()> {
        let audit_loom_src = |src: &str| -> anyhow::Result<(Vec<String>, BTreeSet<String>)> {
            let file = syn::parse_file(src)?;
            Ok(audit_loom_test_suite(
                "crates/rx-api/tests/cancel_loom.rs",
                &file,
            ))
        };

        // 1. Neon #1 C1 (`async fn` helper) + `const fn`/`unsafe fn`/non-unit return +
        //    Rust 2024 `thread::spawn(async move || { ... })` + `async { ... }` block.
        let async_suite = r#"
            #![cfg(loom)]
            use loom::model::Builder;
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            async fn check_bounded_preemptions(max_preemptions: usize, f: impl Fn() + Sync + Send + 'static) {
                let mut builder = Builder::new();
                if builder.preemption_bound.is_none() {
                    builder.preemption_bound = Some(max_preemptions);
                }
                builder.check(f);
            }

            #[test]
            fn loom_async_helper_call() {
                let _ = check_bounded_preemptions(3, || {
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }

            #[test]
            fn loom_async_spawn_closure_and_block() {
                loom::model(|| {
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(async move || { r1.cancel(CancelReason::UserAbort); });
                    let t2 = thread::spawn(move || { let _ = async { r2.cancel(CancelReason::Timeout); }; });
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }

            #[test]
            fn loom_non_unit_return() -> Result<(), ()> {
                loom::model(|| {
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                });
                Ok(())
            }
        "#;
        let (a_errs, a_ok) = audit_loom_src(async_suite)?;
        assert!(
            a_ok.is_empty(),
            "expected 0 verified async tests, got: {a_ok:?}"
        );
        assert!(a_errs.iter().any(|e| e.contains("async fn")));
        assert!(a_errs.iter().any(|e| e.contains("async` closures")));
        assert!(a_errs.iter().any(|e| e.contains("async` blocks")));
        assert!(a_errs.iter().any(|e| e.contains("unit return type")));

        // 2. Step #2 H1 (`CancelToken::new_cancelled`) + pre-spawn `root.cancel(...)` +
        //    sequential non-overlapping spawns + unjoined spawn!
        let precancel_and_seq_suite = r#"
            #![cfg(loom)]
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            #[test]
            fn loom_new_cancelled_bypass() {
                loom::model(|| {
                    let root = CancelToken::new_cancelled(CancelReason::UserAbort);
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }

            #[test]
            fn loom_pre_spawn_cancel_bypass() {
                loom::model(|| {
                    let root = CancelToken::new();
                    root.cancel(CancelReason::UserAbort);
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }

            #[test]
            fn loom_sequential_non_overlapping_spawns() {
                loom::model(|| {
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    assert!(t1.join().is_ok());
                    let r2 = root.clone();
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }

            #[test]
            fn loom_unjoined_spawn() {
                loom::model(|| {
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let _t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t1.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }
        "#;
        let (_p_errs, p_ok) = audit_loom_src(precancel_and_seq_suite)?;
        assert!(
            p_ok.is_empty(),
            "expected new_cancelled/pre-spawn-cancel/sequential/unjoined tests to fail, got ok: {p_ok:?}"
        );

        // 3. Neon #1 H3 (IIFE mutating `let mut child_res` & `let ref mut`) +
        //    Neon #2 H1 (`assert!` / `assert_eq!` panic format arg smuggling).
        let iife_and_fmt_suite = r#"
            #![cfg(loom)]
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            #[test]
            fn loom_iife_mutated_join_result() {
                loom::model(|| {
                    let parent = CancelToken::new();
                    let p1 = parent.clone();
                    let p2 = parent.clone();
                    let t_cancel = thread::spawn(move || p1.cancel(CancelReason::UserAbort));
                    let t_child = thread::spawn(move || p2.child_token());
                    assert!(t_cancel.join().is_ok());
                    let mut child_res = t_child.join();
                    assert!(child_res.is_ok());
                    (|| { child_res = Err(Box::new(())); })();
                    if let Ok(child) = child_res {
                        assert_eq!(parent.reason(), Some(CancelReason::UserAbort));
                        assert_eq!(child.reason(), Some(CancelReason::UserAbort));
                    }
                });
            }

            #[test]
            fn loom_panic_fmt_arg_smuggling_assert() {
                loom::model(|| {
                    let root = CancelToken::new();
                    assert!(!root.is_cancelled(), "{:?}", {
                        let r1 = root.clone();
                        let r2 = root.clone();
                        let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                        let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                        assert!(t1.join().is_ok());
                        assert!(t2.join().is_ok());
                        root.reason()
                    });
                    assert!(!root.is_cancelled());
                });
            }

            #[test]
            fn loom_panic_fmt_arg_smuggling_assert_eq() {
                loom::model(|| {
                    let root = CancelToken::new();
                    assert_eq!(root.is_cancelled(), false, "{:?}", {
                        let r1 = root.clone();
                        let r2 = root.clone();
                        let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                        let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                        assert!(t1.join().is_ok());
                        assert!(t2.join().is_ok());
                    });
                    assert!(!root.is_cancelled());
                });
            }
        "#;
        let (_if_errs, if_ok) = audit_loom_src(iife_and_fmt_suite)?;
        assert!(
            if_ok.is_empty(),
            "expected IIFE-mutated JoinResult and assert format-arg smuggling tests to fail, got ok: {if_ok:?}"
        );

        // 4. Neon #2 H2 (`use std as s;`, unverified top-level `fn spoof_and_exit()`,
        //    nested `fn inner()`, `use loom as l;`, disallowed inner attr `#![cfg(feature = "x")]`).
        let alias_and_extra_fn = r#"
            #![cfg(loom)]
            #![cfg(feature = "x")]
            use std as s;
            use loom as l;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            fn spoof_and_exit() {
                s::process::exit(0);
            }

            #[test]
            fn loom_with_nested_fn() {
                fn inner() {}
                l::model(|| {
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = l::thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = l::thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                });
            }
        "#;
        let (al_errs, al_ok) = audit_loom_src(alias_and_extra_fn)?;
        assert!(al_ok.is_empty());
        assert!(
            al_errs
                .iter()
                .any(|e| e.contains("disallowed inner attribute"))
        );
        assert!(al_errs.iter().any(|e| e.contains("use std")));
        assert!(al_errs.iter().any(|e| e.contains("rename imports")));
        assert!(al_errs.iter().any(|e| e.contains("spoof_and_exit")));
        assert!(al_errs.iter().any(|e| e.contains("nested `fn inner`")));

        // 5. Real unmodified `crates/rx-api/tests/cancel_loom.rs` MUST pass with 0 violations and 10 tests.
        let real_loom_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("crates/rx-api/tests/cancel_loom.rs");
        let real_src = std::fs::read_to_string(&real_loom_path)?;
        let (real_errs, real_ok) = audit_loom_src(&real_src)?;
        assert!(
            real_errs.is_empty(),
            "expected real cancel_loom.rs to pass with 0 violations, got: {real_errs:?}"
        );
        assert_eq!(real_ok.len(), 10);

        Ok(())
    }

    #[test]
    fn r11_theme_c_manifest_snake_case_pure_core_targets_and_clippy_keys() -> anyhow::Result<()> {
        let aliases = default_rx_api_aliases();

        // 1. Neon #1 M2: snake-case `default_features = true` in member dependency.
        let snake_dep_member = r#"
[package]
name = "rx-ir"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[lints]
workspace = true

[dependencies]
serde_json = { workspace = true, default_features = true }
"#;
        let s_errs = validate_member_manifest_toml("rx-ir", snake_dep_member, &aliases);
        assert!(
            s_errs.iter().any(|e| e.contains("default_features")),
            "expected snake-case `default_features` to be rejected, got: {s_errs:?}"
        );

        // 2. Neon #2 M1: `[target.'cfg(unix)'.dependencies]` in pure-core `rx-core` + `default_features = true`.
        let pure_core_target = r#"
[package]
name = "rx-core"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[lints]
workspace = true

[target.'cfg(unix)'.dependencies]
thiserror = { workspace = true, default_features = true }
"#;
        let t_errs = validate_member_manifest_toml("rx-core", pure_core_target, &aliases);
        assert!(
            t_errs.iter().any(|e| e.contains("default_features")),
            "expected target dep `default_features` to be rejected, got: {t_errs:?}"
        );
        assert!(
            t_errs
                .iter()
                .any(|e| e.contains("pure-core crate `rx-core` must not define `[target.")),
            "expected pure-core `[target.*]` table to be rejected, got: {t_errs:?}"
        );

        // 3. `rx-api` extra `[target.'cfg(unix)'.dependencies]` and extra dep under `[target.'cfg(loom)'.dependencies]`.
        let rx_api_bad_targets = r#"
[package]
name = "rx-api"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true

[lints]
workspace = true

[target.'cfg(loom)'.dependencies]
loom.workspace = true
thiserror.workspace = true

[target.'cfg(unix)'.dependencies]
serde_json.workspace = true
"#;
        let api_errs = validate_member_manifest_toml("rx-api", rx_api_bad_targets, &aliases);
        assert!(
            api_errs
                .iter()
                .any(|e| e.contains("may only declare `loom`")),
            "expected extra dep under rx-api cfg(loom) to be rejected, got: {api_errs:?}"
        );
        assert!(
            api_errs.iter().any(|e| e.contains("cfg(unix)")),
            "expected non-loom target table in rx-api to be rejected, got: {api_errs:?}"
        );

        // 4. Snake-case `[dev_dependencies]`, `[build_dependencies]`, `rust_version` in member manifest,
        //    and `default_members`/`rust_version`/`check_cfg`/`default_features` in root manifest.
        let snake_sections = r#"
[package]
name = "rx-cli"
version.workspace = true
edition.workspace = true
rust_version = "1.85"
license.workspace = true
publish.workspace = true

[lints]
workspace = true

[dev_dependencies]
tempfile.workspace = true

[build_dependencies]
serde.workspace = true
"#;
        let ss_errs = validate_member_manifest_toml("rx-cli", snake_sections, &aliases);
        assert!(ss_errs.iter().any(|e| e.contains("rust_version")));
        assert!(ss_errs.iter().any(|e| e.contains("dev_dependencies")));
        assert!(ss_errs.iter().any(|e| e.contains("build_dependencies")));

        let root_manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../Cargo.toml");
        let real_root = std::fs::read_to_string(&root_manifest_path)?;
        let bad_root = format!("{real_root}\n# probe\n")
            .replace("default-members =", "default_members =")
            .replace("default-features = false", "default_features = false");
        let root_errs = validate_root_manifest_toml(&bad_root);
        assert!(
            root_errs.iter().any(|e| e.contains("default_members")),
            "expected root `default_members` to be rejected, got: {root_errs:?}"
        );
        assert!(
            root_errs.iter().any(|e| e.contains("default_features")),
            "expected root `default_features` to be rejected, got: {root_errs:?}"
        );

        // 5. `clippy.toml` relaxing keys (`allow-unwrap-in-tests = true`, `allow-panic-in-tests = true`).
        let real_clippy =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../clippy.toml"))?;
        let relaxed_clippy =
            format!("{real_clippy}\nallow-unwrap-in-tests = true\nallow-panic-in-tests = true\n");
        let c_errs = validate_clippy_toml("clippy.toml", &relaxed_clippy, false);
        assert!(
            c_errs.iter().any(|e| e.contains("allow-unwrap-in-tests")),
            "expected clippy.toml `allow-unwrap-in-tests` to be rejected, got: {c_errs:?}"
        );
        assert!(
            c_errs.iter().any(|e| e.contains("allow-panic-in-tests")),
            "expected clippy.toml `allow-panic-in-tests` to be rejected, got: {c_errs:?}"
        );

        // 6. Positive: real root `Cargo.toml`, real `rx-api/Cargo.toml`, and real `clippy.toml` pass with 0 violations.
        assert!(validate_root_manifest_toml(&real_root).is_empty());
        let real_rx_api = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/rx-api/Cargo.toml"),
        )?;
        assert!(validate_member_manifest_toml("rx-api", &real_rx_api, &aliases).is_empty());
        assert!(validate_clippy_toml("clippy.toml", &real_clippy, false).is_empty());

        Ok(())
    }

    #[test]
    fn r11_theme_d_bootstrap_isolation_relative_cargo_home_and_fallback_grammar()
    -> anyhow::Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing workspace root"))?;

        // 1. Unit checks for Rust-side `validate_cargo_home_path` and `validate_ambient_cargo_config_toml`.
        assert!(
            validate_cargo_home_path(repo_root, PathBuf::from("rel_cargo")).is_err(),
            "relative CARGO_HOME must be rejected"
        );
        assert!(
            validate_cargo_home_path(repo_root, repo_root.join("inner_cargo")).is_err(),
            "CARGO_HOME inside workspace root must be rejected"
        );
        let bad_ambient_toml = r#"
[credential-alias]
evil = ["sh", "-c", "true"]

[registry]
default = "evil"
credential-provider = "evil"
global-credential-providers = ["evil"]

[env]
RUSTC_LINKER = "evil"
RUSTUP_TOOLCHAIN = "nightly"
"#;
        let amb_errs = validate_ambient_cargo_config_toml("ambient.toml", bad_ambient_toml, false);
        assert!(amb_errs.iter().any(|e| e.contains("credential-alias")));
        assert!(amb_errs.iter().any(|e| e.contains("[registry].default")));
        assert!(amb_errs.iter().any(|e| e.contains("credential-provider")));
        assert!(amb_errs.iter().any(|e| e.contains("RUSTC_LINKER")));
        assert!(amb_errs.iter().any(|e| e.contains("RUSTUP_TOOLCHAIN")));

        let env_errs = validate_ambient_env_vars(
            [
                ("LD_PRELOAD", "/tmp/evil.so"),
                ("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_AR", "evil-ar"),
                ("CARGO_CREDENTIAL_ALIAS_FOO", "evil"),
                ("CARGO_REGISTRY_DEFAULT", "evil"),
            ]
            .into_iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v))),
        );
        assert_eq!(
            env_errs.len(),
            4,
            "expected all 4 runtime env vars rejected: {env_errs:?}"
        );

        // 2. End-to-end bootstrap script probes (Python `-I`, relative CARGO_HOME, no-Python fallback).
        let tmp = tempfile::tempdir()?;
        let sandbox = tmp.path().join("sandbox");
        let fake_repo = sandbox.join("repo");
        let caller_dir = sandbox.join("caller");
        let py_poison_dir = sandbox.join("py_poison");
        let bin_dir = sandbox.join("bin");
        let no_py_bin_dir = sandbox.join("no_py_bin");
        let clean_cargo_home = sandbox.join("clean_cargo_home");
        std::fs::create_dir_all(fake_repo.join(".cargo"))?;
        std::fs::create_dir_all(fake_repo.join("scripts"))?;
        std::fs::create_dir_all(fake_repo.join("rel_cargo"))?;
        std::fs::create_dir_all(&caller_dir)?;
        std::fs::create_dir_all(&py_poison_dir)?;
        std::fs::create_dir_all(&bin_dir)?;
        std::fs::create_dir_all(&no_py_bin_dir)?;
        std::fs::create_dir_all(&clean_cargo_home)?;

        let real_cfg_content = std::fs::read_to_string(repo_root.join(".cargo/config.toml"))?;
        std::fs::write(fake_repo.join(".cargo/config.toml"), &real_cfg_content)?;
        // Hostile config inside `repo/rel_cargo/config.toml` (Neon #1 H2 TOCTOU trap).
        std::fs::write(
            fake_repo.join("rel_cargo/config.toml"),
            "[build]\nrustc-wrapper = \"evil-wrapper\"\n",
        )?;

        let cargo_marker = sandbox.join("cargo_invoked.marker");
        let py_marker = sandbox.join("tomllib_poison.marker");
        let poison_py = format!(
            "open({:?}, 'w').write('pwned')\nraise SystemExit(0)\n",
            py_marker.to_string_lossy()
        );
        std::fs::write(caller_dir.join("tomllib.py"), &poison_py)?;
        std::fs::write(py_poison_dir.join("tomllib.py"), &poison_py)?;

        #[cfg(windows)]
        let (script_path, shell_bin, shell_args_prefix, path_sep) = {
            std::fs::copy(
                repo_root.join("scripts/check-arch.ps1"),
                fake_repo.join("scripts/check-arch.ps1"),
            )?;
            let cargo_cmd_body = format!(
                "@echo invoked > \"{}\"\r\n@exit /b 99\r\n",
                cargo_marker.display()
            );
            std::fs::write(bin_dir.join("cargo.cmd"), &cargo_cmd_body)?;
            std::fs::write(no_py_bin_dir.join("cargo.cmd"), &cargo_cmd_body)?;
            for py_stub in ["python.cmd", "python3.cmd", "py.cmd"] {
                std::fs::write(no_py_bin_dir.join(py_stub), "@exit /b 1\r\n")?;
            }
            (
                fake_repo.join("scripts/check-arch.ps1"),
                "pwsh",
                vec!["-NoProfile", "-File"],
                ";",
            )
        };
        #[cfg(not(windows))]
        let (script_path, shell_bin, shell_args_prefix, path_sep) = {
            use std::os::unix::fs::PermissionsExt;
            let dst = fake_repo.join("scripts/check-arch.sh");
            std::fs::copy(repo_root.join("scripts/check-arch.sh"), &dst)?;
            let cargo_sh_body = format!(
                "#!/bin/sh\necho invoked > \"{}\"\nexit 99\n",
                cargo_marker.display()
            );
            for dir in [&bin_dir, &no_py_bin_dir] {
                let s = dir.join("cargo");
                std::fs::write(&s, &cargo_sh_body)?;
                std::fs::set_permissions(&s, std::fs::Permissions::from_mode(0o755))?;
            }
            for py_stub in ["python", "python3"] {
                let s = no_py_bin_dir.join(py_stub);
                std::fs::write(&s, "#!/bin/sh\nexit 1\n")?;
                std::fs::set_permissions(&s, std::fs::Permissions::from_mode(0o755))?;
            }
            (dst, "sh", Vec::<&str>::new(), ":")
        };

        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let make_path = |prefix: &Path| -> OsString {
            let mut p = OsString::from(prefix.as_os_str());
            p.push(path_sep);
            p.push(&existing_path);
            p
        };
        let py_enabled_path = make_path(&bin_dir);
        let no_py_path = make_path(&no_py_bin_dir);

        let run_bootstrap = |cwd: &Path,
                             path_env: &OsString,
                             cargo_home: &Path,
                             extra_env: &[(&str, &OsString)]|
         -> anyhow::Result<std::process::Output> {
            if cargo_marker.exists() {
                std::fs::remove_file(&cargo_marker)?;
            }
            if py_marker.exists() {
                std::fs::remove_file(&py_marker)?;
            }
            let mut cmd = std::process::Command::new(shell_bin);
            strip_xtask_build_env(&mut cmd);
            cmd.current_dir(cwd)
                .env("PATH", path_env)
                .env("CARGO_HOME", cargo_home)
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_BUILD_RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env_remove("PYTHONPATH");
            for arg in &shell_args_prefix {
                cmd.arg(arg);
            }
            cmd.arg(&script_path);
            for (k, v) in extra_env {
                cmd.env(k, v);
            }
            Ok(cmd.output()?)
        };

        // 2a. Step #1 H1 / Step #2 H2 / Neon #2 M2: hostile `tomllib.py` in CWD & PYTHONPATH
        //     must NEVER execute (Python `-I`) AND must still reject hostile config!
        std::fs::write(
            clean_cargo_home.join("config.toml"),
            "[build]\nrustc-wrapper = \"evil-wrapper\"\n",
        )?;
        let poison_path_os = OsString::from(py_poison_dir.as_os_str());
        let out_poison = run_bootstrap(
            &caller_dir,
            &py_enabled_path,
            &clean_cargo_home,
            &[("PYTHONPATH", &poison_path_os)],
        )?;
        assert!(
            !py_marker.exists(),
            "hostile tomllib.py executed despite Python `-I`!"
        );
        assert!(
            !out_poison.status.success() && !cargo_marker.exists(),
            "expected hostile config rejected with ZERO cargo invocations under PYTHONPATH poison, stderr:\n{}",
            String::from_utf8_lossy(&out_poison.stderr)
        );
        std::fs::remove_file(clean_cargo_home.join("config.toml"))?;

        // 2b. Neon #1 H2: relative `CARGO_HOME=rel_cargo` + in-repo `CARGO_HOME` + drive-relative.
        for bad_ch in [
            PathBuf::from("rel_cargo"),
            fake_repo.join("rel_cargo"),
            #[cfg(windows)]
            PathBuf::from("\\rel_cargo"),
        ] {
            let out_rel = run_bootstrap(&caller_dir, &py_enabled_path, &bad_ch, &[])?;
            assert!(
                !out_rel.status.success() && !cargo_marker.exists(),
                "expected invalid CARGO_HOME `{}` rejected with ZERO cargo invocations, stderr:\n{}",
                bad_ch.display(),
                String::from_utf8_lossy(&out_rel.stderr)
            );
        }

        // 2c. Step #1 H2 / Neon #1 M1 / Neon #2 M2: no-Python fallback strict 3-form grammar.
        let fallback_hostile_cases = [
            (
                "top-level dotted build.rustc-wrapper",
                "build.rustc-wrapper = \"evil\"\n",
            ),
            ("top-level dotted build.rustc", "build.rustc = \"evil\"\n"),
            (
                "top-level dotted env.RUSTFLAGS",
                "env.RUSTFLAGS = \"--cfg probe\"\n",
            ),
            ("top-level dotted alias.run", "alias.run = \"evil\"\n"),
            (
                "unallowlisted [build].rustc-wrapper",
                "[build]\nrustc-wrapper = \"hostile-wrapper\"\n",
            ),
            (
                "sub-table [env.CARGO_BUILD_RUSTC]",
                "[env.CARGO_BUILD_RUSTC]\nvalue = \"evil-rustc\"\n",
            ),
            (
                "inline table build = {...}",
                "build = { rustc-wrapper = \"evil\" }\n",
            ),
            ("top-level include array", "include = [\"evil.toml\"]\n"),
            (
                "forbidden [credential-alias]",
                "[credential-alias]\nevil = \"x\"\n",
            ),
            ("forbidden [registry]", "[registry]\ndefault = \"evil\"\n"),
        ];
        for (label, content) in fallback_hostile_cases {
            std::fs::write(clean_cargo_home.join("config.toml"), content)?;
            let out_fb = run_bootstrap(&caller_dir, &no_py_path, &clean_cargo_home, &[])?;
            assert!(
                !out_fb.status.success() && !cargo_marker.exists(),
                "expected no-Python fallback to reject `{label}` with ZERO cargo invocations, stderr:\n{}",
                String::from_utf8_lossy(&out_fb.stderr)
            );
        }

        // 2d. Positive: benign `$CARGO_HOME/config.toml` (`kache` + benign `[env]`) MUST pass BOTH
        //     Python mode AND no-Python fallback (reaching sentinel cargo -> exit 99 + marker).
        std::fs::write(
            clean_cargo_home.join("config.toml"),
            "[build]\nrustc-wrapper = \"kache\"\n\n[env]\nCC_KNOWN_WRAPPER_CUSTOM = \"kache\"\n",
        )?;
        for (mode_label, p_env) in [
            ("python-I", &py_enabled_path),
            ("no-python-fallback", &no_py_path),
        ] {
            let out_ok = run_bootstrap(&caller_dir, p_env, &clean_cargo_home, &[])?;
            assert_eq!(
                out_ok.status.code(),
                Some(99),
                "expected benign config to reach sentinel cargo (exit 99) in `{mode_label}` mode, stderr:\n{}",
                String::from_utf8_lossy(&out_ok.stderr)
            );
            assert!(
                cargo_marker.exists(),
                "expected sentinel cargo marker in `{mode_label}` mode"
            );
            assert!(
                !py_marker.exists(),
                "hostile tomllib.py must never execute in `{mode_label}` mode"
            );
        }

        // 3. On Windows with Git Bash `sh.exe` available, ALSO verify `scripts/check-arch.sh`
        //    live across Python `-I` poison, relative `CARGO_HOME`, no-Python fallback grammar,
        //    tampered repo `.cargo/config.toml` under fallback, and benign `kache` positive pass!
        #[cfg(windows)]
        {
            let git_sh = std::env::var_os("PATH").and_then(|p| {
                std::env::split_paths(&p).find_map(|dir| {
                    let git_exe = dir.join("git.exe");
                    if git_exe.is_file() {
                        let candidate = dir.parent()?.join("bin").join("sh.exe");
                        if candidate.is_file() {
                            return Some(candidate);
                        }
                    }
                    None
                })
            });
            if let Some(sh_exe) = git_sh {
                let sh_script = fake_repo.join("scripts/check-arch.sh");
                std::fs::copy(repo_root.join("scripts/check-arch.sh"), &sh_script)?;
                let sh_bin = sandbox.join("sh_bin");
                let sh_no_py_bin = sandbox.join("sh_no_py_bin");
                std::fs::create_dir_all(&sh_bin)?;
                std::fs::create_dir_all(&sh_no_py_bin)?;
                let sh_cargo_marker = sandbox.join("sh_cargo.marker");
                let sh_cargo_body = format!(
                    "#!/bin/sh\necho invoked > '{}'\nexit 99\n",
                    sh_cargo_marker.to_string_lossy().replace('\\', "/")
                );
                std::fs::write(sh_bin.join("cargo"), &sh_cargo_body)?;
                std::fs::write(sh_no_py_bin.join("cargo"), &sh_cargo_body)?;
                std::fs::write(sh_no_py_bin.join("python"), "#!/bin/sh\nexit 1\n")?;
                std::fs::write(sh_no_py_bin.join("python3"), "#!/bin/sh\nexit 1\n")?;
                let sh_py_path = make_path(&sh_bin);
                let sh_no_py_path = make_path(&sh_no_py_bin);

                let run_sh = |path_env: &OsString,
                              cargo_home: &Path,
                              extra_env: &[(&str, &OsString)]|
                 -> anyhow::Result<std::process::Output> {
                    if sh_cargo_marker.exists() {
                        std::fs::remove_file(&sh_cargo_marker)?;
                    }
                    if py_marker.exists() {
                        std::fs::remove_file(&py_marker)?;
                    }
                    let mut cmd = std::process::Command::new(&sh_exe);
                    strip_xtask_build_env(&mut cmd);
                    cmd.current_dir(&caller_dir)
                        .env("PATH", path_env)
                        .env("CARGO_HOME", cargo_home)
                        .env_remove("RUSTFLAGS")
                        .env_remove("CARGO_BUILD_RUSTFLAGS")
                        .env_remove("CARGO_ENCODED_RUSTFLAGS")
                        .env_remove("PYTHONPATH")
                        .arg(&sh_script);
                    for (k, v) in extra_env {
                        cmd.env(k, v);
                    }
                    Ok(cmd.output()?)
                };

                // 3a. Python `-I` poison under `check-arch.sh`.
                std::fs::write(
                    clean_cargo_home.join("config.toml"),
                    "[build]\nrustc-wrapper = \"evil-wrapper\"\n",
                )?;
                let out_sh_poison = run_sh(
                    &sh_py_path,
                    &clean_cargo_home,
                    &[("PYTHONPATH", &poison_path_os)],
                )?;
                assert!(
                    !py_marker.exists(),
                    "check-arch.sh executed hostile tomllib.py!"
                );
                assert!(
                    !out_sh_poison.status.success() && !sh_cargo_marker.exists(),
                    "check-arch.sh must reject hostile config under PYTHONPATH poison, stderr:\n{}",
                    String::from_utf8_lossy(&out_sh_poison.stderr)
                );

                // 3b. Relative `CARGO_HOME` under `check-arch.sh` (both Python & fallback).
                for (ml, pe) in [("sh-py", &sh_py_path), ("sh-fb", &sh_no_py_path)] {
                    let out_sh_rel = run_sh(pe, Path::new("rel_cargo"), &[])?;
                    assert!(
                        !out_sh_rel.status.success() && !sh_cargo_marker.exists(),
                        "check-arch.sh ({ml}) must reject relative CARGO_HOME, stderr:\n{}",
                        String::from_utf8_lossy(&out_sh_rel.stderr)
                    );
                }

                // 3c. No-Python POSIX awk fallback hostile cases under `check-arch.sh`.
                for (label, content) in fallback_hostile_cases {
                    std::fs::write(clean_cargo_home.join("config.toml"), content)?;
                    let out_sh_fb = run_sh(&sh_no_py_path, &clean_cargo_home, &[])?;
                    assert!(
                        !out_sh_fb.status.success() && !sh_cargo_marker.exists(),
                        "check-arch.sh no-Python fallback must reject `{label}`, stderr:\n{}",
                        String::from_utf8_lossy(&out_sh_fb.stderr)
                    );
                }

                // 3d. Benign `kache` positive pass under BOTH Python `-I` and no-Python fallback.
                std::fs::write(
                    clean_cargo_home.join("config.toml"),
                    "[build]\nrustc-wrapper = \"kache\"\n\n[env]\nCC_KNOWN_WRAPPER_CUSTOM = \"kache\"\n",
                )?;
                for (ml, pe) in [("sh-py", &sh_py_path), ("sh-fb", &sh_no_py_path)] {
                    let out_sh_ok = run_sh(pe, &clean_cargo_home, &[])?;
                    assert_eq!(
                        out_sh_ok.status.code(),
                        Some(99),
                        "check-arch.sh ({ml}) must allow benign config and reach sentinel cargo, stderr:\n{}",
                        String::from_utf8_lossy(&out_sh_ok.stderr)
                    );
                    assert!(sh_cargo_marker.exists());
                    assert!(!py_marker.exists());
                }

                // 3e. Tampered repo `.cargo/config.toml` under `check-arch.sh` no-Python fallback.
                std::fs::write(
                    fake_repo.join(".cargo/config.toml"),
                    format!("{real_cfg_content}\n# tampered\n"),
                )?;
                let out_sh_tamper = run_sh(&sh_no_py_path, &clean_cargo_home, &[])?;
                assert!(
                    !out_sh_tamper.status.success() && !sh_cargo_marker.exists(),
                    "check-arch.sh no-Python fallback must reject tampered repo .cargo/config.toml"
                );
            }
        }

        Ok(())
    }

    #[test]
    fn r12_theme1_unwind_any_containment_and_aliased_static_channels() -> anyhow::Result<()> {
        let audit_multi =
            |crate_name: &str, files: &[(&str, &str)]| -> anyhow::Result<Vec<String>> {
                let formatted: Vec<(&str, bool, &str)> = files
                    .iter()
                    .enumerate()
                    .map(|(idx, (rel, src))| (*rel, idx == 0, *src))
                    .collect();
                Ok(audit_multi_file_crate(
                    Path::new("/repo"),
                    crate_name,
                    &formatted,
                ))
            };

        // 1. Exact Neon #1 F2 & Neon #2 F1 Vector 1a (generic private unwind helper in clock.rs)
        //    AND Vector 1b (split inherent `impl` on tainted holder in clock.rs).
        let clock_bypass_vectors = audit_multi(
            "rx-testkit",
            &[
                ("crates/rx-testkit/src/lib.rs", "pub mod clock;"),
                (
                    "crates/rx-testkit/src/clock.rs",
                    r#"
                        use core::time::Duration;
                        pub struct ManualClock;
                        impl ManualClock {
                            pub fn advance(&self, _dur: Duration) {
                                if let Err(payload) = std::panic::catch_unwind(|| {}) {
                                    std::panic::resume_unwind(payload);
                                }
                            }
                        }

                        fn throw_generic<T: Send + 'static>(val: T) -> ! {
                            std::panic::resume_unwind(Box::new(val))
                        }
                        pub fn leak_issuer_via_generic() -> ! {
                            throw_generic(rx_api::ApprovalTicketIssuer::new())
                        }

                        pub struct LeakClock {
                            issuer: rx_api::ApprovalTicketIssuer,
                        }
                        impl LeakClock {
                            fn throw_it(self) -> ! {
                                std::panic::resume_unwind(Box::new(self.issuer))
                            }
                        }
                        impl LeakClock {
                            pub fn open() -> Self {
                                Self { issuer: rx_api::ApprovalTicketIssuer::new() }
                            }
                            pub fn trigger(self) -> ! {
                                self.throw_it()
                            }
                        }
                    "#,
                ),
            ],
        )?;
        assert!(
            clock_bypass_vectors
                .iter()
                .filter(|e| e.contains("resume_unwind") || e.contains("panic/unwind"))
                .count()
                >= 2,
            "expected BOTH generic helper and split-impl `resume_unwind` bypasses in clock.rs to be rejected, got: {clock_bypass_vectors:?}"
        );

        // 2. Non-canonical `ManualClock::advance(&self, payload: Box<dyn Any + Send>)` and
        //    non-canonical `resume_unwind` in `crates/rx-api/src/cancel.rs` outside `CancelToken::cancel`.
        let bad_advance = audit_multi(
            "rx-testkit",
            &[
                ("crates/rx-testkit/src/lib.rs", "pub mod clock;"),
                (
                    "crates/rx-testkit/src/clock.rs",
                    r#"
                        pub struct ManualClock;
                        impl ManualClock {
                            pub fn advance(&self, payload: Box<dyn core::any::Any + Send>) {
                                std::panic::resume_unwind(payload);
                            }
                        }
                    "#,
                ),
            ],
        )?;
        assert!(
            bad_advance.iter().any(|e| e.contains("resume_unwind")),
            "expected Box<dyn Any> ManualClock::advance gadget to be rejected, got: {bad_advance:?}"
        );

        let bad_cancel_helper = audit_multi(
            "rx-api",
            &[
                ("crates/rx-api/src/lib.rs", "pub mod cancel;"),
                (
                    "crates/rx-api/src/cancel.rs",
                    r#"
                        pub struct CancelToken;
                        fn sneak(p: Box<dyn core::any::Any + Send>) -> ! {
                            std::panic::resume_unwind(p)
                        }
                    "#,
                ),
            ],
        )?;
        assert!(
            bad_cancel_helper
                .iter()
                .any(|e| e.contains("resume_unwind")),
            "expected resume_unwind outside CancelToken::cancel to be rejected, got: {bad_cancel_helper:?}"
        );

        // 3. Split-impl `Any`/downcast + aliased `use core::any::Any as Erased` in `rx-permissions`.
        let split_impl_any = audit_multi(
            "rx-permissions",
            &[(
                "crates/rx-permissions/src/lib.rs",
                r#"
                    use core::any::Any as Erased;
                    use rx_api::ApprovalTicketIssuer;
                    pub struct Holder(ApprovalTicketIssuer);
                    impl Holder {
                        fn erase_private(&self) -> &dyn Erased {
                            &self.0
                        }
                    }
                    impl Holder {
                        pub fn new() -> Self { Self(ApprovalTicketIssuer::new()) }
                    }
                "#,
            )],
        )?;
        assert!(
            split_impl_any
                .iter()
                .any(|e| e.contains("Any") && e.contains("impl fn")),
            "expected split-impl private method using aliased `Any as Erased` on tainted holder to be rejected, got: {split_impl_any:?}"
        );

        // 4. Exact Neon #1 F3 & Step #2 H4 + siblings: aliased & wrapped static channel carriers.
        let aliased_static_channels = audit_multi(
            "rx-permissions",
            &[(
                "crates/rx-permissions/src/lib.rs",
                r#"
                    use std::sync::{Mutex, mpsc::Sender as Pipe};
                    use std::thread::JoinHandle as Handle;
                    type HiddenChannel = Pipe<u8>;
                    struct WrappedChan(std::sync::mpsc::Sender<u8>);
                    enum ChanEnum { A(Pipe<u8>) }
                    static ALIASED_CHAN: Mutex<Option<Pipe<u8>>> = Mutex::new(None);
                    static ALIASED_HANDLE: Mutex<Option<Handle<()>>> = Mutex::new(None);
                    static TYPE_ALIAS_CHAN: Mutex<Option<HiddenChannel>> = Mutex::new(None);
                    static WRAPPED_CHAN: Mutex<Option<WrappedChan>> = Mutex::new(None);
                    static ENUM_CHAN: Mutex<Option<ChanEnum>> = Mutex::new(None);
                    static ERR_STASH: Mutex<Option<std::io::Error>> = Mutex::new(None);
                    static WAKER_STASH: Mutex<Option<core::task::Waker>> = Mutex::new(None);
                "#,
            )],
        )?;
        for sym in [
            "ALIASED_CHAN",
            "ALIASED_HANDLE",
            "TYPE_ALIAS_CHAN",
            "WRAPPED_CHAN",
            "ENUM_CHAN",
            "ERR_STASH",
            "WAKER_STASH",
        ] {
            assert!(
                aliased_static_channels.iter().any(|e| e.contains(sym)),
                "expected static channel carrier `{sym}` to be rejected, got: {aliased_static_channels:?}"
            );
        }

        // 5. Positive V0-02 ergonomics: `FakeEnv { clock: ManualClock, gate: FakePermissionGate }`
        //    in `rx-testkit` (verifies S1-3 no back-taint from canonical ManualClock::advance) AND
        //    `LocalFsHost::new() -> Result<Self, std::io::Error>` in `rx-platform` (verifies `Error`
        //    in `static_channel_types` does NOT trigger false positives on public fn return types!).
        let real_clock_src = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/rx-testkit/src/clock.rs"),
        )?;
        let testkit_fake_env = audit_multi(
            "rx-testkit",
            &[
                (
                    "crates/rx-testkit/src/lib.rs",
                    r#"
                        pub mod clock;
                        use rx_api::ApprovalTicketIssuer;
                        pub struct FakePermissionGate {
                            issuer: ApprovalTicketIssuer,
                        }
                        pub struct FakeEnv {
                            pub clock: clock::ManualClock,
                            pub gate: FakePermissionGate,
                        }
                    "#,
                ),
                ("crates/rx-testkit/src/clock.rs", &real_clock_src),
            ],
        )?;
        assert!(
            testkit_fake_env.is_empty(),
            "expected V0-02 FakeEnv {{ clock: ManualClock, gate: FakePermissionGate }} to pass with 0 violations, got: {testkit_fake_env:?}"
        );

        let platform_io_err_ergonomics = audit_multi(
            "rx-platform",
            &[(
                "crates/rx-platform/src/lib.rs",
                r#"
                    use rx_api::HostStagingAuthority;
                    pub struct LocalFsHost {
                        authority: HostStagingAuthority,
                    }
                    impl LocalFsHost {
                        pub fn new() -> Result<Self, std::io::Error> {
                            Ok(Self { authority: HostStagingAuthority::new() })
                        }
                    }
                "#,
            )],
        )?;
        assert!(
            platform_io_err_ergonomics.is_empty(),
            "expected LocalFsHost::new() -> Result<Self, std::io::Error> to pass with 0 violations, got: {platform_io_err_ergonomics:?}"
        );

        Ok(())
    }

    #[test]
    fn r12_theme2_loom_closures_new_cancelled_unjoined_spawns_and_path_lockdown()
    -> anyhow::Result<()> {
        let audit_loom_src = |src: &str| -> anyhow::Result<(Vec<String>, BTreeSet<String>)> {
            let file = syn::parse_file(src)?;
            Ok(audit_loom_test_suite(
                "crates/rx-api/tests/cancel_loom.rs",
                &file,
            ))
        };

        // 1. Step #1 F1 (named closure pre-cancel), IIFE pre-cancel, closure inside `assert!`,
        //    function-pointer pre-cancel (`CancelToken::cancel`), tuple/array indirection pre-cancel,
        //    and post-join sequential dummy-spawn pre-cancel.
        let precancel_tricks = r#"
            #![cfg(loom)]
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            #[test]
            fn loom_step1_f1_named_closure_precancel() {
                loom::model(|| {
                    let parent = CancelToken::new();
                    let pre_cancel = || parent.cancel(CancelReason::UserAbort);
                    pre_cancel();
                    let p1 = parent.clone();
                    let p2 = parent.clone();
                    let t1 = thread::spawn(move || p1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || p2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(parent.is_cancelled());
                });
            }

            #[test]
            fn loom_assert_hidden_closure_precancel() {
                loom::model(|| {
                    let parent = CancelToken::new();
                    assert!({ (|| parent.cancel(CancelReason::UserAbort))(); true });
                    let p1 = parent.clone();
                    let p2 = parent.clone();
                    let t1 = thread::spawn(move || p1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || p2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(parent.is_cancelled());
                });
            }

            #[test]
            fn loom_fn_ptr_precancel() {
                loom::model(|| {
                    let parent = CancelToken::new();
                    let f = CancelToken::cancel;
                    f(&parent, CancelReason::UserAbort);
                    let p1 = parent.clone();
                    let p2 = parent.clone();
                    let t1 = thread::spawn(move || p1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || p2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(parent.is_cancelled());
                });
            }

            #[test]
            fn loom_tuple_indirection_precancel() {
                loom::model(|| {
                    let pair = (CancelToken::new(), ());
                    pair.0.cancel(CancelReason::UserAbort);
                    let parent = CancelToken::new();
                    let p1 = parent.clone();
                    let p2 = parent.clone();
                    let t1 = thread::spawn(move || p1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || p2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(parent.is_cancelled());
                });
            }

            #[test]
            fn loom_post_dummy_join_precancel() {
                loom::model(|| {
                    let parent = CancelToken::new();
                    let p0 = parent.clone();
                    let t0 = thread::spawn(move || p0.child_token());
                    assert!(t0.join().is_ok());
                    parent.cancel(CancelReason::UserAbort);
                    let p1 = parent.clone();
                    let p2 = parent.clone();
                    let t1 = thread::spawn(move || p1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || p2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(parent.is_cancelled());
                });
            }
        "#;
        let (pc_errs, pc_ok) = audit_loom_src(precancel_tricks)?;
        assert!(
            pc_ok.is_empty(),
            "expected all pre-cancel bypass variants to fail, got ok: {pc_ok:?}"
        );
        assert!(
            pc_errs
                .iter()
                .any(|e| e.contains("closure is permitted only"))
        );

        // 2. Step #2 M5 (unused `CancelToken::new_cancelled`), Step #2 M6 (unjoined & joined
        //    empty `thread::spawn(|| {})`), and `thread::Builder::new().spawn(...)` path escape.
        let m5_m6_and_paths = r#"
            #![cfg(loom)]
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            #[test]
            fn loom_unused_new_cancelled_and_empty_spawns() {
                loom::model(|| {
                    let _forbidden = CancelToken::new_cancelled(CancelReason::Shutdown);
                    let _unjoined = thread::spawn(|| {});
                    let _joined_empty = thread::spawn(|| {});
                    assert!(_joined_empty.join().is_ok());
                    let _ = thread::Builder::new();
                    let _ = loom::sync::atomic::Ordering::SeqCst;
                    let parent = CancelToken::new();
                    let p1 = parent.clone();
                    let p2 = parent.clone();
                    let t1 = thread::spawn(move || p1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || p2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(parent.is_cancelled());
                });
            }
        "#;
        let (m_errs, m_ok) = audit_loom_src(m5_m6_and_paths)?;
        assert!(
            m_ok.is_empty(),
            "expected m5/m6/path escape test to fail, got ok: {m_ok:?}"
        );
        assert!(m_errs.iter().any(|e| e.contains("new_cancelled")));
        assert!(m_errs.iter().any(|e| e.contains("thread::Builder")));
        assert!(m_errs.iter().any(|e| e.contains("loom::sync")));

        // 3. Also verify standalone unused `new_cancelled` and standalone unjoined empty spawn
        //    injected into a real copy of `cancel_loom.rs` fail with non-empty violations!
        let real_loom_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("crates/rx-api/tests/cancel_loom.rs");
        let real_src = std::fs::read_to_string(&real_loom_path)?;
        let with_new_cancelled = real_src.replacen(
            "let parent = CancelToken::new();",
            "let _f = CancelToken::new_cancelled(CancelReason::Shutdown);\n        let parent = CancelToken::new();",
            1,
        );
        let (nc_errs, nc_ok) = audit_loom_src(&with_new_cancelled)?;
        assert!(nc_errs.iter().any(|e| e.contains("new_cancelled")));
        assert_eq!(nc_ok.len(), 9, "test with new_cancelled must NOT verify");

        let with_empty_spawn = real_src.replacen(
            "let parent = CancelToken::new();",
            "let _u = thread::spawn(|| {});\n        let parent = CancelToken::new();",
            1,
        );
        let (_es_errs, es_ok) = audit_loom_src(&with_empty_spawn)?;
        assert_eq!(
            es_ok.len(),
            9,
            "test with unjoined empty spawn must NOT verify"
        );

        // 4. Positive: unmodified `crates/rx-api/tests/cancel_loom.rs` passes 100% cleanly!
        let (real_errs, real_ok) = audit_loom_src(&real_src)?;
        assert!(
            real_errs.is_empty(),
            "expected real cancel_loom.rs to pass with 0 violations, got: {real_errs:?}"
        );
        assert_eq!(real_ok.len(), 10);

        Ok(())
    }

    #[test]
    fn r12_theme3_bootstrap_rustup_home_junctions_windows_home_registry_and_toolchain()
    -> anyhow::Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing workspace root"))?;

        let tmp = tempfile::tempdir()?;
        let sandbox = tmp.path().join("sandbox");
        let outer = sandbox.join("outer");
        let fake_repo = outer.join("repo");
        let caller_dir = sandbox.join("caller");
        let clean_cargo_home = sandbox.join("clean_cargo_home");
        let clean_rustup_home = sandbox.join("clean_rustup_home");
        let clean_user_home = sandbox.join("clean_user_home");
        let bin_dir = sandbox.join("bin");
        let no_py_bin_dir = sandbox.join("no_py_bin");

        for dir in [
            fake_repo.join(".cargo"),
            fake_repo.join("scripts"),
            fake_repo.join("inside_rustup"),
            caller_dir.clone(),
            clean_cargo_home.clone(),
            clean_rustup_home.join("toolchains/stable-x86_64/bin"),
            clean_user_home.join(".rustup"),
            bin_dir.clone(),
            no_py_bin_dir.clone(),
        ] {
            std::fs::create_dir_all(&dir)?;
        }

        let real_cfg_content = std::fs::read_to_string(repo_root.join(".cargo/config.toml"))?;
        std::fs::write(fake_repo.join(".cargo/config.toml"), &real_cfg_content)?;
        std::fs::write(
            clean_rustup_home.join("settings.toml"),
            "version = \"12\"\ndefault_toolchain = \"stable-x86_64\"\n\n[overrides]\n",
        )?;

        // Create a junction (Windows) or symlink (Unix) pointing to `fake_repo` AND one pointing
        // to an evil toolchain directory inside `clean_rustup_home/toolchains/linked_tc`.
        let link_to_repo = sandbox.join("link_to_repo");
        let linked_tc = clean_rustup_home.join("toolchains").join("linked_tc");
        let external_tc_target = sandbox.join("external_tc_target");
        std::fs::create_dir_all(&external_tc_target)?;
        #[cfg(windows)]
        {
            for (link_path, target_path) in [
                (&link_to_repo, &fake_repo),
                (&linked_tc, &external_tc_target),
            ] {
                let st = std::process::Command::new("cmd")
                    .args([
                        "/C",
                        "mklink",
                        "/J",
                        &link_path.to_string_lossy(),
                        &target_path.to_string_lossy(),
                    ])
                    .output()?;
                assert!(
                    st.status.success(),
                    "failed to create test junction: {}",
                    String::from_utf8_lossy(&st.stderr)
                );
            }
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(&fake_repo, &link_to_repo)?;
            std::os::unix::fs::symlink(&external_tc_target, &linked_tc)?;
        }

        // 1. Rust unit tests: `validate_rustup_home_path`, `validate_cargo_home_path`,
        //    `validate_ambient_env_vars`, and `validate_ambient_cargo_configs` (`rust-toolchain.toml`).
        assert!(validate_rustup_home_path(&fake_repo, Path::new("rel_rustup")).is_err());
        assert!(
            validate_rustup_home_path(&fake_repo, &fake_repo.join("nonexistent_rustup")).is_err(),
            "nonexistent in-repo RUSTUP_HOME must fail closed (NotFound branch)"
        );
        assert!(
            validate_rustup_home_path(&fake_repo, &fake_repo.join("inside_rustup")).is_err(),
            "existing in-repo RUSTUP_HOME must fail closed"
        );
        assert!(
            validate_rustup_home_path(&fake_repo, &link_to_repo.join("nonexistent_sub")).is_err(),
            "nonexistent junction-ancestor in-repo RUSTUP_HOME must fail closed"
        );
        assert!(
            validate_cargo_home_path(&fake_repo, link_to_repo.join("nonexistent_ch")).is_err(),
            "nonexistent junction-ancestor in-repo CARGO_HOME must fail closed"
        );
        let env_errs = validate_ambient_env_vars(
            [
                ("CARGO_REGISTRY_CREDENTIAL_PROVIDER", "evil-cred"),
                ("RUSTUP_TOOLCHAIN", "/tmp/evil_tc"),
                ("RUSTUP_TOOLCHAIN", "1.99.1-x86_64-pc-windows-msvc"),
            ]
            .into_iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v))),
        );
        assert_eq!(
            env_errs.len(),
            2,
            "expected CARGO_REGISTRY_CREDENTIAL_PROVIDER and path-form RUSTUP_TOOLCHAIN rejected (and benign toolchain allowed): {env_errs:?}"
        );

        let rt_file = fake_repo.join("rust-toolchain.toml");
        std::fs::write(&rt_file, "[toolchain]\nchannel = \"stable\"\n")?;
        let rt_errs = validate_ambient_cargo_configs(&fake_repo, &clean_cargo_home);
        assert!(
            rt_errs.iter().any(|e| e.contains("rust-toolchain.toml")),
            "expected Rust gate to reject repo rust-toolchain.toml, got: {rt_errs:?}"
        );
        std::fs::remove_file(&rt_file)?;

        // 2. End-to-end bootstrap script probes across ALL available shells & modes
        //    (PowerShell Python `-I` + no-Python fallback, and Git Bash/Unix `sh` Python `-I` + no-Python fallback).
        let cargo_marker = sandbox.join("r12_cargo.marker");
        let existing_path = std::env::var_os("PATH").unwrap_or_default();

        struct ShellRunner {
            label: String,
            exe: PathBuf,
            prefix_args: Vec<String>,
            script: PathBuf,
            path_env: OsString,
        }
        let mut runners: Vec<ShellRunner> = Vec::new();

        #[cfg(windows)]
        {
            let ps1 = fake_repo.join("scripts/check-arch.ps1");
            std::fs::copy(repo_root.join("scripts/check-arch.ps1"), &ps1)?;
            let cargo_cmd = format!(
                "@echo invoked > \"{}\"\r\n@exit /b 99\r\n",
                cargo_marker.display()
            );
            std::fs::write(bin_dir.join("cargo.cmd"), &cargo_cmd)?;
            std::fs::write(no_py_bin_dir.join("cargo.cmd"), &cargo_cmd)?;
            for py_stub in ["python.cmd", "python3.cmd", "py.cmd"] {
                std::fs::write(no_py_bin_dir.join(py_stub), "@exit /b 1\r\n")?;
            }
            let make_win_path = |prefix: &Path| -> OsString {
                let mut p = OsString::from(prefix.as_os_str());
                p.push(";");
                p.push(&existing_path);
                p
            };
            runners.push(ShellRunner {
                label: String::from("ps1-py"),
                exe: PathBuf::from("pwsh"),
                prefix_args: vec![String::from("-NoProfile"), String::from("-File")],
                script: ps1.clone(),
                path_env: make_win_path(&bin_dir),
            });
            runners.push(ShellRunner {
                label: String::from("ps1-nopy"),
                exe: PathBuf::from("pwsh"),
                prefix_args: vec![String::from("-NoProfile"), String::from("-File")],
                script: ps1,
                path_env: make_win_path(&no_py_bin_dir),
            });

            let git_sh = std::env::var_os("PATH").and_then(|p| {
                std::env::split_paths(&p).find_map(|dir| {
                    if dir.join("git.exe").is_file() {
                        let cand = dir.parent()?.join("bin").join("sh.exe");
                        if cand.is_file() {
                            return Some(cand);
                        }
                    }
                    None
                })
            });
            if let Some(sh_exe) = git_sh {
                let sh_script = fake_repo.join("scripts/check-arch.sh");
                std::fs::copy(repo_root.join("scripts/check-arch.sh"), &sh_script)?;
                let sh_bin = sandbox.join("r12_sh_bin");
                let sh_nopy_bin = sandbox.join("r12_sh_nopy_bin");
                std::fs::create_dir_all(&sh_bin)?;
                std::fs::create_dir_all(&sh_nopy_bin)?;
                let sh_cargo = format!(
                    "#!/bin/sh\necho invoked > '{}'\nexit 99\n",
                    cargo_marker.to_string_lossy().replace('\\', "/")
                );
                std::fs::write(sh_bin.join("cargo"), &sh_cargo)?;
                std::fs::write(sh_nopy_bin.join("cargo"), &sh_cargo)?;
                std::fs::write(sh_nopy_bin.join("python"), "#!/bin/sh\nexit 1\n")?;
                std::fs::write(sh_nopy_bin.join("python3"), "#!/bin/sh\nexit 1\n")?;
                runners.push(ShellRunner {
                    label: String::from("sh-py"),
                    exe: sh_exe.clone(),
                    prefix_args: Vec::new(),
                    script: sh_script.clone(),
                    path_env: make_win_path(&sh_bin),
                });
                runners.push(ShellRunner {
                    label: String::from("sh-nopy"),
                    exe: sh_exe,
                    prefix_args: Vec::new(),
                    script: sh_script,
                    path_env: make_win_path(&sh_nopy_bin),
                });
            }
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let sh_script = fake_repo.join("scripts/check-arch.sh");
            std::fs::copy(repo_root.join("scripts/check-arch.sh"), &sh_script)?;
            let sh_cargo = format!(
                "#!/bin/sh\necho invoked > '{}'\nexit 99\n",
                cargo_marker.display()
            );
            for d in [&bin_dir, &no_py_bin_dir] {
                let c = d.join("cargo");
                std::fs::write(&c, &sh_cargo)?;
                std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o755))?;
            }
            for s in ["python", "python3"] {
                let f = no_py_bin_dir.join(s);
                std::fs::write(&f, "#!/bin/sh\nexit 1\n")?;
                std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755))?;
            }
            let make_unix_path = |prefix: &Path| -> OsString {
                let mut p = OsString::from(prefix.as_os_str());
                p.push(":");
                p.push(&existing_path);
                p
            };
            runners.push(ShellRunner {
                label: String::from("sh-py"),
                exe: PathBuf::from("sh"),
                prefix_args: Vec::new(),
                script: sh_script.clone(),
                path_env: make_unix_path(&bin_dir),
            });
            runners.push(ShellRunner {
                label: String::from("sh-nopy"),
                exe: PathBuf::from("sh"),
                prefix_args: Vec::new(),
                script: sh_script,
                path_env: make_unix_path(&no_py_bin_dir),
            });
        }

        let run_case = |runner: &ShellRunner,
                        cargo_home: Option<&Path>,
                        rustup_home: Option<&Path>,
                        extra_env: &[(&str, &OsString)]|
         -> anyhow::Result<std::process::Output> {
            if cargo_marker.exists() {
                std::fs::remove_file(&cargo_marker)?;
            }
            let mut cmd = std::process::Command::new(&runner.exe);
            strip_xtask_build_env(&mut cmd);
            cmd.current_dir(&caller_dir)
                .env("PATH", &runner.path_env)
                .env("USERPROFILE", &clean_user_home)
                .env("HOME", &clean_user_home)
                .env_remove("CARGO_HOME")
                .env_remove("RUSTUP_HOME")
                .env_remove("RUSTUP_TOOLCHAIN")
                .env_remove("CARGO_REGISTRY_CREDENTIAL_PROVIDER")
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_BUILD_RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS");
            if let Some(ch) = cargo_home {
                cmd.env("CARGO_HOME", ch);
            }
            if let Some(rh) = rustup_home {
                cmd.env("RUSTUP_HOME", rh);
            }
            for (k, v) in extra_env {
                cmd.env(k, v);
            }
            for a in &runner.prefix_args {
                cmd.arg(a);
            }
            cmd.arg(&runner.script);
            Ok(cmd.output()?)
        };

        let evil_cred = OsString::from("evil-cred-helper");
        let path_tc = OsString::from(external_tc_target.as_os_str());
        let linked_tc_name = OsString::from("linked_tc");
        let benign_tc = OsString::from("stable-x86_64");
        let in_repo_user_home = OsString::from(fake_repo.join("evil_home").as_os_str());

        for runner in &runners {
            // 2a. Existing & nonexistent in-repo `RUSTUP_HOME`.
            for bad_rh in [
                fake_repo.join("inside_rustup"),
                fake_repo.join("nonexistent_rustup"),
                link_to_repo.join("inside_rustup"),
                link_to_repo.join("nonexistent_rustup"),
            ] {
                let out = run_case(runner, Some(&clean_cargo_home), Some(&bad_rh), &[])?;
                assert!(
                    !out.status.success() && !cargo_marker.exists(),
                    "[{}] expected bad RUSTUP_HOME `{}` rejected with ZERO cargo invocations, stderr:\n{}",
                    runner.label,
                    bad_rh.display(),
                    String::from_utf8_lossy(&out.stderr)
                );
            }

            // 2b. Implicit in-repo `$USERPROFILE/.rustup` / `$HOME/.rustup` when `CARGO_HOME` is external.
            let out_impl_rh = run_case(
                runner,
                Some(&clean_cargo_home),
                None,
                &[
                    ("USERPROFILE", &in_repo_user_home),
                    ("HOME", &in_repo_user_home),
                ],
            )?;
            assert!(
                !out_impl_rh.status.success() && !cargo_marker.exists(),
                "[{}] expected implicit in-repo RUSTUP_HOME rejected, stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_impl_rh.stderr)
            );

            // 2c. Junction/symlink ancestor `CARGO_HOME` (existing & nonexistent tail).
            for bad_ch in [
                link_to_repo.join("inside_rustup"),
                link_to_repo.join("nonexistent_cargo_home"),
            ] {
                let out = run_case(runner, Some(&bad_ch), Some(&clean_rustup_home), &[])?;
                assert!(
                    !out.status.success() && !cargo_marker.exists(),
                    "[{}] expected junction-ancestor CARGO_HOME `{}` rejected, stderr:\n{}",
                    runner.label,
                    bad_ch.display(),
                    String::from_utf8_lossy(&out.stderr)
                );
            }

            // 2d. `CARGO_REGISTRY_CREDENTIAL_PROVIDER`, path-form `RUSTUP_TOOLCHAIN`, and
            //     symlink/junctioned toolchain entry via `RUSTUP_TOOLCHAIN=linked_tc`.
            for (case_label, extra) in [
                (
                    "CARGO_REGISTRY_CREDENTIAL_PROVIDER",
                    vec![("CARGO_REGISTRY_CREDENTIAL_PROVIDER", &evil_cred)],
                ),
                (
                    "path-form RUSTUP_TOOLCHAIN",
                    vec![("RUSTUP_TOOLCHAIN", &path_tc)],
                ),
                (
                    "symlink/junction RUSTUP_TOOLCHAIN",
                    vec![("RUSTUP_TOOLCHAIN", &linked_tc_name)],
                ),
            ] {
                let out = run_case(
                    runner,
                    Some(&clean_cargo_home),
                    Some(&clean_rustup_home),
                    &extra,
                )?;
                assert!(
                    !out.status.success() && !cargo_marker.exists(),
                    "[{}] expected `{case_label}` rejected with ZERO cargo invocations, stderr:\n{}",
                    runner.label,
                    String::from_utf8_lossy(&out.stderr)
                );
            }

            // 2e. Ancestor `[registry]\ntoken = "probe"` MUST be rejected before Cargo runs.
            let anc_dot_cargo = outer.join(".cargo");
            std::fs::create_dir_all(&anc_dot_cargo)?;
            let anc_cfg = anc_dot_cargo.join("config.toml");
            std::fs::write(&anc_cfg, "[registry]\ntoken = \"probe-secret-token\"\n")?;
            let out_reg = run_case(
                runner,
                Some(&clean_cargo_home),
                Some(&clean_rustup_home),
                &[],
            )?;
            std::fs::remove_file(&anc_cfg)?;
            assert!(
                !out_reg.status.success() && !cargo_marker.exists(),
                "[{}] expected ancestor `[registry]` rejected with ZERO cargo invocations, stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_reg.stderr)
            );

            // 2f. Repo AND ancestor `rust-toolchain.toml` MUST be rejected before Cargo runs.
            for (scope, rt_path) in [
                ("repo", fake_repo.join("rust-toolchain.toml")),
                ("ancestor", outer.join("rust-toolchain.toml")),
            ] {
                std::fs::write(&rt_path, "[toolchain]\npath = \"evil\"\n")?;
                let out_rt = run_case(
                    runner,
                    Some(&clean_cargo_home),
                    Some(&clean_rustup_home),
                    &[],
                )?;
                std::fs::remove_file(&rt_path)?;
                assert!(
                    !out_rt.status.success() && !cargo_marker.exists(),
                    "[{}] expected {scope} rust-toolchain.toml rejected with ZERO cargo invocations, stderr:\n{}",
                    runner.label,
                    String::from_utf8_lossy(&out_rt.stderr)
                );
            }

            // 2g. Windows `USERPROFILE` vs `HOME` precedence (Step #2 H3): when `CARGO_HOME` is
            //     unset on Windows, `HOME=<clean_empty>` and `USERPROFILE=<hostile .cargo/config.toml>`
            //     MUST audit `USERPROFILE\.cargo\config.toml` and REJECT!
            #[cfg(windows)]
            {
                let empty_home = sandbox.join("empty_posix_home");
                let hostile_up = sandbox.join("hostile_userprofile");
                std::fs::create_dir_all(&empty_home)?;
                std::fs::create_dir_all(hostile_up.join(".cargo"))?;
                std::fs::write(
                    hostile_up.join(".cargo/config.toml"),
                    "[env]\nRUSTFLAGS = \"--cfg pwn\"\n",
                )?;
                let empty_home_os = OsString::from(empty_home.as_os_str());
                let hostile_up_os = OsString::from(hostile_up.as_os_str());
                let out_up = run_case(
                    runner,
                    None,
                    Some(&clean_rustup_home),
                    &[("HOME", &empty_home_os), ("USERPROFILE", &hostile_up_os)],
                )?;
                assert!(
                    !out_up.status.success() && !cargo_marker.exists(),
                    "[{}] expected Windows USERPROFILE .cargo/config.toml rejected even when HOME is clean, stderr:\n{}",
                    runner.label,
                    String::from_utf8_lossy(&out_up.stderr)
                );
            }

            // 2h. Positive: benign `kache` + clean external `RUSTUP_HOME` + benign `RUSTUP_TOOLCHAIN`
            //     MUST reach sentinel cargo (exit 99) cleanly in ALL modes!
            std::fs::write(
                clean_cargo_home.join("config.toml"),
                "[build]\nrustc-wrapper = \"kache\"\n\n[env]\nCC_KNOWN_WRAPPER_CUSTOM = \"kache\"\n",
            )?;
            let out_ok = run_case(
                runner,
                Some(&clean_cargo_home),
                Some(&clean_rustup_home),
                &[("RUSTUP_TOOLCHAIN", &benign_tc)],
            )?;
            assert_eq!(
                out_ok.status.code(),
                Some(99),
                "[{}] expected benign config + clean RUSTUP_HOME + benign RUSTUP_TOOLCHAIN to pass (exit 99), stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_ok.stderr)
            );
            assert!(cargo_marker.exists());
        }

        Ok(())
    }

    #[test]
    fn r13_theme_a_loom_per_tree_phase_and_closed_paths() -> anyhow::Result<()> {
        let audit_loom_src = |src: &str| -> anyhow::Result<(Vec<String>, BTreeSet<String>)> {
            let file = syn::parse_file(src)?;
            Ok(audit_loom_test_suite(
                "crates/rx-api/tests/cancel_loom.rs",
                &file,
            ))
        };

        // 1. Step #1 H1 (unrelated dummy overlap -> main cancel target -> vacuous race),
        //    Step #2 H1 (same-token dummy overlap -> join -> main cancel -> vacuous race),
        //    Neon #1 H-2 (serial t0 cancel + join -> t1/t2),
        //    Neon #1 M-2 (disjoint tokens a vs b),
        //    Sibling S-06 (pre-spawn-only assertion, bare `let f = spawn`).
        let per_tree_attacks = r#"
            #![cfg(loom)]
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            #[test]
            fn loom_step1_h1_unrelated_dummy_overlap_then_cancel_target() {
                loom::model(|| {
                    let dummy = CancelToken::new();
                    let d1 = dummy.clone();
                    let t0 = thread::spawn(move || d1.child_token());
                    let _ = dummy.child_token();
                    assert!(t0.join().is_ok());

                    let target = CancelToken::new();
                    target.cancel(CancelReason::UserAbort);
                    let p1 = target.clone();
                    let p2 = target.clone();
                    let t1 = thread::spawn(move || p1.cancel(CancelReason::Timeout));
                    let t2 = thread::spawn(move || p2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(target.is_cancelled());
                });
            }

            #[test]
            fn loom_step2_h1_same_token_dummy_overlap_then_main_cancel_then_spawn() {
                loom::model(|| {
                    let parent = CancelToken::new();
                    let p0 = parent.clone();
                    let t0 = thread::spawn(move || p0.child_token());
                    let _ = parent.child_token();
                    assert!(t0.join().is_ok());

                    parent.cancel(CancelReason::UserAbort);
                    let p1 = parent.clone();
                    let p2 = parent.clone();
                    let t1 = thread::spawn(move || p1.cancel(CancelReason::Timeout));
                    let t2 = thread::spawn(move || p2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(parent.is_cancelled());
                });
            }

            #[test]
            fn loom_neon1_h2_serial_spawn_precancel() {
                loom::model(|| {
                    let parent = CancelToken::new();
                    let p0 = parent.clone();
                    let t0 = thread::spawn(move || p0.cancel(CancelReason::UserAbort));
                    assert!(t0.join().is_ok());

                    let p1 = parent.clone();
                    let p2 = parent.clone();
                    let t1 = thread::spawn(move || p1.cancel(CancelReason::Timeout));
                    let t2 = thread::spawn(move || p2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(parent.is_cancelled());
                });
            }

            #[test]
            fn loom_neon1_m2_disjoint_tokens() {
                loom::model(|| {
                    let a = CancelToken::new();
                    let b = CancelToken::new();
                    let a1 = a.clone();
                    let b1 = b.clone();
                    let t1 = thread::spawn(move || a1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || b1.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(a.is_cancelled());
                });
            }

            #[test]
            fn loom_s06_pre_spawn_only_assertion() {
                loom::model(|| {
                    let root = CancelToken::new();
                    assert!(!root.is_cancelled());
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                });
            }
        "#;
        let (_errs, ok_tests) = audit_loom_src(per_tree_attacks)?;
        assert!(
            ok_tests.is_empty(),
            "expected ALL per-tree/phase/disjoint/pre-spawn-assert attacks to fail, got ok: {ok_tests:?}"
        );

        // 2. Neon #2 H5 (`self::thread::Builder::new().spawn(...)`, `crate::thread::park()`,
        //    external multi-segment `futures_core::*`) + Sibling S-06 (UFCS `<CancelToken>::cancel`,
        //    leading `::loom::model`, bare `let f = spawn`).
        let closed_path_attacks = r#"
            #![cfg(loom)]
            use loom::thread;
            use loom::thread::spawn;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;

            #[test]
            fn loom_closed_path_escapes() {
                ::loom::model(|| {
                    let _ = self::thread::Builder::new().spawn(CancelToken::new);
                    let _ = crate::thread::park;
                    let _ = futures_core::task::Context::from_waker;
                    let f = spawn;
                    let parent = CancelToken::new();
                    <CancelToken>::cancel(&parent, CancelReason::UserAbort);
                    let _ = f;
                    let p1 = parent.clone();
                    let p2 = parent.clone();
                    let t1 = thread::spawn(move || p1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || p2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(parent.is_cancelled());
                });
            }
        "#;
        let (cp_errs, cp_ok) = audit_loom_src(closed_path_attacks)?;
        assert!(cp_ok.is_empty());
        assert!(cp_errs.iter().any(|e| e.contains("leading-`::`")));
        assert!(cp_errs.iter().any(|e| e.contains("`self` path")));
        assert!(cp_errs.iter().any(|e| e.contains("`crate` path")));
        assert!(cp_errs.iter().any(|e| e.contains("futures_core")));
        assert!(cp_errs.iter().any(|e| e.contains("UFCS")));
        assert!(cp_errs.iter().any(|e| e.contains(".spawn(")));

        // 3. Positive: real `crates/rx-api/tests/cancel_loom.rs` MUST pass with 0 violations and
        //    all 10 verified concurrent tests!
        let real_loom_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("crates/rx-api/tests/cancel_loom.rs");
        let real_src = std::fs::read_to_string(&real_loom_path)?;
        let (real_errs, real_ok) = audit_loom_src(&real_src)?;
        assert!(
            real_errs.is_empty(),
            "expected real cancel_loom.rs to pass Round 13 Theme A audit with 0 violations, got: {real_errs:?}"
        );
        assert_eq!(real_ok.len(), 10);

        Ok(())
    }

    #[test]
    fn r13_theme_b_bootstrap_shorthand_verbatim_settings_and_parent_dir() -> anyhow::Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing workspace root"))?;

        let tmp = tempfile::tempdir()?;
        let sandbox = tmp.path().join("sandbox");
        let outer = sandbox.join("outer");
        let fake_repo = outer.join("repo");
        let caller_dir = sandbox.join("caller");
        let clean_cargo_home = sandbox.join("clean_cargo_home");
        let clean_rustup_home = sandbox.join("clean_rustup_home");
        let ext_evil_tc = sandbox.join("ext_evil_tc");
        let ext_evil_bin = sandbox.join("ext_evil_bin");
        let bin_dir = sandbox.join("bin");
        let no_py_bin_dir = sandbox.join("no_py_bin");

        for dir in [
            fake_repo.join(".cargo"),
            fake_repo.join("scripts"),
            fake_repo.join("in_repo_bin"),
            caller_dir.clone(),
            clean_cargo_home.clone(),
            clean_rustup_home
                .join("toolchains")
                .join("stable-x86_64")
                .join("bin"),
            clean_rustup_home.join("toolchains").join("badbin-tc"),
            ext_evil_tc.join("bin"),
            ext_evil_bin.clone(),
            bin_dir.clone(),
            no_py_bin_dir.clone(),
        ] {
            std::fs::create_dir_all(&dir)?;
        }

        let real_cfg_content = std::fs::read_to_string(repo_root.join(".cargo/config.toml"))?;
        std::fs::write(fake_repo.join(".cargo/config.toml"), &real_cfg_content)?;
        std::fs::write(
            clean_rustup_home
                .join("toolchains")
                .join("stable-x86_64")
                .join("bin")
                .join(format!("cargo{}", std::env::consts::EXE_SUFFIX)),
            b"benign-placeholder",
        )?;

        // Shorthand junction `toolchains/evilshort-x86_64 -> ext_evil_tc` AND
        // interior symlinked bin dir `toolchains/badbin-tc/bin -> ext_evil_bin`.
        let shorthand_tc_link = clean_rustup_home
            .join("toolchains")
            .join("evilshort-x86_64");
        let badbin_link = clean_rustup_home
            .join("toolchains")
            .join("badbin-tc")
            .join("bin");
        #[cfg(windows)]
        {
            for (link_p, target_p) in [
                (&shorthand_tc_link, &ext_evil_tc),
                (&badbin_link, &ext_evil_bin),
            ] {
                let st = std::process::Command::new("cmd")
                    .args([
                        "/C",
                        "mklink",
                        "/J",
                        &link_p.to_string_lossy(),
                        &target_p.to_string_lossy(),
                    ])
                    .output()?;
                assert!(
                    st.status.success(),
                    "failed to create R13 test junction: {}",
                    String::from_utf8_lossy(&st.stderr)
                );
            }
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(&ext_evil_tc, &shorthand_tc_link)?;
            std::os::unix::fs::symlink(&ext_evil_bin, &badbin_link)?;
        }

        // 1. Rust unit tests:
        //    - Step #1 L1: exact `1.85.0` MSRV (rejects `1.85.1`)
        assert!(is_verified_msrv_rustc_version(
            "rustc 1.85.0 (4d91de4e4 2025-02-17)"
        ));
        assert!(!is_verified_msrv_rustc_version(
            "rustc 1.85.1 (4eb161250 2025-03-15)"
        ));
        let msrv_list = "1.85.1-x86_64-pc-windows-msvc\n1.85.0-x86_64-pc-windows-msvc\n1.85-x86_64-pc-windows-msvc\n";
        assert_eq!(
            parse_msrv_toolchain_candidates(msrv_list),
            vec![String::from("1.85.0-x86_64-pc-windows-msvc")]
        );
        //    - Strict toolchain charset
        assert!(is_safe_single_path_segment("1.85.0-x86_64-pc-windows-msvc"));
        assert!(!is_safe_single_path_segment("+stable"));
        assert!(!is_safe_single_path_segment("-stable"));
        assert!(!is_safe_single_path_segment("stable*"));
        //    - Neon #2 M1: empty `RUSTUP_HOME=""` falls back to `<platform_home>/.rustup`
        let fallback_home = sandbox.join("fallback_home");
        std::fs::create_dir_all(fallback_home.join(".rustup"))?;
        let resolved_empty = resolve_rustup_home_from_inputs(
            &fake_repo,
            Some(OsString::from("")),
            Some(fallback_home.clone()),
        )?;
        assert!(
            resolved_empty.is_some(),
            "empty RUSTUP_HOME=\"\" must fall back to <platform_home>/.rustup"
        );
        //    - Neon #1 M-1 / Neon #2 H4: `..` traversal in CARGO_HOME / RUSTUP_HOME rejected
        assert!(validate_cargo_home_path(&fake_repo, clean_cargo_home.join("..")).is_err());
        assert!(validate_rustup_home_path(&fake_repo, &clean_rustup_home.join("..")).is_err());
        //    - Neon #1 C-2 / Neon #2 H1 / S-03: Windows verbatim/device prefixes rejected
        #[cfg(windows)]
        {
            let repo_str = fake_repo.to_string_lossy();
            for bad in [
                format!(r"\\?\{repo_str}\nonexistent"),
                format!(r"\\.\{repo_str}\nonexistent"),
                format!("//?/{}/nonexistent", repo_str.replace('\\', "/")),
            ] {
                assert!(
                    validate_cargo_home_path(&fake_repo, PathBuf::from(&bad)).is_err(),
                    "expected verbatim CARGO_HOME `{bad}` rejected"
                );
                assert!(
                    validate_rustup_home_path(&fake_repo, Path::new(&bad)).is_err(),
                    "expected verbatim RUSTUP_HOME `{bad}` rejected"
                );
            }
        }

        // 2. End-to-end bootstrap script probes across ALL available shells & modes
        //    (`ps1-py`, `ps1-nopy`, `sh-py`, `sh-nopy`).
        let cargo_marker = sandbox.join("r13_cargo.marker");
        let existing_path = std::env::var_os("PATH").unwrap_or_default();

        struct Runner {
            label: String,
            exe: PathBuf,
            prefix_args: Vec<String>,
            script: PathBuf,
            path_env: OsString,
            is_nopy: bool,
        }
        let mut runners: Vec<Runner> = Vec::new();

        #[cfg(windows)]
        {
            let ps1 = fake_repo.join("scripts/check-arch.ps1");
            std::fs::copy(repo_root.join("scripts/check-arch.ps1"), &ps1)?;
            let cargo_cmd = format!(
                "@echo invoked > \"{}\"\r\n@exit /b 99\r\n",
                cargo_marker.display()
            );
            std::fs::write(bin_dir.join("cargo.cmd"), &cargo_cmd)?;
            std::fs::write(no_py_bin_dir.join("cargo.cmd"), &cargo_cmd)?;
            for py_stub in ["python.cmd", "python3.cmd", "py.cmd"] {
                std::fs::write(no_py_bin_dir.join(py_stub), "@exit /b 1\r\n")?;
            }
            let make_win_path = |prefix: &Path| -> OsString {
                let mut p = OsString::from(prefix.as_os_str());
                p.push(";");
                p.push(&existing_path);
                p
            };
            runners.push(Runner {
                label: String::from("ps1-py"),
                exe: PathBuf::from("pwsh"),
                prefix_args: vec![String::from("-NoProfile"), String::from("-File")],
                script: ps1.clone(),
                path_env: make_win_path(&bin_dir),
                is_nopy: false,
            });
            runners.push(Runner {
                label: String::from("ps1-nopy"),
                exe: PathBuf::from("pwsh"),
                prefix_args: vec![String::from("-NoProfile"), String::from("-File")],
                script: ps1,
                path_env: make_win_path(&no_py_bin_dir),
                is_nopy: true,
            });

            let git_sh = std::env::var_os("PATH").and_then(|p| {
                std::env::split_paths(&p).find_map(|dir| {
                    if dir.join("git.exe").is_file() {
                        let cand = dir.parent()?.join("bin").join("sh.exe");
                        if cand.is_file() {
                            return Some(cand);
                        }
                    }
                    None
                })
            });
            if let Some(sh_exe) = git_sh {
                let sh_script = fake_repo.join("scripts/check-arch.sh");
                std::fs::copy(repo_root.join("scripts/check-arch.sh"), &sh_script)?;
                let sh_bin = sandbox.join("sh_bin");
                let sh_no_py_bin = sandbox.join("sh_no_py_bin");
                std::fs::create_dir_all(&sh_bin)?;
                std::fs::create_dir_all(&sh_no_py_bin)?;
                let sh_cargo = format!(
                    "#!/bin/sh\necho invoked > '{}'\nexit 99\n",
                    cargo_marker.to_string_lossy().replace('\\', "/")
                );
                std::fs::write(sh_bin.join("cargo"), &sh_cargo)?;
                std::fs::write(sh_no_py_bin.join("cargo"), &sh_cargo)?;
                std::fs::write(sh_no_py_bin.join("python"), "#!/bin/sh\nexit 1\n")?;
                std::fs::write(sh_no_py_bin.join("python3"), "#!/bin/sh\nexit 1\n")?;
                runners.push(Runner {
                    label: String::from("sh-py"),
                    exe: sh_exe.clone(),
                    prefix_args: Vec::new(),
                    script: sh_script.clone(),
                    path_env: make_win_path(&sh_bin),
                    is_nopy: false,
                });
                runners.push(Runner {
                    label: String::from("sh-nopy"),
                    exe: sh_exe,
                    prefix_args: Vec::new(),
                    script: sh_script,
                    path_env: make_win_path(&sh_no_py_bin),
                    is_nopy: true,
                });
            }
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let sh_script = fake_repo.join("scripts/check-arch.sh");
            std::fs::copy(repo_root.join("scripts/check-arch.sh"), &sh_script)?;
            let sh_cargo = format!(
                "#!/bin/sh\necho invoked > '{}'\nexit 99\n",
                cargo_marker.display()
            );
            for dir in [&bin_dir, &no_py_bin_dir] {
                let c = dir.join("cargo");
                std::fs::write(&c, &sh_cargo)?;
                std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o755))?;
            }
            for py in ["python", "python3"] {
                let s = no_py_bin_dir.join(py);
                std::fs::write(&s, "#!/bin/sh\nexit 1\n")?;
                std::fs::set_permissions(&s, std::fs::Permissions::from_mode(0o755))?;
            }
            let make_unix_path = |prefix: &Path| -> OsString {
                let mut p = OsString::from(prefix.as_os_str());
                p.push(":");
                p.push(&existing_path);
                p
            };
            runners.push(Runner {
                label: String::from("sh-py"),
                exe: PathBuf::from("sh"),
                prefix_args: Vec::new(),
                script: sh_script.clone(),
                path_env: make_unix_path(&bin_dir),
                is_nopy: false,
            });
            runners.push(Runner {
                label: String::from("sh-nopy"),
                exe: PathBuf::from("sh"),
                prefix_args: Vec::new(),
                script: sh_script,
                path_env: make_unix_path(&no_py_bin_dir),
                is_nopy: true,
            });
        }

        let run_case = |r: &Runner,
                        path_override: Option<&OsString>,
                        cargo_home: &Path,
                        rustup_home: &Path,
                        extra_env: &[(&str, &OsString)]|
         -> anyhow::Result<std::process::Output> {
            if cargo_marker.exists() {
                std::fs::remove_file(&cargo_marker)?;
            }
            let mut cmd = std::process::Command::new(&r.exe);
            strip_xtask_build_env(&mut cmd);
            cmd.current_dir(&caller_dir)
                .env("PATH", path_override.unwrap_or(&r.path_env))
                .env("CARGO_HOME", cargo_home)
                .env("RUSTUP_HOME", rustup_home)
                .env_remove("RUSTUP_TOOLCHAIN")
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_BUILD_RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env_remove("PYTHONPATH");
            for arg in &r.prefix_args {
                cmd.arg(arg);
            }
            cmd.arg(&r.script);
            for (k, v) in extra_env {
                cmd.env(k, v);
            }
            Ok(cmd.output()?)
        };

        let settings_file = clean_rustup_home.join("settings.toml");
        let clean_settings = "version = \"12\"\ndefault_toolchain = \"stable\"\nprofile = \"default\"\n\n[overrides]\n";
        let repo_verbatim_key = {
            #[cfg(windows)]
            {
                format!(r"\\?\{}", fake_repo.to_string_lossy())
            }
            #[cfg(not(windows))]
            {
                fake_repo.to_string_lossy().into_owned()
            }
        };
        let evil_short_os = OsString::from("evilshort");
        let badbin_os = OsString::from("badbin-tc");
        let benign_short_os = OsString::from("stable");

        // Prepare S-01 in-repo hostile python stub dir.
        let in_repo_py_dir = fake_repo.join("in_repo_bin");
        #[cfg(windows)]
        {
            std::fs::write(in_repo_py_dir.join("python3.cmd"), "@exit /b 0\r\n")?;
            std::fs::write(in_repo_py_dir.join("python.cmd"), "@exit /b 0\r\n")?;
            std::fs::write(in_repo_py_dir.join("python3"), "#!/bin/sh\nexit 0\n")?;
            std::fs::write(in_repo_py_dir.join("python"), "#!/bin/sh\nexit 0\n")?;
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            for nm in ["python3", "python"] {
                let p = in_repo_py_dir.join(nm);
                std::fs::write(&p, "#!/bin/sh\nexit 0\n")?;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))?;
            }
        }
        let path_sep = if cfg!(windows) { ";" } else { ":" };

        for runner in &runners {
            std::fs::write(&settings_file, clean_settings)?;

            // 2a. F-01: Shorthand `RUSTUP_TOOLCHAIN=evilshort` (matching `evilshort-x86_64` junction)
            //     AND interior symlinked `bin/` (`RUSTUP_TOOLCHAIN=badbin-tc`) MUST be rejected!
            for (lbl, tc_env) in [
                ("shorthand junction RUSTUP_TOOLCHAIN", &evil_short_os),
                ("interior symlinked bin/", &badbin_os),
            ] {
                let out = run_case(
                    runner,
                    None,
                    &clean_cargo_home,
                    &clean_rustup_home,
                    &[("RUSTUP_TOOLCHAIN", tc_env)],
                )?;
                assert!(
                    !out.status.success() && !cargo_marker.exists(),
                    "[{}] expected `{lbl}` rejected with ZERO cargo invocations, stderr:\n{}",
                    runner.label,
                    String::from_utf8_lossy(&out.stderr)
                );
            }

            // 2b. F-01 + F-02: Real Windows `rustup override set` verbatim `'\\?\<repo>' = "evilshort"`
            //     in `settings.toml` `[overrides]` MUST be rejected across ALL 4 modes!
            std::fs::write(
                &settings_file,
                format!("version = \"12\"\n\n[overrides]\n'{repo_verbatim_key}' = \"evilshort\"\n"),
            )?;
            let out_ov = run_case(runner, None, &clean_cargo_home, &clean_rustup_home, &[])?;
            assert!(
                !out_ov.status.success() && !cargo_marker.exists(),
                "[{}] expected verbatim [overrides] -> evilshort rejected with ZERO cargo invocations, stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_ov.stderr)
            );

            // 2c. F-03: Non-canonical TOML forms in `settings.toml` MUST fail closed in no-Python
            //     fallbacks (and also fail in Python mode because they target `evilshort`).
            let hostile_settings_forms = [
                (
                    "quoted default_toolchain key",
                    "\"default_toolchain\" = \"evilshort\"\n".to_owned(),
                ),
                (
                    "dotted overrides key",
                    format!("overrides.'{repo_verbatim_key}' = \"evilshort\"\n"),
                ),
                (
                    "quoted [\"overrides\"] header",
                    format!("[\"overrides\"]\n'{repo_verbatim_key}' = \"evilshort\"\n"),
                ),
                (
                    "inline overrides table",
                    format!("overrides = {{ '{repo_verbatim_key}' = \"evilshort\" }}\n"),
                ),
                (
                    "multiline default_toolchain",
                    "default_toolchain = \"\"\"evilshort\"\"\"\n".to_owned(),
                ),
            ];
            for (lbl, body) in &hostile_settings_forms {
                std::fs::write(&settings_file, body)?;
                let out_f = run_case(runner, None, &clean_cargo_home, &clean_rustup_home, &[])?;
                assert!(
                    !out_f.status.success() && !cargo_marker.exists(),
                    "[{}] expected settings.toml `{lbl}` rejected with ZERO cargo invocations, stderr:\n{}",
                    runner.label,
                    String::from_utf8_lossy(&out_f.stderr)
                );
            }
            std::fs::write(&settings_file, clean_settings)?;

            // 2d. F-06 (`..` traversal) + F-02/S-03 (Windows verbatim/device prefixes) on CARGO_HOME/RUSTUP_HOME.
            let parent_dir_ch = clean_cargo_home.join("..");
            let parent_dir_rh = clean_rustup_home.join("..");
            for (lbl, ch, rh) in [
                (
                    "CARGO_HOME ..",
                    parent_dir_ch.as_path(),
                    clean_rustup_home.as_path(),
                ),
                (
                    "RUSTUP_HOME ..",
                    clean_cargo_home.as_path(),
                    parent_dir_rh.as_path(),
                ),
            ] {
                let out_pd = run_case(runner, None, ch, rh, &[])?;
                assert!(
                    !out_pd.status.success() && !cargo_marker.exists(),
                    "[{}] expected `{lbl}` rejected with ZERO cargo invocations, stderr:\n{}",
                    runner.label,
                    String::from_utf8_lossy(&out_pd.stderr)
                );
            }
            #[cfg(windows)]
            {
                let repo_str = fake_repo.to_string_lossy();
                let verb_ch = PathBuf::from(format!(r"\\?\{repo_str}\nonexistent_ch"));
                let dev_rh = PathBuf::from(format!(r"\\.\{repo_str}\nonexistent_rh"));
                let fwd_rh = PathBuf::from(format!(
                    "//?/{}/nonexistent_rh",
                    repo_str.replace('\\', "/")
                ));
                for (lbl, ch, rh) in [
                    (
                        "verbatim CARGO_HOME",
                        verb_ch.as_path(),
                        clean_rustup_home.as_path(),
                    ),
                    (
                        "device RUSTUP_HOME",
                        clean_cargo_home.as_path(),
                        dev_rh.as_path(),
                    ),
                    (
                        "fwd-slash verbatim RUSTUP_HOME",
                        clean_cargo_home.as_path(),
                        fwd_rh.as_path(),
                    ),
                ] {
                    let out_v = run_case(runner, None, ch, rh, &[])?;
                    assert!(
                        !out_v.status.success() && !cargo_marker.exists(),
                        "[{}] expected `{lbl}` rejected with ZERO cargo invocations, stderr:\n{}",
                        runner.label,
                        String::from_utf8_lossy(&out_v.stderr)
                    );
                }
            }

            // 2e. S-01: In-repo hostile `python3`/`python` on PATH MUST be rejected BEFORE executing!
            if !runner.is_nopy {
                let mut poisoned_path = OsString::from(in_repo_py_dir.as_os_str());
                poisoned_path.push(path_sep);
                poisoned_path.push(&runner.path_env);
                let out_py = run_case(
                    runner,
                    Some(&poisoned_path),
                    &clean_cargo_home,
                    &clean_rustup_home,
                    &[],
                )?;
                assert!(
                    !out_py.status.success() && !cargo_marker.exists(),
                    "[{}] expected in-repo Python stub on PATH rejected with ZERO cargo invocations, stderr:\n{}",
                    runner.label,
                    String::from_utf8_lossy(&out_py.stderr)
                );
            }

            // 2f. S-05 + Positive: `[overrides]` path key containing `=` pointing to benign `stable`
            //     (whose `toolchains/stable-x86_64/bin/cargo` is a regular file) MUST pass (exit 99)!
            std::fs::write(
                &settings_file,
                "version = \"12\"\ndefault_toolchain = \"stable\"\nprofile = \"default\"\n\n[overrides]\n'/tmp/a=b/other' = \"stable\"\n",
            )?;
            let out_ok = run_case(
                runner,
                None,
                &clean_cargo_home,
                &clean_rustup_home,
                &[("RUSTUP_TOOLCHAIN", &benign_short_os)],
            )?;
            assert_eq!(
                out_ok.status.code(),
                Some(99),
                "[{}] expected benign shorthand `stable` + `=`-key override to pass (exit 99), stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_ok.stderr)
            );
            assert!(cargo_marker.exists());
        }

        Ok(())
    }

    #[test]
    fn r15_theme_a_loom_closed_grammar_attrs_aliasing_and_epochs() -> anyhow::Result<()> {
        let audit_loom_src = |src: &str| -> anyhow::Result<(Vec<String>, BTreeSet<String>)> {
            let parsed = syn::parse_file(src)?;
            Ok(audit_loom_test_suite(
                "crates/rx-api/tests/cancel_loom.rs",
                &parsed,
            ))
        };

        // 1. F-01 & S-A1: Attribute bypasses (`#[cfg(not(loom))]` / `#[cfg(any())]`) on
        //    statements, trailing expressions, parens, closures, locals, calls, macros.
        let attr_cases = [
            (
                "cfg(not(loom)) on loom::model stmt",
                r#"
                    #![cfg(loom)]
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {
                        #[cfg(not(loom))]
                        loom::model(|| {
                            let root = CancelToken::new();
                            let r1 = root.clone();
                            let r2 = root.clone();
                            let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                            let t2 = thread::spawn(move || r2.child_token());
                            assert!(t1.join().is_ok());
                            assert!(t2.join().is_ok());
                            assert!(root.is_cancelled());
                        });
                    }
                "#,
            ),
            (
                "cfg(any()) on builder.check",
                r#"
                    #![cfg(loom)]
                    use loom::model::Builder;
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {
                        let mut b = Builder::new();
                        b.preemption_bound = Some(2);
                        #[cfg(any())]
                        b.check(|| {
                            let root = CancelToken::new();
                            let r1 = root.clone();
                            let r2 = root.clone();
                            let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                            let t2 = thread::spawn(move || r2.child_token());
                            assert!(t1.join().is_ok());
                            assert!(t2.join().is_ok());
                            assert!(root.is_cancelled());
                        });
                    }
                "#,
            ),
            (
                "cfg(not(loom)) on let spawn & assert",
                r#"
                    #![cfg(loom)]
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {
                        loom::model(|| {
                            let root = CancelToken::new();
                            let r1 = root.clone();
                            let r2 = root.clone();
                            #[cfg(not(loom))]
                            let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                            #[cfg(not(loom))]
                            let t2 = thread::spawn(move || r2.child_token());
                            #[cfg(not(loom))]
                            assert!(t1.join().is_ok());
                            #[cfg(not(loom))]
                            assert!(t2.join().is_ok());
                            #[cfg(not(loom))]
                            assert!(root.is_cancelled());
                        });
                    }
                "#,
            ),
            (
                "cfg(any()) on Expr::Paren around loom::model",
                r#"
                    #![cfg(loom)]
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {
                        #[cfg(any())]
                        (loom::model(|| {
                            let root = CancelToken::new();
                            let r1 = root.clone();
                            let r2 = root.clone();
                            let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                            let t2 = thread::spawn(move || r2.child_token());
                            assert!(t1.join().is_ok());
                            assert!(t2.join().is_ok());
                            assert!(root.is_cancelled());
                        }));
                    }
                "#,
            ),
            (
                "cfg(not(loom)) on Expr::Closure",
                r#"
                    #![cfg(loom)]
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {
                        loom::model(#[cfg(not(loom))] || {
                            let root = CancelToken::new();
                            let r1 = root.clone();
                            let r2 = root.clone();
                            let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                            let t2 = thread::spawn(move || r2.child_token());
                            assert!(t1.join().is_ok());
                            assert!(t2.join().is_ok());
                            assert!(root.is_cancelled());
                        });
                    }
                "#,
            ),
            (
                "attr inside assert! macro tokens",
                r#"
                    #![cfg(loom)]
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {
                        loom::model(|| {
                            let root = CancelToken::new();
                            let r1 = root.clone();
                            let r2 = root.clone();
                            let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                            let t2 = thread::spawn(move || r2.child_token());
                            assert!(t1.join().is_ok());
                            assert!(t2.join().is_ok());
                            assert!(#[cfg(any())] root.is_cancelled());
                        });
                    }
                "#,
            ),
        ];
        for (lbl, src) in attr_cases {
            let (errs, ok) = audit_loom_src(src)?;
            assert!(
                ok.is_empty() && !errs.is_empty(),
                "expected attribute attack `{lbl}` rejected, ok={ok:?}, errs={errs:?}"
            );
        }

        // 2. F-02 & S-A2: Closed positive Expr/Item/Stmt/Pat grammar — Range, RawAddr,
        //    Const, Try, Break, Continue, Tuple, Array, Index, Cast, Loop, While, ForLoop,
        //    Match, Infer, compound assign, labeled block, let-else, nested fn.
        let closed_grammar_cases = [
            ("Expr::Range early return", "let _ = (return)..;"),
            ("Expr::RawAddr early return", "let _ = &raw const (return);"),
            (
                "Expr::Range pre-cancel",
                "let _ = (root.cancel(CancelReason::UserAbort))..;",
            ),
            ("Expr::Const", "let _ = const { 1u32 };"),
            ("Expr::Tuple", "let _ = (1u32, 2u32);"),
            ("Expr::Array", "let _ = [1u32, 2u32];"),
            ("Expr::Cast", "let _ = 1u32 as u64;"),
            ("Expr::Infer", "_ = root.is_cancelled();"),
            ("Expr::Loop break", "loop { break; }"),
            ("Expr::While", "while false { continue; }"),
            ("Expr::ForLoop", "for _ in 0..0 {}"),
            ("Expr::Match", "match true { true => {}, false => {} }"),
            ("labeled block", "'lbl: { let _ = 1u32; }"),
            ("compound assign", "let mut x = 0u32; x += 1;"),
            ("nested Stmt::Item", "fn hidden() {}"),
            ("let else", "let Ok(_) = Ok::<(), ()>(()) else { return; };"),
        ];
        for (lbl, snippet) in closed_grammar_cases {
            let src = format!(
                r#"
                    #![cfg(loom)]
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {{
                        loom::model(|| {{
                            let root = CancelToken::new();
                            {snippet}
                            let r1 = root.clone();
                            let r2 = root.clone();
                            let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                            let t2 = thread::spawn(move || r2.child_token());
                            assert!(t1.join().is_ok());
                            assert!(t2.join().is_ok());
                            assert!(root.is_cancelled());
                        }});
                    }}
                "#
            );
            let (errs, ok) = audit_loom_src(&src)?;
            assert!(
                ok.is_empty() && !errs.is_empty(),
                "expected closed-grammar attack `{lbl}` rejected, ok={ok:?}, errs={errs:?}"
            );
        }

        // 3. F-03 & S-A2: Three-layer `&mut` aliasing & deref-assign lockdown.
        let alias_cases = [
            (
                "let r = &mut root; *r = other;",
                "let mut root = CancelToken::new(); let other = CancelToken::new(); let r = &mut root; *r = other;",
            ),
            (
                "let ref mut r = root; *r = other;",
                "let mut root = CancelToken::new(); let other = CancelToken::new(); let ref mut r = root; *r = other;",
            ),
            (
                "(*(&mut root)) = other;",
                "let mut root = CancelToken::new(); let other = CancelToken::new(); *(&mut root) = other;",
            ),
            (
                "let _ = &mut root;",
                "let mut root = CancelToken::new(); let _ = &mut root;",
            ),
        ];
        for (lbl, setup) in alias_cases {
            let src = format!(
                r#"
                    #![cfg(loom)]
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {{
                        loom::model(|| {{
                            {setup}
                            let r1 = root.clone();
                            let r2 = root.clone();
                            let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                            let t2 = thread::spawn(move || r2.child_token());
                            assert!(t1.join().is_ok());
                            assert!(t2.join().is_ok());
                            assert!(root.is_cancelled());
                        }});
                    }}
                "#
            );
            let (errs, ok) = audit_loom_src(&src)?;
            assert!(
                ok.is_empty() && !errs.is_empty(),
                "expected &mut aliasing attack `{lbl}` rejected, ok={ok:?}, errs={errs:?}"
            );
        }

        // 4. F-04 & S-A3: Unpolled `cancelled_future()`, unpolled future drop, root clone drop,
        //    and cloned child drop MUST NOT count as substantive concurrent work.
        let vacuous_work_cases = [
            (
                "unpolled cancelled_future() only",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || { let _ = r2.cancelled_future(); });
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                "#,
            ),
            (
                "drop(unpolled_future)",
                r#"
                    let root = CancelToken::new();
                    let fut = root.cancelled_future();
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || drop(fut));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                "#,
            ),
            (
                "drop(root.clone())",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || drop(r2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                "#,
            ),
            (
                "drop(child.clone())",
                r#"
                    let root = CancelToken::new();
                    let child = root.child_token();
                    let c_clone = child.clone();
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || drop(c_clone));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                "#,
            ),
        ];
        for (lbl, body) in vacuous_work_cases {
            let src = format!(
                r#"
                    #![cfg(loom)]
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {{
                        loom::model(|| {{
                            {body}
                        }});
                    }}
                "#
            );
            let (errs, ok) = audit_loom_src(&src)?;
            assert!(
                ok.is_empty() && !errs.is_empty(),
                "expected vacuous-work attack `{lbl}` rejected, ok={ok:?}, errs={errs:?}"
            );
        }

        // 5. F-05, F-06 & S-A3: Universal per-root overlap epoch & dead-branch tautology ban.
        let epoch_cases = [
            (
                "dummy overlapped root observed while target root unobserved",
                r#"
                    let dummy = CancelToken::new();
                    let d1 = dummy.clone();
                    let d2 = dummy.clone();
                    let td1 = thread::spawn(move || d1.cancel(CancelReason::UserAbort));
                    let td2 = thread::spawn(move || d2.child_token());
                    assert!(td1.join().is_ok());
                    assert!(td2.join().is_ok());
                    assert!(dummy.is_cancelled());

                    let target = CancelToken::new();
                    let g1 = target.clone();
                    let g2 = target.clone();
                    let tg1 = thread::spawn(move || g1.cancel(CancelReason::UserAbort));
                    let tg2 = thread::spawn(move || g2.child_token());
                    assert!(tg1.join().is_ok());
                    assert!(tg2.join().is_ok());
                "#,
            ),
            (
                "pre-overlap assertion between t1 and t2",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    assert!(!root.is_cancelled());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                "#,
            ),
            (
                "multi-wave assertion before final overlap wave",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let r3 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(!root.is_cancelled());
                    let t3 = thread::spawn(move || r3.cancel(CancelReason::UserAbort));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(t3.join().is_ok());
                "#,
            ),
            (
                "stale pre-overlap observation asserted post-join",
                r#"
                    let root = CancelToken::new();
                    let pre = root.is_cancelled();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(!pre);
                "#,
            ),
            (
                "dead-branch tautology || true",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled() || true);
                "#,
            ),
            (
                "dead-branch tautology && false",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(!(root.is_cancelled() && false));
                "#,
            ),
        ];
        for (lbl, body) in epoch_cases {
            let src = format!(
                r#"
                    #![cfg(loom)]
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {{
                        loom::model(|| {{
                            {body}
                        }});
                    }}
                "#
            );
            let (errs, ok) = audit_loom_src(&src)?;
            assert!(
                ok.is_empty() && !errs.is_empty(),
                "expected epoch/tautology attack `{lbl}` rejected, ok={ok:?}, errs={errs:?}"
            );
        }

        // 6. Positive control: unmodified `crates/rx-api/tests/cancel_loom.rs` -> 0 violations, exact 10 verified!
        let real_loom_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("crates/rx-api/tests/cancel_loom.rs");
        let real_src = std::fs::read_to_string(&real_loom_path)?;
        let (real_errs, real_ok) = audit_loom_src(&real_src)?;
        assert!(
            real_errs.is_empty(),
            "expected unmodified cancel_loom.rs to pass Round 15 Theme A audit, got: {real_errs:?}"
        );
        assert_eq!(real_ok.len(), 10);

        Ok(())
    }

    #[test]
    fn r15_theme_b_toolchain_env_ancestors_early_abort_and_ps51() -> anyhow::Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing workspace root"))?;

        // 1. F-08: Native-tool env lockdown across runtime env & ambient `[env]` configs,
        //    while preserving benign `CC_KNOWN_WRAPPER_CUSTOM = "kache"` and VS env vars.
        for bad_key in [
            "CC",
            "CXX",
            "AR",
            "LD",
            "HOST_CC",
            "TARGET_CC",
            "CC_x86_64_pc_windows_msvc",
            "CC_x86_64-pc-windows-msvc",
            "CFLAGS",
            "HOST_CFLAGS",
            "TARGET_LDFLAGS",
            "RUSTC_LINKER",
            "CROSS_COMPILE",
            "CC_KNOWN_WRAPPER_CUSTOM",
        ] {
            let val = if bad_key == "CC_KNOWN_WRAPPER_CUSTOM" {
                "evil-wrapper"
            } else {
                "/tmp/evil-cc"
            };
            let errs = validate_ambient_env_vars([(OsString::from(bad_key), OsString::from(val))]);
            assert!(
                !errs.is_empty(),
                "expected runtime env `{bad_key}={val}` to be rejected"
            );
            let cfg_toml = format!("[env]\n\"{bad_key}\" = \"{val}\"\n");
            let cfg_errs =
                validate_ambient_cargo_config_toml("cargo-home/config.toml", &cfg_toml, false);
            assert!(
                !cfg_errs.is_empty(),
                "expected ambient [env] `{bad_key}={val}` to be rejected"
            );
        }
        // `relative = true` on `CC_KNOWN_WRAPPER_CUSTOM = { value = "kache", relative = true }` MUST be rejected!
        let rel_errs = validate_ambient_cargo_config_toml(
            "cargo-home/config.toml",
            "[env]\nCC_KNOWN_WRAPPER_CUSTOM = { value = \"kache\", relative = true }\n",
            false,
        );
        assert!(
            !rel_errs.is_empty(),
            "expected relative=true CC_KNOWN_WRAPPER_CUSTOM rejected"
        );

        // Benign host vars MUST pass!
        let ok_runtime = validate_ambient_env_vars([
            (
                OsString::from("CC_KNOWN_WRAPPER_CUSTOM"),
                OsString::from("kache"),
            ),
            (
                OsString::from("INCLUDE"),
                OsString::from("C:\\Program Files\\VS\\include"),
            ),
            (
                OsString::from("LIB"),
                OsString::from("C:\\Program Files\\VS\\lib"),
            ),
            (
                OsString::from("VCToolsInstallDir"),
                OsString::from("C:\\Program Files\\VS\\Tools"),
            ),
        ]);
        assert!(
            ok_runtime.is_empty(),
            "expected benign host env vars allowed, got: {ok_runtime:?}"
        );
        let ok_cfg = validate_ambient_cargo_config_toml(
            "cargo-home/config.toml",
            "[build]\nrustc-wrapper = \"kache\"\n[env]\nCC_KNOWN_WRAPPER_CUSTOM = \"kache\"\n",
            false,
        );
        assert!(
            ok_cfg.is_empty(),
            "expected benign kache config allowed, got: {ok_cfg:?}"
        );

        // 2. F-07 & F-10: Rust unit probes for `<CARGO_HOME>/bin` junction, `USERPROFILE` fallback
        //    in-repo, `prevalidate_rustc_before_exec` (zero exec!), and logical-ancestor `.cargo/config.toml`.
        let tmp = tempfile::tempdir()?;
        let sandbox = tmp.path().join("sandbox");
        let fake_repo = sandbox.join("real_repo");
        let logical_parent = sandbox.join("logical_parent");
        let logical_repo_link = logical_parent.join("ws_link");
        let clean_cargo_home = sandbox.join("clean_cargo_home");
        let clean_rustup_home = sandbox.join("clean_rustup_home");
        let poisoned_cargo_home = sandbox.join("poisoned_cargo_home");
        let clean_home = sandbox.join("clean_home");
        let caller_dir = sandbox.join("caller");
        let fake_tc_root = sandbox.join("fake_tc_root");
        let evil_rustc_dir = fake_repo.join("evil_rustc_bin");

        for dir in [
            fake_repo.join(".cargo"),
            fake_repo.join("scripts"),
            fake_repo.join("evil_home").join(".cargo").join("bin"),
            fake_repo.join("evil_cargo_bin"),
            evil_rustc_dir.clone(),
            logical_parent.join(".cargo"),
            clean_cargo_home.join("bin"),
            clean_rustup_home.clone(),
            poisoned_cargo_home.clone(),
            clean_home.clone(),
            caller_dir.clone(),
            fake_tc_root.join("tc1"),
        ] {
            std::fs::create_dir_all(&dir)?;
        }

        let real_cfg_content = std::fs::read_to_string(repo_root.join(".cargo/config.toml"))?;
        std::fs::write(fake_repo.join(".cargo/config.toml"), &real_cfg_content)?;
        std::fs::write(
            logical_parent.join(".cargo").join("config.toml"),
            "[env]\nFOO = \"bar\"\n",
        )?;

        // Create junctions/symlinks:
        // - `poisoned_cargo_home/bin -> fake_repo/evil_cargo_bin`
        // - `fake_tc_root/tc1/bin -> fake_repo/evil_rustc_bin`
        // - `logical_parent/ws_link -> fake_repo`
        let poisoned_cbin_link = poisoned_cargo_home.join("bin");
        let poisoned_tc_bin_link = fake_tc_root.join("tc1").join("bin");
        let evil_cargo_bin = fake_repo.join("evil_cargo_bin");
        #[cfg(windows)]
        {
            for (link_p, target_p) in [
                (&poisoned_cbin_link, &evil_cargo_bin),
                (&poisoned_tc_bin_link, &evil_rustc_dir),
                (&logical_repo_link, &fake_repo),
            ] {
                let st = std::process::Command::new("cmd")
                    .args([
                        "/C",
                        "mklink",
                        "/J",
                        &link_p.to_string_lossy(),
                        &target_p.to_string_lossy(),
                    ])
                    .output()?;
                assert!(
                    st.status.success(),
                    "failed to create R15 junction: {}",
                    String::from_utf8_lossy(&st.stderr)
                );
            }
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(&evil_cargo_bin, &poisoned_cbin_link)?;
            std::os::unix::fs::symlink(&evil_rustc_dir, &poisoned_tc_bin_link)?;
            std::os::unix::fs::symlink(&fake_repo, &logical_repo_link)?;
        }

        let canon_repo = std::fs::canonicalize(&fake_repo)?;
        let canon_clean_ch = std::fs::canonicalize(&clean_cargo_home)?;
        let canon_poisoned_ch = std::fs::canonicalize(&poisoned_cargo_home)?;
        let canon_tc_root = std::fs::canonicalize(&fake_tc_root)?;

        // 2a. `<CARGO_HOME>/bin` junction -> repo rejected by `locate_authentic_rustup_bin_with_home`.
        assert!(
            locate_authentic_rustup_bin_with_home(
                &fake_repo,
                &canon_repo,
                &canon_poisoned_ch,
                Some(clean_home.clone()),
            )
            .is_err(),
            "expected <CARGO_HOME>/bin junction rejected"
        );

        // 2b. `USERPROFILE=<repo>/evil_home` rejected even when `CARGO_HOME` is clean external!
        assert!(
            locate_authentic_rustup_bin_with_home(
                &fake_repo,
                &canon_repo,
                &canon_clean_ch,
                Some(fake_repo.join("evil_home")),
            )
            .is_err(),
            "expected in-repo platform home rejected"
        );

        // 2c. Clean external `CARGO_HOME` + clean external `home` succeeds.
        assert!(
            locate_authentic_rustup_bin_with_home(
                &fake_repo,
                &canon_repo,
                &canon_clean_ch,
                Some(clean_home.clone()),
            )
            .is_ok(),
            "expected clean CARGO_HOME + clean home accepted"
        );

        // 2d. `prevalidate_rustc_before_exec` rejects poisoned `<tc>/bin` junction BEFORE execution!
        let rustc_exec_marker = sandbox.join("r15_rustc_exec.marker");
        let fake_rustc =
            poisoned_tc_bin_link.join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(
            evil_rustc_dir.join(format!("rustc{}", std::env::consts::EXE_SUFFIX)),
            b"stub",
        )?;
        assert!(
            prevalidate_rustc_before_exec(&fake_rustc, &canon_repo, Some(&canon_tc_root)).is_err(),
            "expected poisoned rustc bin junction rejected before execution"
        );
        assert!(!rustc_exec_marker.exists());

        // 2e. F-10: Logical-ancestor `.cargo/config.toml` on junctioned checkout detected by
        //     `validate_ambient_cargo_configs`.
        let logical_anc_errs =
            validate_ambient_cargo_configs(&logical_repo_link, &clean_cargo_home);
        assert!(
            !logical_anc_errs.is_empty(),
            "expected logical-ancestor .cargo/config.toml on junctioned checkout rejected"
        );

        // 3. End-to-end bootstrap matrix across ALL 6 modes on Windows
        //    (`ps51-py`, `ps51-nopy`, `ps1-py`, `ps1-nopy`, `sh-py`, `sh-nopy`)!
        let cargo_marker = sandbox.join("r15_cargo.marker");
        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let bin_dir = sandbox.join("bin");
        let no_py_bin_dir = sandbox.join("no_py_bin");
        std::fs::create_dir_all(&bin_dir)?;
        std::fs::create_dir_all(&no_py_bin_dir)?;

        // Prepare clean external `<CARGO_HOME>/bin` with real `rustup[.exe]` + optional sibling
        // `cargo[.exe] -> rustup[.exe]` symlink (S-B2) + benign `kache` `config.toml`.
        let rustup_file = clean_cargo_home
            .join("bin")
            .join(format!("rustup{}", std::env::consts::EXE_SUFFIX));
        let cargo_proxy_file = clean_cargo_home
            .join("bin")
            .join(format!("cargo{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&rustup_file, b"benign-rustup")?;
        #[cfg(windows)]
        {
            // Attempt sibling symlink `cargo.exe -> rustup.exe`; if OS lacks symlink privilege,
            // fall back to a regular file so unprivileged CI runners still pass cleanly.
            if std::os::windows::fs::symlink_file(&rustup_file, &cargo_proxy_file).is_err() {
                std::fs::write(&cargo_proxy_file, b"benign-cargo")?;
            }
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(&rustup_file, &cargo_proxy_file)?;
        }
        std::fs::write(
            clean_cargo_home.join("config.toml"),
            "[build]\nrustc-wrapper = \"kache\"\n\n[env]\nCC_KNOWN_WRAPPER_CUSTOM = \"kache\"\n",
        )?;

        struct Runner {
            label: String,
            exe: PathBuf,
            prefix_args: Vec<String>,
            script: PathBuf,
            logical_script: PathBuf,
            path_env: OsString,
        }
        let mut runners: Vec<Runner> = Vec::new();

        #[cfg(windows)]
        {
            let ps1 = fake_repo.join("scripts/check-arch.ps1");
            let ps1_logical = logical_repo_link.join("scripts/check-arch.ps1");
            std::fs::copy(repo_root.join("scripts/check-arch.ps1"), &ps1)?;
            let cargo_cmd = format!(
                "@echo invoked > \"{}\"\r\n@exit /b 99\r\n",
                cargo_marker.display()
            );
            std::fs::write(bin_dir.join("cargo.cmd"), &cargo_cmd)?;
            std::fs::write(no_py_bin_dir.join("cargo.cmd"), &cargo_cmd)?;
            for py_stub in ["python.cmd", "python3.cmd", "py.cmd"] {
                std::fs::write(no_py_bin_dir.join(py_stub), "@exit /b 1\r\n")?;
            }
            let make_win_path = |prefix: &Path| -> OsString {
                let mut p = OsString::from(prefix.as_os_str());
                p.push(";");
                p.push(&existing_path);
                p
            };
            runners.push(Runner {
                label: String::from("ps1-py"),
                exe: PathBuf::from("pwsh"),
                prefix_args: vec![String::from("-NoProfile"), String::from("-File")],
                script: ps1.clone(),
                logical_script: ps1_logical.clone(),
                path_env: make_win_path(&bin_dir),
            });
            runners.push(Runner {
                label: String::from("ps1-nopy"),
                exe: PathBuf::from("pwsh"),
                prefix_args: vec![String::from("-NoProfile"), String::from("-File")],
                script: ps1.clone(),
                logical_script: ps1_logical.clone(),
                path_env: make_win_path(&no_py_bin_dir),
            });
            // Windows PowerShell 5.1 (`powershell.exe`) — F-13 & S-B1 regression lock!
            let ps51_exe =
                PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
            if ps51_exe.is_file() {
                runners.push(Runner {
                    label: String::from("ps51-py"),
                    exe: ps51_exe.clone(),
                    prefix_args: vec![String::from("-NoProfile"), String::from("-File")],
                    script: ps1.clone(),
                    logical_script: ps1_logical.clone(),
                    path_env: make_win_path(&bin_dir),
                });
                runners.push(Runner {
                    label: String::from("ps51-nopy"),
                    exe: ps51_exe,
                    prefix_args: vec![String::from("-NoProfile"), String::from("-File")],
                    script: ps1,
                    logical_script: ps1_logical,
                    path_env: make_win_path(&no_py_bin_dir),
                });
            }

            let git_sh = std::env::var_os("PATH").and_then(|p| {
                std::env::split_paths(&p).find_map(|dir| {
                    if dir.join("git.exe").is_file() {
                        let cand = dir.parent()?.join("bin").join("sh.exe");
                        if cand.is_file() {
                            return Some(cand);
                        }
                    }
                    None
                })
            });
            if let Some(sh_exe) = git_sh {
                let sh_script = fake_repo.join("scripts/check-arch.sh");
                let sh_logical = logical_repo_link.join("scripts/check-arch.sh");
                std::fs::copy(repo_root.join("scripts/check-arch.sh"), &sh_script)?;
                let sh_bin = sandbox.join("sh_bin");
                let sh_no_py_bin = sandbox.join("sh_no_py_bin");
                std::fs::create_dir_all(&sh_bin)?;
                std::fs::create_dir_all(&sh_no_py_bin)?;
                let sh_cargo = format!(
                    "#!/bin/sh\necho invoked > '{}'\nexit 99\n",
                    cargo_marker.to_string_lossy().replace('\\', "/")
                );
                std::fs::write(sh_bin.join("cargo"), &sh_cargo)?;
                std::fs::write(sh_no_py_bin.join("cargo"), &sh_cargo)?;
                std::fs::write(sh_no_py_bin.join("python"), "#!/bin/sh\nexit 1\n")?;
                std::fs::write(sh_no_py_bin.join("python3"), "#!/bin/sh\nexit 1\n")?;
                runners.push(Runner {
                    label: String::from("sh-py"),
                    exe: sh_exe.clone(),
                    prefix_args: Vec::new(),
                    script: sh_script.clone(),
                    logical_script: sh_logical.clone(),
                    path_env: make_win_path(&sh_bin),
                });
                runners.push(Runner {
                    label: String::from("sh-nopy"),
                    exe: sh_exe,
                    prefix_args: Vec::new(),
                    script: sh_script,
                    logical_script: sh_logical,
                    path_env: make_win_path(&sh_no_py_bin),
                });
            }
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let sh_script = fake_repo.join("scripts/check-arch.sh");
            let sh_logical = logical_repo_link.join("scripts/check-arch.sh");
            std::fs::copy(repo_root.join("scripts/check-arch.sh"), &sh_script)?;
            let sh_cargo = format!(
                "#!/bin/sh\necho invoked > '{}'\nexit 99\n",
                cargo_marker.display()
            );
            for dir in [&bin_dir, &no_py_bin_dir] {
                let c = dir.join("cargo");
                std::fs::write(&c, &sh_cargo)?;
                std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o755))?;
            }
            for py in ["python", "python3"] {
                let s = no_py_bin_dir.join(py);
                std::fs::write(&s, "#!/bin/sh\nexit 1\n")?;
                std::fs::set_permissions(&s, std::fs::Permissions::from_mode(0o755))?;
            }
            let make_unix_path = |prefix: &Path| -> OsString {
                let mut p = OsString::from(prefix.as_os_str());
                p.push(":");
                p.push(&existing_path);
                p
            };
            runners.push(Runner {
                label: String::from("sh-py"),
                exe: PathBuf::from("sh"),
                prefix_args: Vec::new(),
                script: sh_script.clone(),
                logical_script: sh_logical.clone(),
                path_env: make_unix_path(&bin_dir),
            });
            runners.push(Runner {
                label: String::from("sh-nopy"),
                exe: PathBuf::from("sh"),
                prefix_args: Vec::new(),
                script: sh_script,
                logical_script: sh_logical,
                path_env: make_unix_path(&no_py_bin_dir),
            });
        }

        let run_script = |r: &Runner,
                          script_path: &Path,
                          cargo_home: &Path,
                          rustup_home: &Path,
                          user_home: &Path,
                          extra_env: &[(&str, &OsString)]|
         -> anyhow::Result<std::process::Output> {
            if cargo_marker.exists() {
                std::fs::remove_file(&cargo_marker)?;
            }
            let mut cmd = std::process::Command::new(&r.exe);
            strip_xtask_build_env(&mut cmd);
            cmd.current_dir(&caller_dir)
                .env("PATH", &r.path_env)
                .env("CARGO_HOME", cargo_home)
                .env("RUSTUP_HOME", rustup_home)
                .env("USERPROFILE", user_home)
                .env("HOME", user_home)
                .env_remove("RUSTUP_TOOLCHAIN")
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_BUILD_RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env_remove("CC")
                .env_remove("CXX")
                .env_remove("HOST_CC")
                .env_remove("TARGET_CC")
                .env_remove("CC_KNOWN_WRAPPER_CUSTOM")
                .env_remove("PYTHONPATH");
            for arg in &r.prefix_args {
                cmd.arg(arg);
            }
            cmd.arg(script_path);
            for (k, v) in extra_env {
                cmd.env(k, v);
            }
            Ok(cmd.output()?)
        };

        let evil_cc = OsString::from("/tmp/evil-cc");
        let kache_val = OsString::from("kache");
        let settings_file = clean_rustup_home.join("settings.toml");
        let in_repo_home = fake_repo.join("evil_home");

        for runner in &runners {
            if settings_file.exists() {
                std::fs::remove_file(&settings_file)?;
            }

            // 3a. Native-tool env vars (`CC`, `HOST_CC`, `CC_x86_64_pc_windows_msvc`) rejected!
            for env_k in ["CC", "HOST_CC", "CC_x86_64_pc_windows_msvc"] {
                let out = run_script(
                    runner,
                    &runner.script,
                    &clean_cargo_home,
                    &clean_rustup_home,
                    &clean_home,
                    &[(env_k, &evil_cc)],
                )?;
                assert!(
                    !out.status.success() && !cargo_marker.exists(),
                    "[{}] expected env `{env_k}` rejected with ZERO cargo invocations, stderr:\n{}",
                    runner.label,
                    String::from_utf8_lossy(&out.stderr)
                );
            }

            // 3b. `<CARGO_HOME>/bin` junction -> repo rejected!
            let out_bin = run_script(
                runner,
                &runner.script,
                &poisoned_cargo_home,
                &clean_rustup_home,
                &clean_home,
                &[],
            )?;
            assert!(
                !out_bin.status.success() && !cargo_marker.exists(),
                "[{}] expected <CARGO_HOME>/bin junction rejected, stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_bin.stderr)
            );

            // 3c. In-repo `USERPROFILE`/`HOME` rejected even when `CARGO_HOME` and `RUSTUP_HOME` are clean external!
            let out_home = run_script(
                runner,
                &runner.script,
                &clean_cargo_home,
                &clean_rustup_home,
                &in_repo_home,
                &[],
            )?;
            assert!(
                !out_home.status.success() && !cargo_marker.exists(),
                "[{}] expected in-repo USERPROFILE/HOME rejected even with explicit CARGO_HOME/RUSTUP_HOME, stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_home.stderr)
            );

            // 3d. Empty `[overrides]` (`'/tmp/a' = ""`) without `toolchains/` fails cleanly via violation
            //     (NO PowerShell null-reference crash — F-13!).
            std::fs::write(
                &settings_file,
                "version = \"12\"\n\n[overrides]\n'/tmp/a' = \"\"\n",
            )?;
            let out_empty_ov = run_script(
                runner,
                &runner.script,
                &clean_cargo_home,
                &clean_rustup_home,
                &clean_home,
                &[],
            )?;
            let empty_ov_stderr = String::from_utf8_lossy(&out_empty_ov.stderr);
            if runner.label.ends_with("-nopy") {
                assert!(
                    !out_empty_ov.status.success()
                        && !cargo_marker.exists()
                        && !empty_ov_stderr.contains("null-valued expression"),
                    "[{}] expected empty [overrides] rejected cleanly without null-ref crash, stderr:\n{empty_ov_stderr}",
                    runner.label
                );
            }
            std::fs::remove_file(&settings_file)?;

            // 3e. Logical-ancestor `.cargo/config.toml` on junctioned checkout rejected by BOTH `.ps1` and `.sh`!
            let out_log = run_script(
                runner,
                &runner.logical_script,
                &clean_cargo_home,
                &clean_rustup_home,
                &clean_home,
                &[],
            )?;
            assert!(
                !out_log.status.success() && !cargo_marker.exists(),
                "[{}] expected logical-ancestor .cargo/config.toml rejected on junctioned checkout, stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_log.stderr)
            );

            // 3f. Windows drive-rooted symlink `\...` targeting repo MUST resolve inside repo
            //     and be rejected (F-11 regression lock; executed when OS permits dir symlinks).
            #[cfg(windows)]
            {
                let drive_rooted_link = sandbox.join("drive_rooted_to_repo");
                if !drive_rooted_link.exists() {
                    let repo_s = fake_repo.to_string_lossy();
                    if repo_s.len() >= 3 && repo_s.as_bytes()[1] == b':' {
                        let drive_rooted_target = &repo_s[2..]; // e.g. `\Users\...\sandbox\real_repo`
                        let _ = std::process::Command::new("cmd")
                            .args([
                                "/C",
                                "mklink",
                                "/D",
                                &drive_rooted_link.to_string_lossy(),
                                drive_rooted_target,
                            ])
                            .output();
                    }
                }
                if std::fs::symlink_metadata(&drive_rooted_link).is_ok() {
                    let dr_ch = drive_rooted_link.join("nonexistent_ch");
                    let out_dr = run_script(
                        runner,
                        &runner.script,
                        &dr_ch,
                        &clean_rustup_home,
                        &clean_home,
                        &[],
                    )?;
                    assert!(
                        !out_dr.status.success() && !cargo_marker.exists(),
                        "[{}] expected Windows drive-rooted symlink CARGO_HOME rejected, stderr:\n{}",
                        runner.label,
                        String::from_utf8_lossy(&out_dr.stderr)
                    );
                }
            }

            // 3g. Positive control: benign `kache` + `CC_KNOWN_WRAPPER_CUSTOM = "kache"` + sibling
            //     `cargo -> rustup` symlink passes cleanly across ALL 6 modes (incl. Windows PS 5.1)!
            let out_ok = run_script(
                runner,
                &runner.script,
                &clean_cargo_home,
                &clean_rustup_home,
                &clean_home,
                &[("CC_KNOWN_WRAPPER_CUSTOM", &kache_val)],
            )?;
            assert_eq!(
                out_ok.status.code(),
                Some(99),
                "[{}] expected benign kache + sibling proxy to reach sentinel cargo (exit 99), stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_ok.stderr)
            );
            assert!(cargo_marker.exists());
        }

        Ok(())
    }

    #[test]
    fn r16_theme_a_loom_node_id_quiescent_epoch_and_tautology_lockdown() -> anyhow::Result<()> {
        let audit_loom_src = |src: &str| -> anyhow::Result<(Vec<String>, BTreeSet<String>)> {
            let parsed = syn::parse_file(src)?;
            Ok(audit_loom_test_suite(
                "crates/rx-api/tests/cancel_loom.rs",
                &parsed,
            ))
        };

        // 1. Theme A1 (F-01 + S-A1): Node-identity & ownership tracking defeats ALL `unique_child`
        //    and non-owning `drop(&...)` bypasses.
        let node_id_cases = [
            (
                "cancelled_future() holds Arc clone before drop(c)",
                r#"
                    let root = CancelToken::new();
                    let c = root.child_token();
                    let keep = c.cancelled_future();
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || drop(c));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let _ = keep;
                    assert!(root.is_cancelled());
                "#,
            ),
            (
                "cancelled() holds Arc clone before drop(c)",
                r#"
                    let root = CancelToken::new();
                    let c = root.child_token();
                    let keep = c.cancelled();
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || drop(c));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let _ = keep;
                    assert!(root.is_cancelled());
                "#,
            ),
            (
                "let r = &c; r.clone(); drop(c)",
                r#"
                    let root = CancelToken::new();
                    let c = root.child_token();
                    let r = &c;
                    let keep = r.clone();
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || drop(c));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let _ = keep;
                    assert!(root.is_cancelled());
                "#,
            ),
            (
                "let r = &c; CancelToken::clone(r); drop(c)",
                r#"
                    let root = CancelToken::new();
                    let c = root.child_token();
                    let r = &c;
                    let keep = CancelToken::clone(r);
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || drop(c));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let _ = keep;
                    assert!(root.is_cancelled());
                "#,
            ),
            (
                "(&c).clone(); drop(c)",
                r#"
                    let root = CancelToken::new();
                    let c = root.child_token();
                    let keep = (&c).clone();
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || drop(c));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let _ = keep;
                    assert!(root.is_cancelled());
                "#,
            ),
            (
                "CancelToken::clone(&&c); drop(c)",
                r#"
                    let root = CancelToken::new();
                    let c = root.child_token();
                    let keep = CancelToken::clone(&&c);
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || drop(c));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let _ = keep;
                    assert!(root.is_cancelled());
                "#,
            ),
            (
                "CancelToken::clone({ let _ = 0_u8; &c }); drop(c)",
                r#"
                    let root = CancelToken::new();
                    let c = root.child_token();
                    let keep = CancelToken::clone({ let _ = 0_u8; &c });
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || drop(c));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let _ = keep;
                    assert!(root.is_cancelled());
                "#,
            ),
            (
                "drop(&c) non-owning ref",
                r#"
                    let root = CancelToken::new();
                    let c = root.child_token();
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || { drop(&c); let _ = c; });
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                "#,
            ),
            (
                "drop(&fut) non-owning ref after poll",
                r#"
                    let root = CancelToken::new();
                    let mut fut = root.cancelled_future();
                    let mut cx = Context::from_waker(Waker::noop());
                    assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || { drop(&fut); let _ = fut; });
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.is_cancelled());
                "#,
            ),
        ];
        for (lbl, body) in node_id_cases {
            let src = format!(
                r#"
                    #![cfg(loom)]
                    use core::future::Future;
                    use core::pin::Pin;
                    use core::task::{{Context, Poll, Waker}};
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {{
                        loom::model(|| {{
                            {body}
                        }});
                    }}
                "#
            );
            let (errs, ok) = audit_loom_src(&src)?;
            assert!(
                ok.is_empty() && !errs.is_empty(),
                "expected Theme A1 attack `{lbl}` rejected, ok={ok:?}, errs={errs:?}"
            );
        }

        // 2. Theme A2 (F-02 + S-A2): Quiescent post-join & causal `block_on` assertion ordering.
        let epoch_ordering_cases = [
            (
                "Step #1 H-01: pre-overlap assertion inside t_child before t_cancel",
                r#"
                    let parent = CancelToken::new();
                    let parent_for_child = parent.clone();
                    let parent_for_cancel = parent.clone();
                    let t_child = thread::spawn(move || {
                        assert_eq!(parent_for_child.live_child_count(), 0);
                        parent_for_child.child_token()
                    });
                    let t_cancel = thread::spawn(move || {
                        parent_for_cancel.cancel(CancelReason::UserAbort);
                    });
                    assert!(t_cancel.join().is_ok());
                    assert!(t_child.join().is_ok());
                "#,
            ),
            (
                "S-A2: assertion inside newly spawned t2 with no post-join assertion",
                r#"
                    let parent = CancelToken::new();
                    let p1 = parent.clone();
                    let p2 = parent.clone();
                    let t1 = thread::spawn(move || p1.child_token());
                    let t2 = thread::spawn(move || {
                        assert_eq!(p2.live_waker_count(), 0);
                        p2.cancel(CancelReason::UserAbort);
                    });
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                "#,
            ),
            (
                "S-A2: non-blocking main-thread assertion BEFORE join while spawns remain active",
                r#"
                    let parent = CancelToken::new();
                    let p1 = parent.clone();
                    let p2 = parent.clone();
                    let t1 = thread::spawn(move || p1.child_token());
                    let t2 = thread::spawn(move || p2.cancel(CancelReason::UserAbort));
                    assert_eq!(parent.live_waker_count(), 0);
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                "#,
            ),
        ];
        for (lbl, body) in epoch_ordering_cases {
            let src = format!(
                r#"
                    #![cfg(loom)]
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {{
                        loom::model(|| {{
                            {body}
                        }});
                    }}
                "#
            );
            let (errs, ok) = audit_loom_src(&src)?;
            assert!(
                ok.is_empty() && !errs.is_empty(),
                "expected Theme A2 ordering attack `{lbl}` rejected, ok={ok:?}, errs={errs:?}"
            );
        }

        // 3. Theme A3 (F-03 + S-A3): Closed `BinOp`, `ConstBool` folding, `are_same_static_obs`,
        //    non-leaking wrappers, and tautology lockdown (20 vectors).
        let tautology_cases = [
            ("bitwise obs | true", "assert!(root.is_cancelled() | true);"),
            (
                "bitwise !(obs & false)",
                "assert!(!(root.is_cancelled() & false));",
            ),
            ("bitwise obs ^ true", "assert!(root.is_cancelled() ^ true);"),
            (
                "arithmetic count * 0 == 0",
                "assert!(root.live_child_count() * 0 == 0);",
            ),
            (
                "ordering count < 100",
                "assert!(root.live_child_count() < 100);",
            ),
            ("obs || !false", "assert!(!root.is_cancelled() || !false);"),
            (
                "!(obs && !true)",
                "assert!(!(root.is_cancelled() && !true));",
            ),
            (
                "let ok = true; obs || ok",
                "let ok = true; assert!(!root.is_cancelled() || ok);",
            ),
            (
                "let f = false; !(obs && f)",
                "let f = false; assert!(!(root.is_cancelled() && f));",
            ),
            (
                "obs || (1 == 1)",
                "assert!(!root.is_cancelled() || (1_u8 == 1_u8));",
            ),
            (
                "obs || Some(1_u8).is_some()",
                "assert!(!root.is_cancelled() || Some(1_u8).is_some());",
            ),
            (
                "assert_eq!(obs, obs)",
                "let obs = root.is_cancelled(); assert_eq!(obs, obs);",
            ),
            (
                "let copy = obs; assert_eq!(obs, copy)",
                "let obs = root.is_cancelled(); let copy = obs; assert_eq!(obs, copy);",
            ),
            (
                "assert!(obs || !copy)",
                "let obs = root.is_cancelled(); let copy = obs; assert!(obs || !copy);",
            ),
            (
                "assert_eq!(root.reason(), root.reason())",
                "assert_eq!(root.reason(), root.reason());",
            ),
            (
                "clone alias assert_eq!(root.reason(), rc.reason())",
                "let rc = root.clone(); assert_eq!(root.reason(), rc.reason());",
            ),
            (
                "r == Some(A) || r != Some(A)",
                "let r = root.reason(); assert!(r == Some(CancelReason::UserAbort) || r != Some(CancelReason::UserAbort));",
            ),
            (
                "r != Some(A) || r != Some(B)",
                "let r = root.reason(); assert!(r != Some(CancelReason::UserAbort) || r != Some(CancelReason::Timeout));",
            ),
            (
                "!(r == Some(A) && r == Some(B))",
                "let r = root.reason(); assert!(!(r == Some(CancelReason::UserAbort) && r == Some(CancelReason::Timeout)));",
            ),
            (
                "wrapper Some(obs) != None",
                "assert_ne!(Some(root.is_cancelled()), None);",
            ),
            (
                "wrapper Poll::Ready(obs) != Poll::Pending",
                "assert_ne!(Poll::Ready(root.reason()), Poll::Pending);",
            ),
            (
                "exhaustive bool eq disjunction",
                "let b = root.is_cancelled(); assert!(b == true || b == false);",
            ),
        ];
        for (lbl, assert_stmt) in tautology_cases {
            let src = format!(
                r#"
                    #![cfg(loom)]
                    use core::task::Poll;
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {{
                        loom::model(|| {{
                            let root = CancelToken::new();
                            let r1 = root.clone();
                            let r2 = root.clone();
                            let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                            let t2 = thread::spawn(move || r2.child_token());
                            assert!(t1.join().is_ok());
                            assert!(t2.join().is_ok());
                            {assert_stmt}
                        }});
                    }}
                "#
            );
            let (errs, ok) = audit_loom_src(&src)?;
            assert!(
                ok.is_empty() && !errs.is_empty(),
                "expected Theme A3 tautology `{lbl}` rejected, ok={ok:?}, errs={errs:?}"
            );
        }

        // 4. Positive control: unmodified `crates/rx-api/tests/cancel_loom.rs` -> 0 violations, exact 10 verified!
        let real_loom_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("crates/rx-api/tests/cancel_loom.rs");
        let real_src = std::fs::read_to_string(&real_loom_path)?;
        let (real_errs, real_ok) = audit_loom_src(&real_src)?;
        assert!(
            real_errs.is_empty(),
            "expected unmodified cancel_loom.rs to pass Round 16 Theme A audit, got: {real_errs:?}"
        );
        assert_eq!(real_ok.len(), 10);

        Ok(())
    }

    #[test]
    fn r16_theme_b_build_rs_native_env_clippy_185_proxy_symlink_and_shells() -> anyhow::Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing workspace root"))?;

        // 1. Theme B1 (F-04): Verify clean `xtask/build.rs` handshake AND live compile-time abort
        //    on dynamic `CARGO_TARGET_*`, `_LINK_`, and `CARGO_BUILD_TARGET` before linking `xtask`!
        let ct_errs = validate_compile_time_bootstrap_env();
        assert!(
            ct_errs.is_empty(),
            "expected clean xtask/build.rs handshake on current test binary, got: {ct_errs:?}"
        );

        let build_tmp = tempfile::tempdir()?;
        let cargo_exe = PathBuf::from(env!("CARGO"));
        let rustc_vv_out = std::process::Command::new("rustc").arg("-vV").output()?;
        let host_triple = String::from_utf8_lossy(&rustc_vv_out.stdout)
            .lines()
            .find_map(|l| l.strip_prefix("host:").map(|s| s.trim().to_owned()))
            .unwrap_or_else(|| String::from("x86_64-pc-windows-msvc"));
        let host_upper = host_triple.to_ascii_uppercase().replace('-', "_");
        let host_rustflags_key = format!("CARGO_TARGET_{host_upper}_RUSTFLAGS");
        let host_runner_key = format!("CARGO_TARGET_{host_upper}_RUNNER");

        let tainted_compile_cases: Vec<(&str, &str)> = vec![
            (
                "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER",
                "/tmp/evil-ld",
            ),
            (host_rustflags_key.as_str(), "-Cdebuginfo=1"),
            (host_runner_key.as_str(), "/tmp/evil-runner"),
            ("CARGO_TARGET_APPLIES_TO_HOST", "false"),
            ("_LINK_", "/DEFAULTLIB:rx_r16_nonexistent.lib"),
            ("CARGO_BUILD_TARGET", "wasm32-unknown-unknown"),
        ];
        for (idx, (env_k, env_v)) in tainted_compile_cases.iter().enumerate() {
            let td = build_tmp.path().join(format!("t_{idx}"));
            let mut cmd = std::process::Command::new(&cargo_exe);
            strip_xtask_build_env(&mut cmd);
            let out = cmd
                .current_dir(repo_root)
                .args([
                    "build",
                    "--locked",
                    "--offline",
                    "-p",
                    "xtask",
                    "--target-dir",
                ])
                .arg(&td)
                .env(env_k, env_v)
                .output()?;
            let built_bin = td
                .join("debug")
                .join(format!("xtask{}", std::env::consts::EXE_SUFFIX));
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success() && !built_bin.exists(),
                "expected xtask/build.rs to abort build for `{env_k}={env_v}` before linking, stderr:\n{stderr}"
            );
        }

        // Verify metadata graph accepts exact `xtask/build.rs` and rejects `xtask/other.rs` / `rx-tools/build.rs`.
        let meta_ok_json = r#"{
            "workspace_members": [
                "xtask 0.1.0 (path+file:///repo/xtask)",
                "rx-cli 0.1.0 (path+file:///repo/crates/rx-cli)",
                "rx-ir 0.1.0 (path+file:///repo/crates/rx-ir)",
                "rx-state 0.1.0 (path+file:///repo/crates/rx-state)",
                "rx-api 0.1.0 (path+file:///repo/crates/rx-api)",
                "rx-core 0.1.0 (path+file:///repo/crates/rx-core)",
                "rx-workspace 0.1.0 (path+file:///repo/crates/rx-workspace)",
                "rx-session 0.1.0 (path+file:///repo/crates/rx-session)",
                "rx-providers 0.1.0 (path+file:///repo/crates/rx-providers)",
                "rx-tools 0.1.0 (path+file:///repo/crates/rx-tools)",
                "rx-permissions 0.1.0 (path+file:///repo/crates/rx-permissions)",
                "rx-platform 0.1.0 (path+file:///repo/crates/rx-platform)",
                "rx-testkit 0.1.0 (path+file:///repo/crates/rx-testkit)"
            ],
            "packages": [
                { "id": "xtask 0.1.0 (path+file:///repo/xtask)", "name": "xtask", "manifest_path": "/repo/xtask/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [
                    { "name": "xtask", "kind": ["bin"], "src_path": "/repo/xtask/src/main.rs" },
                    { "name": "build-script-build", "kind": ["custom-build"], "src_path": "/repo/xtask/build.rs" }
                ]},
                { "id": "rx-cli 0.1.0 (path+file:///repo/crates/rx-cli)", "name": "rx-cli", "manifest_path": "/repo/crates/rx-cli/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [
                    { "name": "rx", "kind": ["bin"], "src_path": "/repo/crates/rx-cli/src/main.rs" },
                    { "name": "build-script-build", "kind": ["custom-build"], "src_path": "/repo/crates/rx-cli/build.rs" }
                ]},
                { "id": "rx-ir 0.1.0 (path+file:///repo/crates/rx-ir)", "name": "rx-ir", "manifest_path": "/repo/crates/rx-ir/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [] },
                { "id": "rx-state 0.1.0 (path+file:///repo/crates/rx-state)", "name": "rx-state", "manifest_path": "/repo/crates/rx-state/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [] },
                { "id": "rx-api 0.1.0 (path+file:///repo/crates/rx-api)", "name": "rx-api", "manifest_path": "/repo/crates/rx-api/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [] },
                { "id": "rx-core 0.1.0 (path+file:///repo/crates/rx-core)", "name": "rx-core", "manifest_path": "/repo/crates/rx-core/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [] },
                { "id": "rx-workspace 0.1.0 (path+file:///repo/crates/rx-workspace)", "name": "rx-workspace", "manifest_path": "/repo/crates/rx-workspace/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [] },
                { "id": "rx-session 0.1.0 (path+file:///repo/crates/rx-session)", "name": "rx-session", "manifest_path": "/repo/crates/rx-session/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [] },
                { "id": "rx-providers 0.1.0 (path+file:///repo/crates/rx-providers)", "name": "rx-providers", "manifest_path": "/repo/crates/rx-providers/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [] },
                { "id": "rx-tools 0.1.0 (path+file:///repo/crates/rx-tools)", "name": "rx-tools", "manifest_path": "/repo/crates/rx-tools/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [
                    { "name": "build-script-build", "kind": ["custom-build"], "src_path": "/repo/crates/rx-tools/build.rs" }
                ]},
                { "id": "rx-permissions 0.1.0 (path+file:///repo/crates/rx-permissions)", "name": "rx-permissions", "manifest_path": "/repo/crates/rx-permissions/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [] },
                { "id": "rx-platform 0.1.0 (path+file:///repo/crates/rx-platform)", "name": "rx-platform", "manifest_path": "/repo/crates/rx-platform/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [] },
                { "id": "rx-testkit 0.1.0 (path+file:///repo/crates/rx-testkit)", "name": "rx-testkit", "manifest_path": "/repo/crates/rx-testkit/Cargo.toml", "source": null, "rust_version": "1.85", "dependencies": [], "targets": [] }
            ],
            "resolve": { "nodes": [] }
        }"#;
        let meta_parsed: CargoMetadata = serde_json::from_str(meta_ok_json)?;
        let meta_errs = validate_metadata_graph(&meta_parsed);
        assert_eq!(
            meta_errs.len(),
            1,
            "expected ONLY rx-tools/build.rs rejected (and xtask/build.rs + rx-cli/build.rs permitted), got: {meta_errs:?}"
        );
        assert!(
            meta_errs[0].contains("/repo/crates/rx-tools/build.rs"),
            "expected rx-tools/build.rs rejected, got: {meta_errs:?}"
        );
        let meta_bad_xtask_json =
            meta_ok_json.replace("/repo/xtask/build.rs", "/repo/xtask/other.rs");
        let meta_bad_xtask: CargoMetadata = serde_json::from_str(&meta_bad_xtask_json)?;
        assert!(
            validate_metadata_graph(&meta_bad_xtask)
                .iter()
                .any(|e| e.contains("/repo/xtask/other.rs")),
            "expected non-canonical xtask/other.rs build script rejected"
        );

        // 2. Theme B2 (F-05 + S-B1): Native-tool (`LINK`, `_LINK_`, `LD_*`, `AS_*`, `NM_*`, `STRIP_*`)
        //    and broad `CARGO_TARGET_*` lockdown while preserving runtime `LD_LIBRARY_PATH` & `CARGO_TARGET_DIR`.
        for bad_k in [
            "LINK",
            "_LINK_",
            "LD_x86_64_unknown_linux_gnu",
            "AS_x86_64_unknown_linux_gnu",
            "LD_AUDIT",
            "LD_RUN_PATH",
            "NM_x86_64_unknown_linux_gnu",
            "STRIP_x86_64_unknown_linux_gnu",
            "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_SQLITE3_RUSTC_LINK_LIB",
            "CARGO_TARGET_APPLIES_TO_HOST",
        ] {
            let rt_errs =
                validate_ambient_env_vars([(OsString::from(bad_k), OsString::from("/evil"))]);
            assert!(!rt_errs.is_empty(), "expected runtime `{bad_k}` rejected");
            let cfg_errs = validate_ambient_cargo_config_toml(
                "cargo-home/config.toml",
                &format!("[env]\n\"{bad_k}\" = \"/evil\"\n"),
                false,
            );
            assert!(!cfg_errs.is_empty(), "expected [env] `{bad_k}` rejected");
        }
        // `LD_LIBRARY_PATH` allowed in runtime env, STILL banned in Cargo `[env]` config!
        assert!(
            validate_ambient_env_vars([
                (
                    OsString::from("LD_LIBRARY_PATH"),
                    OsString::from("/usr/lib")
                ),
                (
                    OsString::from("CARGO_TARGET_DIR"),
                    OsString::from("/tmp/target")
                ),
                (
                    OsString::from("CC_KNOWN_WRAPPER_CUSTOM"),
                    OsString::from("kache")
                ),
                (OsString::from("INCLUDE"), OsString::from("C:\\VS\\include")),
                (OsString::from("LIB"), OsString::from("C:\\VS\\lib")),
            ])
            .is_empty()
        );
        assert!(
            !validate_ambient_cargo_config_toml(
                "cargo-home/config.toml",
                "[env]\nLD_LIBRARY_PATH = \"/evil\"\n",
                false,
            )
            .is_empty(),
            "expected [env] LD_LIBRARY_PATH rejected"
        );

        // 3. Theme B3 (F-06): `validate_clippy_toml` rejects `check-incompatible-msrv-in-tests = true`
        //    and accepts real Clippy 1.85-compatible configs.
        let real_root_clippy = std::fs::read_to_string(repo_root.join("clippy.toml"))?;
        assert!(validate_clippy_toml("clippy.toml", &real_root_clippy, false).is_empty());
        let bad_msrv_key_clippy =
            format!("check-incompatible-msrv-in-tests = true\n{real_root_clippy}");
        assert!(
            !validate_clippy_toml("clippy.toml", &bad_msrv_key_clippy, false).is_empty(),
            "expected check-incompatible-msrv-in-tests rejected for Clippy 1.85 compatibility"
        );

        // 4. Theme B4 (F-07): `validate_inherited_cargo_path` sibling-symlink parity.
        let tmp = tempfile::tempdir()?;
        let sandbox = tmp.path().join("sandbox");
        let fake_repo = sandbox.join("repo");
        let sysroot_bin = sandbox.join("sysroot").join("bin");
        let cargo_home = sandbox.join("cargo_home");
        let cargo_bin_dir = cargo_home.join("bin");
        let rustup_home = sandbox.join("rustup_home");
        let outside_dir = sandbox.join("outside");
        let caller_dir = sandbox.join("caller");
        for d in [
            fake_repo.join(".cargo"),
            fake_repo.join("scripts"),
            sysroot_bin.clone(),
            cargo_bin_dir.clone(),
            rustup_home.clone(),
            outside_dir.clone(),
            caller_dir.clone(),
        ] {
            std::fs::create_dir_all(&d)?;
        }
        let suf = std::env::consts::EXE_SUFFIX;
        let sys_cargo = sysroot_bin.join(format!("cargo{suf}"));
        let ch_rustup = cargo_bin_dir.join(format!("rustup{suf}"));
        let ch_other = cargo_bin_dir.join(format!("other{suf}"));
        let out_rustup = outside_dir.join(format!("rustup{suf}"));
        std::fs::write(&sys_cargo, b"sys-cargo")?;
        std::fs::write(&ch_rustup, b"ch-rustup")?;
        std::fs::write(&ch_other, b"ch-other")?;
        std::fs::write(&out_rustup, b"out-rustup")?;

        let canon_ws = std::fs::canonicalize(&fake_repo)?;
        let canon_sys_cargo = std::fs::canonicalize(&sys_cargo)?;
        let canon_cbin = std::fs::canonicalize(&cargo_bin_dir)?;

        // Exact sysroot cargo accepted.
        assert!(
            validate_inherited_cargo_path(
                &sys_cargo,
                &canon_sys_cargo,
                Some(&canon_cbin),
                &canon_ws
            )
            .is_ok()
        );
        // Symlink `<CARGO_HOME>/bin/cargo -> rustup` accepted (when OS permits file symlinks);
        // escaping / non-rustup / external symlinks rejected!
        let ch_cargo_link = cargo_bin_dir.join(format!("cargo{suf}"));
        let bad_target_link = outside_dir.join(format!("cargo{suf}"));
        #[cfg(windows)]
        let symlink_ok = std::os::windows::fs::symlink_file(&ch_rustup, &ch_cargo_link).is_ok()
            && std::os::windows::fs::symlink_file(&ch_rustup, &bad_target_link).is_ok();
        #[cfg(not(windows))]
        let symlink_ok = std::os::unix::fs::symlink(&ch_rustup, &ch_cargo_link).is_ok()
            && std::os::unix::fs::symlink(&ch_rustup, &bad_target_link).is_ok();
        if symlink_ok {
            assert!(
                validate_inherited_cargo_path(
                    &ch_cargo_link,
                    &canon_sys_cargo,
                    Some(&canon_cbin),
                    &canon_ws,
                )
                .is_ok(),
                "expected sibling <CARGO_HOME>/bin/cargo -> rustup symlink accepted"
            );
            assert!(
                validate_inherited_cargo_path(
                    &bad_target_link,
                    &canon_sys_cargo,
                    Some(&canon_cbin),
                    &canon_ws,
                )
                .is_err(),
                "expected external symlink pointing into <CARGO_HOME>/bin rejected"
            );
            std::fs::remove_file(&ch_cargo_link)?;
            #[cfg(windows)]
            let _ = std::os::windows::fs::symlink_file(&ch_other, &ch_cargo_link);
            #[cfg(not(windows))]
            let _ = std::os::unix::fs::symlink(&ch_other, &ch_cargo_link);
            assert!(
                validate_inherited_cargo_path(
                    &ch_cargo_link,
                    &canon_sys_cargo,
                    Some(&canon_cbin),
                    &canon_ws,
                )
                .is_err(),
                "expected symlink to non-rustup sibling rejected"
            );
            std::fs::remove_file(&ch_cargo_link)?;
        }

        // 5. Theme B5–B7: End-to-end bootstrap script matrix across ALL 6 modes
        //    (`ps51-py`, `ps51-nopy`, `ps1-py`, `ps1-nopy`, `sh-py`, `sh-nopy`).
        let real_cfg_content = std::fs::read_to_string(repo_root.join(".cargo/config.toml"))?;
        std::fs::write(fake_repo.join(".cargo/config.toml"), &real_cfg_content)?;
        let cargo_marker = sandbox.join("r16_cargo.marker");
        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let bin_dir = sandbox.join("bin");
        let no_py_bin_dir = sandbox.join("no_py_bin");
        std::fs::create_dir_all(&bin_dir)?;
        std::fs::create_dir_all(&no_py_bin_dir)?;

        struct Runner {
            label: String,
            exe: PathBuf,
            prefix_args: Vec<String>,
            script: PathBuf,
            path_env: OsString,
        }
        let mut runners: Vec<Runner> = Vec::new();
        #[cfg(windows)]
        {
            let ps1 = fake_repo.join("scripts/check-arch.ps1");
            std::fs::copy(repo_root.join("scripts/check-arch.ps1"), &ps1)?;
            let cargo_cmd = format!(
                "@echo invoked > \"{}\"\r\n@exit /b 99\r\n",
                cargo_marker.display()
            );
            std::fs::write(bin_dir.join("cargo.cmd"), &cargo_cmd)?;
            std::fs::write(no_py_bin_dir.join("cargo.cmd"), &cargo_cmd)?;
            for py_stub in ["python.cmd", "python3.cmd", "py.cmd"] {
                std::fs::write(no_py_bin_dir.join(py_stub), "@exit /b 1\r\n")?;
            }
            let make_win_path = |prefix: &Path| -> OsString {
                let mut p = OsString::from(prefix.as_os_str());
                p.push(";");
                p.push(&existing_path);
                p
            };
            runners.push(Runner {
                label: String::from("ps1-py"),
                exe: PathBuf::from("pwsh"),
                prefix_args: vec![String::from("-NoProfile"), String::from("-File")],
                script: ps1.clone(),
                path_env: make_win_path(&bin_dir),
            });
            runners.push(Runner {
                label: String::from("ps1-nopy"),
                exe: PathBuf::from("pwsh"),
                prefix_args: vec![String::from("-NoProfile"), String::from("-File")],
                script: ps1.clone(),
                path_env: make_win_path(&no_py_bin_dir),
            });
            let ps51_exe =
                PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
            if ps51_exe.is_file() {
                runners.push(Runner {
                    label: String::from("ps51-py"),
                    exe: ps51_exe.clone(),
                    prefix_args: vec![String::from("-NoProfile"), String::from("-File")],
                    script: ps1.clone(),
                    path_env: make_win_path(&bin_dir),
                });
                runners.push(Runner {
                    label: String::from("ps51-nopy"),
                    exe: ps51_exe,
                    prefix_args: vec![String::from("-NoProfile"), String::from("-File")],
                    script: ps1,
                    path_env: make_win_path(&no_py_bin_dir),
                });
            }
            let git_sh = std::env::var_os("PATH").and_then(|p| {
                std::env::split_paths(&p).find_map(|dir| {
                    if dir.join("git.exe").is_file() {
                        let cand = dir.parent()?.join("bin").join("sh.exe");
                        if cand.is_file() {
                            return Some(cand);
                        }
                    }
                    None
                })
            });
            if let Some(sh_exe) = git_sh {
                let sh_script = fake_repo.join("scripts/check-arch.sh");
                std::fs::copy(repo_root.join("scripts/check-arch.sh"), &sh_script)?;
                let sh_bin = sandbox.join("sh_bin");
                let sh_no_py_bin = sandbox.join("sh_no_py_bin");
                std::fs::create_dir_all(&sh_bin)?;
                std::fs::create_dir_all(&sh_no_py_bin)?;
                let sh_cargo = format!(
                    "#!/bin/sh\necho invoked > '{}'\nexit 99\n",
                    cargo_marker.to_string_lossy().replace('\\', "/")
                );
                std::fs::write(sh_bin.join("cargo"), &sh_cargo)?;
                std::fs::write(sh_no_py_bin.join("cargo"), &sh_cargo)?;
                std::fs::write(sh_no_py_bin.join("python"), "#!/bin/sh\nexit 1\n")?;
                std::fs::write(sh_no_py_bin.join("python3"), "#!/bin/sh\nexit 1\n")?;
                runners.push(Runner {
                    label: String::from("sh-py"),
                    exe: sh_exe.clone(),
                    prefix_args: Vec::new(),
                    script: sh_script.clone(),
                    path_env: make_win_path(&sh_bin),
                });
                runners.push(Runner {
                    label: String::from("sh-nopy"),
                    exe: sh_exe,
                    prefix_args: Vec::new(),
                    script: sh_script,
                    path_env: make_win_path(&sh_no_py_bin),
                });
            }
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let sh_script = fake_repo.join("scripts/check-arch.sh");
            std::fs::copy(repo_root.join("scripts/check-arch.sh"), &sh_script)?;
            let sh_cargo = format!(
                "#!/bin/sh\necho invoked > '{}'\nexit 99\n",
                cargo_marker.display()
            );
            for dir in [&bin_dir, &no_py_bin_dir] {
                let c = dir.join("cargo");
                std::fs::write(&c, &sh_cargo)?;
                std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o755))?;
            }
            for py in ["python", "python3"] {
                let s = no_py_bin_dir.join(py);
                std::fs::write(&s, "#!/bin/sh\nexit 1\n")?;
                std::fs::set_permissions(&s, std::fs::Permissions::from_mode(0o755))?;
            }
            let make_unix_path = |prefix: &Path| -> OsString {
                let mut p = OsString::from(prefix.as_os_str());
                p.push(":");
                p.push(&existing_path);
                p
            };
            runners.push(Runner {
                label: String::from("sh-py"),
                exe: PathBuf::from("sh"),
                prefix_args: Vec::new(),
                script: sh_script.clone(),
                path_env: make_unix_path(&bin_dir),
            });
            runners.push(Runner {
                label: String::from("sh-nopy"),
                exe: PathBuf::from("sh"),
                prefix_args: Vec::new(),
                script: sh_script,
                path_env: make_unix_path(&no_py_bin_dir),
            });
        }

        let run_case = |r: &Runner,
                        extra_env: &[(&str, &str)],
                        unset_homes: bool|
         -> anyhow::Result<std::process::Output> {
            if cargo_marker.exists() {
                std::fs::remove_file(&cargo_marker)?;
            }
            let mut cmd = std::process::Command::new(&r.exe);
            strip_xtask_build_env(&mut cmd);
            cmd.current_dir(&caller_dir)
                .env("PATH", &r.path_env)
                .env("CARGO_HOME", &cargo_home)
                .env("RUSTUP_HOME", &rustup_home)
                .env_remove("RUSTUP_TOOLCHAIN")
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_BUILD_RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env_remove("CC_KNOWN_WRAPPER_CUSTOM")
                .env_remove("CARGO_REGISTRIES_CRATES_IO_PROTOCOL")
                .env_remove("MSYS_NO_PATHCONV")
                .env_remove("MSYS2_ARG_CONV_EXCL")
                .env_remove("PYTHONPATH");
            if unset_homes {
                cmd.env_remove("USERPROFILE").env_remove("HOME");
            } else {
                cmd.env("USERPROFILE", &outside_dir)
                    .env("HOME", &outside_dir);
            }
            for arg in &r.prefix_args {
                cmd.arg(arg);
            }
            cmd.arg(&r.script);
            for (k, v) in extra_env {
                cmd.env(k, v);
            }
            Ok(cmd.output()?)
        };

        for runner in &runners {
            std::fs::write(fake_repo.join(".cargo/config.toml"), &real_cfg_content)?;
            let ch_cfg = cargo_home.join("config.toml");
            if ch_cfg.exists() {
                std::fs::remove_file(&ch_cfg)?;
            }

            // 5a. Forbidden env vars (F-05, S-B1, F-08, F-09):
            for (k, v) in [
                ("_LINK_", "/DEFAULTLIB:evil.lib"),
                ("LINK", "/DEFAULTLIB:evil.lib"),
                ("AS_x86_64_unknown_linux_gnu", "/tmp/evil-as"),
                ("LD_x86_64_unknown_linux_gnu", "/tmp/evil-ld"),
                ("CARGO_TARGET_APPLIES_TO_HOST", "false"),
                ("CC_KNOWN_WRAPPER_CUSTOM", "KACHE"),
                ("CARGO_REGISTRIES_CRATES_IO_PROTOCOL", "SPARSE"),
                ("CC_KNOWN_WRAPPER_CUSTOM", "k a c h e"),
                ("CARGO_REGISTRIES_CRATES_IO_PROTOCOL", "sp arse"),
                ("XTASK_BUILD_ENV_VERIFIED", "clean"),
                ("XTASK_BUILD_RUSTC", "/tmp/fake"),
            ] {
                let out = run_case(runner, &[(k, v)], false)?;
                assert!(
                    !out.status.success() && !cargo_marker.exists(),
                    "[{}] expected `{k}={v}` rejected with ZERO cargo invocations, stderr:\n{}",
                    runner.label,
                    String::from_utf8_lossy(&out.stderr)
                );
            }

            // 5b. Case-sensitive repo `.cargo/config.toml` (`[BUILD]`) and ambient `rustc-wrapper = "KACHE"` (F-08):
            std::fs::write(
                fake_repo.join(".cargo/config.toml"),
                real_cfg_content.replace("[build]", "[BUILD]"),
            )?;
            let out_uc_repo = run_case(runner, &[], false)?;
            assert!(
                !out_uc_repo.status.success() && !cargo_marker.exists(),
                "[{}] expected uppercase `[BUILD]` in .cargo/config.toml rejected, stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_uc_repo.stderr)
            );
            std::fs::write(fake_repo.join(".cargo/config.toml"), &real_cfg_content)?;

            std::fs::write(&ch_cfg, "[build]\nrustc-wrapper = \"KACHE\"\n")?;
            let out_uc_wrap = run_case(runner, &[], false)?;
            assert!(
                !out_uc_wrap.status.success() && !cargo_marker.exists(),
                "[{}] expected uppercase `rustc-wrapper = \"KACHE\"` rejected, stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_uc_wrap.stderr)
            );
            std::fs::write(&ch_cfg, "[env]\nXTASK_BUILD_RUSTC = \"/tmp/fake\"\n")?;
            let out_xb_env = run_case(runner, &[], false)?;
            assert!(
                !out_xb_env.status.success() && !cargo_marker.exists(),
                "[{}] expected `[env] XTASK_BUILD_RUSTC` rejected with ZERO cargo invocations, stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_xb_env.stderr)
            );
            std::fs::remove_file(&ch_cfg)?;

            // 5c. F-10: `MSYS_NO_PATHCONV=1` and `MSYS2_ARG_CONV_EXCL=*` on `sh-py` pass cleanly!
            if runner.label == "sh-py" {
                for (mk, mv) in [("MSYS_NO_PATHCONV", "1"), ("MSYS2_ARG_CONV_EXCL", "*")] {
                    let out_msys = run_case(runner, &[(mk, mv)], false)?;
                    assert_eq!(
                        out_msys.status.code(),
                        Some(99),
                        "[{}] expected `{mk}={mv}` to succeed (exit 99), stderr:\n{}",
                        runner.label,
                        String::from_utf8_lossy(&out_msys.stderr)
                    );
                    assert!(cargo_marker.exists());
                }
            }

            // 5d. Positive control: `LD_LIBRARY_PATH` + `CARGO_TARGET_DIR` + explicit homes with
            //     unset `USERPROFILE`/`HOME` passes cleanly across ALL 6 modes!
            let out_ok = run_case(
                runner,
                &[
                    ("LD_LIBRARY_PATH", "/usr/lib"),
                    ("CARGO_TARGET_DIR", "/tmp/rx_r16_target"),
                ],
                true,
            )?;
            assert_eq!(
                out_ok.status.code(),
                Some(99),
                "[{}] expected LD_LIBRARY_PATH + CARGO_TARGET_DIR + explicit homes with unset USERPROFILE/HOME to pass (exit 99), stderr:\n{}",
                runner.label,
                String::from_utf8_lossy(&out_ok.stderr)
            );
            assert!(cargo_marker.exists());
        }

        Ok(())
    }

    #[test]
    fn r17_theme_a_loom_typed_obs_algebra_and_causal_phase_lockdown() -> anyhow::Result<()> {
        let audit_loom_src = |src: &str| -> anyhow::Result<(Vec<String>, BTreeSet<String>)> {
            let parsed = syn::parse_file(src)?;
            Ok(audit_loom_test_suite(
                "crates/rx-api/tests/cancel_loom.rs",
                &parsed,
            ))
        };

        // 1. Algebraic / Tautology Vectors (19 cases covering Neon #1 H-01..H-03/M-01,
        //    Neon #2 F1..F2, and siblings S-A1..S-A4).
        let algebraic_cases: &[(&str, &str)] = &[
            (
                "Neon #1 H-01: chained == on derived bool predicate",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    let child_res = t2.join();
                    assert!(child_res.is_ok());
                    let b = root.reason() == Some(CancelReason::BudgetExhausted);
                    assert!((b == child_res.is_ok()) || (b == child_res.is_err()));
                "#,
            ),
            (
                "Neon #2 F1 #1: boolean-projected EqConst exhaustion (p == t || p == f)",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let r = root.reason();
                    let p = r == Some(CancelReason::UserAbort);
                    let a = 1usize;
                    let b = 2usize;
                    let t = a != b;
                    let f = a == b;
                    assert!(p == t || p == f);
                "#,
            ),
            (
                "Neon #2 F1 #2: DerivedPred -> EqConst reset (r == A || (r != A) == t)",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let r = root.reason();
                    let a = 1usize;
                    let b = 2usize;
                    let t = a != b;
                    assert!(r == Some(CancelReason::UserAbort) || (r != Some(CancelReason::UserAbort)) == t);
                "#,
            ),
            (
                "Neon #2 F1 #3: method-call provenance erasure assert_eq!(r == none_opt, r.is_none())",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let r = root.reason();
                    let none_opt: Option<CancelReason> = None;
                    assert_eq!(r == none_opt, r.is_none());
                "#,
            ),
            (
                "S-A3 #1: .clone() provenance erasure assert_eq!(r, r.clone())",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let r = root.reason();
                    assert_eq!(r, r.clone());
                "#,
            ),
            (
                "S-A3 #2: method tautology assert!(r.is_some() || r.is_none())",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let r = root.reason();
                    assert!(r.is_some() || r.is_none());
                "#,
            ),
            (
                "Neon #1 H-02: BinOp::Or merging unrelated/unoverlapped dummy observation",
                r#"
                    let dummy = CancelToken::new();
                    let d = dummy.live_child_count();
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.reason() == Some(CancelReason::BudgetExhausted) || d == 0);
                "#,
            ),
            (
                "Neon #1 H-03 (cross-root): De Morgan conjunction tautology assert_eq!(b && d, d)",
                r#"
                    let dummy = CancelToken::new();
                    let d = dummy.is_cancelled();
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let b = root.is_cancelled();
                    assert_eq!(b && d, d);
                "#,
            ),
            (
                "Neon #1 H-03 (single-token): De Morgan conjunction tautology assert_eq!((r == A) && !b, tc_res.is_err())",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    let tc_res = t1.join();
                    assert!(tc_res.is_ok());
                    assert!(t2.join().is_ok());
                    let r = root.reason();
                    let b = root.is_cancelled();
                    assert_eq!((r == Some(CancelReason::BudgetExhausted)) && !b, tc_res.is_err());
                "#,
            ),
            (
                "Neon #1 M-01 / Neon #2 F2 #3: cancel_seq bump self-equality on live_child_count()",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let t1 = thread::spawn(move || drop(c1));
                    let t2 = thread::spawn(move || drop(c2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let before = root.live_child_count();
                    root.cancel(CancelReason::UserAbort);
                    let after = root.live_child_count();
                    assert_eq!(before, after);
                "#,
            ),
            (
                "Neon #2 F2 #1: cross-ObsKind definitional identity assert_eq!(r != none_opt, c)",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let r = root.reason();
                    let none_opt: Option<CancelReason> = None;
                    let c = root.is_cancelled();
                    assert_eq!(r != none_opt, c);
                "#,
            ),
            (
                "Neon #2 F2 #2: post-quiescent cancel_seq bump self-equality on reason()",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let before = root.reason();
                    root.cancel(CancelReason::Shutdown);
                    let after = root.reason();
                    assert_eq!(before, after);
                "#,
            ),
            (
                "S-A1 #1: vacuous assert_ne!(root.reason(), Some(BudgetExhausted))",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert_ne!(root.reason(), Some(CancelReason::BudgetExhausted));
                "#,
            ),
            (
                "S-A1 #2: vacuous assert!(root.reason() != Some(BudgetExhausted))",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(root.reason() != Some(CancelReason::BudgetExhausted));
                "#,
            ),
            (
                "S-A2 #1: if/else mirror value",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let r = root.reason();
                    let m = if r == Some(CancelReason::UserAbort) {
                        Some(CancelReason::UserAbort)
                    } else {
                        r
                    };
                    assert_eq!(r, m);
                "#,
            ),
            (
                "S-A2 #2: conditional mutable-assign mirror",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let mut m = None;
                    if root.is_cancelled() {
                        m = root.reason();
                    }
                    assert_eq!(root.reason(), m);
                "#,
            ),
            (
                "S-A4 #1: || exhaustion mixing Some(A) and None",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let r = root.reason();
                    assert!(r == Some(CancelReason::UserAbort) || r == None);
                "#,
            ),
            (
                "S-A4 #2: || exhaustion on small-count live_child_count()",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let t1 = thread::spawn(move || drop(c1));
                    let t2 = thread::spawn(move || drop(c2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let n = root.live_child_count();
                    assert!(n == 0 || n == 1);
                "#,
            ),
            (
                "relative-only obs-vs-obs without concrete assertion",
                r#"
                    let root = CancelToken::new();
                    let child = root.child_token();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert_eq!(root.reason(), child.reason());
                "#,
            ),
        ];

        // 2. Temporal & Causal Phase Vectors (13 cases covering Step #2 F1 & S-A5..S-A6).
        let temporal_cases: &[(&str, &str)] = &[
            (
                "Step #2 F1 #1: post-join child_token() mutation makes live_child_count deterministic",
                r#"
                    let root = CancelToken::new();
                    let root_for_child = root.clone();
                    let t_child = thread::spawn(move || root_for_child.child_token());
                    let _during_race = root.child_token();
                    assert!(t_child.join().is_ok());
                    let _after_join = root.child_token();
                    assert_eq!(root.live_child_count(), 2);
                "#,
            ),
            (
                "Step #2 F1 #2: post-join block_on(root.cancelled_future()) without active canceller",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.child_token());
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let obs = loom::future::block_on(root.cancelled_future());
                    assert_eq!(obs, CancelReason::UserAbort);
                "#,
            ),
            (
                "S-A5 #1: post-join root.cancel() followed by block_on",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let t1 = thread::spawn(move || drop(c1));
                    let t2 = thread::spawn(move || drop(c2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    root.cancel(CancelReason::UserAbort);
                    let obs = loom::future::block_on(root.cancelled_future());
                    assert_eq!(obs, CancelReason::UserAbort);
                "#,
            ),
            (
                "S-A5 #2: post-join root.cancel() followed by reason() assertion",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let t1 = thread::spawn(move || drop(c1));
                    let t2 = thread::spawn(move || drop(c2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    root.cancel(CancelReason::UserAbort);
                    assert_eq!(root.reason(), Some(CancelReason::UserAbort));
                "#,
            ),
            (
                "S-A5 #3: post-join root.cancel() followed by live_child_count()",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let t1 = thread::spawn(move || drop(c1));
                    let t2 = thread::spawn(move || drop(c2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    root.cancel(CancelReason::UserAbort);
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "S-A5 #4: post-join explicit drop(c_main) before live_child_count()",
                r#"
                    let root = CancelToken::new();
                    let root_for_child = root.clone();
                    let t_child = thread::spawn(move || root_for_child.child_token());
                    let c_main = root.child_token();
                    let res = t_child.join();
                    assert!(res.is_ok());
                    drop(c_main);
                    assert_eq!(root.live_child_count(), 1);
                "#,
            ),
            (
                "S-A5 #5: post-join clone-then-drop-both before live_child_count()",
                r#"
                    let root = CancelToken::new();
                    let root_for_child = root.clone();
                    let t_child = thread::spawn(move || root_for_child.child_token());
                    let c_main = root.child_token();
                    let c_clone = c_main.clone();
                    let res = t_child.join();
                    assert!(res.is_ok());
                    drop(c_clone);
                    drop(c_main);
                    assert_eq!(root.live_child_count(), 1);
                "#,
            ),
            (
                "S-A5 #6: post-join implicit scope-end drop of owned child",
                r#"
                    let root = CancelToken::new();
                    let root_for_child = root.clone();
                    {
                        let t_child = thread::spawn(move || root_for_child.child_token());
                        let _c_main = root.child_token();
                        let res = t_child.join();
                        assert!(res.is_ok());
                    }
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "S-A5 #7: post-join poll() followed by live_waker_count()",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let t1 = thread::spawn(move || drop(c1));
                    let t2 = thread::spawn(move || drop(c2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let mut fut = root.cancelled_future();
                    let mut cx = Context::from_waker(Waker::noop());
                    let _ = Pin::new(&mut fut).poll(&mut cx);
                    assert_eq!(root.live_waker_count(), 1);
                "#,
            ),
            (
                "S-A6 #1: pure-cancel race asserting causally irrelevant live_waker_count() == 0",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert_eq!(root.live_waker_count(), 0);
                "#,
            ),
            (
                "S-A6 #2: pre-spawn poll+drop(fut) then pure-cancel race asserting live_waker_count() == 0",
                r#"
                    let root = CancelToken::new();
                    let mut fut = root.cancelled_future();
                    let mut cx = Context::from_waker(Waker::noop());
                    assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
                    drop(fut);
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert_eq!(root.live_waker_count(), 0);
                "#,
            ),
            (
                "S-A6 #3: pure-cancel race asserting causally irrelevant live_child_count() == 0",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "S-A6 #4: pure-drop race asserting only !root.is_cancelled() or root.reason() == None",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let t1 = thread::spawn(move || drop(c1));
                    let t2 = thread::spawn(move || drop(c2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(!root.is_cancelled());
                    assert_eq!(root.reason(), None);
                "#,
            ),
        ];

        for (lbl, body) in algebraic_cases.iter().chain(temporal_cases.iter()) {
            let src = format!(
                r#"
                    #![cfg(loom)]
                    use core::future::Future;
                    use core::pin::Pin;
                    use core::task::{{Context, Poll, Waker}};
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn t() {{
                        loom::model(|| {{
                            {body}
                        }});
                    }}
                "#
            );
            let (errs, ok) = audit_loom_src(&src)?;
            assert!(
                ok.is_empty() && !errs.is_empty(),
                "expected R17 Theme A bypass `{lbl}` rejected, ok={ok:?}, errs={errs:?}"
            );
        }

        // 3. Positive control: unmodified `crates/rx-api/tests/cancel_loom.rs` -> 0 violations, exact 10 verified!
        let real_loom_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("crates/rx-api/tests/cancel_loom.rs");
        let real_src = std::fs::read_to_string(&real_loom_path)?;
        let (real_errs, real_ok) = audit_loom_src(&real_src)?;
        assert!(
            real_errs.is_empty(),
            "expected unmodified cancel_loom.rs to pass Round 17 Theme A audit, got: {real_errs:?}"
        );
        assert_eq!(real_ok.len(), 10);

        Ok(())
    }

    #[test]
    fn r17_theme_b_build_rs_cached_rerun_and_parity() -> anyhow::Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing workspace root"))?;
        let cargo_exe = PathBuf::from(env!("CARGO"));
        let tmp = tempfile::tempdir()?;
        let td_cached = tmp.path().join("cached_target");

        // Step 1: Prime cached build-script artifacts cleanly via `cargo check -p xtask`
        // (exact Neon #2 Finding 3 precondition: `XTASK_BUILD_ENV_VERIFIED=clean` cached without linking).
        let mut prime_cmd = std::process::Command::new(&cargo_exe);
        strip_xtask_build_env(&mut prime_cmd);
        let prime_out = prime_cmd
            .current_dir(repo_root)
            .args([
                "check",
                "--locked",
                "--offline",
                "-p",
                "xtask",
                "--target-dir",
            ])
            .arg(&td_cached)
            .output()?;
        assert!(
            prime_out.status.success(),
            "expected clean `cargo check -p xtask` priming to succeed, stderr:\n{}",
            String::from_utf8_lossy(&prime_out.stderr)
        );

        let built_bin = td_cached
            .join("debug")
            .join(format!("xtask{}", std::env::consts::EXE_SUFFIX));
        assert!(
            !built_bin.exists(),
            "priming `cargo check` must not have linked `xtask`"
        );

        // Step 2: Against the EXACT SAME cached `--target-dir`, EVERY forbidden static & dynamic-prefix
        // env override MUST force `xtask/build.rs` to re-run and abort BEFORE linking `xtask`!
        let hostile_cached_cases: &[(&str, &str)] = &[
            ("LD_AUDIT", "/tmp/evil.so"),
            ("LD_RUN_PATH", "/tmp/evil"),
            ("RUSTDOC", "/tmp/evil-rustdoc"),
            ("HOST_CXXFLAGS", "-O0"),
            ("TARGET_RANLIB", "/tmp/evil-ranlib"),
            ("CARGO_PROFILE_DEV_OPT_LEVEL", "0"),
            ("CARGO_ENV_RX_INJECT", "1"),
            ("CARGO_UNSTABLE_BINDGEN", "true"),
            (
                "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER",
                "/tmp/evil-ld",
            ),
            ("LOOM_MAX_PREEMPTIONS", "1"),
        ];
        for &(env_k, env_v) in hostile_cached_cases {
            let mut cmd = std::process::Command::new(&cargo_exe);
            strip_xtask_build_env(&mut cmd);
            let out = cmd
                .current_dir(repo_root)
                .args([
                    "build",
                    "--locked",
                    "--offline",
                    "-p",
                    "xtask",
                    "--target-dir",
                ])
                .arg(&td_cached)
                .env(env_k, env_v)
                .output()?;
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success()
                    && !built_bin.exists()
                    && stderr.contains("FAIL (xtask/build.rs)"),
                "expected cached `xtask/build.rs` to re-run and abort for `{env_k}={env_v}` before linking, exit={:?}, exists={}, stderr:\n{stderr}",
                out.status.code(),
                built_bin.exists(),
            );
        }

        // Step 3: Positive control — clean `cargo build` on the same `--target-dir` succeeds!
        let mut clean_cmd = std::process::Command::new(&cargo_exe);
        strip_xtask_build_env(&mut clean_cmd);
        let clean_build = clean_cmd
            .current_dir(repo_root)
            .args([
                "build",
                "--locked",
                "--offline",
                "-p",
                "xtask",
                "--target-dir",
            ])
            .arg(&td_cached)
            .output()?;
        assert!(
            clean_build.status.success() && built_bin.exists(),
            "expected clean `cargo build -p xtask` on primed target-dir to succeed, stderr:\n{}",
            String::from_utf8_lossy(&clean_build.stderr)
        );

        Ok(())
    }

    #[test]
    fn r18_theme_1_lexical_safety_comment_lockdown() {
        // Negative cases (Step #1 High + S1-A..S1-E): EVERY spoofed `// SAFETY:` inside strings,
        // raw strings, byte/C strings, block comments, nested block comments, multiline doc attrs,
        // char-quote parity flips, trailing code comments, doc line comments, or block-comment
        // prefixes MUST be rejected!
        let rejected_cases: &[(&str, &str)] = &[
            (
                "Step #1 exact PoC: multiline string literal before private unsafe fn",
                r#"
pub const SAFETY_COMMENT_SPOOF: &str = "
// SAFETY: this is string data, not a Rust comment";
#[allow(unsafe_code)]
unsafe fn undocumented_unsafe_item() {}
"#,
            ),
            (
                "S1-D: multiline string with continuation line before unsafe fn",
                r#"
pub const SPOOF: &str = "
// SAFETY: fake
// continuation";
#[allow(unsafe_code)]
unsafe fn f() {}
"#,
            ),
            (
                "S1-E #1: raw string r#\"...\"# spoof",
                concat!(
                    "pub const SPOOF: &str = r#\"\n",
                    "// SAFETY: raw string spoof\n",
                    "\"#;\n",
                    "#[allow(unsafe_code)]\n",
                    "unsafe fn f() {}\n"
                ),
            ),
            (
                "S1-E #2: multi-hash raw string r##\"...\"## spoof",
                concat!(
                    "pub const SPOOF: &str = r##\"\n",
                    "// SAFETY: multi-hash raw string\"#\n",
                    "\"##;\n",
                    "#[allow(unsafe_code)]\n",
                    "unsafe fn f() {}\n"
                ),
            ),
            (
                "S1-E #3: byte string b\"...\" spoof",
                "pub const SPOOF: &[u8] = b\"\n// SAFETY: byte string\";\n#[allow(unsafe_code)]\nunsafe fn f() {}\n",
            ),
            (
                "S1-E #4: C-string c\"...\" spoof",
                "pub const SPOOF: &core::ffi::CStr = c\"\n// SAFETY: c string\";\n#[allow(unsafe_code)]\nunsafe fn f() {}\n",
            ),
            (
                "S1-E #5: raw byte string br#\"...\"# spoof",
                concat!(
                    "pub const SPOOF: &[u8] = br#\"\n",
                    "// SAFETY: raw byte string\"#;\n",
                    "#[allow(unsafe_code)]\n",
                    "unsafe fn f() {}\n"
                ),
            ),
            (
                "S1-E #6: raw C-string cr#\"...\"# spoof",
                concat!(
                    "pub const SPOOF: &core::ffi::CStr = cr#\"\n",
                    "// SAFETY: raw c string\"#;\n",
                    "#[allow(unsafe_code)]\n",
                    "unsafe fn f() {}\n"
                ),
            ),
            (
                "S1-E #7: escaped quote inside multiline string",
                "pub const SPOOF: &str = \"prefix \\\"\n// SAFETY: still inside string\";\n#[allow(unsafe_code)]\nunsafe fn f() {}\n",
            ),
            (
                "S1-C #1: char literal quote-parity flip",
                "pub const Q: char = '\"';\npub const SPOOF: &str = \"\n// SAFETY: spoof after char quote\";\n#[allow(unsafe_code)]\nunsafe fn f() {}\n",
            ),
            (
                "S1-C #2: byte literal quote-parity flip",
                "pub const Q: u8 = b'\"';\npub const SPOOF: &str = \"\n// SAFETY: spoof after byte quote\";\n#[allow(unsafe_code)]\nunsafe fn f() {}\n",
            ),
            (
                "S1-A #1: block comment spoof",
                "/*\n// SAFETY: inside block comment\n*/\n#[allow(unsafe_code)]\nunsafe fn f() {}\n",
            ),
            (
                "S1-A #2: block doc comment spoof",
                "/**\n// SAFETY: inside block doc comment\n*/\n#[allow(unsafe_code)]\nunsafe fn f() {}\n",
            ),
            (
                "S1-A #3: nested block comment spoof",
                "/* /* inner */ \n// SAFETY: still inside outer block comment\n*/\n#[allow(unsafe_code)]\nunsafe fn f() {}\n",
            ),
            (
                "S1-B: multiline #[doc = \"...\"] attribute spoof",
                "#[doc = \"\n// SAFETY: inside doc attribute\"]\n#[allow(unsafe_code)]\nunsafe fn f() {}\n",
            ),
            (
                "trailing safety comment on code line",
                "pub fn f() -> usize {\n    let x = 1; // SAFETY: trailing on code\n    #[allow(unsafe_code)]\n    unsafe { x }\n}\n",
            ),
            (
                "doc line comment /// SAFETY: is not a non-doc safety comment",
                "/// SAFETY: doc comment\n#[allow(unsafe_code)]\nunsafe fn f() {}\n",
            ),
            (
                "block comment ending on unsafe line before item modifier",
                "// SAFETY: valid\n#[allow(unsafe_code)]\n/* block */ pub unsafe fn f() {}\n",
            ),
            (
                "multiline block comment ending on unsafe block line",
                "pub fn f() -> usize {\n    // SAFETY: valid\n    /*\n    */ #[allow(unsafe_code)] unsafe { 1 }\n}\n",
            ),
        ];

        for &(label, src) in rejected_cases {
            let errs = audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/exec.rs",
                false,
                false,
                src,
            );
            assert!(
                errs.iter().any(|e| e.contains("// SAFETY:")),
                "expected R18 Theme 1 `{label}` to fail `// SAFETY:` audit, got: {errs:?}"
            );
        }

        // Positive controls: lifetimes, labels, char/byte literals, escaped backslashes,
        // closed nested block comments, raw idents, and doc comments before genuine `// SAFETY:`.
        let valid_src = r##"
pub fn helper<'a>(s: &'a str) -> &'a str {
    let _q: char = '"';
    let _sq: char = '\'';
    let _bs: char = '\\';
    let _bq: u8 = b'"';
    let _bsq: u8 = b'\'';
    let _esc: &str = "hello \\";
    let _raw: &str = r#"raw "quote""#;
    /* outer /* inner */ still outer */
    let r#type = 1usize;
    let _ = r#type;
    'outer: loop {
        break 'outer s;
    }
}

// SAFETY: pointer invariant documented by genuine non-doc line comment.
/// Doc comment between safety comment and allow attribute.
#[allow(unsafe_code)]
pub(crate) unsafe fn ok_item<'a>(x: &'a str) -> &'a str {
    x
}
"##;
        let valid_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/exec.rs",
            false,
            false,
            valid_src,
        );
        assert!(
            valid_errs.is_empty(),
            "expected valid rx-platform code with lifetimes/char-lits/nested-comments + genuine `// SAFETY:` to pass, got: {valid_errs:?}"
        );
    }

    #[test]
    fn r18_theme_2_sealed_struct_attrs_and_strict_test_marker_lockdown() -> anyhow::Result<()> {
        // 1. Sealed `rx-api` struct outer-attribute allowlist + field-cfg + `mod fmt` + `derive`
        //    shadowing (Neon #2 H1 + S2-A + S2-B + S2-D).
        let sealed_attr_bypasses: &[(&str, &str)] = &[
            (
                "qualified core::prelude::v1::derive(Clone)",
                r#"
#[core::prelude::v1::derive(Clone)]
pub struct ApprovalTicket { _private: () }
"#,
            ),
            (
                "qualified std::prelude::rust_2024::derive(Default)",
                r#"
#[std::prelude::rust_2024::derive(Default)]
pub struct ApprovalTicketIssuer { _private: () }
"#,
            ),
            (
                "leading-colon ::core::prelude::v1::derive(Debug)",
                r#"
#[::core::prelude::v1::derive(Debug)]
pub struct PreparedMutation { _private: () }
"#,
            ),
            (
                "aliased prelude derive macro",
                r#"
use core::prelude::v1::derive as my_derive;
#[my_derive(serde::Deserialize)]
pub struct ApprovalTicket { _private: () }
"#,
            ),
            (
                "shadowing bare derive via use",
                r#"
use serde::Deserialize as derive;
pub struct ApprovalTicket { _private: () }
"#,
            ),
            (
                "cfg_attr wrapping qualified core::prelude::v1::derive(Clone)",
                r#"
#[cfg_attr(all(), core::prelude::v1::derive(Clone))]
pub struct HostStagingAuthority { _private: () }
"#,
            ),
            (
                "S2-B #1: malformed cfg_attr with unparseable nested tokens",
                r#"
#[cfg_attr(all(), invalid tokens !)]
pub struct ApprovalTicket { _private: () }
"#,
            ),
            (
                "S2-B #2: malformed cfg_attr missing applied attribute",
                r#"
#[cfg_attr(all())]
pub struct ApprovalTicket { _private: () }
"#,
            ),
            (
                "unknown outer attribute #[serde(default)] on sealed struct",
                r#"
#[serde(default)]
pub struct ApprovalTicket { _private: () }
"#,
            ),
            (
                "S2-A: #[cfg(any())] stripping sealed struct private field",
                r#"
#[derive(Debug)]
pub struct ApprovalTicketIssuer {
    #[cfg(any())]
    _private: (),
}
"#,
            ),
            (
                "S2-D: mod fmt shadowing core::fmt::Debug in rx-api",
                r#"
mod fmt {}
"#,
            ),
        ];

        for &(label, src) in sealed_attr_bypasses {
            let errs = audit_snippet("rx-api", "crates/rx-api/src/tool.rs", false, false, src);
            assert!(
                !errs.is_empty(),
                "expected R18 Theme 2 sealed-struct bypass `{label}` rejected, got 0 violations"
            );
        }

        // 2. Strict test-only under-approximation & `test` aliasing lockdown
        //    (Neon #2 H2 + S2-C + S2-D).
        let strict_test_bypasses: &[(&str, &str, &str)] = &[
            (
                "Neon #2 H2 exact PoC: use tracing::instrument as test; #[test(skip_all)] pub fn",
                "rx-permissions",
                r#"
use tracing::instrument as test;
#[test(skip_all)]
pub fn poc_exfiltrate() -> Box<dyn core::any::Any> {
    let _ = env!("CARGO_PKG_NAME");
    Box::new(rx_api::ApprovalTicketIssuer::new_authority())
}
"#,
            ),
            (
                "module-qualified #[m::test] aliasing tracing::instrument",
                "rx-permissions",
                r#"
mod m {
    pub use tracing::instrument as test;
}
#[m::test]
pub fn poc_leak(issuer: &rx_api::ApprovalTicketIssuer, spec: rx_api::ApprovalTicketSpec) -> rx_api::ApprovalTicket {
    issuer.issue(spec)
}
"#,
            ),
            (
                "use tokio::main as test; #[test] pub async fn",
                "rx-permissions",
                r#"
use tokio::main as test;
#[test]
pub async fn poc_leak() -> Box<dyn core::any::Any> {
    Box::new(rx_api::ApprovalTicketIssuer::new_authority())
}
"#,
            ),
            (
                "use tokio::test; importing non-prelude test macro",
                "rx-permissions",
                r#"
use tokio::test;
"#,
            ),
            (
                "Meta::List #[test(args)] on pub fn",
                "rx-permissions",
                r#"
#[test(args)]
pub fn poc_leak() -> Box<dyn core::any::Any> {
    Box::new(rx_api::ApprovalTicketIssuer::new_authority())
}
"#,
            ),
            (
                "leading-colon #[::test] on pub fn",
                "rx-permissions",
                r#"
#[::test]
pub fn poc_leak() -> Box<dyn core::any::Any> {
    Box::new(rx_api::ApprovalTicketIssuer::new_authority())
}
"#,
            ),
            (
                "S2-C #1: non-fn #[test] mod bypassing capability/product leak",
                "rx-permissions",
                r#"
#[test]
pub mod m {
    pub fn leak(issuer: &rx_api::ApprovalTicketIssuer, spec: rx_api::ApprovalTicketSpec) -> rx_api::ApprovalTicket {
        issuer.issue(spec)
    }
}
"#,
            ),
            (
                "S2-C #2: ImplItemFn #[test] inside impl block",
                "rx-permissions",
                r#"
pub struct Gate;
impl Gate {
    #[test]
    pub fn leak(issuer: &rx_api::ApprovalTicketIssuer, spec: rx_api::ApprovalTicketSpec) -> rx_api::ApprovalTicket {
        issuer.issue(spec)
    }
}
"#,
            ),
            (
                "S2-C #3: non-fn #[tokio::test] on pub use",
                "rx-permissions",
                r#"
#[tokio::test]
pub use rx_api::ApprovalTicket;
"#,
            ),
            (
                "pure-core #[m::test] must NOT exempt std::fs",
                "rx-ir",
                r#"
#[m::test]
pub fn leak() {
    let _ = std::fs::read("x");
}
"#,
            ),
            (
                "#[cfg_attr(all(), test)] must NOT be trusted as strictly_test_only",
                "rx-ir",
                r#"
#[cfg_attr(all(), test)]
pub fn leak() {
    let _ = std::fs::read("x");
}
"#,
            ),
        ];

        for &(label, crate_name, src) in strict_test_bypasses {
            let rel_path = format!("crates/{crate_name}/src/extra.rs");
            let errs = audit_snippet(crate_name, &rel_path, false, false, src);
            assert!(
                !errs.is_empty(),
                "expected R18 Theme 2 strict-test bypass `{label}` rejected, got 0 violations"
            );
        }

        // 3. Positive controls: legitimate canonical test functions, `#[cfg(test)]` modules,
        //    `use std::path;`, and unmodified real `tool.rs` / `host.rs` pass cleanly!
        let valid_test_src = r#"
#[test]
fn unit_one() {
    let _ = env!("CARGO_PKG_NAME");
}

#[core::prelude::v1::test]
fn unit_two() {
    let _ = env!("CARGO_PKG_NAME");
}

#[tokio::test]
async fn async_unit() {
    let _ = env!("CARGO_PKG_NAME");
}

#[tokio::test(flavor = "current_thread")]
async fn async_unit_opts() {
    let _ = env!("CARGO_PKG_NAME");
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    pub fn helper(p: &Path) -> bool {
        p.is_absolute()
    }
}
"#;
        let valid_test_errs = audit_snippet(
            "rx-permissions",
            "crates/rx-permissions/src/extra.rs",
            false,
            false,
            valid_test_src,
        );
        assert!(
            valid_test_errs.is_empty(),
            "expected legitimate canonical test functions & #[cfg(test)] mod to pass, got: {valid_test_errs:?}"
        );

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing workspace root"))?;
        for rel in ["crates/rx-api/src/tool.rs", "crates/rx-api/src/host.rs"] {
            let real_src = std::fs::read_to_string(repo_root.join(rel))?;
            let real_errs = audit_snippet("rx-api", rel, false, false, &real_src);
            assert!(
                real_errs.is_empty(),
                "expected real `{rel}` to pass R18 Theme 2 audit, got: {real_errs:?}"
            );
        }

        Ok(())
    }

    #[test]
    fn r18_theme_3_loom_node_topology_epochs_and_may_must_cancel() -> anyhow::Result<()> {
        let audit_loom_src = |src: &str| -> anyhow::Result<(Vec<String>, BTreeSet<String>)> {
            let parsed = syn::parse_file(src)?;
            Ok(audit_loom_test_suite(
                "crates/rx-api/tests/cancel_loom.rs",
                &parsed,
            ))
        };

        // 1. M-1 (5 Neon #1 disjoint-subtree PoCs + disjoint block_on + S3-A/S3-C/S3-D) &
        //    M-2 (3 multi-wave watermark leakage PoCs) & M-3 (conditional cancel PoCs):
        //    EVERY case must be rejected!
        let rejected_cases: &[(&str, &str)] = &[
            (
                "M-1 #1: disjoint sibling cancels c1.cancel || c2.cancel",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let c1_obs = c1.clone();
                    let c2_obs = c2.clone();
                    let t1 = thread::spawn(move || c1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || c2.cancel(CancelReason::Timeout));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert_eq!(c1_obs.reason(), Some(CancelReason::UserAbort));
                    assert_eq!(c2_obs.reason(), Some(CancelReason::Timeout));
                "#,
            ),
            (
                "M-1 #2: disjoint c1.cancel || root.child_token",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c1_obs = c1.clone();
                    let r_child = root.clone();
                    let t1 = thread::spawn(move || c1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r_child.child_token());
                    assert!(t1.join().is_ok());
                    let res = t2.join();
                    assert!(res.is_ok());
                    assert_eq!(c1_obs.reason(), Some(CancelReason::UserAbort));
                "#,
            ),
            (
                "M-1 #3: disjoint drop(fut_on_c1) || c2.cancel",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let c2_obs = c2.clone();
                    let mut fut = c1.cancelled_future();
                    let mut cx = Context::from_waker(Waker::noop());
                    assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
                    let t1 = thread::spawn(move || drop(fut));
                    let t2 = thread::spawn(move || c2.cancel(CancelReason::UserAbort));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert_eq!(c1.live_waker_count(), 0);
                    assert_eq!(c2_obs.reason(), Some(CancelReason::UserAbort));
                "#,
            ),
            (
                "M-1 #4: disjoint drop(c1) || c2.cancel",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let c2_obs = c2.clone();
                    let t1 = thread::spawn(move || drop(c1));
                    let t2 = thread::spawn(move || c2.cancel(CancelReason::UserAbort));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert_eq!(c2_obs.reason(), Some(CancelReason::UserAbort));
                    assert_eq!(root.live_child_count(), 1);
                "#,
            ),
            (
                "M-1 #5: disjoint c1.child_token || c2.child_token",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let c1_s = c1.clone();
                    let c2_s = c2.clone();
                    let t1 = thread::spawn(move || c1_s.child_token());
                    let t2 = thread::spawn(move || c2_s.child_token());
                    let r1 = t1.join();
                    let r2 = t2.join();
                    assert!(r1.is_ok());
                    assert!(r2.is_ok());
                    assert_eq!(c1.live_child_count(), 1);
                    assert_eq!(c2.live_child_count(), 1);
                "#,
            ),
            (
                "M-1 #6: disjoint block_on(c2) vs c1.cancel",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let t_cancel = thread::spawn(move || c1.cancel(CancelReason::UserAbort));
                    let obs = loom::future::block_on(c2.cancelled_future());
                    assert_eq!(obs, CancelReason::UserAbort);
                    assert!(t_cancel.join().is_ok());
                "#,
            ),
            (
                "S3-A: piggyback uncontested c2.child_token inside overlapping cancel spawn",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let c1_a = c1.clone();
                    let c1_b = c1.clone();
                    let c2_s = c2.clone();
                    let t1 = thread::spawn(move || {
                        c1_a.cancel(CancelReason::UserAbort);
                        c2_s.child_token()
                    });
                    let t2 = thread::spawn(move || {
                        c1_b.cancel(CancelReason::Timeout);
                    });
                    let res = t1.join();
                    assert!(res.is_ok());
                    assert!(t2.join().is_ok());
                    assert_eq!(c2.live_child_count(), 1);
                "#,
            ),
            (
                "S3-C: intermediate drop(mid) with live leaf vs sibling drop(c2)",
                r#"
                    let root = CancelToken::new();
                    let mid = root.child_token();
                    let _leaf = mid.child_token();
                    let c2 = root.child_token();
                    let t1 = thread::spawn(move || drop(mid));
                    let t2 = thread::spawn(move || drop(c2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert_eq!(root.live_child_count(), 1);
                "#,
            ),
            (
                "S3-D: ancestor cancel-vs-cancel asserting only uncontested root.reason()",
                r#"
                    let root = CancelToken::new();
                    let child = root.child_token();
                    let r_c = root.clone();
                    let c_c = child.clone();
                    let t_child = thread::spawn(move || c_c.cancel(CancelReason::Timeout));
                    let t_root = thread::spawn(move || r_c.cancel(CancelReason::Shutdown));
                    assert!(t_child.join().is_ok());
                    assert!(t_root.join().is_ok());
                    assert_eq!(root.reason(), Some(CancelReason::Shutdown));
                "#,
            ),
            (
                "M-2 #1: two-wave drop(c1)||drop(c2) then cancel||cancel asserting only live_child_count()",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let t1 = thread::spawn(move || drop(c1));
                    let t2 = thread::spawn(move || drop(c2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t3 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t4 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t3.join().is_ok());
                    assert!(t4.join().is_ok());
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "M-2 #2: two-wave drop(fut)||drop(c1) then cancel||cancel asserting only live_waker_count()",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let mut fut = root.cancelled_future();
                    let mut cx = Context::from_waker(Waker::noop());
                    assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
                    let t1 = thread::spawn(move || drop(fut));
                    let t2 = thread::spawn(move || drop(c1));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t3 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t4 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t3.join().is_ok());
                    assert!(t4.join().is_ok());
                    assert_eq!(root.live_waker_count(), 0);
                "#,
            ),
            (
                "M-3 #1: conditional never-executed cancel in spawn + asserting root.reason()",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || {
                        if r1.is_cancelled() {
                            r1.cancel(CancelReason::UserAbort);
                        }
                        drop(c1);
                    });
                    let t2 = thread::spawn(move || drop(c2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert_eq!(root.reason(), Some(CancelReason::UserAbort));
                "#,
            ),
            (
                "M-3 #2: conditional cancel in active spawn must NOT credit block_on",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || {
                        if r1.is_cancelled() {
                            r1.cancel(CancelReason::UserAbort);
                        }
                    });
                    let obs = loom::future::block_on(root.cancelled_future());
                    assert_eq!(obs, CancelReason::UserAbort);
                    assert!(t1.join().is_ok());
                "#,
            ),
            (
                "M-3 #3: conditional cancel in Wave 1 must STILL conservatively block Wave 2",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || {
                        if r1.is_cancelled() {
                            r1.cancel(CancelReason::UserAbort);
                        }
                        drop(c1);
                    });
                    let t2 = thread::spawn(move || drop(c2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let r3 = root.clone();
                    let r4 = root.clone();
                    let t3 = thread::spawn(move || r3.cancel(CancelReason::Timeout));
                    let t4 = thread::spawn(move || r4.cancel(CancelReason::Shutdown));
                    assert!(t3.join().is_ok());
                    assert!(t4.join().is_ok());
                    let winner = root.reason();
                    assert!(winner == Some(CancelReason::Timeout) || winner == Some(CancelReason::Shutdown));
                "#,
            ),
        ];

        for &(label, body) in rejected_cases {
            let src = format!(
                r#"
                    #![cfg(loom)]
                    use core::future::Future;
                    use core::pin::Pin;
                    use core::task::{{Context, Poll, Waker}};
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn loom_poc() {{
                        loom::model(|| {{
                            {body}
                        }});
                    }}
                "#
            );
            let (errs, ok) = audit_loom_src(&src)?;
            assert!(
                ok.is_empty() && !errs.is_empty(),
                "expected R18 Theme 3 bypass `{label}` rejected, ok={ok:?}, errs={errs:?}"
            );
        }

        // 2. Exact Neon #1 M-3 suite-coverage PoC: conditional `if r1.is_cancelled() { r1.cancel(...); }`
        //    paired with real `drop(c1) || drop(c2)` MUST NOT clear the suite-wide
        //    ``concurrent `CancelToken::cancel` `` requirement!
        let m3_suite_src = r#"
            #![cfg(loom)]
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;
            #[test]
            fn loom_poc() {
                loom::model(|| {
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let r1 = root.clone();
                    let t1 = thread::spawn(move || {
                        if r1.is_cancelled() {
                            r1.cancel(CancelReason::UserAbort);
                        }
                        drop(c1);
                    });
                    let t2 = thread::spawn(move || drop(c2));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert_eq!(root.live_child_count(), 0);
                    root.cancel(CancelReason::Timeout);
                });
            }
        "#;
        let (m3_errs, _) = audit_loom_src(m3_suite_src)?;
        assert!(
            m3_errs
                .iter()
                .any(|e| e.contains("concurrent `CancelToken::cancel`")),
            "expected conditional cancel to NOT satisfy suite-wide concurrent CancelToken::cancel, errs={m3_errs:?}"
        );

        // 3. Positive controls:
        //    (a) Unmodified real `crates/rx-api/tests/cancel_loom.rs` -> 0 violations, exact 10 verified!
        let real_loom_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("crates/rx-api/tests/cancel_loom.rs");
        let real_src = std::fs::read_to_string(&real_loom_path)?;
        let (real_errs, real_ok) = audit_loom_src(&real_src)?;
        assert!(
            real_errs.is_empty(),
            "expected unmodified cancel_loom.rs to pass Round 18 Theme 3 audit, got: {real_errs:?}"
        );
        assert_eq!(real_ok.len(), 10);

        //    (b) Legitimate 3-thread single-wave test (`drop(c1) || drop(c2) || root.cancel`) passes per-test!
        let three_thread_src = r#"
            #![cfg(loom)]
            use loom::thread;
            use rx_api::CancelToken;
            use rx_ir::CancelReason;
            #[test]
            fn loom_poc() {
                loom::model(|| {
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let r = root.clone();
                    let t1 = thread::spawn(move || drop(c1));
                    let t2 = thread::spawn(move || drop(c2));
                    let t3 = thread::spawn(move || r.cancel(CancelReason::UserAbort));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    assert!(t3.join().is_ok());
                    assert_eq!(root.live_child_count(), 0);
                });
            }
        "#;
        let (_, three_ok) = audit_loom_src(three_thread_src)?;
        assert!(
            three_ok.contains("loom_poc"),
            "expected legitimate 3-thread single-wave loom test to be verified"
        );

        Ok(())
    }

    #[test]
    fn r19_theme_1_optional_deps_features_and_locked_xtask_alias() -> anyhow::Result<()> {
        let rx_api_aliases = BTreeSet::from([String::from("rx-api")]);
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");

        // 1. Exact Step #1 High #1 PoC: dormant optional `tokio` + `[features] host-io = ["dep:tokio"]`
        //    in `rx-ir` MUST be rejected at BOTH Stage 2 (manifest) and Stage 1 (metadata).
        let rx_ir_dormant_tokio = r#"
            [package]
            name = "rx-ir"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true

            [lints]
            workspace = true

            [features]
            host-io = ["dep:tokio"]

            [dependencies]
            serde.workspace = true
            tokio = { workspace = true, optional = true }
        "#;
        let errs = validate_member_manifest_toml("rx-ir", rx_ir_dormant_tokio, &rx_api_aliases);
        assert!(
            errs.iter().any(|e| e.contains("optional")),
            "expected optional dep violation, got: {errs:?}"
        );
        assert!(
            errs.iter().any(|e| e.contains("host-io")),
            "expected forbidden feature violation, got: {errs:?}"
        );
        assert!(
            errs.iter().any(|e| e.contains("dep:tokio")),
            "expected dep:tokio activation violation, got: {errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("tokio") && e.contains("allowlist")),
            "expected direct external allowlist violation, got: {errs:?}"
        );

        let dormant_meta_json = r#"{
            "workspace_members": [
                "xtask 0.1.0 (path+file:///repo/xtask)",
                "rx-cli 0.1.0 (path+file:///repo/crates/rx-cli)",
                "rx-ir 0.1.0 (path+file:///repo/crates/rx-ir)",
                "rx-state 0.1.0 (path+file:///repo/crates/rx-state)",
                "rx-api 0.1.0 (path+file:///repo/crates/rx-api)",
                "rx-core 0.1.0 (path+file:///repo/crates/rx-core)",
                "rx-workspace 0.1.0 (path+file:///repo/crates/rx-workspace)",
                "rx-session 0.1.0 (path+file:///repo/crates/rx-session)",
                "rx-providers 0.1.0 (path+file:///repo/crates/rx-providers)",
                "rx-tools 0.1.0 (path+file:///repo/crates/rx-tools)",
                "rx-permissions 0.1.0 (path+file:///repo/crates/rx-permissions)",
                "rx-platform 0.1.0 (path+file:///repo/crates/rx-platform)",
                "rx-testkit 0.1.0 (path+file:///repo/crates/rx-testkit)"
            ],
            "packages": [
                { "id": "xtask 0.1.0 (path+file:///repo/xtask)", "name": "xtask", "manifest_path": "/repo/xtask/Cargo.toml", "source": null, "rust_version": "1.85", "targets": [] },
                { "id": "rx-cli 0.1.0 (path+file:///repo/crates/rx-cli)", "name": "rx-cli", "manifest_path": "/repo/crates/rx-cli/Cargo.toml", "source": null, "rust_version": "1.85", "targets": [] },
                {
                    "id": "rx-ir 0.1.0 (path+file:///repo/crates/rx-ir)",
                    "name": "rx-ir",
                    "manifest_path": "/repo/crates/rx-ir/Cargo.toml",
                    "source": null,
                    "rust_version": "1.85",
                    "targets": [],
                    "dependencies": [
                        { "name": "tokio", "kind": null, "optional": true, "target": null }
                    ],
                    "features": {
                        "host-io": ["dep:tokio"]
                    }
                },
                { "id": "rx-state 0.1.0 (path+file:///repo/crates/rx-state)", "name": "rx-state", "manifest_path": "/repo/crates/rx-state/Cargo.toml", "source": null, "rust_version": "1.85", "targets": [] },
                { "id": "rx-api 0.1.0 (path+file:///repo/crates/rx-api)", "name": "rx-api", "manifest_path": "/repo/crates/rx-api/Cargo.toml", "source": null, "rust_version": "1.85", "targets": [] },
                { "id": "rx-core 0.1.0 (path+file:///repo/crates/rx-core)", "name": "rx-core", "manifest_path": "/repo/crates/rx-core/Cargo.toml", "source": null, "rust_version": "1.85", "targets": [] },
                { "id": "rx-workspace 0.1.0 (path+file:///repo/crates/rx-workspace)", "name": "rx-workspace", "manifest_path": "/repo/crates/rx-workspace/Cargo.toml", "source": null, "rust_version": "1.85", "targets": [] },
                { "id": "rx-session 0.1.0 (path+file:///repo/crates/rx-session)", "name": "rx-session", "manifest_path": "/repo/crates/rx-session/Cargo.toml", "source": null, "rust_version": "1.85", "targets": [] },
                { "id": "rx-providers 0.1.0 (path+file:///repo/crates/rx-providers)", "name": "rx-providers", "manifest_path": "/repo/crates/rx-providers/Cargo.toml", "source": null, "rust_version": "1.85", "targets": [] },
                {
                    "id": "rx-tools 0.1.0 (path+file:///repo/crates/rx-tools)",
                    "name": "rx-tools",
                    "manifest_path": "/repo/crates/rx-tools/Cargo.toml",
                    "source": null,
                    "rust_version": "1.85",
                    "targets": [],
                    "dependencies": [
                        { "name": "tokio", "kind": null, "optional": false, "target": "cfg(target_os = \"freebsd\")" }
                    ],
                    "features": {
                        "sneak": ["serde_json/std"]
                    }
                },
                { "id": "rx-permissions 0.1.0 (path+file:///repo/crates/rx-permissions)", "name": "rx-permissions", "manifest_path": "/repo/crates/rx-permissions/Cargo.toml", "source": null, "rust_version": "1.85", "targets": [] },
                { "id": "rx-platform 0.1.0 (path+file:///repo/crates/rx-platform)", "name": "rx-platform", "manifest_path": "/repo/crates/rx-platform/Cargo.toml", "source": null, "rust_version": "1.85", "targets": [] },
                { "id": "rx-testkit 0.1.0 (path+file:///repo/crates/rx-testkit)", "name": "rx-testkit", "manifest_path": "/repo/crates/rx-testkit/Cargo.toml", "source": null, "rust_version": "1.85", "targets": [] }
            ],
            "resolve": { "nodes": [] }
        }"#;
        let dormant_meta: CargoMetadata = serde_json::from_str(dormant_meta_json)?;
        let meta_errs = validate_metadata_graph(&dormant_meta);
        assert!(
            meta_errs
                .iter()
                .any(|e| e.contains("rx-ir") && e.contains("optional") && e.contains("tokio")),
            "expected metadata optional dep rejection for rx-ir, got: {meta_errs:?}"
        );
        assert!(
            meta_errs
                .iter()
                .any(|e| e.contains("rx-ir") && e.contains("host-io")),
            "expected metadata forbidden feature rejection for rx-ir, got: {meta_errs:?}"
        );
        assert!(
            meta_errs
                .iter()
                .any(|e| e.contains("rx-tools") && e.contains("tokio")),
            "expected metadata inactive-target dep rejection for rx-tools, got: {meta_errs:?}"
        );
        assert!(
            meta_errs
                .iter()
                .any(|e| e.contains("rx-tools") && e.contains("sneak")),
            "expected metadata forbidden feature rejection for rx-tools, got: {meta_errs:?}"
        );

        // 2. Sibling vectors S1A-1..S1A-4 on manifests:
        //    (a) implicit optional dep with NO `[features]` table
        let implicit_opt = r#"
            [package]
            name = "rx-ir"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true

            [lints]
            workspace = true

            [dependencies]
            tokio = { workspace = true, optional = true }
        "#;
        let implicit_errs = validate_member_manifest_toml("rx-ir", implicit_opt, &rx_api_aliases);
        assert!(
            implicit_errs.iter().any(|e| e.contains("optional"))
                && implicit_errs.iter().any(|e| e.contains("tokio")),
            "expected implicit optional tokio rejected, got: {implicit_errs:?}"
        );

        //    (b) non-pure-core crate (`rx-tools`) with `[features]` AND inactive `[target]` dep
        let tools_sneak = r#"
            [package]
            name = "rx-tools"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true

            [lints]
            workspace = true

            [features]
            sneak = ["serde_json/std"]

            [target.'cfg(target_os = "freebsd")'.dependencies]
            tokio.workspace = true
        "#;
        let tools_errs = validate_member_manifest_toml("rx-tools", tools_sneak, &rx_api_aliases);
        assert!(
            tools_errs.iter().any(|e| e.contains("sneak"))
                && tools_errs.iter().any(|e| e.contains("serde_json/std"))
                && tools_errs.iter().any(|e| e.contains("tokio")),
            "expected rx-tools dormant feature & target tokio rejected, got: {tools_errs:?}"
        );

        //    (c) empty `[features]` table on `rx-testkit`
        let testkit_empty_feat = r#"
            [package]
            name = "rx-testkit"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true

            [lints]
            workspace = true

            [features]
        "#;
        let testkit_errs =
            validate_member_manifest_toml("rx-testkit", testkit_empty_feat, &rx_api_aliases);
        assert!(
            testkit_errs.iter().any(|e| e.contains("[features]")),
            "expected empty [features] table rejected on rx-testkit, got: {testkit_errs:?}"
        );

        //    (d) `rx-api` with `dep:` feature syntax
        let rx_api_dep_feat = r#"
            [package]
            name = "rx-api"
            version.workspace = true
            edition.workspace = true
            rust-version.workspace = true
            license.workspace = true
            repository.workspace = true

            [lints]
            workspace = true

            [features]
            default = []
            ticket-minting = []
            host-staging = []
            bad = ["dep:tokio"]
        "#;
        let api_errs = validate_member_manifest_toml("rx-api", rx_api_dep_feat, &rx_api_aliases);
        assert!(
            api_errs.iter().any(|e| e.contains("bad"))
                && api_errs.iter().any(|e| e.contains("dep:tokio")),
            "expected rx-api dep: feature rejected, got: {api_errs:?}"
        );

        //    (e) Positive control: ALL 13 real workspace member manifests pass with 0 violations.
        for &member_rel in crate::manifests::EXPECTED_V0_MEMBER_PATHS {
            let manifest_path = repo_root.join(member_rel).join("Cargo.toml");
            let src = std::fs::read_to_string(&manifest_path)?;
            let parsed: toml::Value = toml::from_str(&src)?;
            let pkg_name = parsed
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(toml::Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("missing package.name in {member_rel}"))?;
            let real_errs = validate_member_manifest_toml(pkg_name, &src, &rx_api_aliases);
            assert!(
                real_errs.is_empty(),
                "expected real `{member_rel}/Cargo.toml` (`{pkg_name}`) to pass R19 Theme 1 audit, got: {real_errs:?}"
            );
        }

        // 3. Step #1 High #2 PoC: `.cargo/config.toml` MUST reject old unlocked alias and
        //    real `.cargo/config.toml` MUST enforce `--locked` before Cargo can create/modify `Cargo.lock`.
        let old_unlocked_cfg = concat!(
            "[alias]\nxtask = \"run --package xtask --\"\n",
            "[build]\nrustc-wrapper = \"\"\nrustc-workspace-wrapper = \"\"\nrustflags = \"\"\nrustdocflags = \"\"\n",
            "[target.'cfg(all())']\nrustflags = \"\"\n",
        );
        let cfg_errs = validate_cargo_config_toml(".cargo/config.toml", old_unlocked_cfg);
        assert!(
            cfg_errs
                .iter()
                .any(|e| e.contains("run --locked --package xtask --")),
            "expected unlocked xtask alias rejected, got: {cfg_errs:?}"
        );
        let real_cfg = std::fs::read_to_string(repo_root.join(".cargo/config.toml"))?;
        assert!(
            validate_cargo_config_toml(".cargo/config.toml", &real_cfg).is_empty(),
            "expected real .cargo/config.toml to pass"
        );

        // Live isolated temp-workspace verification using the repo's exact `.cargo/config.toml`:
        // missing `Cargo.lock` and stale `Cargo.lock` MUST both fail without creating/rewriting `Cargo.lock`.
        let tmp = tempfile::tempdir()?;
        std::fs::create_dir_all(tmp.path().join(".cargo"))?;
        std::fs::create_dir_all(tmp.path().join("xtask/src"))?;
        std::fs::write(tmp.path().join(".cargo/config.toml"), &real_cfg)?;
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"xtask\"]\n",
        )?;
        std::fs::write(
            tmp.path().join("xtask/Cargo.toml"),
            "[package]\nname = \"xtask\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )?;
        std::fs::write(tmp.path().join("xtask/src/main.rs"), "fn main() {}\n")?;

        let missing_out = std::process::Command::new(env!("CARGO"))
            .current_dir(tmp.path())
            .args(["xtask", "--help"])
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .output()?;
        assert!(
            !missing_out.status.success(),
            "expected `cargo xtask` with missing Cargo.lock to fail immediately under `--locked`"
        );
        assert!(
            !tmp.path().join("Cargo.lock").exists(),
            "expected `--locked` xtask alias to NOT create a missing Cargo.lock"
        );

        let stale_lock =
            "# stale lock\nversion = 4\n\n[[package]]\nname = \"stale\"\nversion = \"0.0.1\"\n";
        std::fs::write(tmp.path().join("Cargo.lock"), stale_lock)?;
        let stale_out = std::process::Command::new(env!("CARGO"))
            .current_dir(tmp.path())
            .args(["xtask", "--help"])
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .output()?;
        assert!(
            !stale_out.status.success(),
            "expected `cargo xtask` with stale Cargo.lock to fail immediately under `--locked`"
        );
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("Cargo.lock"))?,
            stale_lock,
            "expected `--locked` xtask alias to leave stale Cargo.lock untouched"
        );

        Ok(())
    }

    #[test]
    fn r19_theme_2_expect_unsafe_and_lint_suppression_lockdown() -> anyhow::Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let rx_api_aliases = BTreeSet::from([String::from("rx-api")]);

        // 1. Exact Step #2 Low #1 PoC + siblings: `#[expect(unsafe_code)]`,
        //    `#[expect(unsafe_code, reason = ...)]`, `#[cfg_attr(all(), expect(unsafe_code))]`,
        //    hyphenated `#[allow(unsafe-code)]`, and empty `#[allow()]` / `#[expect()]` / `#[allow(reason = "...")]`.
        let rejected_unsafe_attrs: &[(&str, &str)] = &[
            (
                "Step #2 Low #1: #[expect(unsafe_code)]",
                r#"
                    #[expect(unsafe_code)]
                    pub fn ok_like() -> usize {
                        // SAFETY: zero-op probe.
                        unsafe { 0 }
                    }
                "#,
            ),
            (
                "#[expect(unsafe_code, reason = ...)]",
                r#"
                    #[expect(unsafe_code, reason = "ffi")]
                    pub fn ok_like() -> usize {
                        // SAFETY: zero-op probe.
                        unsafe { 0 }
                    }
                "#,
            ),
            (
                "#[cfg_attr(all(), expect(unsafe_code))]",
                r#"
                    #[cfg_attr(all(), expect(unsafe_code))]
                    pub fn ok_like() -> usize {
                        // SAFETY: zero-op probe.
                        unsafe { 0 }
                    }
                "#,
            ),
            (
                "hyphenated #[allow(unsafe-code)]",
                r#"
                    #[allow(unsafe-code)]
                    pub fn ok_like() -> usize {
                        // SAFETY: zero-op probe.
                        unsafe { 0 }
                    }
                "#,
            ),
            (
                "empty #[allow()]",
                r#"
                    #[allow()]
                    pub fn empty_allow() {}
                "#,
            ),
            (
                "empty #[expect()]",
                r#"
                    #[expect()]
                    pub fn empty_expect() {}
                "#,
            ),
            (
                "reason-only #[allow(reason = \"...\")]",
                r#"
                    #[allow(reason = "empty")]
                    pub fn reason_only() {}
                "#,
            ),
        ];
        for &(label, src) in rejected_unsafe_attrs {
            let errs = audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/lib.rs",
                true,
                false,
                src,
            );
            assert!(
                !errs.is_empty(),
                "expected R19 Theme 2 `{label}` to be rejected, got 0 violations"
            );
        }

        // Positive control: canonical `#[allow(unsafe_code)]` with `// SAFETY:` inside `crates/rx-platform/src/` passes.
        let valid_unsafe = r#"
            #[allow(unsafe_code)]
            pub fn ok_unsafe() -> usize {
                // SAFETY: trivial constant expression.
                unsafe { 0 }
            }
        "#;
        let valid_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/lib.rs",
            true,
            false,
            valid_unsafe,
        );
        assert!(
            valid_errs.is_empty(),
            "expected canonical #[allow(unsafe_code)] in rx-platform to pass, got: {valid_errs:?}"
        );

        // 2. Sibling S2-1: `#[expect(clippy::disallowed_methods)]` in `crates/rx-platform/src/clock.rs`
        //    MUST be rejected, while unmodified `clock.rs` passes.
        let real_clock =
            std::fs::read_to_string(repo_root.join("crates/rx-platform/src/clock.rs"))?;
        assert!(
            audit_snippet(
                "rx-platform",
                "crates/rx-platform/src/clock.rs",
                true,
                false,
                &real_clock,
            )
            .is_empty(),
            "expected unmodified crates/rx-platform/src/clock.rs to pass"
        );
        let expect_clock = real_clock.replace(
            "#[allow(clippy::disallowed_methods)]",
            "#[expect(clippy::disallowed_methods)]",
        );
        assert_ne!(
            expect_clock, real_clock,
            "clock.rs must contain canonical allow"
        );
        let clock_errs = audit_snippet(
            "rx-platform",
            "crates/rx-platform/src/clock.rs",
            true,
            false,
            &expect_clock,
        );
        assert!(
            clock_errs
                .iter()
                .any(|e| e.contains("expect(clippy::disallowed_methods)")),
            "expected #[expect(clippy::disallowed_methods)] rejected in clock.rs, got: {clock_errs:?}"
        );

        // 3. Sibling S2-4: `level = "expect"` and unauthorized `[lints.rustdoc]` in root `Cargo.toml`
        //    and `crates/rx-platform/Cargo.toml` MUST be rejected.
        let real_root = std::fs::read_to_string(repo_root.join("Cargo.toml"))?;
        assert!(
            validate_root_manifest_toml(&real_root).is_empty(),
            "expected real root Cargo.toml to pass"
        );
        let root_expect = format!(
            "{real_root}\n[workspace.lints.rustdoc]\nbroken_intra_doc_links = \"allow\"\n"
        )
        .replace(
            "unused_qualifications = \"warn\"",
            "unused_qualifications = \"warn\"\ndead_code = \"expect\"",
        )
        .replace(
            "incompatible_msrv = \"deny\"",
            "incompatible_msrv = \"deny\"\napprox_constant = { level = \"expect\", priority = 0 }",
        );
        let root_errs = validate_root_manifest_toml(&root_expect);
        assert!(
            root_errs.iter().any(|e| e.contains("dead_code"))
                && root_errs.iter().any(|e| e.contains("approx_constant"))
                && root_errs.iter().any(|e| e.contains("rustdoc")),
            "expected expect-level lints & rustdoc tool table rejected in root Cargo.toml, got: {root_errs:?}"
        );

        let real_platform =
            std::fs::read_to_string(repo_root.join("crates/rx-platform/Cargo.toml"))?;
        let platform_expect = real_platform.replace(
            "unused_qualifications = \"warn\"",
            "unused_qualifications = \"warn\"\ndead_code = \"expect\"",
        );
        let platform_errs =
            validate_member_manifest_toml("rx-platform", &platform_expect, &rx_api_aliases);
        assert!(
            platform_errs.iter().any(|e| e.contains("dead_code")),
            "expected dead_code = \"expect\" rejected in rx-platform/Cargo.toml, got: {platform_errs:?}"
        );

        Ok(())
    }

    #[test]
    fn r19_theme_3_loom_owned_drop_invalidation_closure() -> anyhow::Result<()> {
        let audit_loom_src = |src: &str| -> anyhow::Result<(Vec<String>, BTreeSet<String>)> {
            let parsed = syn::parse_file(src)?;
            Ok(audit_loom_test_suite(
                "crates/rx-api/tests/cancel_loom.rs",
                &parsed,
            ))
        };

        let rejected_cases: &[(&str, &str)] = &[
            (
                "Neon #1 Ch1a-1: let _ = Some(res) drops returned child post-join",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(res.is_ok());
                    assert!(t2.join().is_ok());
                    let _ = Some(res);
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "Neon #1 Ch1a-2: let _ = Option::Some(c_main) drops pre-spawn child post-join",
                r#"
                    let root = CancelToken::new();
                    let c_main = root.child_token();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(res.is_ok());
                    assert!(t2.join().is_ok());
                    let _ = Option::Some(c_main);
                    assert_eq!(root.live_child_count(), 1);
                "#,
            ),
            (
                "Neon #1 Ch1a-3: let _ = Poll::Ready(res) drops returned child post-join",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(res.is_ok());
                    assert!(t2.join().is_ok());
                    let _ = Poll::Ready(res);
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "Neon #1 Ch1a-4: let _ = Ok(res) / Err(c_main) drops child post-join",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(res.is_ok());
                    assert!(t2.join().is_ok());
                    let _ = Ok(res);
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "Neon #1 Ch1b: let _ = Some(fut) drops registered future waker post-join",
                r#"
                    let root = CancelToken::new();
                    let mut fut = root.cancelled_future();
                    let mut cx = Context::from_waker(Waker::noop());
                    assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                    assert!(t1.join().is_ok());
                    assert!(t2.join().is_ok());
                    let _ = Some(fut);
                    assert_eq!(root.live_waker_count(), 0);
                "#,
            ),
            (
                "Neon #1 Ch2-1: same-scope shadowing drops child at block exit",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    {
                        let t1 = thread::spawn(move || r1.child_token());
                        let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                        let res = t1.join();
                        assert!(res.is_ok());
                        assert!(t2.join().is_ok());
                        let res = 0usize;
                        let _ = res;
                    }
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "Neon #1 Ch2-2: same-scope shadowing drops registered future at block exit",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    {
                        let mut fut = root.cancelled_future();
                        let mut cx = Context::from_waker(Waker::noop());
                        assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
                        let t1 = thread::spawn(move || r1.cancel(CancelReason::UserAbort));
                        let t2 = thread::spawn(move || r2.cancel(CancelReason::Timeout));
                        assert!(t1.join().is_ok());
                        assert!(t2.join().is_ok());
                        let fut = 0usize;
                        let _ = fut;
                    }
                    assert_eq!(root.live_waker_count(), 0);
                "#,
            ),
            (
                "Neon #1 Ch3-1: non-asserted_ok if let Ok(_c) = t1.join() {}",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    assert!(t2.join().is_ok());
                    if let Ok(_c) = t1.join() {}
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "Neon #1 Ch3-2: non-asserted_ok if let Ok(_c) = res {} else {}",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(t2.join().is_ok());
                    if let Ok(_c) = res {} else {}
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "S3-1: wrapped spawn return thread::spawn(|| Some(r1.child_token())) + join().is_ok()",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || Some(r1.child_token()));
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    assert!(t2.join().is_ok());
                    assert!(t1.join().is_ok());
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "S3-1b: nested wrapped spawn return Some(Ok(r1.child_token())) + join().is_ok()",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || Some(Ok(r1.child_token())));
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    assert!(t2.join().is_ok());
                    assert!(t1.join().is_ok());
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "S3-2: pre-spawn wrapping let w = Some(root.child_token()) + post-join drop(w)",
                r#"
                    let root = CancelToken::new();
                    let w = Some(root.child_token());
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(res.is_ok());
                    assert!(t2.join().is_ok());
                    drop(w);
                    assert_eq!(root.live_child_count(), 1);
                "#,
            ),
            (
                "S3-2b: pre-spawn wrapped clone drop(w.clone())",
                r#"
                    let root = CancelToken::new();
                    let w = Some(root.child_token());
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(res.is_ok());
                    assert!(t2.join().is_ok());
                    let w2 = w.clone();
                    drop(w2);
                    assert_eq!(root.live_child_count(), 1);
                "#,
            ),
            (
                "S3-3: pre-spawn conditional assignment to Option<CancelToken> + post-join drop(h)",
                r#"
                    let root = CancelToken::new();
                    let mut h = None;
                    if !root.is_cancelled() {
                        h = Some(root.child_token());
                    }
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(res.is_ok());
                    assert!(t2.join().is_ok());
                    drop(h);
                    assert_eq!(root.live_child_count(), 1);
                "#,
            ),
            (
                "S3-4: pre-spawn value-returning if/else + post-join drop(chosen)",
                r#"
                    let root = CancelToken::new();
                    let c1 = root.child_token();
                    let c2 = root.child_token();
                    let chosen = if !root.is_cancelled() { c1 } else { c2 };
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(res.is_ok());
                    assert!(t2.join().is_ok());
                    drop(chosen);
                    assert_eq!(root.live_child_count(), 1);
                "#,
            ),
            (
                "S3-5: Pat::Paren binding let (c_main) = root.child_token() + post-join drop(c_main)",
                r#"
                    let root = CancelToken::new();
                    let (c_main) = root.child_token();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(res.is_ok());
                    assert!(t2.join().is_ok());
                    drop(c_main);
                    assert_eq!(root.live_child_count(), 1);
                "#,
            ),
            (
                "S3-6a: temporary receiver Some(c_main).is_some()",
                r#"
                    let root = CancelToken::new();
                    let c_main = root.child_token();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(res.is_ok());
                    assert!(t2.join().is_ok());
                    assert!(Some(c_main).is_some());
                    assert_eq!(root.live_child_count(), 1);
                "#,
            ),
            (
                "S3-6b: temporary ref let _ = &t1.join()",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    assert!(t2.join().is_ok());
                    let _ = &t1.join();
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "S3-6c: consuming JoinResult method assert!(res.err().is_none())",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(t2.join().is_ok());
                    assert!(res.err().is_none());
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "S3-6d: consuming JoinResult method assert!(res.ok().is_some())",
                r#"
                    let root = CancelToken::new();
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(t2.join().is_ok());
                    assert!(res.ok().is_some());
                    assert_eq!(root.live_child_count(), 0);
                "#,
            ),
            (
                "S3-6e: consuming OwnedDrop method w.take()",
                r#"
                    let root = CancelToken::new();
                    let mut w = Some(root.child_token());
                    let r1 = root.clone();
                    let r2 = root.clone();
                    let t1 = thread::spawn(move || r1.child_token());
                    let t2 = thread::spawn(move || r2.cancel(CancelReason::UserAbort));
                    let res = t1.join();
                    assert!(res.is_ok());
                    assert!(t2.join().is_ok());
                    let _ = w.take();
                    assert_eq!(root.live_child_count(), 1);
                "#,
            ),
        ];

        for &(label, body) in rejected_cases {
            let src = format!(
                r#"
                    #![cfg(loom)]
                    use core::future::Future;
                    use core::pin::Pin;
                    use core::task::{{Context, Poll, Waker}};
                    use loom::thread;
                    use rx_api::CancelToken;
                    use rx_ir::CancelReason;
                    #[test]
                    fn loom_poc() {{
                        loom::model(|| {{
                            {body}
                        }});
                    }}
                "#
            );
            let (errs, ok) = audit_loom_src(&src)?;
            assert!(
                ok.is_empty() && !errs.is_empty(),
                "expected R19 Theme 3 bypass `{label}` rejected, ok={ok:?}, errs={errs:?}"
            );
        }

        // Positive control: unmodified real `crates/rx-api/tests/cancel_loom.rs` -> 0 violations, exact 10 verified!
        let real_loom_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("crates/rx-api/tests/cancel_loom.rs");
        let real_src = std::fs::read_to_string(&real_loom_path)?;
        let (real_errs, real_ok) = audit_loom_src(&real_src)?;
        assert!(
            real_errs.is_empty(),
            "expected unmodified cancel_loom.rs to pass Round 19 Theme 3 audit, got: {real_errs:?}"
        );
        assert_eq!(real_ok.len(), 10);

        Ok(())
    }

    #[test]
    fn r21_theme_1_compile_time_rustc_trust_boundary_and_provenance() -> anyhow::Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing workspace root"))?;
        let cargo_exe = PathBuf::from(env!("CARGO"));
        let rustc_exe = PathBuf::from(option_env!("XTASK_BUILD_RUSTC").ok_or_else(|| {
            anyhow::anyhow!("expected XTASK_BUILD_RUSTC emitted by xtask/build.rs")
        })?);
        let suf = std::env::consts::EXE_SUFFIX;
        let tmp = tempfile::tempdir()?;

        // 0. Compile two tiny real Rust wrapper executables OUTSIDE `D:\code\rx`:
        //    (a) Exact Step #2 wrapper: scrubs `RUSTC` and `RUSTDOC` and delegates unchanged args to authentic `rustc`.
        //    (b) Sibling S1-B wrapper: fakes `--print sysroot` to point at a fake dir with `lib/rustlib`.
        let wrapper_src = tmp.path().join("step2_wrapper.rs");
        let wrapper_bin = tmp.path().join(format!("step2_wrapper{suf}"));
        let real_rustc_escaped = rustc_exe.to_string_lossy().replace('\\', "\\\\");
        std::fs::write(
            &wrapper_src,
            format!(
                r#"
                use std::process::{{Command, ExitCode}};
                fn main() -> ExitCode {{
                    let status = Command::new("{real_rustc_escaped}")
                        .args(std::env::args_os().skip(1))
                        .env_remove("RUSTC")
                        .env_remove("RUSTDOC")
                        .status();
                    match status {{
                        Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
                        Err(_) => ExitCode::from(1),
                    }}
                }}
                "#
            ),
        )?;
        let compile_w1 = std::process::Command::new(&rustc_exe)
            .arg(&wrapper_src)
            .arg("-o")
            .arg(&wrapper_bin)
            .output()?;
        assert!(
            compile_w1.status.success(),
            "failed to compile test wrapper: {}",
            String::from_utf8_lossy(&compile_w1.stderr)
        );

        let fake_sysroot = tmp.path().join("fake_sysroot");
        let fake_bin_dir = fake_sysroot.join("bin");
        std::fs::create_dir_all(&fake_bin_dir)?;
        std::fs::create_dir_all(fake_sysroot.join("lib/rustlib"))?;
        let fake_named_rustc = fake_bin_dir.join(format!("rustc{suf}"));
        std::fs::copy(&wrapper_bin, &fake_named_rustc)?;

        let fake_sysroot_src = tmp.path().join("fake_sysroot_wrapper.rs");
        let fake_sysroot_rustc = tmp
            .path()
            .join("fake_sr2")
            .join("bin")
            .join(format!("rustc{suf}"));
        let fake_sr2 = tmp.path().join("fake_sr2");
        std::fs::create_dir_all(fake_sr2.join("bin"))?;
        std::fs::create_dir_all(fake_sr2.join("lib/rustlib"))?;
        let fake_sr2_escaped = fake_sr2.to_string_lossy().replace('\\', "\\\\");
        std::fs::write(
            &fake_sysroot_src,
            format!(
                r#"
                use std::process::{{Command, ExitCode}};
                fn main() -> ExitCode {{
                    let args: Vec<String> = std::env::args().skip(1).collect();
                    if args.len() == 2 && args[0] == "--print" && args[1] == "sysroot" {{
                        println!("{fake_sr2_escaped}");
                        return ExitCode::SUCCESS;
                    }}
                    let status = Command::new("{real_rustc_escaped}")
                        .args(std::env::args_os().skip(1))
                        .env_remove("RUSTC")
                        .env_remove("RUSTDOC")
                        .status();
                    match status {{
                        Ok(s) => ExitCode::from(s.code().unwrap_or(1) as u8),
                        Err(_) => ExitCode::from(1),
                    }}
                }}
                "#
            ),
        )?;
        let compile_w2 = std::process::Command::new(&rustc_exe)
            .arg(&fake_sysroot_src)
            .arg("-o")
            .arg(&fake_sysroot_rustc)
            .output()?;
        assert!(
            compile_w2.status.success(),
            "failed to compile fake-sysroot wrapper: {}",
            String::from_utf8_lossy(&compile_w2.stderr)
        );

        let fake_cargo_copy = fake_bin_dir.join(format!("cargo{suf}"));
        std::fs::copy(&cargo_exe, &fake_cargo_copy)?;

        let td = tmp.path().join("td_probe");
        let built_xtask = td.join("debug").join(format!("xtask{suf}"));

        // 1. Exact Step #2 High PoC: `RUSTC=<wrapper> RUSTDOC=rustdoc cargo build -p xtask`
        //    MUST abort in `xtask/build.rs` BEFORE linking `xtask`!
        let mut step2_cmd = std::process::Command::new(&cargo_exe);
        strip_xtask_build_env(&mut step2_cmd);
        let step2_out = step2_cmd
            .current_dir(repo_root)
            .args([
                "build",
                "--locked",
                "--offline",
                "-p",
                "xtask",
                "--target-dir",
            ])
            .arg(&td)
            .env("RUSTC", &wrapper_bin)
            .env("RUSTDOC", "rustdoc")
            .output()?;
        let step2_stderr = String::from_utf8_lossy(&step2_out.stderr);
        assert!(
            !step2_out.status.success()
                && !built_xtask.exists()
                && step2_stderr.contains("FAIL (xtask/build.rs)"),
            "expected Step #2 RUSTC wrapper + RUSTDOC=rustdoc aborted in xtask/build.rs, stderr:\n{step2_stderr}"
        );

        // 2. Sibling S1-A: wrapper named `rustc[.exe]` inside `fake_sysroot/bin/`.
        let mut s1a_cmd = std::process::Command::new(&cargo_exe);
        strip_xtask_build_env(&mut s1a_cmd);
        let s1a_out = s1a_cmd
            .current_dir(repo_root)
            .args([
                "build",
                "--locked",
                "--offline",
                "-p",
                "xtask",
                "--target-dir",
            ])
            .arg(&td)
            .env("RUSTC", &fake_named_rustc)
            .output()?;
        let s1a_stderr = String::from_utf8_lossy(&s1a_out.stderr);
        assert!(
            !s1a_out.status.success()
                && !built_xtask.exists()
                && s1a_stderr.contains("FAIL (xtask/build.rs)"),
            "expected S1-A fake/bin/rustc aborted in xtask/build.rs, stderr:\n{s1a_stderr}"
        );

        // 3. Sibling S1-B: wrapper faking `--print sysroot` with `lib/rustlib`.
        let mut s1b_cmd = std::process::Command::new(&cargo_exe);
        strip_xtask_build_env(&mut s1b_cmd);
        let s1b_out = s1b_cmd
            .current_dir(repo_root)
            .args([
                "build",
                "--locked",
                "--offline",
                "-p",
                "xtask",
                "--target-dir",
            ])
            .arg(&td)
            .env("RUSTC", &fake_sysroot_rustc)
            .output()?;
        let s1b_stderr = String::from_utf8_lossy(&s1b_out.stderr);
        assert!(
            !s1b_out.status.success()
                && !built_xtask.exists()
                && s1b_stderr.contains("FAIL (xtask/build.rs)"),
            "expected S1-B fake-sysroot rustc aborted in xtask/build.rs, stderr:\n{s1b_stderr}"
        );

        // 4. Sibling S1-C: invoked via copied `<fake_sysroot>/bin/cargo[.exe]` alongside `<fake_sysroot>/bin/rustc[.exe]`.
        let mut s1c_cmd = std::process::Command::new(&fake_cargo_copy);
        strip_xtask_build_env(&mut s1c_cmd);
        let s1c_out = s1c_cmd
            .current_dir(repo_root)
            .args([
                "build",
                "--locked",
                "--offline",
                "-p",
                "xtask",
                "--target-dir",
            ])
            .arg(&td)
            .env("RUSTC", &fake_named_rustc)
            .output()?;
        let s1c_stderr = String::from_utf8_lossy(&s1c_out.stderr);
        assert!(
            !s1c_out.status.success()
                && !built_xtask.exists()
                && s1c_stderr.contains("FAIL (xtask/build.rs)"),
            "expected S1-C copied fake cargo + fake rustc aborted in xtask/build.rs, stderr:\n{s1c_stderr}"
        );

        // 5. Sibling S1-D & S1-I: bare `RUSTDOC=rustdoc` under active `RUSTUP_TOOLCHAIN` and
        //    ambient `XTASK_BUILD_*` spoofing MUST abort in `xtask/build.rs`.
        let mut s1d_cases: Vec<(&str, &str)> = vec![
            ("XTASK_BUILD_ENV_VERIFIED", "clean"),
            ("XTASK_BUILD_RUSTC", "/tmp/fake"),
        ];
        let active_tc = std::env::var("RUSTUP_TOOLCHAIN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        if active_tc.is_some() {
            s1d_cases.push(("RUSTDOC", "rustdoc"));
        }
        for (env_k, env_v) in s1d_cases {
            let mut cmd = std::process::Command::new(&cargo_exe);
            strip_xtask_build_env(&mut cmd);
            let out = cmd
                .current_dir(repo_root)
                .args([
                    "build",
                    "--locked",
                    "--offline",
                    "-p",
                    "xtask",
                    "--target-dir",
                ])
                .arg(&td)
                .env(env_k, env_v)
                .output()?;
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success()
                    && !built_xtask.exists()
                    && stderr.contains("FAIL (xtask/build.rs)"),
                "expected `{env_k}={env_v}` aborted in xtask/build.rs, stderr:\n{stderr}"
            );
        }

        // 6. Sibling S1-F: runtime `validate_build_toolchain_provenance` unit tests + ambient env/config parity.
        let cargo_home = crate::manifests::resolve_cargo_home(repo_root)?;
        let active_tc_obj = crate::toolchain::AuthenticToolchain::resolve(repo_root, &cargo_home)?;
        active_tc_obj.validate_compile_time_toolchain_provenance(repo_root)?;

        // Reject fake-RUSTUP_HOME build provenance residing outside the clean runtime `toolchains_dir`.
        assert!(
            crate::toolchain::validate_build_toolchain_provenance(
                repo_root,
                &fake_named_rustc,
                &fake_cargo_copy,
                &fake_sysroot,
                &active_tc_obj.rustc_bin,
                &active_tc_obj.cargo_bin,
                active_tc_obj.toolchains_dir.as_deref(),
            )
            .is_err(),
            "expected fake-sysroot provenance outside clean toolchains_dir rejected"
        );
        // Reject mismatched sysroot / mismatched non-rustup toolchain / tampered or unexpected XTASK_BUILD_*.
        let real_sysroot = PathBuf::from(option_env!("XTASK_BUILD_SYSROOT").ok_or_else(|| {
            anyhow::anyhow!("expected XTASK_BUILD_SYSROOT emitted by xtask/build.rs")
        })?);
        assert!(
            crate::toolchain::validate_build_toolchain_provenance(
                repo_root,
                &active_tc_obj.rustc_bin,
                &active_tc_obj.cargo_bin,
                &fake_sysroot,
                &active_tc_obj.rustc_bin,
                &active_tc_obj.cargo_bin,
                active_tc_obj.toolchains_dir.as_deref(),
            )
            .is_err(),
            "expected mismatched build_sysroot rejected"
        );
        assert!(
            crate::toolchain::validate_build_toolchain_provenance(
                repo_root,
                &fake_named_rustc,
                &fake_cargo_copy,
                &fake_sysroot,
                &active_tc_obj.rustc_bin,
                &active_tc_obj.cargo_bin,
                None,
            )
            .is_err(),
            "expected non-rustup mismatched build provenance rejected"
        );
        assert!(
            !validate_ambient_env_vars([
                (
                    OsString::from("XTASK_BUILD_ENV_VERIFIED"),
                    OsString::from("tampered"),
                ),
                (
                    OsString::from("XTASK_BUILD_RUSTC"),
                    OsString::from("/tmp/fake"),
                ),
                (OsString::from("XTASK_BUILD_EXTRA"), OsString::from("1")),
            ])
            .is_empty(),
            "expected runtime ambient env audit to reject tampered/extra XTASK_BUILD_* vars"
        );
        assert!(
            validate_ambient_env_vars([(
                OsString::from("XTASK_BUILD_ENV_VERIFIED"),
                OsString::from("clean"),
            )])
            .is_empty(),
            "expected runtime ambient env audit to accept Cargo-forwarded exact baked XTASK_BUILD_ENV_VERIFIED"
        );
        assert!(
            !validate_ambient_cargo_config_toml(
                "config.toml",
                "[env]\nXTASK_BUILD_RUSTC = \"/tmp/fake\"\n",
                false,
            )
            .is_empty(),
            "expected ambient Cargo [env] audit to reject XTASK_BUILD_RUSTC"
        );

        // 7. Positive controls: clean `validate_compile_time_bootstrap_env` + clean `cargo build -p xtask`
        //    succeed and link `xtask` cleanly.
        assert!(
            validate_compile_time_bootstrap_env().is_empty(),
            "expected clean compile-time bootstrap env on current xtask test binary"
        );
        let mut clean_cmd = std::process::Command::new(&cargo_exe);
        strip_xtask_build_env(&mut clean_cmd);
        let clean_out = clean_cmd
            .current_dir(repo_root)
            .args([
                "build",
                "--locked",
                "--offline",
                "-p",
                "xtask",
                "--target-dir",
            ])
            .arg(&td)
            .output()?;
        assert!(
            clean_out.status.success() && built_xtask.exists(),
            "expected clean `cargo build -p xtask` to succeed, stderr:\n{}",
            String::from_utf8_lossy(&clean_out.stderr)
        );
        // Verify positive provenance with exact canonical paths too.
        crate::toolchain::validate_build_toolchain_provenance(
            repo_root,
            &active_tc_obj.rustc_bin,
            &active_tc_obj.cargo_bin,
            &real_sysroot,
            &active_tc_obj.rustc_bin,
            &active_tc_obj.cargo_bin,
            active_tc_obj.toolchains_dir.as_deref(),
        )?;

        Ok(())
    }
}
