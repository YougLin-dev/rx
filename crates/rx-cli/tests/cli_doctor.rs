use std::collections::BTreeSet;

use assert_cmd::Command;
use predicates::prelude::*;
use rx_api::{CheckStatus, DoctorReport};

fn rx_cmd() -> Result<Command, Box<dyn std::error::Error>> {
    let mut cmd = Command::cargo_bin("rx")?;
    // Ensure hermetic test execution regardless of ambient environment variables.
    cmd.env_remove("RUST_LOG")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy");
    Ok(cmd)
}

#[test]
fn version_outputs_exact_package_version_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let expected = format!("rx {}\n", env!("CARGO_PKG_VERSION"));
    rx_cmd()?
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::eq(expected))
        .stderr(predicate::str::is_empty());
    Ok(())
}

#[test]
fn doctor_human_mode_runs_offline_with_clean_stdout_and_stderr()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let rx_home = temp.path().join("rx-home");
    std::fs::create_dir_all(&rx_home)?;

    rx_cmd()?
        .arg("doctor")
        .env("RX_HOME", &rx_home)
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .assert()
        .success()
        .stdout(predicate::str::contains("rx doctor"))
        .stdout(predicate::str::contains("[OK  ] runtime_environment"))
        .stdout(predicate::str::contains("[OK  ] data_dir"))
        .stderr(predicate::str::is_empty());
    Ok(())
}

#[test]
fn doctor_json_separates_logs_overrides_rust_log_with_verbose_and_dedups_redacted_proxy_keys()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let rx_home = temp.path().join("rx-home");
    std::fs::create_dir_all(&rx_home)?;

    let secret = "super-secret-proxy-token-987654";
    // Explicit `--verbose` MUST override `RUST_LOG=error`.
    let assert = rx_cmd()?
        .args(["--verbose", "doctor", "--json"])
        .env("RX_HOME", &rx_home)
        .env("RUST_LOG", "error")
        .env("HTTPS_PROXY", format!("http://user:{secret}@127.0.0.1:1"))
        .assert()
        .success();

    let output = assert.get_output();
    let stdout = String::from_utf8(output.stdout.clone())?;
    let stderr = String::from_utf8(output.stderr.clone())?;

    // Stdout MUST be pure valid JSON with zero tracing log leakage.
    let report: DoctorReport = serde_json::from_str(&stdout)?;
    assert!(report.offline);
    assert!(!report.has_failures());
    assert_eq!(report.version, env!("CARGO_PKG_VERSION"));
    assert!(!report.target.is_empty());
    assert!(!report.rustc_version.is_empty());
    assert!(report.cpu_count >= 1);

    // Diagnostic logs MUST go to stderr when --verbose is enabled even with RUST_LOG=error.
    assert!(stderr.contains("running offline rx doctor diagnostics"));

    // Proxy credentials MUST NEVER leak to stdout or stderr.
    assert!(!stdout.contains(secret));
    assert!(!stderr.contains(secret));

    // Proxy keys must not duplicate case-insensitively (e.g. `HTTPS_PROXY, https_proxy` on Windows).
    let proxy_check = report
        .checks
        .iter()
        .find(|c| c.name == "proxy_env")
        .ok_or("missing proxy_env check")?;
    assert!(proxy_check.summary.contains("HTTPS_PROXY"));
    let listed_keys: Vec<&str> = proxy_check
        .summary
        .split(':')
        .nth(1)
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .collect();
    let lower_unique: BTreeSet<String> =
        listed_keys.iter().map(|k| k.to_ascii_lowercase()).collect();
    assert_eq!(listed_keys.len(), lower_unique.len());
    Ok(())
}

#[test]
fn doctor_returns_stable_nonzero_exit_code_on_failing_data_dir()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let conflict_file = temp.path().join("not-a-dir");
    std::fs::write(&conflict_file, b"conflict")?;

    let assert = rx_cmd()?
        .args(["doctor", "--json"])
        .env("RX_HOME", &conflict_file)
        .assert()
        .code(1);

    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;
    let report: DoctorReport = serde_json::from_str(&stdout)?;
    assert!(report.has_failures());
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "data_dir" && c.status == CheckStatus::Fail)
    );
    Ok(())
}

#[test]
fn doctor_fails_when_blobs_or_sessions_db_path_has_layout_conflict()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Regular file at `RX_HOME/blobs` MUST fail `data_dir` with exit code 1.
    let temp = tempfile::tempdir()?;
    let rx_home_blobs = temp.path().join("rx-home-blobs-conflict");
    std::fs::create_dir_all(&rx_home_blobs)?;
    std::fs::write(rx_home_blobs.join("blobs"), b"not-a-directory")?;

    let blobs_assert = rx_cmd()?
        .args(["doctor", "--json"])
        .env("RX_HOME", &rx_home_blobs)
        .assert()
        .code(1);
    let blobs_stdout = String::from_utf8(blobs_assert.get_output().stdout.clone())?;
    let blobs_report: DoctorReport = serde_json::from_str(&blobs_stdout)?;
    assert!(blobs_report.has_failures());
    let data_check = blobs_report
        .checks
        .iter()
        .find(|c| c.name == "data_dir")
        .ok_or("missing data_dir check")?;
    assert_eq!(data_check.status, CheckStatus::Fail);
    assert!(data_check.summary.contains("conflict"));
    assert!(
        data_check
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("non-directory conflict"))
    );

    // 2. Directory at `RX_HOME/sessions.db` MUST fail `data_dir` with exit code 1.
    let rx_home_db = temp.path().join("rx-home-db-conflict");
    std::fs::create_dir_all(rx_home_db.join("sessions.db"))?;
    let db_assert = rx_cmd()?
        .args(["doctor", "--json"])
        .env("RX_HOME", &rx_home_db)
        .assert()
        .code(1);
    let db_stdout = String::from_utf8(db_assert.get_output().stdout.clone())?;
    let db_report: DoctorReport = serde_json::from_str(&db_stdout)?;
    assert!(db_report.has_failures());
    assert!(
        db_report
            .checks
            .iter()
            .any(|c| c.name == "data_dir" && c.status == CheckStatus::Fail)
    );

    // 3. Impossible `RX_HOME` beneath a regular file (`<file>/child` and `<file>/child/grandchild`)
    //    MUST fail `data_dir` with exit code 1 (never `MissingWillCreate` warning).
    let parent_file = temp.path().join("rx-parent-is-file");
    std::fs::write(&parent_file, b"regular-file")?;
    for impossible in [
        parent_file.join("child"),
        parent_file.join("child").join("grandchild"),
    ] {
        let imp_assert = rx_cmd()?
            .args(["doctor", "--json"])
            .env("RX_HOME", &impossible)
            .assert()
            .code(1);
        let imp_stdout = String::from_utf8(imp_assert.get_output().stdout.clone())?;
        let imp_report: DoctorReport = serde_json::from_str(&imp_stdout)?;
        assert!(imp_report.has_failures());
        assert!(
            imp_report
                .checks
                .iter()
                .any(|c| c.name == "data_dir" && c.status == CheckStatus::Fail)
        );
    }
    Ok(())
}

#[test]
fn doctor_human_output_sanitizes_ansi_escapes_in_rx_home() -> Result<(), Box<dyn std::error::Error>>
{
    let assert = rx_cmd()?
        .arg("doctor")
        .env("RX_HOME", "rx-nonexistent-\x1b[31mINJECTED\x1b[0m-dir")
        .assert();

    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;
    assert!(!stdout.contains('\x1b'));
    assert!(stdout.contains("INJECTED"));
    Ok(())
}

#[test]
fn doctor_json_sanitizes_7bit_8bit_c1_csi_osc_and_bidi_controls()
-> Result<(), Box<dyn std::error::Error>> {
    let hostile_home =
        "rx-nonexistent-\x1b[31mRED\x1b[0m-\u{009B}31mC1-\u{009D}0;evil-osc\u{009C}-\u{202E}rtl";
    let assert = rx_cmd()?
        .args(["doctor", "--json"])
        .env("RX_HOME", hostile_home)
        .assert();

    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;
    let report: DoctorReport = serde_json::from_str(&stdout)?;
    assert!(report.offline);
    assert!(!stdout.contains('\x1b'));
    assert!(!stdout.contains("evil-osc"));
    assert!(!stdout.contains('\u{202E}'));
    assert!(
        !stdout
            .chars()
            .any(|c| c == '\x7f' || ('\u{0080}'..='\u{009F}').contains(&c))
    );
    Ok(())
}

#[test]
fn doctor_human_and_json_sanitize_deprecated_bidi_line_separators_tags_and_nf_escapes()
-> Result<(), Box<dyn std::error::Error>> {
    let hostile_home = concat!(
        "rx-r17-\u{2028}ls-\u{2029}ps-",
        "\u{206A}iss-\u{206F}nods-\u{202E}rlo-",
        "\u{FEFF}bom-\u{FFF9}ia-\u{E0041}tag-",
        "\x1b(0nf-ok"
    );

    let forbidden_chars = [
        '\u{2028}',
        '\u{2029}',
        '\u{206A}',
        '\u{206F}',
        '\u{202E}',
        '\u{FEFF}',
        '\u{FFF9}',
        '\u{E0041}',
        '\x1b',
    ];

    let json_assert = rx_cmd()?
        .args(["doctor", "--json"])
        .env("RX_HOME", hostile_home)
        .assert();
    let json_stdout = String::from_utf8(json_assert.get_output().stdout.clone())?;
    let report: DoctorReport = serde_json::from_str(&json_stdout)?;
    assert!(report.offline);
    for ch in forbidden_chars {
        assert!(
            !json_stdout.contains(ch),
            "JSON stdout retained forbidden char U+{:04X}",
            ch as u32
        );
    }
    let data_check = report
        .checks
        .iter()
        .find(|c| c.name == "data_dir")
        .ok_or("missing data_dir check")?;
    let combined = format!(
        "{} {}",
        data_check.summary,
        data_check.detail.as_deref().unwrap_or("")
    );
    assert!(combined.contains("rx-r17- ls- ps-iss-nods-rlo-bom-ia-tag-nf-ok"));
    for ch in forbidden_chars {
        assert!(!combined.contains(ch));
    }

    let human_assert = rx_cmd()?
        .arg("doctor")
        .env("RX_HOME", hostile_home)
        .assert();
    let human_stdout = String::from_utf8(human_assert.get_output().stdout.clone())?;
    for ch in forbidden_chars {
        assert!(
            !human_stdout.contains(ch),
            "human stdout retained forbidden char U+{:04X}",
            ch as u32
        );
    }
    assert!(human_stdout.contains("rx-r17- ls- ps-iss-nods-rlo-bom-ia-tag-nf-ok"));
    Ok(())
}

#[test]
fn doctor_warns_without_failing_when_host_toolchain_absent_from_path()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let empty_path = tmp.path().join("empty_bin");
    std::fs::create_dir_all(&empty_path)?;
    let rx_home = tmp.path().join("rx_home");

    let assert = rx_cmd()?
        .args(["doctor", "--json"])
        .env("PATH", &empty_path)
        .env("RX_HOME", &rx_home)
        .assert()
        .success();

    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;
    let report: DoctorReport = serde_json::from_str(&stdout)?;
    assert!(report.offline);
    assert!(!report.has_failures());
    let runtime_check = report
        .checks
        .iter()
        .find(|c| c.name == "runtime_environment")
        .ok_or("missing runtime_environment check")?;
    assert_eq!(runtime_check.status, CheckStatus::Warn);
    assert!(
        runtime_check
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("rustc=not found") && d.contains("cargo=not found"))
    );
    Ok(())
}

#[test]
fn doctor_human_and_json_sanitize_invisible_default_ignorables_and_unicode_whitespace()
-> Result<(), Box<dyn std::error::Error>> {
    let hostile_home = concat!(
        "rx-r20-\u{2060}wj-\u{200B}zwsp-\u{200C}zwnj-\u{200D}zwj-",
        "\u{00AD}shy-\u{034F}cgj-\u{180E}mvs-\u{2061}fa-",
        "\u{3164}hf-\u{FFA0}hwhf-\u{FE0F}vs16-\u{E0100}vs17-",
        "\u{00A0}nbsp-\u{200A}hair-\u{202F}nnbsp-\u{3000}ideo-",
        "项目-café-end"
    );
    let expected_sanitized = "rx-r20-wj-zwsp-zwnj-zwj-shy-cgj-mvs-fa-hf-hwhf-vs16-vs17- nbsp- hair- nnbsp- ideo-项目-café-end";

    let forbidden_chars = [
        '\u{2060}',
        '\u{200B}',
        '\u{200C}',
        '\u{200D}',
        '\u{00AD}',
        '\u{034F}',
        '\u{180E}',
        '\u{2061}',
        '\u{3164}',
        '\u{FFA0}',
        '\u{FE0F}',
        '\u{E0100}',
        '\u{00A0}',
        '\u{200A}',
        '\u{202F}',
        '\u{3000}',
    ];

    let json_assert = rx_cmd()?
        .args(["doctor", "--json"])
        .env("RX_HOME", hostile_home)
        .assert()
        .success()
        .stderr(predicate::str::is_empty());
    let json_stdout = String::from_utf8(json_assert.get_output().stdout.clone())?;
    let report: DoctorReport = serde_json::from_str(&json_stdout)?;
    assert!(report.offline);
    for ch in forbidden_chars {
        assert!(
            !json_stdout.contains(ch),
            "JSON stdout retained forbidden char U+{:04X}",
            ch as u32
        );
    }
    let data_check = report
        .checks
        .iter()
        .find(|c| c.name == "data_dir")
        .ok_or("missing data_dir check")?;
    assert!(
        data_check.summary.contains(expected_sanitized),
        "expected sanitized path in JSON data_dir.summary, got: {}",
        data_check.summary
    );
    let detail = data_check
        .detail
        .as_deref()
        .ok_or("missing data_dir detail")?;
    assert!(
        detail.contains(expected_sanitized),
        "expected sanitized path in JSON data_dir.detail, got: {detail}"
    );
    for ch in forbidden_chars {
        assert!(!data_check.summary.contains(ch));
        assert!(!detail.contains(ch));
    }

    let human_assert = rx_cmd()?
        .arg("doctor")
        .env("RX_HOME", hostile_home)
        .assert()
        .success()
        .stderr(predicate::str::is_empty());
    let human_stdout = String::from_utf8(human_assert.get_output().stdout.clone())?;
    for ch in forbidden_chars {
        assert!(
            !human_stdout.contains(ch),
            "human stdout retained forbidden char U+{:04X}",
            ch as u32
        );
    }
    assert!(
        human_stdout.contains(expected_sanitized),
        "expected sanitized path in human stdout, got: {human_stdout}"
    );
    Ok(())
}

#[test]
fn doctor_human_and_json_enforce_ecma48_st_only_dcs_and_can_sub_cancellation()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Exact Step #2 DCS+BEL+ST payload, 7-bit/8-bit CSI+CAN/SUB cancellation, and embedded-C0 ESC.
    let hostile_home = concat!(
        "rx-r21-A\x1bPpayload\x07LEAK\x1b\\Z-",
        "B\x1b[31\x18RED-",
        "C\u{009B}31\x1aEVIL-",
        "D\x1b\x07[31mOK-end"
    );
    let expected = "rx-r21-AZ-BRED-CEVIL-DOK-end";

    let json_assert = rx_cmd()?
        .args(["doctor", "--json"])
        .env("RX_HOME", hostile_home)
        .assert();
    let json_stdout = String::from_utf8(json_assert.get_output().stdout.clone())?;
    let report: DoctorReport = serde_json::from_str(&json_stdout)?;
    let data_check = report
        .checks
        .iter()
        .find(|c| c.name == "data_dir")
        .ok_or("missing data_dir check")?;
    let detail = data_check.detail.as_deref().unwrap_or("");
    assert!(
        data_check.summary.contains(expected),
        "expected `{expected}` in JSON data_dir.summary, got: {}",
        data_check.summary
    );
    assert!(
        !data_check.summary.contains("LEAK")
            && !detail.contains("LEAK")
            && !json_stdout.contains("LEAK"),
        "DCS payload after BEL leaked into JSON output: {json_stdout}"
    );

    let human_assert = rx_cmd()?
        .arg("doctor")
        .env("RX_HOME", hostile_home)
        .assert();
    let human_stdout = String::from_utf8(human_assert.get_output().stdout.clone())?;
    assert!(
        human_stdout.contains(expected) && !human_stdout.contains("LEAK"),
        "expected `{expected}` without LEAK in human stdout, got: {human_stdout}"
    );

    // 2. Exact Step #1 unterminated DCS+BEL payload: everything after `ESC P` must be discarded.
    let unterm_dcs = "rx-r21-unterm-\x1bPsecret\x07still-secret";
    let unterm_json = rx_cmd()?
        .args(["doctor", "--json"])
        .env("RX_HOME", unterm_dcs)
        .assert();
    let unterm_stdout = String::from_utf8(unterm_json.get_output().stdout.clone())?;
    let unterm_report: DoctorReport = serde_json::from_str(&unterm_stdout)?;
    let unterm_data = unterm_report
        .checks
        .iter()
        .find(|c| c.name == "data_dir")
        .ok_or("missing data_dir check")?;
    assert!(
        unterm_data.summary.contains("rx-r21-unterm-")
            && !unterm_data.summary.contains("still-secret")
            && !unterm_stdout.contains("still-secret"),
        "unterminated DCS+BEL leaked payload into JSON output: {unterm_stdout}"
    );
    Ok(())
}
