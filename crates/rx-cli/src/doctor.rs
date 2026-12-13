use std::io::{self, Write};

use rx_api::{CheckStatus, DiagnosticCheck, DoctorReport};
use rx_permissions::V0_PERMISSION_POSTURE;
use rx_platform::{
    DirectoryHealth, PlatformEnvironment, find_executable_on_path, inspect_data_dir,
};
use rx_providers::V0_PROTOCOLS;
use rx_session::{BLOB_FILE_MODE, DEFAULT_BLOB_INLINE_THRESHOLD_BYTES, StoragePaths};
use rx_tools::{EditProtocolKind, V0_COMMON_TOOL_NAMES, edit_tool_name};
use rx_workspace::{DEFAULT_WORKSPACE_LIMITS, resolve_workspace_root};

const BUILD_TARGET: &str = env!("RX_BUILD_TARGET");
const BUILD_RUSTC: &str = env!("RX_BUILD_RUSTC");

fn inspect_db_file(path: &std::path::Path) -> (bool, String) {
    let lmeta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return (false, String::from("not initialized"));
        }
        Err(err) => return (true, format!("unreadable ({err})")),
    };

    if lmeta.file_type().is_symlink() {
        match std::fs::metadata(path) {
            Ok(target_meta) if target_meta.is_file() => (
                false,
                format!("present via symlink ({}B)", target_meta.len()),
            ),
            Ok(_) => (true, String::from("non-file symlink conflict")),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                (true, String::from("broken symlink"))
            }
            Err(err) => (true, format!("unreadable symlink ({err})")),
        }
    } else if lmeta.is_file() {
        (false, format!("present ({}B)", lmeta.len()))
    } else {
        (true, String::from("non-file conflict"))
    }
}

pub(crate) fn collect_offline_report() -> DoctorReport {
    let env = PlatformEnvironment::probe_offline();
    let mut checks = Vec::new();

    tracing::debug!(
        os = env.os,
        arch = env.arch,
        target = BUILD_TARGET,
        cpus = env.cpu_count,
        "probed host platform"
    );

    // 1. Build, Rust toolchain & system environment
    #[cfg(windows)]
    let (rustc_cands, cargo_cands): (&[&str], &[&str]) = (&["rustc.exe"], &["cargo.exe"]);
    #[cfg(not(windows))]
    let (rustc_cands, cargo_cands): (&[&str], &[&str]) = (&["rustc"], &["cargo"]);

    let host_rustc = find_executable_on_path(rustc_cands);
    let host_cargo = find_executable_on_path(cargo_cands);
    let runtime_status = if host_rustc.is_some() && host_cargo.is_some() {
        CheckStatus::Ok
    } else {
        CheckStatus::Warn
    };
    checks.push(DiagnosticCheck {
        name: String::from("runtime_environment"),
        status: runtime_status,
        summary: format!(
            "rx {} ({BUILD_TARGET}, cpus={}, built with {BUILD_RUSTC})",
            env!("CARGO_PKG_VERSION"),
            env.cpu_count
        ),
        detail: Some(format!(
            "PATH rustc={}, cargo={}",
            host_rustc
                .as_ref()
                .map(|c| c.path.display().to_string())
                .unwrap_or_else(|| String::from("not found")),
            host_cargo
                .as_ref()
                .map(|c| c.path.display().to_string())
                .unwrap_or_else(|| String::from("not found"))
        )),
    });

    // 2. Data directory & read-only storage layout inspection
    match inspect_data_dir(env.rx_home.as_deref()) {
        DirectoryHealth::Ready(path) => {
            let layout = StoragePaths::from_rx_home(&path);
            let (db_failed, db_state) = inspect_db_file(&layout.db_path);
            let (blobs_failed, blobs_state) = match inspect_data_dir(Some(&layout.blobs_dir)) {
                DirectoryHealth::Ready(_) => (false, String::from("present")),
                DirectoryHealth::MissingWillCreate(_) => (false, String::from("not initialized")),
                DirectoryHealth::NotADirectory(_) => (true, String::from("non-directory conflict")),
                DirectoryHealth::BrokenSymlink(_) => (true, String::from("broken symlink")),
                DirectoryHealth::Inaccessible { reason, .. } => {
                    (true, format!("inaccessible ({reason})"))
                }
                DirectoryHealth::Unresolvable => (true, String::from("unresolvable")),
            };
            let has_conflict = db_failed || blobs_failed;
            let status = if has_conflict {
                CheckStatus::Fail
            } else {
                CheckStatus::Ok
            };
            let summary = if has_conflict {
                format!("storage layout conflict at {}", layout.root.display())
            } else {
                format!("ready at {}", layout.root.display())
            };
            checks.push(DiagnosticCheck {
                name: String::from("data_dir"),
                status,
                summary,
                detail: Some(format!(
                    "db={} [{}], blobs={} [{}] (inline_threshold={}B, mode={:04o})",
                    layout.db_path.display(),
                    db_state,
                    layout.blobs_dir.display(),
                    blobs_state,
                    DEFAULT_BLOB_INLINE_THRESHOLD_BYTES,
                    BLOB_FILE_MODE
                )),
            });
        }
        DirectoryHealth::MissingWillCreate(path) => {
            let layout = StoragePaths::from_rx_home(&path);
            checks.push(DiagnosticCheck {
                name: String::from("data_dir"),
                status: CheckStatus::Warn,
                summary: format!(
                    "not yet initialized (will create {} on first session)",
                    layout.root.display()
                ),
                detail: Some(format!("db={}", layout.db_path.display())),
            });
        }
        DirectoryHealth::BrokenSymlink(path) => {
            checks.push(DiagnosticCheck {
                name: String::from("data_dir"),
                status: CheckStatus::Fail,
                summary: format!("RX_HOME is a broken symlink: {}", path.display()),
                detail: Some(String::from(
                    "Repair or remove the dangling symlink, or point RX_HOME to a valid directory.",
                )),
            });
        }
        DirectoryHealth::NotADirectory(path) => {
            checks.push(DiagnosticCheck {
                name: String::from("data_dir"),
                status: CheckStatus::Fail,
                summary: format!("RX_HOME path is not a directory: {}", path.display()),
                detail: Some(String::from(
                    "Set RX_HOME to a valid directory path or remove the conflicting file.",
                )),
            });
        }
        DirectoryHealth::Inaccessible { path, reason } => {
            checks.push(DiagnosticCheck {
                name: String::from("data_dir"),
                status: CheckStatus::Fail,
                summary: format!("RX_HOME directory is inaccessible: {}", path.display()),
                detail: Some(reason),
            });
        }
        DirectoryHealth::Unresolvable => {
            checks.push(DiagnosticCheck {
                name: String::from("data_dir"),
                status: CheckStatus::Fail,
                summary: String::from("unable to resolve RX_HOME / home directory"),
                detail: Some(String::from("Set RX_HOME or HOME/USERPROFILE.")),
            });
        }
    }

    // 3. Workspace root, git marker & AGENTS.md inspection
    match std::env::current_dir() {
        Ok(cwd) => {
            let root = resolve_workspace_root(&cwd);
            let has_git = root.join(".git").exists();
            let agents_path = root.join("AGENTS.md");
            let agents_state = match std::fs::symlink_metadata(&agents_path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    String::from("symlink (rejected by safety policy)")
                }
                Ok(meta) if meta.is_file() => format!("present ({}B)", meta.len()),
                Ok(_) => String::from("non-file"),
                Err(_) => String::from("absent"),
            };
            checks.push(DiagnosticCheck {
                name: String::from("workspace"),
                status: CheckStatus::Ok,
                summary: format!("root={} (git={has_git})", root.display()),
                detail: Some(format!(
                    "AGENTS.md={agents_state}; limits: per_file={}B, total={}B",
                    DEFAULT_WORKSPACE_LIMITS.agents_file_max_bytes,
                    DEFAULT_WORKSPACE_LIMITS.agents_total_max_bytes
                )),
            });
        }
        Err(err) => {
            checks.push(DiagnosticCheck {
                name: String::from("workspace"),
                status: CheckStatus::Fail,
                summary: format!("failed to read current working directory: {err}"),
                detail: None,
            });
        }
    }

    // 4. Shell candidate detection
    match &env.shell {
        Some(shell) => checks.push(DiagnosticCheck {
            name: String::from("shell"),
            status: CheckStatus::Ok,
            summary: format!("{} ({})", shell.name, shell.path.display()),
            detail: None,
        }),
        None => checks.push(DiagnosticCheck {
            name: String::from("shell"),
            status: CheckStatus::Warn,
            summary: String::from("no default shell detected on PATH"),
            detail: None,
        }),
    }

    // 5. Proxy environment variables (key names ONLY; values never emitted)
    let proxy_summary = if env.proxy_env_keys.is_empty() {
        String::from("none configured")
    } else {
        format!(
            "detected keys (values redacted): {}",
            env.proxy_env_keys.join(", ")
        )
    };
    checks.push(DiagnosticCheck {
        name: String::from("proxy_env"),
        status: CheckStatus::Ok,
        summary: proxy_summary,
        detail: None,
    });

    // 6. Compiled V0 protocols & tool catalog
    let protocols: Vec<&str> = V0_PROTOCOLS.iter().map(|p| p.id).collect();
    checks.push(DiagnosticCheck {
        name: String::from("protocols_and_tools"),
        status: CheckStatus::Ok,
        summary: format!(
            "protocols=[{}], common_tools={}, adaptive_edit=[{}, {}]",
            protocols.join(", "),
            V0_COMMON_TOOL_NAMES.len(),
            edit_tool_name(EditProtocolKind::EditFile),
            edit_tool_name(EditProtocolKind::ApplyPatch)
        ),
        detail: None,
    });

    // 7. Honest security & sandbox posture (Warn in V0 since OS kernel sandbox ships in V1)
    let posture = V0_PERMISSION_POSTURE;
    checks.push(DiagnosticCheck {
        name: String::from("security_posture"),
        status: CheckStatus::Warn,
        summary: format!(
            "interactive={:?}, headless={:?}, stage0_protected={}, fail_closed={}",
            posture.interactive_default,
            posture.headless_default,
            posture.stage0_protected_count,
            posture.fail_closed_sandbox
        ),
        detail: Some(String::from(env.kernel_sandbox_v0_status)),
    });

    let mut report = DoctorReport {
        version: String::from(env!("CARGO_PKG_VERSION")),
        os: String::from(env.os),
        arch: String::from(env.arch),
        target: String::from(BUILD_TARGET),
        rustc_version: String::from(BUILD_RUSTC),
        cpu_count: env.cpu_count,
        offline: true,
        checks,
    };
    sanitize_report(&mut report);
    report
}

fn sanitize_report(report: &mut DoctorReport) {
    report.version = sanitize_for_terminal(&report.version);
    report.os = sanitize_for_terminal(&report.os);
    report.arch = sanitize_for_terminal(&report.arch);
    report.target = sanitize_for_terminal(&report.target);
    report.rustc_version = sanitize_for_terminal(&report.rustc_version);
    for check in &mut report.checks {
        check.name = sanitize_for_terminal(&check.name);
        check.summary = sanitize_for_terminal(&check.summary);
        if let Some(detail) = check.detail.as_mut() {
            *detail = sanitize_for_terminal(detail);
        }
    }
}

/// Six-state Paul Williams VT500 / ECMA-48 terminal escape state machine.
///
/// Separates `OscString` (terminated by `BEL` `0x07` or `ST`) from `StString` (`DCS`/`SOS`/
/// `PM`/`APC`, terminated by `ST` only — never `BEL`), honors universal ECMA-48 `anywhere`
/// cancellation (`CAN` `0x18`, `SUB` `0x1A`) and `ESC`/`C1` re-dispatch, and absorbs in-place
/// C0/DEL controls inside `Escape`/`EscapeIntermediate`/`Csi` so embedded control bytes cannot
/// break out of an active escape sequence and smuggle payload fragments into visible output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TerminalEscapeState {
    Ground,
    /// After `ESC` (`0x1B`): waiting for `Fp`/`Fe`/`Fs` dispatch or `0x20..=0x2F` intermediate.
    Escape,
    /// After `ESC` + one or more `0x20..=0x2F` intermediate bytes: waiting for `0x30..=0x7E` final.
    EscapeIntermediate,
    /// Inside 7-bit (`ESC [`) or 8-bit (`U+009B`) CSI: waiting for `0x40..=0x7E` final.
    Csi,
    /// Inside 7-bit (`ESC ]`) or 8-bit (`U+009D`) OSC: terminated by `BEL` (`0x07`) or `ST` (`ESC \` / `U+009C`).
    OscString,
    /// Inside 7-bit (`ESC P`/`X`/`^`/`_`) or 8-bit (`U+0090`/`U+0098`/`U+009E`/`U+009F`)
    /// DCS / SOS / PM / APC: terminated by `ST` (`ESC \` / `U+009C`) only — never `BEL`.
    StString,
}

const fn is_in_place_escape_control(ch: char) -> bool {
    matches!(ch, '\x00'..='\x17' | '\x19' | '\x1c'..='\x1f' | '\x7f')
}

/// Exhaustive union of Unicode 17.0 `Default_Ignorable_Code_Point` (4,174 code points)
/// and `General_Category=Cf` (170 code points) = 4,206 distinct code points.
///
/// Covers soft hyphen (`U+00AD`), combining grapheme joiner (`U+034F`), zero-width space/joiners
/// (`U+200B..=U+200D`), all bidi marks/embeddings/overrides/isolates/deprecated format controls
/// (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+206F`), word joiner and invisible
/// math operators (`U+2060..=U+2065`), Hangul/Khmer/Mongolian fillers & format controls
/// (`U+115F..=U+1160`, `U+17B4..=U+17B5`, `U+180B..=U+180F`, `U+3164`, `U+FFA0`), BOM (`U+FEFF`),
/// variation selectors (`U+FE00..=U+FE0F`, `U+E0100..=U+E01EF`), interlinear/specials
/// (`U+FFF0..=U+FFFB`), script/shorthand/musical `Cf` controls, and the full Plane 14
/// default-ignorable/tag block (`U+E0000..=U+E0FFF`).
const fn is_unicode_default_ignorable_or_format(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x034F
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF0..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE0FFF
    )
}

/// All 66 permanent Unicode `Noncharacter_Code_Point` values (`U+FDD0..=U+FDEF` and
/// `U+xxFFFE..=U+xxFFFF` across planes 0–16). Preserves `U+FFFD` (`REPLACEMENT CHARACTER`).
const fn is_unicode_noncharacter(ch: char) -> bool {
    let code = ch as u32;
    matches!(code, 0xFDD0..=0xFDEF) || (code & 0xFFFF) >= 0xFFFE
}

fn push_ground_char(out: &mut String, ch: char) {
    // Normalize all Unicode `White_Space` (ASCII `\t`/`\n`/`\x0B`/`\x0C`/`\r`, `U+0085` NEL,
    // `U+00A0` NBSP, `U+1680`, `U+2000..=U+200A`, `U+2028` LS, `U+2029` PS, `U+202F`,
    // `U+205F`, `U+3000`) to plain ASCII space (`0x20`).
    if ch.is_whitespace() {
        out.push(' ');
    } else if !ch.is_control()
        && !is_unicode_default_ignorable_or_format(ch)
        && !is_unicode_noncharacter(ch)
    {
        out.push(ch);
    }
}

/// Strips 7-bit ANSI CSI/OSC/DCS/SOS/PM/APC/nF/ESC sequences, 8-bit C1 CSI/DCS/SOS/OSC/PM/APC
/// sequences (strictly enforcing ST-only termination for DCS/SOS/PM/APC, universal ECMA-48
/// `CAN`/`SUB` cancellation, and in-place C0/DEL handling inside escape states), C0/DEL/C1
/// controls (`General_Category=Cc`), all Unicode 17.0 `Default_Ignorable_Code_Point` and
/// `General_Category=Cf` characters, and permanent Unicode noncharacters, while normalizing all
/// Unicode `White_Space` to ASCII `' '`.
pub(crate) fn sanitize_for_terminal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut state = TerminalEscapeState::Ground;

    for ch in input.chars() {
        // 1. Universal VT500 `anywhere` transitions (active in every state).
        match ch {
            '\x1b' => {
                // Also handles the `ESC` half of 7-bit `ST` (`ESC \`): the following `\`
                // matches `'0'..='~'` in `Escape` and returns directly to `Ground`.
                state = TerminalEscapeState::Escape;
                continue;
            }
            '\x18' | '\x1a' | '\u{009C}' => {
                // ECMA-48 `CAN`, `SUB`, and 8-bit `ST` cancel/terminate any active sequence.
                state = TerminalEscapeState::Ground;
                continue;
            }
            '\u{009B}' => {
                state = TerminalEscapeState::Csi;
                continue;
            }
            '\u{009D}' => {
                state = TerminalEscapeState::OscString;
                continue;
            }
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                state = TerminalEscapeState::StString;
                continue;
            }
            _ => {}
        }

        // 2. State-specific transitions.
        match state {
            TerminalEscapeState::Ground => push_ground_char(&mut out, ch),
            TerminalEscapeState::Escape => match ch {
                c if is_in_place_escape_control(c) => {}
                '[' => state = TerminalEscapeState::Csi,
                ']' => state = TerminalEscapeState::OscString,
                'P' | 'X' | '^' | '_' => state = TerminalEscapeState::StString,
                ' '..='/' => state = TerminalEscapeState::EscapeIntermediate,
                '0'..='~' => state = TerminalEscapeState::Ground,
                _ => {
                    // Non-ASCII or non-sequence C1 immediately after stray `ESC`:
                    // return to `Ground` without dropping valid visible Unicode text.
                    state = TerminalEscapeState::Ground;
                    push_ground_char(&mut out, ch);
                }
            },
            TerminalEscapeState::EscapeIntermediate => match ch {
                c if is_in_place_escape_control(c) || (' '..='/').contains(&c) => {}
                '0'..='~' => state = TerminalEscapeState::Ground,
                _ => {
                    state = TerminalEscapeState::Ground;
                    push_ground_char(&mut out, ch);
                }
            },
            TerminalEscapeState::Csi => {
                if ('@'..='~').contains(&ch) {
                    state = TerminalEscapeState::Ground;
                }
                // C0/DEL (`is_in_place_escape_control`), params/intermediates (`0x20..=0x3F`),
                // and invalid/non-ASCII chars remain consumed until final/CAN/SUB/ESC/C1.
            }
            TerminalEscapeState::OscString => {
                if ch == '\x07' {
                    state = TerminalEscapeState::Ground;
                }
            }
            TerminalEscapeState::StString => {
                // DCS / SOS / PM / APC: `BEL` (`\x07`) and non-sequence C1 (`U+0080..=U+009A`)
                // remain consumed (fail-closed) until `ST` (`ESC \` / `U+009C`), `CAN`/`SUB`,
                // or a new escape introducer (`anywhere` above).
            }
        }
    }

    out
}

pub(crate) fn write_human_report(report: &DoctorReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "rx doctor v{} ({}-{}, target={}, cpus={}, offline={})",
        sanitize_for_terminal(&report.version),
        sanitize_for_terminal(&report.os),
        sanitize_for_terminal(&report.arch),
        sanitize_for_terminal(&report.target),
        report.cpu_count,
        report.offline
    )?;
    for check in &report.checks {
        let tag = match check.status {
            CheckStatus::Ok => "OK  ",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        };
        writeln!(
            out,
            "[{tag}] {}: {}",
            sanitize_for_terminal(&check.name),
            sanitize_for_terminal(&check.summary)
        )?;
        if let Some(detail) = &check.detail {
            writeln!(out, "       {}", sanitize_for_terminal(detail))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        is_unicode_default_ignorable_or_format, is_unicode_noncharacter, sanitize_for_terminal,
    };

    #[test]
    fn sanitize_for_terminal_strips_7bit_and_8bit_c1_csi_osc_crlf_and_bidi_controls() {
        let hostile = "ok\x1b[31mRED\x1b[0m\x1b]0;evil-title\x07\u{009B}31mC1\u{009D}0;c1-evil\u{009C}\r\nnext\u{202E}rtl\x7f";
        let clean = sanitize_for_terminal(hostile);
        assert_eq!(clean, "okREDC1  nextrtl");
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains("c1-evil"));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\u{202E}'));
        assert!(
            !clean
                .chars()
                .any(|c| ('\u{0080}'..='\u{009F}').contains(&c))
        );
    }

    #[test]
    fn sanitize_for_terminal_strips_deprecated_bidi_line_seps_tags_and_nf_while_preserving_utf8() {
        let hostile = concat!(
            "a\u{2028}b\u{2029}c",
            "\u{061C}\u{200E}\u{200F}\u{202A}\u{202E}",
            "\u{2066}\u{2067}\u{2068}\u{2069}\u{206A}\u{206B}\u{206C}\u{206D}\u{206E}\u{206F}",
            "\u{FEFF}\u{FFF9}\u{FFFA}\u{FFFB}\u{E0001}\u{E0041}\u{E007F}",
            "\x1b(0\x1b#8",
            "项目-café-cafe\u{0301}-привет-سلام-שלום-한글-🦀-\u{FFFD}"
        );
        let clean = sanitize_for_terminal(hostile);
        assert_eq!(
            clean,
            "a b c项目-café-cafe\u{0301}-привет-سلام-שלום-한글-🦀-\u{FFFD}"
        );
        for forbidden in [
            '\u{2028}',
            '\u{2029}',
            '\u{061C}',
            '\u{200E}',
            '\u{200F}',
            '\u{202A}',
            '\u{202E}',
            '\u{2066}',
            '\u{206A}',
            '\u{206F}',
            '\u{FEFF}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{E0001}',
            '\u{E0041}',
            '\u{E007F}',
            '\x1b',
        ] {
            assert!(!clean.contains(forbidden));
        }
    }

    #[test]
    fn sanitize_for_terminal_strips_all_default_ignorables_format_controls_nonchars_and_normalizes_whitespace()
     {
        let hostile = concat!(
            "rx-\u{2060}wj-\u{200B}zwsp-\u{200C}zwnj-\u{200D}zwj-",
            "\u{00AD}shy-\u{034F}cgj-",
            "\u{0600}\u{06DD}\u{070F}\u{0890}\u{08E2}",
            "\u{115F}\u{1160}\u{17B4}\u{17B5}\u{180B}\u{180E}\u{180F}",
            "\u{2061}\u{2062}\u{2063}\u{2064}\u{2065}",
            "\u{3164}\u{FE00}\u{FE0F}\u{FFA0}\u{FFF0}",
            "\u{110BD}\u{110CD}\u{13430}\u{1BCA0}\u{1D173}",
            "\u{E0000}\u{E0080}\u{E0100}\u{E01EF}\u{E0FFF}",
            "\u{FDD0}\u{FDEF}\u{FFFE}\u{FFFF}\u{10FFFF}",
            "end"
        );
        assert_eq!(
            sanitize_for_terminal(hostile),
            "rx-wj-zwsp-zwnj-zwj-shy-cgj-end"
        );
        assert_eq!(sanitize_for_terminal("👨\u{200D}👩\u{200D}👧"), "👨👩👧");

        let exotic_spaces =
            "a\u{0085}b\u{00A0}c\u{1680}d\u{2000}e\u{200A}f\u{202F}g\u{205F}h\u{3000}i";
        assert_eq!(sanitize_for_terminal(exotic_spaces), "a b c d e f g h i");

        // Interrupted escape sequences MUST NOT leak embedded escape payloads.
        assert_eq!(sanitize_for_terminal("\x1b\x1b]0;evil\x07ok"), "ok");
        assert_eq!(sanitize_for_terminal("\x1b\u{009D}0;evil\u{009C}ok"), "ok");
        assert_eq!(sanitize_for_terminal("\x1b[31\x1b]0;evil\x07ok"), "ok");
        assert_eq!(sanitize_for_terminal("\x1b(\x1b]0;evil\x07ok"), "ok");
    }

    #[test]
    fn sanitize_for_terminal_exhaustive_unicode_scalar_invariants_and_idempotence() {
        let mut default_ignorable_or_format_count = 0usize;
        let mut noncharacter_count = 0usize;
        let mut buf = [0u8; 4];

        for ch in char::MIN..=char::MAX {
            let is_di_or_cf = is_unicode_default_ignorable_or_format(ch);
            let is_nonchar = is_unicode_noncharacter(ch);
            if is_di_or_cf {
                default_ignorable_or_format_count += 1;
            }
            if is_nonchar {
                noncharacter_count += 1;
            }

            if ch.is_whitespace() {
                assert!(
                    !is_di_or_cf && !is_nonchar,
                    "White_Space U+{:04X} must not overlap DI/Cf/nonchar",
                    ch as u32
                );
            }

            let s: &str = ch.encode_utf8(&mut buf);
            let sanitized = sanitize_for_terminal(s);
            if ch == '\x1b'
                || ch == '\u{009B}'
                || matches!(
                    ch,
                    '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}'
                )
            {
                assert!(sanitized.is_empty());
            } else if ch.is_whitespace() {
                assert_eq!(sanitized, " ");
            } else if ch.is_control() || is_di_or_cf || is_nonchar {
                assert!(
                    sanitized.is_empty(),
                    "expected U+{:04X} stripped, got {:?}",
                    ch as u32,
                    sanitized
                );
            } else {
                assert_eq!(sanitized, s);
            }
            assert_eq!(sanitize_for_terminal(&sanitized), sanitized);
        }

        assert_eq!(default_ignorable_or_format_count, 4_206);
        assert_eq!(noncharacter_count, 66);
    }

    #[test]
    fn sanitize_for_terminal_enforces_ecma48_st_only_strings_can_sub_and_embedded_c0_invariants() {
        let cases: &[(&str, &str)] = &[
            // Exact R20 Step #1 Low #1 & Step #2 Medium #1: BEL must NOT terminate DCS/SOS/PM/APC.
            ("rx-\x1bPsecret\x07still-secret", "rx-"),
            ("rx-\x1bXsecret\x07still-secret", "rx-"),
            ("rx-\x1b^secret\x07still-secret", "rx-"),
            ("rx-\x1b_secret\x07still-secret", "rx-"),
            ("rx-\u{0090}secret\x07still-secret", "rx-"),
            ("rx-\u{0098}secret\x07still-secret", "rx-"),
            ("rx-\u{009E}secret\x07still-secret", "rx-"),
            ("rx-\u{009F}secret\x07still-secret", "rx-"),
            ("A\x1bPpayload\x07LEAK\x1b\\Z", "AZ"),
            ("A\x1bXpayload\x07LEAK\x1b\\Z", "AZ"),
            ("A\x1b^payload\x07LEAK\x1b\\Z", "AZ"),
            ("A\x1b_payload\x07LEAK\x1b\\Z", "AZ"),
            ("A\u{0090}payload\x07LEAK\u{009C}Z", "AZ"),
            ("A\u{0098}payload\x07LEAK\u{009C}Z", "AZ"),
            ("A\u{009E}payload\x07LEAK\u{009C}Z", "AZ"),
            ("A\u{009F}payload\x07LEAK\u{009C}Z", "AZ"),
            // Non-sequence C1 (`U+0085` NEL) inside ST-string remains fail-closed.
            ("rx-\x1bPsecret\u{0085}still-secret", "rx-"),
            // Exact R20 Step #1 Low #2 & Step #2 Medium #1: CAN (`\x18`) & SUB (`\x1a`) cancel
            // CSI, Escape, EscapeIntermediate, OSC, and ST-string immediately without eating text.
            ("rx-\u{009B}31\x18evil", "rx-evil"),
            ("rx-\u{009B}31\x1aevil", "rx-evil"),
            ("A\x1b[31\x18RED", "ARED"),
            ("A\x1b[31\x1aRED", "ARED"),
            ("A\x1b\x18RED", "ARED"),
            ("A\x1b\x1aRED", "ARED"),
            ("A\x1b(\x18RED", "ARED"),
            ("A\x1b(\x1aRED", "ARED"),
            ("A\x1b]0;payload\x18RED", "ARED"),
            ("A\x1bPpayload\x18RED", "ARED"),
            ("A\x1b[31\u{009C}RED", "ARED"),
            // Embedded C0/DEL inside Escape / EscapeIntermediate / CSI stay in escape state.
            ("A\x1b\x07[31mRED", "ARED"),
            ("A\x1b\x00]0;evil\x07RED", "ARED"),
            ("A\x1b\x7fPsecret\x1b\\RED", "ARED"),
            ("A\x1b(\x070RED", "ARED"),
            ("A\x1b[3\x071mRED", "ARED"),
            // Embedded ESC / C1 re-dispatch from string and CSI states.
            ("A\x1bPpayload\x1b[31mRED", "ARED"),
            ("A\x1b]0;unterm\x1b[31mRED", "ARED"),
            ("A\x1b[31\x1b]0;evil\x07RED", "ARED"),
            // OSC positive controls (BEL and ST both terminate OSC) + stray ESC before UTF-8.
            ("A\x1b]0;title\x07Z", "AZ"),
            ("A\u{009D}0;title\x07Z", "AZ"),
            ("A\x1b]0;title\x1b\\Z", "AZ"),
            ("A\u{009D}0;title\u{009C}Z", "AZ"),
            ("A\x1b]0;unterm", "A"),
            ("a\x1b项目", "a项目"),
        ];

        for &(raw, expected) in cases {
            let clean = sanitize_for_terminal(raw);
            assert_eq!(clean, expected, "mismatch for raw={raw:?}");
            assert_eq!(sanitize_for_terminal(&clean), clean, "not idempotent");
        }
    }
}
