use std::io::{self, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

mod doctor;

#[derive(Debug, Parser)]
#[command(
    name = "rx",
    version,
    about = "rx — Rust coding agent",
    propagate_version = true
)]
struct Cli {
    /// Emit diagnostic tracing logs to stderr (overrides RUST_LOG).
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run offline environment, storage, protocol, and security posture diagnostics.
    Doctor {
        /// Output machine-readable JSON report to stdout.
        #[arg(long)]
        json: bool,
    },
}

fn init_tracing(verbose: bool) {
    let filter = if verbose {
        // Explicit CLI `--verbose` takes precedence over ambient `RUST_LOG`.
        EnvFilter::new("debug")
    } else {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"))
    };

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_target(true)
        .try_init();
}

fn run() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();
    init_tracing(cli.verbose);

    match cli.command {
        Command::Doctor { json } => {
            tracing::info!("running offline rx doctor diagnostics");
            let report = doctor::collect_offline_report();
            let mut stdout = io::stdout().lock();
            if json {
                let rendered = serde_json::to_string_pretty(&report)?;
                writeln!(stdout, "{rendered}")?;
            } else {
                doctor::write_human_report(&report, &mut stdout)?;
            }
            stdout.flush()?;

            if report.has_failures() {
                tracing::warn!("rx doctor detected one or more failing checks");
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            let _ = writeln!(io::stderr(), "rx: {err:#}");
            ExitCode::from(1)
        }
    }
}
