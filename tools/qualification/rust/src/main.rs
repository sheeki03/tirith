mod coverage;
mod input;
mod observe;
mod readers;
mod replay;

use std::io::{self, Write};
use std::process::ExitCode;

use clap::{error::ErrorKind, Parser};
use serde_json::Value;

/// Check retained evidence offline. Passing a check does not authorize a release.
#[derive(Parser)]
#[command(bin_name = "tirith-qualification")]
enum Command {
    /// Replay retained security decisions against an independent control.
    Replay(replay::Args),
    /// Join historical coverage requirements with current evidence.
    Coverage(coverage::Args),
    /// Check retained test observations against a pinned plan.
    Observe(observe::Args),
    /// Check a pinned three-graph disposable historical reader exchange.
    Readers(readers::Args),
}

fn emit(report: &Value, mut output: impl Write) -> Result<ExitCode, &'static str> {
    let status = match report.get("status").and_then(Value::as_str) {
        Some("passed") => ExitCode::SUCCESS,
        Some("incomplete") => ExitCode::from(2),
        _ => return Err("invalid qualification result"),
    };
    serde_json::to_writer(&mut output, report).map_err(|_| "cannot write qualification result")?;
    output
        .write_all(b"\n")
        .and_then(|()| output.flush())
        .map_err(|_| "cannot write qualification result")?;
    Ok(status)
}

fn run() -> Result<ExitCode, &'static str> {
    // Clap's ordinary diagnostics quote argv. Only display generated help.
    let command = match Command::try_parse() {
        Ok(command) => command,
        Err(help) if help.kind() == ErrorKind::DisplayHelp => {
            help.print()
                .map_err(|_| "cannot write qualification help")?;
            return Ok(ExitCode::SUCCESS);
        }
        Err(_) => return Err("invalid qualification arguments; use --help"),
    };
    let report = match command {
        Command::Replay(args) => replay::run(args),
        Command::Coverage(args) => coverage::run(args),
        Command::Observe(args) => observe::run(args),
        Command::Readers(args) => readers::run(args),
    }
    .map_err(|_| "qualification input refused")?;
    emit(&report, io::stdout().lock())
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(label) => {
            let _ = writeln!(io::stderr().lock(), "{label}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_a_passed_report_exits_successfully() {
        let mut output = Vec::new();
        for (status, code) in [
            ("passed", ExitCode::SUCCESS),
            ("incomplete", ExitCode::from(2)),
        ] {
            let report = json!({"status": status});
            assert_eq!(emit(&report, &mut output).unwrap(), code);
            assert_eq!(output, format!("{{\"status\":\"{status}\"}}\n").as_bytes());
            output.clear();
        }
        for invalid in [
            json!({}),
            json!({"status": "success"}),
            json!({"status": true}),
        ] {
            assert!(emit(&invalid, &mut output).is_err());
            assert!(output.is_empty());
        }
    }
}
