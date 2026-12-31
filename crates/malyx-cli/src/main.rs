//! `malyx`, the command line scanner.

#![forbid(unsafe_code)]

mod output;
mod quarantine;
mod sarif;
mod update;
mod watch;

use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use malyx_core::{Coverage, Gap, Report, Verdict};
use malyx_known::Known;
use malyx_rules::RuleSource;
use malyx_service::Quarantine;
use malyx_update::Update;
use malyx_worker::{Detections, Scanner};
use walkdir::WalkDir;

use output::{Format, Output, Summary};

/// Exit codes, also documented in the README.
const NOTHING_FOUND: u8 = 0;
const MALICIOUS: u8 = 1;
const USAGE_OR_SETUP_ERROR: u8 = 2;
const NEEDS_REVIEW: u8 = 3;
const INCOMPLETE: u8 = 4;

/// Argument that turns this program into the isolated analysis process.
const WORKER: &str = "worker";

#[derive(Parser)]
#[command(
    name = "malyx",
    version,
    about = "Scans files and explains its verdicts"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan files, or every file inside folders.
    ///
    /// Exit code: 0 no threat found, 1 malicious, 2 usage or setup error,
    /// 3 needs review, 4 incomplete analysis. The most serious one wins.
    #[command(verbatim_doc_comment)]
    Scan(ScanArgs),
    /// Scan the files that arrive in folders, until you stop it with Ctrl+C.
    ///
    /// Nothing is blocked: a file can be opened before the end of its scan.
    Watch(watch::Args),
    /// List what was found by the watch.
    History,
    /// Put files where they can do nothing, or give them back.
    #[command(subcommand)]
    Quarantine(quarantine::Command),
    /// Install the last rules and known malware of the Malyx project.
    ///
    /// This is the only command that uses the network, to download one file from
    /// GitHub. An update that the project did not sign is refused.
    Update(update::Args),
    /// Check that the process that opens files really is isolated.
    ///
    /// It tries to read a file, create a file, use the network, start a program
    /// and take too much memory. Everything must be refused.
    SelfTest,
    /// The analysis process, started by the other commands.
    #[command(name = WORKER, hide = true)]
    Worker,
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Files or folders. Links found inside folders are not followed.
    #[arg(required = true)]
    paths: Vec<PathBuf>,

    /// Use the .yar files of this folder instead of the built-in rules.
    #[arg(long, value_name = "FOLDER")]
    rules: Option<PathBuf>,

    /// Report the files whose SHA-256 is in this text file, one per line. A name
    /// can follow each of them, after a space.
    #[arg(long, value_name = "FILE")]
    known: Option<PathBuf>,

    /// Print one JSON object per line instead of text.
    #[arg(long)]
    json: bool,

    /// Print a SARIF 2.1.0 document, which GitHub and code editors understand.
    #[arg(long, conflicts_with_all = ["json", "all"])]
    sarif: bool,

    /// Put the malicious files in quarantine. Those that only need a review stay
    /// in place, and so do the files of the system.
    #[arg(long, conflicts_with = "sarif")]
    quarantine: bool,

    /// Also list the files of folders in which nothing was found.
    #[arg(long)]
    all: bool,

    /// Time allowed for the rules on each file, in seconds.
    #[arg(long, value_name = "SECONDS", default_value_t = 120,
          value_parser = clap::value_parser!(u64).range(1..=86_400))]
    timeout: u64,
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Scan(args) => scan(&args).map(|summary| exit_code(&summary)),
        Command::Watch(args) => watch::run(&args).map(|()| NOTHING_FOUND),
        Command::History => watch::history().map(|()| NOTHING_FOUND),
        Command::Quarantine(command) => quarantine::run(&command),
        Command::Update(args) => update::run(&args).map(|()| NOTHING_FOUND),
        Command::SelfTest => self_test(),
        Command::Worker => malyx_worker::serve()
            .map(|()| NOTHING_FOUND)
            .map_err(Into::into),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("malyx: {error:#}");
            ExitCode::from(USAGE_OR_SETUP_ERROR)
        }
    }
}

fn start(detections: Detections, limit: Duration) -> anyhow::Result<Scanner> {
    let program = std::env::current_exe().context("this program cannot find itself")?;
    Ok(Scanner::start(program, WORKER, detections, limit)?)
}

fn self_test() -> anyhow::Result<u8> {
    let detections = Detections {
        rules: RuleSource::Builtin,
        known: vec![],
    };
    let mut scanner = start(detections, Duration::from_secs(1))?;
    let attempts = scanner
        .test_isolation()
        .context("the test could not be done")?;
    output::self_test(&mut io::stdout().lock(), scanner.isolation(), attempts)?;
    Ok(if attempts.all_refused() {
        NOTHING_FOUND
    } else {
        USAGE_OR_SETUP_ERROR
    })
}

/// Rules and known malware of this computer, and the date of the last update.
fn detections() -> anyhow::Result<(Detections, Option<u64>)> {
    let update = update::installed()?;
    let last_update = update.as_ref().map(Update::created);
    let mut detections = Detections {
        rules: RuleSource::Builtin,
        known: vec![],
    };
    // Its list comes first: it gives proofs.
    if let Some(update) = update {
        let (rules, known) = update.into_detections()?;
        detections.rules = rules;
        detections.known.push(known);
    }
    Ok((detections, last_update))
}

fn scan(args: &ScanArgs) -> anyhow::Result<Summary> {
    let (mut detections, last_update) = detections()?;
    if let Some(folder) = &args.rules {
        detections.rules =
            RuleSource::from_folder(folder).context("the detection rules could not be loaded")?;
    }
    if let Some(path) = &args.known {
        let list = read_known(path)
            .with_context(|| format!("the list {} could not be loaded", path.display()))?;
        detections.known.push(list);
    }
    let mut scanner = start(detections, Duration::from_secs(args.timeout))?;

    let format = if args.sarif {
        Format::Sarif
    } else if args.json {
        Format::Json
    } else {
        Format::Text
    };
    let mut output = Output::new(io::stdout().lock(), format);
    // Known before the scan: a problem found at the end would be too late.
    let quarantine = args.quarantine.then(Quarantine::of_user).transpose()?;
    let mut summary = Summary::new(
        scanner.rule_count(),
        scanner.known_count(),
        last_update,
        args.rules.is_none(),
        scanner.isolation().clone(),
    );

    for root in &args.paths {
        for entry in WalkDir::new(root).sort_by_file_name() {
            let (report, given) = match entry {
                Ok(entry) if entry.file_type().is_dir() => continue,
                Ok(entry) if entry.path_is_symlink() && entry.depth() > 0 => {
                    summary.links_not_followed += 1;
                    continue;
                }
                Ok(entry) => (scanner.scan(entry.path()), entry.depth() == 0),
                Err(error) => (unreadable(root, error, scanner.rule_count()), true),
            };
            summary.add(report.verdict());
            if args.json || args.all || given || report.verdict() != Verdict::NoThreatFound {
                output.report(&report)?;
            }
            if let Some(quarantine) = &quarantine
                && report.verdict() == Verdict::Malicious
            {
                let result = quarantine.add_malicious(&report);
                output.quarantined(report.path(), &result.map_err(|error| error.to_string()))?;
            }
        }
    }
    output.summary(&summary)?.flush()?;
    Ok(summary)
}

fn read_known(path: &Path) -> anyhow::Result<Known> {
    Ok(Known::from_text(BufReader::new(File::open(path)?))?)
}

/// A folder or file that could not even be listed still gets a report.
fn unreadable(root: &Path, error: walkdir::Error, rules: usize) -> Report {
    let path = error.path().unwrap_or(root).to_owned();
    let reason = error
        .io_error()
        .map_or_else(|| error.to_string(), ToString::to_string);
    let coverage = Coverage::new(0, 0, rules, vec![Gap::Unreadable { reason }]);
    Report::new(path, None, None, vec![], coverage)
}

fn exit_code(summary: &Summary) -> u8 {
    if summary.malicious > 0 {
        MALICIOUS
    } else if summary.needs_review > 0 {
        NEEDS_REVIEW
    } else if summary.incomplete > 0 {
        INCOMPLETE
    } else {
        NOTHING_FOUND
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
