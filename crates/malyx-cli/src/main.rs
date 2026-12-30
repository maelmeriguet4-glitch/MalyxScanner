//! `malyx`, the command line scanner.

mod output;

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use malyx_core::{Coverage, Gap, Report, Verdict};
use malyx_rules::RuleSet;
use malyx_worker::Worker;
use walkdir::WalkDir;

use output::{Output, Summary};

/// Exit codes, also documented in the README.
const NOTHING_FOUND: u8 = 0;
const MALICIOUS: u8 = 1;
const USAGE_OR_SETUP_ERROR: u8 = 2;
const NEEDS_REVIEW: u8 = 3;
const INCOMPLETE: u8 = 4;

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
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Files or folders. Links found inside folders are not followed.
    #[arg(required = true)]
    paths: Vec<PathBuf>,

    /// Use the .yar files of this folder instead of the built-in rules.
    #[arg(long, value_name = "FOLDER")]
    rules: Option<PathBuf>,

    /// Print one JSON object per line instead of text.
    #[arg(long)]
    json: bool,

    /// Also list the files of folders in which nothing was found.
    #[arg(long)]
    all: bool,

    /// Time allowed for the rules on each file, in seconds.
    #[arg(long, value_name = "SECONDS", default_value_t = 120,
          value_parser = clap::value_parser!(u64).range(1..=86_400))]
    timeout: u64,
}

fn main() -> ExitCode {
    let Command::Scan(args) = Cli::parse().command;
    match scan(&args) {
        Ok(summary) => ExitCode::from(exit_code(&summary)),
        Err(error) => {
            eprintln!("malyx: {error:#}");
            ExitCode::from(USAGE_OR_SETUP_ERROR)
        }
    }
}

fn scan(args: &ScanArgs) -> anyhow::Result<Summary> {
    let rules = match &args.rules {
        Some(folder) => RuleSet::from_folder(folder),
        None => RuleSet::builtin(),
    }
    .context("the detection rules could not be loaded")?;

    let mut worker = Worker::new(&rules, Duration::from_secs(args.timeout));
    let mut output = Output::new(io::stdout().lock(), args.json);
    let mut summary = Summary::new(rules.len(), args.rules.is_none());

    for root in &args.paths {
        for entry in WalkDir::new(root).sort_by_file_name() {
            let (report, given) = match entry {
                Ok(entry) if entry.file_type().is_dir() => continue,
                Ok(entry) if entry.path_is_symlink() && entry.depth() > 0 => {
                    summary.links_not_followed += 1;
                    continue;
                }
                Ok(entry) => (worker.scan(entry.path()), entry.depth() == 0),
                Err(error) => (unreadable(root, error, rules.len()), true),
            };
            summary.add(report.verdict());
            if args.json || args.all || given || report.verdict() != Verdict::NoThreatFound {
                output.report(&report)?;
            }
        }
    }
    output.summary(&summary)?.flush()?;
    Ok(summary)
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
