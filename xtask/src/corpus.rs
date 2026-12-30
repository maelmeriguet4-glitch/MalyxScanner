//! Scans software known to be harmless, to count false alarms.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use anyhow::{Context, ensure};
use serde_json::Value;

/// Files that raise a false alarm are listed, up to this number.
const LISTED: usize = 100;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Folders of harmless software.
    #[arg(required = true)]
    paths: Vec<PathBuf>,

    /// Fail when more files than this need a review, in percent. A single file
    /// called malicious always fails.
    #[arg(long, default_value_t = 0.5)]
    max_review: f64,
}

pub(crate) fn run(args: &Args) -> anyhow::Result<()> {
    let program =
        std::env::current_exe()?.with_file_name(format!("malyx{}", std::env::consts::EXE_SUFFIX));
    let start = Instant::now();
    let mut scan = Command::new(&program)
        .args(["scan", "--json"])
        .args(&args.paths)
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot run {}", program.display()))?;
    let lines = BufReader::new(scan.stdout.take().context("no output")?).lines();

    let mut verdicts: BTreeMap<String, usize> = BTreeMap::new();
    let mut gaps: BTreeMap<String, usize> = BTreeMap::new();
    let mut signatures: BTreeMap<String, usize> = BTreeMap::new();
    let mut alarms = Vec::new();
    let mut finished = false;
    for line in lines {
        let line: Value = serde_json::from_str(&line?)?;
        let Some(report) = line.get("report") else {
            finished = true;
            continue;
        };
        *verdicts.entry(text(&report["verdict"])).or_default() += 1;
        if let Some(status) = report["signature"].get("status") {
            *signatures.entry(text(status)).or_default() += 1;
        }
        for gap in report["coverage"]["gaps"].as_array().into_iter().flatten() {
            *gaps.entry(text(&gap["kind"])).or_default() += 1;
        }
        for evidence in report["evidence"].as_array().into_iter().flatten() {
            alarms.push(format!(
                "| {} | `{}` |",
                text(&evidence["id"]),
                text(&report["path"])
            ));
        }
    }
    scan.wait()?;
    ensure!(finished, "the scan stopped before its end");

    let total: usize = verdicts.values().sum();
    let count = |verdict: &str| verdicts.get(verdict).copied().unwrap_or(0);
    let review = count("needs_review") as f64 * 100.0 / total.max(1) as f64;
    println!(
        "{total} files in {} s, {review:.3} % to review.\n",
        start.elapsed().as_secs()
    );
    for (title, counts) in [
        ("Verdict", &verdicts),
        ("Not analysed", &gaps),
        ("Signature", &signatures),
    ] {
        println!("| {title} | Files |\n|---|---:|");
        for (name, count) in counts {
            println!("| {name} | {count} |");
        }
        println!();
    }
    if !alarms.is_empty() {
        println!("| False alarm | File |\n|---|---|");
        alarms
            .iter()
            .take(LISTED)
            .for_each(|line| println!("{line}"));
        println!("\n{} in total.", alarms.len());
    }

    ensure!(
        count("malicious") == 0,
        "harmless software was called malicious"
    );
    ensure!(review <= args.max_review, "too many files to review");
    ensure!(
        !gaps.contains_key("worker_stopped"),
        "the analysis process crashed"
    );
    ensure!(
        !gaps.contains_key("engine_failed"),
        "the rule engine failed"
    );
    Ok(())
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or("?").to_owned()
}
