//! Scans software known to be harmless, to count false alarms.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, ensure};
use serde_json::Value;

/// Files that raise a false alarm are listed, up to this number.
const LISTED: usize = 100;

/// Files given to one scan. Windows limits the length of a command.
const FILES_AT_ONCE: usize = 100;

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
    let parts = Mutex::new(split(&args.paths)?.into_iter());
    let work = || {
        let mut tally = Tally::default();
        loop {
            let part = parts.lock().map_err(|_| anyhow!("a scan failed"))?.next();
            match part {
                Some(part) => tally.scan(&program, &part)?,
                None => return anyhow::Ok(tally),
            }
        }
    };
    // One scan uses one processor.
    let count = thread::available_parallelism().map_or(1, usize::from);
    let total = thread::scope(|scope| {
        let scans: Vec<_> = (0..count).map(|_| scope.spawn(work)).collect();
        let mut total = Tally::default();
        for scan in scans {
            total.add(scan.join().map_err(|_| anyhow!("a scan failed"))??);
        }
        anyhow::Ok(total)
    })?;
    total.show(start.elapsed());
    total.check(args.max_review)
}

/// Cuts big folders into parts that can be scanned at the same time.
fn split(paths: &[PathBuf]) -> anyhow::Result<Vec<Vec<PathBuf>>> {
    let mut parts = Vec::new();
    for path in paths {
        if !path.is_dir() {
            parts.push(vec![path.clone()]);
            continue;
        }
        let mut files = Vec::new();
        let content =
            fs::read_dir(path).with_context(|| format!("cannot read {}", path.display()))?;
        for entry in content {
            let entry = entry?;
            let kind = entry.file_type()?;
            // A scan does not follow the links that it meets either.
            if kind.is_dir() {
                parts.push(vec![entry.path()]);
            } else if !kind.is_symlink() {
                files.push(entry.path());
            }
        }
        parts.extend(files.chunks(FILES_AT_ONCE).map(<[_]>::to_vec));
    }
    Ok(parts)
}

/// What the scans said.
#[derive(Default)]
struct Tally {
    verdicts: BTreeMap<String, usize>,
    gaps: BTreeMap<String, usize>,
    signatures: BTreeMap<String, usize>,
    files_inside: u64,
    alarms: Vec<String>,
    /// Files that Malyx gave up on.
    too_big: Vec<String>,
}

impl Tally {
    fn scan(&mut self, program: &Path, paths: &[PathBuf]) -> anyhow::Result<()> {
        let mut scan = Command::new(program)
            .args(["scan", "--json"])
            .args(paths)
            .stdout(Stdio::piped())
            .spawn()
            .with_context(|| format!("cannot run {}", program.display()))?;
        let mut finished = false;
        for line in BufReader::new(scan.stdout.take().context("no output")?).lines() {
            let line: Value = serde_json::from_str(&line?)?;
            match line.get("report") {
                Some(report) => self.count(report),
                None => finished = true,
            }
        }
        scan.wait()?;
        ensure!(finished, "the scan of {paths:?} stopped before its end");
        Ok(())
    }

    fn count(&mut self, report: &Value) {
        *self.verdicts.entry(text(&report["verdict"])).or_default() += 1;
        if let Some(status) = report["signature"].get("status") {
            *self.signatures.entry(text(status)).or_default() += 1;
        }
        let coverage = &report["coverage"];
        self.files_inside += coverage["files_inside"].as_u64().unwrap_or(0);
        for gap in coverage["gaps"].as_array().into_iter().flatten() {
            let (place, gap) = match gap.get("gap") {
                Some(gap) => ("inside: ", gap),
                None => ("", gap),
            };
            let kind = format!("{place}{}", text(&gap["kind"]));
            if kind == "too_much_content" {
                self.too_big
                    .push(format!("| `{}` |", text(&report["path"])));
            }
            *self.gaps.entry(kind).or_default() += 1;
        }
        for evidence in report["evidence"].as_array().into_iter().flatten() {
            self.alarms.push(format!(
                "| {} | `{}` | `{}` |",
                text(&evidence["id"]),
                text(&report["path"]),
                evidence["inside"].as_str().unwrap_or("")
            ));
        }
    }

    fn add(&mut self, other: Self) {
        for (total, counts) in [
            (&mut self.verdicts, other.verdicts),
            (&mut self.gaps, other.gaps),
            (&mut self.signatures, other.signatures),
        ] {
            for (name, count) in counts {
                *total.entry(name).or_default() += count;
            }
        }
        self.files_inside += other.files_inside;
        self.alarms.extend(other.alarms);
        self.too_big.extend(other.too_big);
    }

    fn files(&self) -> usize {
        self.verdicts.values().sum()
    }

    /// Files that need a review, in percent.
    fn review(&self) -> f64 {
        let review = self.verdicts.get("needs_review").copied().unwrap_or(0);
        review as f64 * 100.0 / self.files().max(1) as f64
    }

    fn show(&self, duration: Duration) {
        println!(
            "{} files in {} s, and {} files inside them. {:.3} % to review.\n",
            self.files(),
            duration.as_secs(),
            self.files_inside,
            self.review()
        );
        for (title, counts) in [
            ("Verdict", &self.verdicts),
            ("Not analysed", &self.gaps),
            ("Signature", &self.signatures),
        ] {
            println!("| {title} | Files |\n|---|---:|");
            for (name, count) in counts {
                println!("| {name} | {count} |");
            }
            println!();
        }
        for (title, lines) in [
            (
                "| False alarm | File | Inside |\n|---|---|---|",
                &self.alarms,
            ),
            ("| Too much content |\n|---|", &self.too_big),
        ] {
            if !lines.is_empty() {
                println!("{title}");
                for line in lines.iter().take(LISTED) {
                    println!("{line}");
                }
                println!("\n{} in total.\n", lines.len());
            }
        }
    }

    fn check(&self, max_review: f64) -> anyhow::Result<()> {
        ensure!(self.files() > 0, "no file was scanned");
        ensure!(
            !self.verdicts.contains_key("malicious"),
            "harmless software was called malicious"
        );
        ensure!(self.review() <= max_review, "too many files to review");
        ensure!(
            !self.gaps.contains_key("worker_stopped"),
            "the analysis process crashed"
        );
        ensure!(
            !self.gaps.keys().any(|kind| kind.ends_with("engine_failed")),
            "the rule engine failed"
        );
        Ok(())
    }
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or("?").to_owned()
}
