//! Memory benchmark. Results are kept in `docs/benchmarks.md`.
//!
//! Every measure runs in a new process, because the peak memory of a process
//! never goes down.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use malyx_core::Gap;
use malyx_known::Known;
use malyx_rules::RuleSet;
use malyx_worker::Engine;
use serde::{Deserialize, Serialize};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

use crate::memory::Meter;

const MEGABYTE: u64 = 1_000_000;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// A YARA file with many rules, such as the YARA Forge "core" package.
    #[arg(long)]
    rules: PathBuf,

    /// Numbers of rules to test, spread evenly over the file.
    #[arg(long, value_delimiter = ',', default_values_t = [500, 2000, 5000])]
    counts: Vec<usize>,

    /// Sizes of the scanned files, in megabytes. 33 is the worst case: just
    /// under the size from which files are mapped instead of copied.
    #[arg(long, value_delimiter = ',', default_values_t = [1, 33, 100, 2000])]
    sizes: Vec<u64>,

    /// Size of a file placed in a ZIP, in megabytes. The worst case is anything
    /// over 120, which fills all the memory reserved for archives. 0 to skip.
    #[arg(long, default_value_t = 200)]
    zipped: u64,

    /// Number of known malware in the list.
    #[arg(long, default_value_t = 1_000_000)]
    known: u32,

    /// Other files to measure.
    #[arg(long, value_delimiter = ',')]
    files: Vec<PathBuf>,

    /// Fail when the memory, private or displayed, goes over this limit, in
    /// megabytes.
    #[arg(long, default_value_t = 200)]
    budget: u64,
}

#[derive(clap::Args)]
pub(crate) struct OneArgs {
    package: PathBuf,
    known: PathBuf,
    file: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct Measure {
    rules: usize,
    load_ms: u128,
    scan_ms: u128,
    private: u64,
    displayed: u64,
}

pub(crate) fn run(args: &Args) -> anyhow::Result<()> {
    let source = fs::read_to_string(&args.rules)
        .with_context(|| format!("cannot read {}", args.rules.display()))?;
    let (imports, rules) = split(&source);
    ensure!(
        !rules.is_empty(),
        "no rule found in {}",
        args.rules.display()
    );

    let folder = tempfile::tempdir()?;
    let mut files = Vec::new();
    for &size in &args.sizes {
        let path = folder.path().join(format!("{size}.bin"));
        make_file(&path, size * MEGABYTE)?;
        files.push((size.to_string(), path));
    }
    if args.zipped > 0 {
        let path = folder.path().join("archive.zip");
        make_zip(&path, args.zipped * MEGABYTE)?;
        files.push((format!("{} in a ZIP", args.zipped), path));
    }
    for path in &args.files {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        files.push((name.into_owned(), path.clone()));
    }

    let list = folder.path().join("known.bin");
    fs::write(&list, make_known(args.known)?.as_bytes())?;

    println!("| Rules | File (MB) | Load (ms) | Scan (ms) | Private (MB) | Displayed (MB) |");
    println!("|---:|---:|---:|---:|---:|---:|");
    let mut worst = 0;
    for &count in &args.counts {
        let package = folder.path().join(format!("{count}.pack"));
        fs::write(&package, compile(&imports, &rules, count)?)?;
        for (size, file) in &files {
            let one = measure(&package, &list, file)?;
            println!(
                "| {} | {size} | {} | {} | {} | {} |",
                one.rules,
                one.load_ms,
                one.scan_ms,
                one.private.div_ceil(MEGABYTE),
                one.displayed.div_ceil(MEGABYTE)
            );
            worst = worst.max(one.private).max(one.displayed);
        }
    }
    if worst > args.budget * MEGABYTE {
        bail!("over budget: {} MB of memory", worst.div_ceil(MEGABYTE));
    }
    Ok(())
}

fn measure(package: &Path, known: &Path, file: &Path) -> anyhow::Result<Measure> {
    let output = Command::new(std::env::current_exe()?)
        .arg("bench-one")
        .args([package, known, file])
        .output()?;
    ensure!(
        output.status.success(),
        "the measure failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

pub(crate) fn run_one(args: &OneArgs) -> anyhow::Result<()> {
    let meter = Meter::start();
    let start = Instant::now();
    let rules = RuleSet::from_package(&fs::read(&args.package)?)?;
    let load_ms = start.elapsed().as_millis();

    let known = [Known::from_bytes(fs::read(&args.known)?)?];
    let mut engine = Engine::new(&rules, &known, Duration::from_secs(600));
    let file = File::open(&args.file)?;
    let size = file.metadata()?.len();
    let start = Instant::now();
    let result = engine.analyse(&file, size);
    let scan_ms = start.elapsed().as_millis();
    ensure!(
        result.as_ref().is_ok_and(|analysis| {
            // The end of the file in the ZIP does not fit in memory, nor does
            // all that a huge script hides.
            let partly = |gap: &Gap| match gap {
                Gap::Inside { gap, .. } => **gap == Gap::PartlyScanned,
                gap => *gap == Gap::TooMuchContent,
            };
            analysis.gaps.iter().all(partly) && analysis.bytes_scanned == size
        }),
        "the file was not fully scanned: {result:?}"
    );

    let peak = meter
        .peak()
        .context("memory cannot be measured on this system")?;
    let measure = Measure {
        rules: rules.len(),
        load_ms,
        scan_ms,
        private: peak.private,
        displayed: peak.displayed,
    };
    println!("{}", serde_json::to_string(&measure)?);
    Ok(())
}

/// Separates the `import` lines from the rules. This is not a YARA parser: it
/// relies on the regular layout of generated files, where a rule starts and
/// ends at the beginning of a line.
fn split(source: &str) -> (String, Vec<String>) {
    let mut imports = String::new();
    let mut rules = Vec::new();
    let mut current: Option<String> = None;
    for line in source.lines() {
        if let Some(rule) = &mut current {
            rule.push_str(line);
            rule.push('\n');
            if line.trim_end() == "}" {
                rules.extend(current.take());
            }
        } else if line.starts_with("import ") {
            imports.push_str(line);
            imports.push('\n');
        } else if ["rule ", "private rule ", "global rule "]
            .iter()
            .any(|start| line.starts_with(start))
        {
            current = Some(format!("{line}\n"));
        }
    }
    (imports, rules)
}

fn compile(imports: &str, rules: &[String], count: usize) -> anyhow::Result<Vec<u8>> {
    let count = count.min(rules.len());
    let mut compiler = yara_x::Compiler::new();
    let mut accepted = 0;
    for i in 0..count {
        let rule = &rules[i * rules.len() / count];
        // A few rules refer to a rule that this selection leaves out.
        if compiler
            .add_source(format!("{imports}{rule}").as_str())
            .is_ok()
        {
            accepted += 1;
        }
    }
    ensure!(
        accepted * 100 >= count * 98,
        "only {accepted} of {count} rules could be compiled"
    );
    Ok(compiler.build().serialize()?)
}

/// A list of malware that do not exist, with 1,000 different names.
fn make_known(count: u32) -> anyhow::Result<Known> {
    let mut text = String::new();
    // The generator named "SplitMix64": numbers without any order.
    let mut state = 0_u64;
    for index in 0..count {
        for _ in 0..4 {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut number = state;
            number = (number ^ (number >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            number = (number ^ (number >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            write!(text, "{:016x}", number ^ (number >> 31))?;
        }
        writeln!(text, " Example{}", index % 1000)?;
    }
    let known = Known::from_text(text.as_bytes())?;
    ensure!(
        known.len() == count as usize,
        "two fingerprints are the same"
    );
    Ok(known)
}

/// Fills a file with machine code: copies of this very program.
fn make_file(path: &Path, size: u64) -> anyhow::Result<()> {
    let mut writer = BufWriter::new(File::create(path)?);
    fill(&mut writer, size)?;
    writer.flush()?;
    Ok(())
}

fn make_zip(path: &Path, size: u64) -> anyhow::Result<()> {
    let mut writer = ZipWriter::new(BufWriter::new(File::create(path)?));
    let options = SimpleFileOptions::default().compression_level(Some(1));
    writer.start_file("big.bin", options)?;
    fill(&mut writer, size)?;
    writer.finish()?.flush()?;
    Ok(())
}

fn fill(writer: &mut impl Write, size: u64) -> anyhow::Result<()> {
    let program = std::env::current_exe()?;
    let mut left = size;
    while left > 0 {
        let copied = io::copy(&mut File::open(&program)?.take(left), writer)?;
        ensure!(copied > 0, "the program file is empty");
        left -= copied;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_split_and_a_selection_compiles() {
        let source = "/* header */\nimport \"pe\"\n\nrule a\n{\n  condition:\n    true\n}\n\
                      private rule b\n{\n  condition:\n    pe.is_pe\n}\n";
        let (imports, rules) = split(source);
        assert_eq!(imports, "import \"pe\"\n");
        assert_eq!(rules.len(), 2);
        assert!(compile(&imports, &rules, 2).is_ok());
    }
}
