//! Makes the list of known malware from EMBER2024, a dataset of researchers.
//! `docs/updates.md` explains where to get it.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use anyhow::{Context, anyhow, ensure};
use serde::Deserialize;
use zip::ZipArchive;

/// Antivirus programs that must agree, out of 100 that gave an answer.
const AGREE: u32 = 50;

/// What some antivirus programs report although it is not malware, or not for
/// everybody.
const UNWANTED: &[&str] = &[
    "adware",
    "gamehack",
    "gametool",
    "hacktool",
    "hoax",
    "joke",
    "keygen",
    "patcher",
    "pua",
    "riskware",
    "startpage",
    "toolbar",
];

/// A whole family is left out if more files than that, out of 100, are only
/// unwanted: it is adware or a tool, whatever is said of the other files.
const UNWANTED_FILES: usize = 20;

/// A family needs that many files. The rare names are often the ones of honest
/// programs, and a file without any name is a doubtful one.
const FEWEST: usize = 20;

/// Names given to programs that some people install on purpose, to test files,
/// to packers that honest programs use too, and to official drivers with a flaw.
const TOOLS: &[&str] = &[
    "alkhaser",
    "auslogics",
    "ccminer",
    "chromepass",
    "confuser",
    "dotnetguard",
    "fastreverseproxy",
    "flystudio",
    "hckpk",
    "ilspy",
    "krunchy",
    "ladon",
    "lazagne",
    "mimikatz",
    "noobyprotect",
    "nuitka",
    "packz",
    "pentera",
    "powerrun",
    "powersploit",
    "processhacker",
    "pvlognetprotector",
    "pyarmid",
    "spyrix",
    "suspiciouspacker",
    "testsample",
    "vulndriver",
    "vxlang",
    "xenocoded",
    "xmrig",
];

#[derive(clap::Args)]
pub(crate) struct Args {
    /// The ZIP files of EMBER2024. All at once, to judge whole families.
    #[arg(required = true, value_name = "ZIP")]
    files: Vec<PathBuf>,

    /// The list to write.
    #[arg(long, value_name = "FILE", default_value = "known.txt")]
    out: PathBuf,
}

/// What EMBER2024 says of a file. The rest describes its content.
#[derive(Deserialize)]
struct Sample {
    sha256: String,
    /// 1 for malware.
    label: i8,
    /// Such as `41/73`.
    detection_ratio: String,
    family: Option<String>,
    behavior: Vec<String>,
}

impl Sample {
    fn is_unwanted(&self) -> bool {
        let family = self.family.as_deref().unwrap_or_default();
        let mut behavior = self.behavior.iter();
        TOOLS.contains(&family) || behavior.any(|one| UNWANTED.contains(&one.as_str()))
    }

    fn is_sure(&self) -> Option<bool> {
        let (found, all) = self.detection_ratio.split_once('/')?;
        let (found, all): (u32, u32) = (found.parse().ok()?, all.parse().ok()?);
        Some(found > 0 && found * 100 >= all * AGREE)
    }
}

#[derive(Default)]
struct Selection {
    /// SHA-256 and family.
    sure: Vec<(String, String)>,
    /// Malware of each family, and how many are only unwanted.
    families: HashMap<String, (usize, usize)>,
}

impl Selection {
    fn add(&mut self, sample: Sample) -> anyhow::Result<()> {
        if sample.label != 1 {
            return Ok(());
        }
        let unwanted = sample.is_unwanted();
        let sure = sample.is_sure().context("strange detection ratio")?;
        let family = sample.family.unwrap_or_default();
        let count = self.families.entry(family.clone()).or_default();
        count.0 += 1;
        count.1 += usize::from(unwanted);
        if sure && !unwanted {
            self.sure.push((sample.sha256, family));
        }
        Ok(())
    }

    fn merge(&mut self, other: Self) {
        self.sure.extend(other.sure);
        for (family, (all, unwanted)) in other.families {
            let count = self.families.entry(family).or_default();
            count.0 += all;
            count.1 += unwanted;
        }
    }

    /// The final list, in order, with the families that are surely malware.
    fn finish(mut self) -> Vec<(String, String)> {
        self.sure.sort_unstable();
        self.sure.dedup_by(|a, b| a.0 == b.0);
        let mut sizes: HashMap<String, usize> = HashMap::new();
        for (_, family) in &self.sure {
            *sizes.entry(family.clone()).or_default() += 1;
        }
        self.sure.retain(|(_, family)| {
            let (all, unwanted) = self.families[family];
            !family.is_empty() && sizes[family] >= FEWEST && unwanted * 100 <= all * UNWANTED_FILES
        });
        self.sure
    }
}

pub(crate) fn run(args: &Args) -> anyhow::Result<()> {
    let mut parts = vec![];
    for path in &args.files {
        let count = open(path)?.len();
        parts.extend((0..count).map(|index| (path, index)));
    }
    let next = AtomicUsize::new(0);
    let work = || {
        let mut selection = Selection::default();
        while let Some((path, index)) = parts.get(next.fetch_add(1, Ordering::Relaxed)) {
            read(path, *index, &mut selection)
                .with_context(|| format!("part {index} of {}", path.display()))?;
        }
        anyhow::Ok(selection)
    };
    let mut selection = Selection::default();
    thread::scope(|scope| {
        let count = thread::available_parallelism().map_or(1, usize::from);
        let threads: Vec<_> = (0..count).map(|_| scope.spawn(work)).collect();
        for thread in threads {
            selection.merge(thread.join().map_err(|_| anyhow!("a thread stopped"))??);
        }
        anyhow::Ok(())
    })?;

    let list = selection.finish();
    ensure!(!list.is_empty(), "no malware in these files");
    let mut out = BufWriter::new(File::create(&args.out)?);
    writeln!(
        out,
        "# Made from EMBER2024 by R. J. Joyce and others, under the Apache 2.0 licence:\n\
         # https://huggingface.co/datasets/joyce8/EMBER2024"
    )?;
    for (sha256, family) in &list {
        writeln!(out, "{sha256} {family}")?;
    }
    out.flush()?;
    println!("{}: {} known malware.", args.out.display(), list.len());
    Ok(())
}

fn open(path: &Path) -> anyhow::Result<ZipArchive<BufReader<File>>> {
    let open = || anyhow::Ok(ZipArchive::new(BufReader::new(File::open(path)?))?);
    open().with_context(|| format!("cannot open {}", path.display()))
}

/// Reads one part: a file described on each line.
fn read(path: &Path, index: usize, selection: &mut Selection) -> anyhow::Result<()> {
    let mut archive = open(path)?;
    let mut lines = BufReader::with_capacity(1024 * 1024, archive.by_index(index)?);
    let mut line = vec![];
    while lines.read_until(b'\n', &mut line)? > 0 {
        selection.add(serde_json::from_slice(&line)?)?;
        line.clear();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use zip::write::SimpleFileOptions;

    use super::*;

    /// SHA-256, label, ratio, family and behavior.
    type Line<'a> = (&'a str, i8, &'a str, Option<&'a str>, &'a [&'a str]);

    /// The list made from these files, without its comments.
    fn list_of(lines: &[Line]) -> anyhow::Result<Vec<String>> {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("part.zip");
        let mut zip = zip::ZipWriter::new(File::create(&path).unwrap());
        for (number, lines) in lines.chunks(8).enumerate() {
            zip.start_file(number.to_string(), SimpleFileOptions::default())
                .unwrap();
            for (sha256, label, ratio, family, behavior) in lines {
                let sample = serde_json::json!({
                    "sha256": sha256, "label": label, "detection_ratio": ratio,
                    "family": family, "behavior": behavior, "histogram": [1, 2],
                });
                writeln!(zip, "{sample}").unwrap();
            }
        }
        zip.finish().unwrap();
        let out = folder.path().join("known.txt");
        run(&Args {
            files: vec![path],
            out: out.clone(),
        })?;
        let text = std::fs::read_to_string(out).unwrap();
        let lines = text.lines().filter(|line| !line.starts_with('#'));
        Ok(lines.map(str::to_owned).collect())
    }

    /// Adds these lines to as many sure files of a family as needed but one.
    fn list_with(family: Option<&str>, lines: &[Line]) -> anyhow::Result<Vec<String>> {
        let names: Vec<_> = (101..100 + FEWEST).map(|name| name.to_string()).collect();
        let sure = names
            .iter()
            .map(|name| (&**name, 1, "36/72", family, &[][..]));
        list_of(&sure.chain(lines.iter().copied()).collect::<Vec<_>>())
    }

    #[test]
    fn only_sure_files_are_kept() {
        let family = Some("mirai");
        let list = list_with(
            family,
            &[
                ("1", 1, "70/72", family, &["backdoor"]),
                ("1", 1, "70/72", family, &["backdoor"]),
                ("2", 1, "35/72", family, &[]),
                ("3", 0, "70/72", family, &[]),
                ("4", 1, "0/0", family, &[]),
                ("5", 1, "70/72", family, &["riskware"]),
            ],
        );
        let list = list.unwrap();
        assert_eq!(list.len(), FEWEST);
        assert_eq!(list[..2], ["1 mirai", "101 mirai"]);
        assert!(list_of(&[("1", 1, "many", family, &[])]).is_err());
    }

    #[test]
    fn only_sure_families_are_kept() {
        let sure: Line = ("1", 1, "70/72", Some("mirai"), &[]);
        assert!(list_with(sure.3, &[]).is_err());
        assert!(list_with(sure.3, &[sure]).is_ok());
        for family in [None, Some("xmrig")] {
            assert!(list_with(family, &[(sure.0, 1, sure.2, family, &[])]).is_err());
        }
        // 5 files out of 25 are only adware, then 6 out of 26.
        let adware: Line = ("2", 1, "9/72", sure.3, &["adware"]);
        let mut lines = vec![sure, adware, adware, adware, adware, adware];
        assert!(list_with(sure.3, &lines).is_ok());
        lines.push(adware);
        assert!(list_with(sure.3, &lines).is_err());
    }
}
