//! The scan pipeline: opens one file, looks at it, and writes a report.
//!
//! For now this code runs inside the command line program. The next milestone
//! moves it into its own restricted process (docs/architecture.md).

mod content;

use std::fs::{self, File, Metadata};
use std::io::{self, Cursor};
use std::path::Path;
use std::time::Duration;

use malyx_core::{Coverage, Gap, Report};
use malyx_rules::{Matcher, RuleSet};
use sha2::{Digest, Sha256};

use content::Content;

/// Scans files one after another with the same rules.
pub struct Worker<'r> {
    matcher: Matcher<'r>,
}

impl<'r> Worker<'r> {
    /// Prepares a worker. `limit` is the time allowed for the rules, per file.
    pub fn new(rules: &'r RuleSet, limit: Duration) -> Self {
        Self {
            matcher: Matcher::new(rules, limit),
        }
    }

    /// Scans one file. Never fails: a problem becomes a gap in the coverage,
    /// so it can never be mistaken for a file without threat.
    pub fn scan(&mut self, path: &Path) -> Report {
        self.try_scan(path).unwrap_or_else(|gap| {
            let size = fs::metadata(path).map_or(0, |m| m.len());
            let coverage = Coverage::new(size, 0, self.matcher.rule_count(), vec![gap]);
            Report::new(path.to_owned(), None, None, vec![], coverage)
        })
    }

    fn try_scan(&mut self, path: &Path) -> Result<Report, Gap> {
        // Checked before opening: opening a pipe would wait forever.
        if !fs::metadata(path).map_err(unreadable)?.is_file() {
            return Err(Gap::NotARegularFile);
        }
        // Everything below uses this one handle, so replacing the file under
        // the same name cannot make two steps look at different contents.
        let file = File::open(path).map_err(unreadable)?;
        let before = file.metadata().map_err(unreadable)?;
        let content = Content::read(&file).map_err(unreadable)?;
        let size = content.len() as u64;

        let file_type = malyx_formats::detect(Cursor::new(&content[..])).map_err(unreadable)?;
        let sha256 = hex(&Sha256::digest(&content[..]));
        let mut evidence = Vec::from_iter(malyx_formats::disguise(path, &file_type));
        let mut gaps = Vec::new();
        let mut scanned = size;
        match self.matcher.scan(&content) {
            Ok(found) => evidence.extend(found),
            Err(gap) => {
                gaps.push(gap);
                scanned = 0;
            }
        }
        if file_type.container {
            gaps.push(Gap::ContentNotExtracted);
        }
        if !same_file_state(&before, &file.metadata().map_err(unreadable)?) {
            gaps.push(Gap::ChangedDuringScan);
        }

        let coverage = Coverage::new(
            size.max(before.len()),
            scanned,
            self.matcher.rule_count(),
            gaps,
        );
        Ok(Report::new(
            path.to_owned(),
            Some(sha256),
            Some(file_type),
            evidence,
            coverage,
        ))
    }
}

fn unreadable(error: io::Error) -> Gap {
    Gap::Unreadable {
        reason: error.to_string(),
    }
}

fn same_file_state(before: &Metadata, after: &Metadata) -> bool {
    before.len() == after.len() && before.modified().ok() == after.modified().ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use malyx_core::{Strength, Verdict};

    use super::*;

    const LIMIT: Duration = Duration::from_secs(60);

    fn scan(name: &str, bytes: &[u8]) -> Report {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join(name);
        fs::write(&path, bytes).unwrap();
        let rules = RuleSet::builtin().unwrap();
        Worker::new(&rules, LIMIT).scan(&path)
    }

    fn scan_path(path: &Path) -> Report {
        let rules = RuleSet::builtin().unwrap();
        Worker::new(&rules, LIMIT).scan(path)
    }

    #[test]
    fn plain_file_without_threat() {
        let report = scan("note.txt", b"abc");
        assert_eq!(report.verdict(), Verdict::NoThreatFound);
        assert_eq!(
            report.sha256(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn empty_file() {
        assert_eq!(scan("empty", b"").verdict(), Verdict::NoThreatFound);
    }

    #[test]
    fn regression_02_missing_file_is_never_without_threat() {
        let folder = tempfile::tempdir().unwrap();
        let report = scan_path(&folder.path().join("missing.exe"));
        assert_eq!(report.verdict(), Verdict::Incomplete);
        assert!(matches!(report.coverage().gaps(), [Gap::Unreadable { .. }]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn regression_02_read_error_is_never_without_threat() {
        // Opens normally, then fails at the first read.
        let report = scan_path(Path::new("/proc/self/mem"));
        assert_eq!(report.verdict(), Verdict::Incomplete);
        assert_eq!(report.sha256(), None);
    }

    #[cfg(windows)]
    #[test]
    fn regression_02_locked_file_is_never_without_threat() {
        use std::os::windows::fs::OpenOptionsExt;
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("locked.exe");
        let _lock = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert_eq!(scan_path(&path).verdict(), Verdict::Incomplete);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_device_or_a_folder_does_not_block_the_scan() {
        for path in ["/dev/zero", "/tmp"] {
            let report = scan_path(Path::new(path));
            assert_eq!(report.coverage().gaps(), [Gap::NotARegularFile], "{path}");
        }
    }

    #[test]
    fn a_container_is_incomplete_until_its_content_is_extracted() {
        let report = scan("archive.zip", b"PK\x03\x04");
        assert_eq!(report.verdict(), Verdict::Incomplete);
        assert_eq!(report.coverage().gaps(), [Gap::ContentNotExtracted]);
    }

    #[test]
    fn regression_03_disguised_program_needs_review() {
        let mut program = vec![0; 256];
        program[..2].copy_from_slice(b"MZ");
        program[60] = 128;
        program[128..132].copy_from_slice(b"PE\0\0");
        let report = scan("photo.jpg", &program);
        assert_eq!(report.verdict(), Verdict::NeedsReview);
        assert_eq!(report.evidence()[0].strength, Strength::Hint);
        assert_eq!(
            scan("photo.exe", &program).verdict(),
            Verdict::NoThreatFound
        );
    }

    #[test]
    fn regression_12_the_end_of_a_big_file_is_scanned_too() {
        let folder = tempfile::tempdir().unwrap();
        fs::write(
            folder.path().join("end.yar"),
            r#"rule end_marker { strings: $a = "END-MARKER" wide condition: $a }"#,
        )
        .unwrap();
        let path = folder.path().join("big.bin");
        let mut bytes = vec![b'A'; 40_000_000];
        bytes.extend("END-MARKER".encode_utf16().flat_map(u16::to_le_bytes));
        fs::write(&path, bytes).unwrap();

        let rules = RuleSet::from_folder(folder.path()).unwrap();
        let report = Worker::new(&rules, LIMIT).scan(&path);
        assert_eq!(report.verdict(), Verdict::NeedsReview);
        assert_eq!(report.coverage().bytes_scanned(), 40_000_020);
    }
}
