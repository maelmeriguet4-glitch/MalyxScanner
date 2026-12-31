use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use malyx_core::{Evidence, Report, Verdict};
use serde::{Deserialize, Serialize};

/// Size from which the oldest half is forgotten, in bytes.
const LIMIT: u64 = 4 * 1024 * 1024;

/// What was found while watching, from the oldest to the newest. It is written
/// before anyone is told, so nothing is lost when nobody looks.
#[derive(Debug, Clone)]
pub struct History {
    file: PathBuf,
}

/// One line of the history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// When it was found, in seconds since 1970.
    pub date: u64,
    #[serde(with = "crate::text")]
    path: OsString,
    /// SHA-256 of the file.
    pub sha256: Option<String>,
    /// The conclusion.
    pub verdict: Verdict,
    /// What was found.
    pub evidence: Vec<Evidence>,
    /// Its identifier, if it was put in quarantine.
    pub quarantine: Option<String>,
}

impl Entry {
    /// Something found just now.
    pub fn new(report: &Report, quarantine: Option<String>) -> Self {
        Self {
            date: crate::now(),
            path: report.path().into(),
            sha256: report.sha256().map(Into::into),
            verdict: report.verdict(),
            evidence: report.evidence().to_vec(),
            quarantine,
        }
    }

    /// Where the file was.
    pub fn path(&self) -> &Path {
        Path::new(&self.path)
    }
}

impl History {
    /// The history of this user, or `None` if the user has no folder.
    pub fn of_user() -> Option<Self> {
        Some(Self::new(crate::data_folder()?.join("history.jsonl")))
    }

    /// The file is created when it is needed.
    pub fn new(file: PathBuf) -> Self {
        Self { file }
    }

    /// Adds a line at the end.
    pub fn add(&self, entry: &Entry) -> io::Result<()> {
        let mut line = serde_json::to_vec(entry)?;
        line.push(b'\n');
        if let Some(folder) = self.file.parent() {
            fs::create_dir_all(folder)?;
        }
        if fs::metadata(&self.file).is_ok_and(|file| file.len() > LIMIT) {
            self.forget_half()?;
        }
        let mut options = OpenOptions::new();
        options.append(true).create(true);
        // The names of the files of a user are not the business of others.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        // In one call, so that two programs cannot mix their lines.
        options.open(&self.file)?.write_all(&line)
    }

    fn forget_half(&self) -> io::Result<()> {
        let all = fs::read(&self.file)?;
        let half = &all[all.len() / 2..];
        let start = half.iter().position(|byte| *byte == b'\n');
        let kept = start.map_or(&[][..], |start| &half[start + 1..]);
        let new = self.file.with_extension("new");
        fs::write(&new, kept)?;
        fs::rename(new, &self.file)
    }

    /// Everything that can be read. A line cut by a power failure is skipped.
    pub fn list(&self) -> io::Result<Vec<Entry>> {
        let file = match File::open(&self.file) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(vec![]),
            file => file?,
        };
        let lines = BufReader::new(file.take(LIMIT * 2)).split(b'\n');
        let mut entries = vec![];
        for line in lines {
            entries.extend(serde_json::from_slice(&line?).ok());
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use malyx_core::Coverage;

    use super::*;

    #[test]
    fn a_long_history_keeps_the_last_entries() {
        let folder = tempfile::tempdir().unwrap();
        let history = History::new(folder.path().join("new").join("history.jsonl"));
        assert_eq!(history.list().unwrap(), []);
        let coverage = Coverage::new(0, 0, 1, vec![]);
        let report = Report::new("a\nb".into(), None, None, vec![], coverage);
        let mut entry = Entry::new(&report, Some("1234abcd".into()));
        history.add(&entry).unwrap();
        assert_eq!(history.list().unwrap(), [entry.clone()]);

        entry.path = "x".repeat(LIMIT as usize / 3).into();
        for date in 0..10 {
            entry.date = date;
            history.add(&entry).unwrap();
        }
        // A power failure can cut the last line.
        let mut file = OpenOptions::new().append(true).open(&history.file).unwrap();
        file.write_all(b"{\"date\":12").unwrap();
        let dates: Vec<u64> = history.list().unwrap().iter().map(|e| e.date).collect();
        assert!(dates.len() >= 2 && dates.ends_with(&[8, 9]), "{dates:?}");
    }
}
