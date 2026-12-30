use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize, Serializer};

use crate::{Evidence, Verdict};

/// What a file really is, according to its bytes and not its name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileType {
    /// Readable name, such as `Portable Executable`.
    pub name: String,
    /// MIME type.
    pub media_type: String,
    /// Usual extension, without the dot.
    pub extension: String,
    /// The operating system can run this file directly.
    pub executable: bool,
    /// The file holds other content (compressed or embedded) that a scan of
    /// its raw bytes does not see.
    pub container: bool,
}

/// What Windows answers when asked who signed a program.
///
/// This is information for the reader. A valid signature never cancels a
/// piece of evidence: signed malware exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Signature {
    /// Signed by a publisher that this computer trusts, and not modified since.
    Valid {
        /// Name written in the certificate.
        signer: String,
    },
    /// The file was modified after it was signed.
    Altered,
    /// There is a signature, but this computer does not trust it.
    Untrusted {
        /// Error given by Windows.
        reason: String,
    },
    /// There is no signature.
    Unsigned,
}

/// A reason why part of a file was not analysed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Gap {
    /// The file could not be opened or read.
    Unreadable {
        /// Error given by the operating system.
        reason: String,
    },
    /// Pipe, device, socket: reading it could block or never end.
    NotARegularFile,
    /// No detection rule was loaded, so nothing could be found.
    NoRulesLoaded,
    /// The rules did not finish within the time limit.
    TimedOut {
        /// The limit, in seconds.
        limit_seconds: u64,
    },
    /// The scan engine failed.
    EngineFailed {
        /// Error given by the engine.
        reason: String,
    },
    /// The process that analyses files stopped before giving its answer.
    WorkerStopped {
        /// How it ended.
        reason: String,
    },
    /// The file was modified while it was being scanned.
    ChangedDuringScan,
    /// The file is a container whose content was not extracted.
    ContentNotExtracted,
    /// A password is needed to read the content.
    PasswordProtected,
    /// The container does not follow the rules of its format, so part of its
    /// content may be missing.
    Damaged {
        /// What is wrong.
        reason: String,
    },
    /// The content goes beyond the limits that keep a scan short and light, as
    /// "zip bombs" do.
    TooMuchContent,
    /// Fewer bytes were scanned than the file holds.
    PartlyScanned,
    /// The problem is about a file inside the container.
    Inside {
        /// Where, such as `docs/annex.pdf`.
        path: String,
        /// The problem.
        gap: Box<Gap>,
    },
    /// More problems than can be listed.
    Others {
        /// How many.
        count: u64,
    },
}

/// What was actually looked at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Coverage {
    bytes_total: u64,
    bytes_scanned: u64,
    files_inside: u64,
    rules_loaded: usize,
    gaps: Vec<Gap>,
}

impl Coverage {
    /// Describes a scan.
    ///
    /// Missing rules and missing bytes are turned into gaps here, so that no
    /// caller can forget to mention them.
    pub fn new(
        bytes_total: u64,
        bytes_scanned: u64,
        rules_loaded: usize,
        mut gaps: Vec<Gap>,
    ) -> Self {
        if gaps.is_empty() && bytes_scanned < bytes_total {
            gaps.push(Gap::PartlyScanned);
        }
        if rules_loaded == 0 && !gaps.contains(&Gap::NoRulesLoaded) {
            gaps.push(Gap::NoRulesLoaded);
        }
        Self {
            bytes_total,
            bytes_scanned,
            files_inside: 0,
            rules_loaded,
            gaps,
        }
    }

    /// Adds the number of files that were taken out of the file and scanned.
    #[must_use]
    pub fn with_files_inside(mut self, count: u64) -> Self {
        self.files_inside = count;
        self
    }

    /// Number of files that were taken out of the file and scanned.
    pub fn files_inside(&self) -> u64 {
        self.files_inside
    }

    /// Everything was analysed.
    pub fn is_complete(&self) -> bool {
        self.gaps.is_empty()
    }

    /// Reasons why something was not analysed.
    pub fn gaps(&self) -> &[Gap] {
        &self.gaps
    }

    /// Number of rules the file was compared with.
    pub fn rules_loaded(&self) -> usize {
        self.rules_loaded
    }

    /// Number of bytes the rules were applied to.
    pub fn bytes_scanned(&self) -> u64 {
        self.bytes_scanned
    }
}

/// The result of scanning one file.
///
/// The verdict cannot be set by hand: it always follows from the evidence and
/// the coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    #[serde(serialize_with = "lossy_path")]
    path: PathBuf,
    verdict: Verdict,
    sha256: Option<String>,
    file_type: Option<FileType>,
    signature: Option<Signature>,
    evidence: Vec<Evidence>,
    coverage: Coverage,
}

impl Report {
    /// Builds a report and decides its verdict.
    pub fn new(
        path: PathBuf,
        sha256: Option<String>,
        file_type: Option<FileType>,
        evidence: Vec<Evidence>,
        coverage: Coverage,
    ) -> Self {
        Self {
            path,
            verdict: Verdict::decide(&evidence, &coverage),
            sha256,
            file_type,
            signature: None,
            evidence,
            coverage,
        }
    }

    /// Adds the answer of Windows about the signature.
    #[must_use]
    pub fn with_signature(mut self, signature: Option<Signature>) -> Self {
        self.signature = signature;
        self
    }

    /// The scanned file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The conclusion.
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    /// Lowercase hexadecimal SHA-256, if the whole file could be read.
    pub fn sha256(&self) -> Option<&str> {
        self.sha256.as_deref()
    }

    /// Real type of the file, if it could be read.
    pub fn file_type(&self) -> Option<&FileType> {
        self.file_type.as_ref()
    }

    /// Who signed the program. `None` if the question makes no sense for this
    /// file or this system.
    pub fn signature(&self) -> Option<&Signature> {
        self.signature.as_ref()
    }

    /// What was found.
    pub fn evidence(&self) -> &[Evidence] {
        &self.evidence
    }

    /// What was looked at.
    pub fn coverage(&self) -> &Coverage {
        &self.coverage
    }
}

/// Windows and Linux both allow file names that are not valid Unicode. JSON
/// does not, and a strange name must not make the whole report fail.
fn lossy_path<S: Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&path.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scan_without_rules_is_never_complete() {
        let coverage = Coverage::new(10, 10, 0, vec![]);
        assert_eq!(coverage.gaps(), [Gap::NoRulesLoaded]);
    }

    #[test]
    fn missing_bytes_are_reported_even_if_the_caller_forgets() {
        let coverage = Coverage::new(10, 9, 1, vec![]);
        assert_eq!(coverage.gaps(), [Gap::PartlyScanned]);
    }

    #[test]
    fn an_empty_file_can_be_fully_scanned() {
        assert!(Coverage::new(0, 0, 1, vec![]).is_complete());
    }

    #[test]
    fn json_shape_is_stable() {
        let report = Report::new(
            "a.zip".into(),
            Some("00".into()),
            None,
            vec![],
            Coverage::new(3, 3, 1, vec![Gap::TimedOut { limit_seconds: 5 }]),
        )
        .with_signature(Some(Signature::Unsigned));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "path": "a.zip",
                "verdict": "incomplete",
                "sha256": "00",
                "file_type": null,
                "signature": { "status": "unsigned" },
                "evidence": [],
                "coverage": {
                    "bytes_total": 3,
                    "bytes_scanned": 3,
                    "files_inside": 0,
                    "rules_loaded": 1,
                    "gaps": [{ "kind": "timed_out", "limit_seconds": 5 }]
                }
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_unicode_still_serializes() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let path = PathBuf::from(OsStr::from_bytes(b"bad\xff.exe"));
        let report = Report::new(path, None, None, vec![], Coverage::new(0, 0, 1, vec![]));
        assert!(serde_json::to_string(&report).is_ok());
    }
}
