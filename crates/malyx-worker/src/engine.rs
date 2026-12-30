use std::fs::File;
use std::io::{self, Cursor};
use std::time::Duration;

use malyx_core::{Evidence, FileType, Gap};
use malyx_rules::{Matcher, RuleSet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::content::Content;

/// What the content of a file says. The name and the signature of the file are
/// looked at elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Analysis {
    /// Bytes that could be read.
    pub bytes_read: u64,
    /// Bytes that the rules were applied to.
    pub bytes_scanned: u64,
    /// Lowercase hexadecimal SHA-256 of the bytes read.
    pub sha256: String,
    /// Real type of the file.
    pub file_type: FileType,
    /// What was found.
    pub evidence: Vec<Evidence>,
    /// What could not be analysed.
    pub gaps: Vec<Gap>,
}

/// Analyses the content of files, one after another, with the same rules.
pub struct Engine<'r> {
    matcher: Matcher<'r>,
}

impl<'r> Engine<'r> {
    /// Prepares the engine. `limit` is the time allowed for the rules, per file.
    pub fn new(rules: &'r RuleSet, limit: Duration) -> Self {
        Self {
            matcher: Matcher::new(rules, limit),
        }
    }

    /// Analyses an open file. `announced` is its size according to the system.
    pub fn analyse(&mut self, file: &File, announced: u64) -> Result<Analysis, Gap> {
        let content = Content::read(file, announced).map_err(unreadable)?;
        content.with(|bytes| self.look_at(bytes))
    }

    fn look_at(&mut self, bytes: &[u8]) -> Result<Analysis, Gap> {
        let bytes_read = bytes.len() as u64;
        let file_type = malyx_formats::detect(Cursor::new(bytes)).map_err(unreadable)?;
        let sha256 = hex(&Sha256::digest(bytes));
        let mut gaps = Vec::new();
        let (evidence, bytes_scanned) = match self.matcher.scan(bytes) {
            Ok(found) => (found, bytes_read),
            Err(gap) => {
                gaps.push(gap);
                (vec![], 0)
            }
        };
        if file_type.container {
            gaps.push(Gap::ContentNotExtracted);
        }
        Ok(Analysis {
            bytes_read,
            bytes_scanned,
            sha256,
            file_type,
            evidence,
            gaps,
        })
    }
}

pub(crate) fn unreadable(error: io::Error) -> Gap {
    Gap::Unreadable {
        reason: error.to_string(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Seek, Write};

    use malyx_rules::RuleSource;

    use super::*;

    const LIMIT: Duration = Duration::from_secs(60);

    fn analyse(bytes: &[u8]) -> Analysis {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(bytes).unwrap();
        file.rewind().unwrap();
        let rules = RuleSet::load(&RuleSource::Builtin).unwrap();
        Engine::new(&rules, LIMIT)
            .analyse(&file, bytes.len() as u64)
            .unwrap()
    }

    #[test]
    fn plain_file_without_threat() {
        let analysis = analyse(b"abc");
        assert_eq!(
            analysis.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!((analysis.evidence, analysis.gaps), (vec![], vec![]));
    }

    #[test]
    fn empty_file() {
        let analysis = analyse(b"");
        assert_eq!((analysis.evidence, analysis.gaps), (vec![], vec![]));
    }

    #[test]
    fn a_container_is_incomplete_until_its_content_is_extracted() {
        assert_eq!(analyse(b"PK\x03\x04").gaps, [Gap::ContentNotExtracted]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn regression_02_read_error_is_never_without_threat() {
        // Opens normally, then fails at the first read.
        let file = File::open("/proc/self/mem").unwrap();
        let rules = RuleSet::load(&RuleSource::Builtin).unwrap();
        let result = Engine::new(&rules, LIMIT).analyse(&file, 0);
        assert!(matches!(result, Err(Gap::Unreadable { .. })));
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
        fs::write(&path, &bytes).unwrap();

        let rules = RuleSet::load(&RuleSource::from_folder(folder.path()).unwrap()).unwrap();
        let analysis = Engine::new(&rules, LIMIT)
            .analyse(&File::open(&path).unwrap(), bytes.len() as u64)
            .unwrap();
        assert_eq!(analysis.evidence[0].id, "end_marker");
        assert_eq!(analysis.bytes_scanned, 40_000_020);
    }
}
