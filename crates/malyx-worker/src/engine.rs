use std::fs::File;
use std::io::{self, Cursor};
use std::path::Path;
use std::time::Duration;

use malyx_core::{Evidence, FileType, Gap, Strength};
use malyx_formats::{
    Budget, Container, Visitor, is_document, program_in_document, suspicious_name,
};
use malyx_known::Known;
use malyx_rules::{Matcher, RuleSet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::content::Content;

/// Containers inside containers that are still opened.
const DEPTH: usize = 8;

/// Hints listed for one file, and proofs, and gaps. A container can hold
/// thousands of them.
const LISTED: usize = 30;

/// Smaller contents are never looked for among known malware. They are found in
/// ordinary software too, and some lists hold their fingerprints by mistake.
const KNOWN: usize = 32;

/// Letters kept from a name found in a container, folders included.
const NAME: usize = 500;

/// What the content of a file says. The name and the signature of the file are
/// looked at elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Analysis {
    /// Bytes that could be read.
    pub bytes_read: u64,
    /// Bytes that the rules were applied to.
    pub bytes_scanned: u64,
    /// Files found inside this one, at any depth.
    pub files_inside: u64,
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
    known: &'r [Known],
    limit: Duration,
}

impl<'r> Engine<'r> {
    /// Prepares the engine. `limit` is the time allowed for the rules and for
    /// opening containers, per file.
    pub fn new(rules: &'r RuleSet, known: &'r [Known], limit: Duration) -> Self {
        Self {
            matcher: Matcher::new(rules, limit),
            known,
            limit,
        }
    }

    /// Analyses an open file. `announced` is its size according to the system.
    pub fn analyse(&mut self, file: &File, announced: u64) -> Result<Analysis, Gap> {
        let content = Content::read(file, announced).map_err(unreadable)?;
        content.with(|bytes| self.look_at(bytes, content.memory()))
    }

    /// `memory` is what `bytes` cost.
    fn look_at(&mut self, bytes: &[u8], memory: usize) -> Result<Analysis, Gap> {
        let bytes_read = bytes.len() as u64;
        let file_type = malyx_formats::detect(Cursor::new(bytes)).map_err(unreadable)?;
        let sha256 = Sha256::digest(bytes);

        let budget = Budget::new(self.limit);
        // Long lists take the place of contents, so that the total stays the
        // same.
        let known = self.known.iter().map(|list| list.as_bytes().len());
        let _held = budget.hold(memory + known.sum::<usize>());
        let mut walk = Walk {
            matcher: &mut self.matcher,
            known: self.known,
            budget: &budget,
            path: vec![],
            documents: 0,
            files: 0,
            hints: vec![],
            proofs: vec![],
            gaps: vec![],
            other_gaps: 0,
        };
        walk.look_for(bytes, &sha256.into());
        let scanned = walk.scan(bytes, &file_type, Container::all(bytes));
        if let Some(reason) = budget.exhausted() {
            walk.path.clear();
            walk.add_gap(reason);
        }

        let mut evidence = walk.proofs;
        evidence.append(&mut walk.hints);
        let mut gaps = walk.gaps;
        if walk.other_gaps > 0 {
            gaps.push(Gap::Others {
                count: walk.other_gaps,
            });
        }
        Ok(Analysis {
            bytes_read,
            bytes_scanned: if scanned { bytes_read } else { 0 },
            files_inside: walk.files,
            sha256: hex(&sha256),
            file_type,
            evidence,
            gaps,
        })
    }
}

/// The scan of one file and of everything inside.
struct Walk<'a, 'r> {
    matcher: &'a mut Matcher<'r>,
    known: &'a [Known],
    budget: &'a Budget,
    /// Names of the containers that are open, then of the current file.
    path: Vec<String>,
    /// Documents among the open containers.
    documents: usize,
    files: u64,
    hints: Vec<Evidence>,
    proofs: Vec<Evidence>,
    gaps: Vec<Gap>,
    other_gaps: u64,
}

impl Walk<'_, '_> {
    /// Applies the rules, then does the same inside. Returns `false` if the
    /// rules could not be applied to `bytes`.
    fn scan(&mut self, bytes: &[u8], file_type: &FileType, containers: Vec<Container>) -> bool {
        let scanned = match self.matcher.scan_until(bytes, self.budget.deadline()) {
            Ok(found) => {
                self.add_evidence(found);
                true
            }
            Err(gap) => {
                self.add_gap(gap);
                false
            }
        };
        if file_type.container && !containers.iter().any(|container| container.is_whole()) {
            self.add_gap(Gap::ContentNotExtracted);
        }
        let is_document = usize::from(is_document(file_type));
        self.documents += is_document;
        for container in containers {
            // A script holds no other container.
            if self.path.len() < DEPTH || container == Container::Script {
                container.open(bytes, self.budget, self);
            } else {
                self.add_gap(Gap::TooMuchContent);
            }
        }
        self.documents -= is_document;
        scanned
    }

    /// Tells if `bytes`, which have this SHA-256, are a known malware.
    fn look_for(&mut self, bytes: &[u8], sha256: &[u8; 32]) {
        if bytes.len() < KNOWN {
            return;
        }
        let mut found = self.known.iter().filter_map(|list| {
            let name = list.find(sha256)?;
            Some((name, list.is_trusted()))
        });
        let Some((name, trusted)) = found.next() else {
            return;
        };
        let name = match name {
            "" => String::new(),
            name => format!(": {name}"),
        };
        let (strength, summary) = match trusted {
            true => (Strength::Proof, format!("Known malware{name}.")),
            false => (Strength::Hint, format!("In the list that you gave{name}.")),
        };
        self.add_evidence([Evidence {
            id: "malyx/known-malware".into(),
            strength,
            summary,
            inside: None,
        }]);
    }

    fn add_evidence(&mut self, found: impl IntoIterator<Item = Evidence>) {
        for mut evidence in found {
            let list = match evidence.strength {
                Strength::Proof => &mut self.proofs,
                Strength::Hint => &mut self.hints,
            };
            if list.len() < LISTED {
                evidence.inside = inside(&self.path);
                list.push(evidence);
            }
        }
    }

    fn add_gap(&mut self, gap: Gap) {
        let gap = match inside(&self.path) {
            Some(path) => Gap::Inside {
                path,
                gap: Box::new(gap),
            },
            None => gap,
        };
        if self.gaps.contains(&gap) {
            // The limits are reached at several levels at once.
        } else if self.gaps.len() < LISTED {
            self.gaps.push(gap);
        } else {
            self.other_gaps += 1;
        }
    }
}

impl Visitor for Walk<'_, '_> {
    fn file(&mut self, name: &str, bytes: &[u8]) {
        self.files += 1;
        self.path.push(name.to_owned());
        if self.known.iter().any(|list| !list.is_empty()) {
            self.look_for(bytes, &Sha256::digest(bytes).into());
        }
        match malyx_formats::detect(Cursor::new(bytes)) {
            Ok(file_type) => {
                self.add_evidence(suspicious_name(Path::new(name), Some(&file_type)));
                if self.documents > 0 {
                    self.add_evidence(program_in_document(name, &file_type));
                }
                self.scan(bytes, &file_type, Container::all(bytes));
            }
            Err(error) => self.add_gap(unreadable(error)),
        }
        self.path.pop();
    }

    fn part(&mut self, name: &str, bytes: &[u8]) {
        self.path.push(name.to_owned());
        match malyx_formats::detect(Cursor::new(bytes)) {
            Ok(file_type) => {
                self.scan(
                    bytes,
                    &file_type,
                    Vec::from_iter(Container::at_start(bytes)),
                );
            }
            Err(error) => self.add_gap(unreadable(error)),
        }
        self.path.pop();
    }

    fn decoded(&mut self, name: &str, bytes: &[u8]) {
        let place = inside(&self.path);
        let known: Vec<String> = self
            .hints
            .iter()
            .chain(&self.proofs)
            .filter(|evidence| evidence.inside == place)
            .map(|evidence| evidence.id.clone())
            .collect();
        self.path.push(name.to_owned());
        match self.matcher.scan_until(bytes, self.budget.deadline()) {
            Ok(mut found) => {
                found.retain(|evidence| !known.contains(&evidence.id));
                self.add_evidence(found);
            }
            Err(gap) => self.add_gap(gap),
        }
        self.path.pop();
    }

    fn evidence(&mut self, evidence: Evidence) {
        self.add_evidence([evidence]);
    }

    fn gap(&mut self, name: Option<&str>, gap: Gap) {
        let Some(name) = name else {
            return self.add_gap(gap);
        };
        self.path.push(name.to_owned());
        if gap == Gap::PasswordProtected {
            // The name is all that can be seen.
            self.add_evidence(suspicious_name(Path::new(name), None));
        }
        self.add_gap(gap);
        self.path.pop();
    }
}

/// Place of a file inside the scanned one, as `folder/archive.zip/file.txt`.
fn inside(path: &[String]) -> Option<String> {
    let names: Vec<_> = path
        .iter()
        .map(|name| name.strip_prefix("./").unwrap_or(name))
        .collect();
    let full = names.join("/");
    let extra = full.chars().count().saturating_sub(NAME);
    match extra {
        _ if path.is_empty() => None,
        0 => Some(full),
        // The end says more than the beginning.
        _ => Some(format!(
            "...{}",
            full.chars().skip(extra).collect::<String>()
        )),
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

    /// Start of an archive that this version cannot open.
    const RAR: &[u8] = b"Rar!\x1A\x07\x01\0";

    fn analyse(bytes: &[u8]) -> Analysis {
        analyse_with(bytes, &[])
    }

    fn analyse_with(bytes: &[u8], known: &[Known]) -> Analysis {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(bytes).unwrap();
        file.rewind().unwrap();
        let rules = RuleSet::load(&RuleSource::Builtin).unwrap();
        Engine::new(&rules, known, LIMIT)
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
    fn known_malware_is_found_even_in_an_archive() {
        let harmful = b"This plays the part of a malware that everybody knows.";
        let list = format!("{} Example\n", hex(&Sha256::digest(harmful)));
        let known = Known::from_text(list.as_bytes()).unwrap();
        let archive = zip(&[("a/b.txt", harmful), ("c.txt", b"harmless")]);
        for (trusted, strength, summary) in [
            (true, Strength::Proof, "Known malware: Example."),
            (false, Strength::Hint, "In the list that you gave: Example."),
        ] {
            let known = [known.clone().trust(trusted)];
            for (bytes, inside) in [(&harmful[..], None), (&archive, Some("a/b.txt"))] {
                let found = analyse_with(bytes, &known).evidence;
                assert_eq!(found.len(), 1);
                assert_eq!(found[0].id, "malyx/known-malware");
                assert_eq!(found[0].strength, strength);
                assert_eq!(found[0].summary, summary);
                assert_eq!(found[0].inside.as_deref(), inside);
            }
        }
        // A file in both lists is told once.
        let both = [known.clone().trust(true), known];
        assert_eq!(analyse_with(harmful, &both).evidence.len(), 1);
        assert_eq!(analyse_with(b"harmless", &both).evidence, []);
    }

    #[test]
    fn tiny_files_are_never_known_malware() {
        let list = ["", "MZ", "0"].map(|text| hex(&Sha256::digest(text)));
        let known = Known::from_text(list.join("\n").as_bytes()).unwrap();
        for text in ["", "MZ", "0"] {
            assert_eq!(
                analyse_with(text.as_bytes(), std::slice::from_ref(&known)).evidence,
                []
            );
        }
    }

    #[test]
    fn empty_file() {
        let analysis = analyse(b"");
        assert_eq!((analysis.evidence, analysis.gaps), (vec![], vec![]));
    }

    /// Built in two halves, so that this source file is not itself detected.
    fn eicar() -> Vec<u8> {
        [
            r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-".as_bytes(),
            b"STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        ]
        .concat()
    }

    fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(vec![]));
        for (name, content) in files {
            writer
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(content).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn a_container_that_cannot_be_opened_is_incomplete() {
        let analysis = analyse(RAR);
        assert_eq!(analysis.gaps, [Gap::ContentNotExtracted]);
        // An archive that can be opened, added at the end, changes nothing.
        let both = [RAR, &zip(&[("a.txt", b"hello")])].concat();
        let analysis = analyse(&both);
        assert_eq!(analysis.gaps, [Gap::ContentNotExtracted]);
        assert_eq!(analysis.files_inside, 1);
    }

    #[test]
    fn malware_is_found_inside_archives_with_its_place() {
        let inner = zip(&[("readme.txt", b"hello"), ("docs/eicar.com", &eicar())]);
        let analysis = analyse(&zip(&[("photo.jpg", b"-"), ("backup.zip", &inner)]));
        assert_eq!(analysis.gaps, []);
        assert_eq!(analysis.files_inside, 4);
        let [found] = &analysis.evidence[..] else {
            panic!("{:?}", analysis.evidence);
        };
        assert_eq!(found.id, "malyx_eicar_test_file");
        assert_eq!(found.inside.as_deref(), Some("backup.zip/docs/eicar.com"));
    }

    #[test]
    fn a_gap_inside_an_archive_is_reported_with_its_place() {
        let analysis = analyse(&zip(&[("a.txt", b"hello"), ("doc/b.rar", RAR)]));
        let gap = Gap::Inside {
            path: "doc/b.rar".into(),
            gap: Box::new(Gap::ContentNotExtracted),
        };
        assert_eq!(analysis.gaps, [gap]);
    }

    #[test]
    fn names_inside_archives_are_checked_too() {
        let analysis = analyse(&zip(&[("invoice.pdf.exe", b"MZ")]));
        assert_eq!(analysis.evidence[0].id, "malyx/double-extension");
    }

    #[test]
    fn a_program_hidden_in_a_document_is_reported() {
        let program = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x03\0\x3e\0";
        let mut document = b"%PDF-1.7\n1 0 obj << /Type /EmbeddedFile >> stream\n".to_vec();
        document.extend(program);
        document.extend(b"\nendstream endobj");
        let analysis = analyse(&document);
        assert_eq!(analysis.evidence[0].id, "malyx/program-in-document");
        assert_eq!(analysis.evidence[0].inside.as_deref(), Some("object 1"));

        let mut page = b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3".to_vec();
        page.extend([0; 32]);
        page.extend(b"\x3F\xDD\x9A\x10\x1B\x91\xF5\x49\xA5\xD0\x17\x91\xED\xC8\xAE\xD8");
        page.extend(b"\xE7\x16\xE3\xBD\x65\x26\x11\x45\xA4\xC4\x8D\x4D\x0B\x7A\x9E\xAC");
        page.extend((program.len() as u64).to_le_bytes());
        page.extend([0; 12]);
        page.extend(program);
        let analysis = analyse(&page);
        assert_eq!(analysis.evidence[0].id, "malyx/program-in-document");
        assert_eq!(analysis.gaps, []);

        // The same program in an archive is normal.
        assert_eq!(analyse(&zip(&[("tool", program)])).evidence, []);
    }

    #[test]
    fn archives_inside_each_other_have_a_limit() {
        let mut bytes = eicar();
        for _ in 0..DEPTH {
            bytes = zip(&[("a.zip", &bytes)]);
        }
        let analysis = analyse(&bytes);
        assert_eq!((analysis.evidence.len(), analysis.gaps), (1, vec![]));

        let analysis = analyse(&zip(&[("a.zip", &bytes)]));
        assert_eq!(analysis.evidence, []);
        assert!(matches!(
            &analysis.gaps[..],
            [Gap::Inside { gap, .. }] if **gap == Gap::TooMuchContent
        ));
    }

    #[test]
    fn long_lists_are_shortened_but_a_proof_is_never_lost() {
        let mut files: Vec<_> = (0..100)
            .map(|i| (format!("{i}.pdf.exe"), RAR.to_vec()))
            .collect();
        files.push(("last".into(), eicar()));
        let files: Vec<_> = files
            .iter()
            .map(|(name, content)| (name.as_str(), content.as_slice()))
            .collect();
        let analysis = analyse(&zip(&files));
        assert_eq!(analysis.evidence[0].strength, Strength::Proof);
        assert_eq!(analysis.evidence.len(), 1 + LISTED);
        assert_eq!(analysis.gaps.len(), LISTED + 1);
        let others = Gap::Others {
            count: 100 - LISTED as u64,
        };
        assert_eq!(analysis.gaps.last(), Some(&others));
    }

    #[test]
    fn very_long_names_are_shortened() {
        let names = vec!["é".repeat(400), "b".repeat(400)];
        let text = inside(&names).unwrap();
        assert_eq!(text.chars().count(), NAME + 3);
        assert!(text.starts_with("...é") && text.ends_with('b'));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn regression_02_read_error_is_never_without_threat() {
        // Opens normally, then fails at the first read.
        let file = File::open("/proc/self/mem").unwrap();
        let rules = RuleSet::load(&RuleSource::Builtin).unwrap();
        let result = Engine::new(&rules, &[], LIMIT).analyse(&file, 0);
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
        let analysis = Engine::new(&rules, &[], LIMIT)
            .analyse(&File::open(&path).unwrap(), bytes.len() as u64)
            .unwrap();
        assert_eq!(analysis.evidence[0].id, "end_marker");
        assert_eq!(analysis.bytes_scanned, 40_000_020);
    }
}
