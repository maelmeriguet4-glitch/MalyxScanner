//! Loads detection rules and applies them with the YARA-X engine.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use std::{fs, io};

use malyx_core::{Evidence, Gap, Strength};
use serde::{Deserialize, Serialize};

/// Every file of the `rules` folder, packed by `build.rs`.
///
/// They are part of the program, so that a release can never be published
/// without rules.
const BUILTIN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rules.bin"));

/// A problem with a set of rules.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RulesError {
    /// The folder or one of its files could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// The file or folder.
        path: PathBuf,
        /// Error given by the operating system.
        source: io::Error,
    },
    /// A rule is invalid. Ignoring it would silently reduce protection.
    #[error("invalid rule in {origin}:\n{message}")]
    Invalid {
        /// Where the rule comes from.
        origin: String,
        /// Explanation given by the compiler.
        message: String,
    },
    /// A compiled rule package could not be loaded.
    #[error("cannot load compiled rules: {0}")]
    Package(String),
}

/// One file of rules, already read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleFile {
    name: String,
    source: String,
}

/// Where the rules come from.
///
/// Reading them and compiling them are separate steps, because the process
/// that compiles them has no access to the disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RuleSource {
    /// The rules shipped with Malyx.
    Builtin,
    /// Rules of an update whose signature was checked.
    Signed(Vec<RuleFile>),
    /// Rules that come from elsewhere.
    External(Vec<RuleFile>),
}

impl RuleSource {
    /// Reads every `.yar` and `.yara` file directly inside `folder`.
    pub fn from_folder(folder: &Path) -> Result<Self, RulesError> {
        let read_error = |path: &Path| {
            let path = path.to_owned();
            move |source| RulesError::Read { path, source }
        };
        let mut paths = Vec::new();
        for entry in fs::read_dir(folder).map_err(read_error(folder))? {
            let path = entry.map_err(read_error(folder))?.path();
            if path.extension().is_some_and(|e| e == "yar" || e == "yara") {
                paths.push(path);
            }
        }
        paths.sort();
        paths
            .iter()
            .map(|path| {
                Ok(RuleFile {
                    name: path.to_string_lossy().into_owned(),
                    source: fs::read_to_string(path).map_err(read_error(path))?,
                })
            })
            .collect::<Result<_, _>>()
            .map(Self::External)
    }

    /// Number of rules, without compiling them.
    pub fn count(&self) -> Result<usize, RulesError> {
        let count = |files: &[RuleFile]| {
            let lines = files.iter().flat_map(|file| file.source.lines());
            lines.filter(|line| line.starts_with("rule ")).count()
        };
        Ok(match self {
            Self::Builtin => count(&builtin()?),
            Self::Signed(files) | Self::External(files) => count(files),
        })
    }

    /// The explanation of each rule in another language, such as `fr`, by name
    /// of rule. The rules are not compiled.
    pub fn explanations(&self, language: &str) -> Result<HashMap<String, String>, RulesError> {
        let builtin = match self {
            Self::Builtin => builtin()?,
            Self::Signed(_) | Self::External(_) => vec![],
        };
        let files = match self {
            Self::Builtin => &builtin,
            Self::Signed(files) | Self::External(files) => files,
        };
        let name = format!("description_{language}");
        Ok(files
            .iter()
            .flat_map(|file| metadata(&file.source, &name))
            .collect())
    }
}

/// The value of a text of the metadata, for each rule. This only understands how
/// the rules of the project are written: one text per line.
fn metadata(source: &str, name: &str) -> Vec<(String, String)> {
    let mut rule = "";
    let mut found = vec![];
    for line in source.lines() {
        if let Some(rest) = line.strip_prefix("rule ") {
            let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            rule = &rest[..end.unwrap_or(rest.len())];
        } else if let Some((key, value)) = line.split_once(" = \"")
            && key.trim_start() == name
            && let Some(value) = value.trim_end().strip_suffix('"')
        {
            found.push((rule.to_owned(), value.to_owned()));
        }
    }
    found
}

/// A compiled set of rules.
pub struct RuleSet {
    rules: yara_x::Rules,
    /// The rules of the project are tested, so what they say about their own
    /// strength can be believed.
    trusted: bool,
}

impl RuleSet {
    /// Compiles rules.
    pub fn load(source: &RuleSource) -> Result<Self, RulesError> {
        let mut compiler = yara_x::Compiler::new();
        let builtin = match source {
            RuleSource::Builtin => builtin()?,
            RuleSource::Signed(_) | RuleSource::External(_) => vec![],
        };
        let files = match source {
            RuleSource::Builtin => &builtin,
            RuleSource::Signed(files) | RuleSource::External(files) => files,
        };
        for file in files {
            add(&mut compiler, file)?;
        }
        Ok(Self {
            rules: compiler.build(),
            trusted: !matches!(source, RuleSource::External(_)),
        })
    }

    /// Rules already compiled and serialized by the same version of YARA-X.
    ///
    /// The package must come from a trusted place: the engine does not defend
    /// itself against a package crafted to attack it. Only the benchmarks use
    /// this.
    pub fn from_package(package: &[u8]) -> Result<Self, RulesError> {
        Ok(Self {
            rules: yara_x::Rules::deserialize(package)
                .map_err(|e| RulesError::Package(e.to_string()))?,
            trusted: false,
        })
    }

    /// Number of rules.
    pub fn len(&self) -> usize {
        self.rules.iter().len()
    }

    /// There is no rule at all.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Only a rule of the project can be a proof. The others give hints, whatever
    /// their metadata claims.
    fn strength(&self, rule: &yara_x::Rule<'_, '_>) -> Strength {
        if self.trusted && text(rule, "strength").as_deref() == Some("proof") {
            Strength::Proof
        } else {
            Strength::Hint
        }
    }
}

/// The rules shipped with Malyx.
pub fn builtin() -> Result<Vec<RuleFile>, RulesError> {
    let bytes = miniz_oxide::inflate::decompress_to_vec(BUILTIN)
        .map_err(|e| RulesError::Package(e.to_string()))?;
    let files: Vec<(String, String)> =
        serde_json::from_slice(&bytes).map_err(|e| RulesError::Package(e.to_string()))?;
    let files = files.into_iter();
    Ok(files
        .map(|(name, source)| RuleFile { name, source })
        .collect())
}

fn add(compiler: &mut yara_x::Compiler<'_>, file: &RuleFile) -> Result<(), RulesError> {
    // Two files may use the same rule name.
    compiler.new_namespace(&file.name);
    compiler
        .add_source(file.source.as_str())
        .map(|_| ())
        .map_err(|e| RulesError::Invalid {
            origin: file.name.clone(),
            message: e.to_string(),
        })
}

/// Applies a [`RuleSet`] to one piece of data after another.
pub struct Matcher<'r> {
    scanner: yara_x::Scanner<'r>,
    rules: &'r RuleSet,
    limit: Duration,
}

impl<'r> Matcher<'r> {
    /// Prepares the engine. `limit` is the time allowed for each file.
    pub fn new(rules: &'r RuleSet, limit: Duration) -> Self {
        let mut scanner = yara_x::Scanner::new(&rules.rules);
        // Only the names of the matching rules are used, so stopping at the
        // first match of a pattern saves memory without changing the result.
        scanner.fast_scan(true);
        Self {
            scanner,
            rules,
            limit,
        }
    }

    /// Number of rules that are applied.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Rules that match `data`, or the reason why the answer is unknown.
    pub fn scan(&mut self, data: &[u8]) -> Result<Vec<Evidence>, Gap> {
        self.scan_until(data, Instant::now() + self.limit)
    }

    /// Same as [`Self::scan`] for one of the pieces of a file, which share the
    /// time allowed for that file.
    pub fn scan_until(&mut self, data: &[u8], deadline: Instant) -> Result<Vec<Evidence>, Gap> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Gap::TimedOut {
                limit_seconds: self.limit.as_secs(),
            });
        }
        match self.scanner.set_timeout(left).scan(data) {
            Ok(results) => Ok(results
                .matching_rules()
                .map(|rule| Evidence {
                    id: rule.identifier().to_owned(),
                    strength: self.rules.strength(&rule),
                    summary: text(&rule, "description")
                        .unwrap_or_else(|| format!("Matches the rule {}.", rule.identifier())),
                    inside: None,
                })
                .collect()),
            Err(yara_x::ScanError::Timeout) => Err(Gap::TimedOut {
                limit_seconds: self.limit.as_secs(),
            }),
            Err(error) => Err(Gap::EngineFailed {
                reason: error.to_string(),
            }),
        }
    }
}

fn text(rule: &yara_x::Rule<'_, '_>, name: &str) -> Option<String> {
    rule.metadata().find_map(|(key, value)| match value {
        yara_x::MetaValue::String(text) if key == name => Some(text.to_owned()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(60);

    /// Built in two halves, so that this source file is not itself detected.
    fn eicar() -> Vec<u8> {
        [
            r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-".as_bytes(),
            b"STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        ]
        .concat()
    }

    fn folder(files: &[(&str, &str)]) -> tempfile::TempDir {
        let folder = tempfile::tempdir().unwrap();
        for (name, source) in files {
            fs::write(folder.path().join(name), source).unwrap();
        }
        folder
    }

    fn load(folder: &tempfile::TempDir) -> Result<RuleSet, RulesError> {
        RuleSet::load(&RuleSource::from_folder(folder.path())?)
    }

    #[test]
    fn regression_01_every_rule_file_is_shipped() {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        let mut on_disk: Vec<String> = fs::read_dir(folder)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".yar"))
            .collect();
        on_disk.sort();
        let shipped: Vec<String> = builtin()
            .unwrap()
            .into_iter()
            .map(|file| file.name)
            .collect();
        assert_eq!(on_disk, shipped);
        assert!(!RuleSet::load(&RuleSource::Builtin).unwrap().is_empty());
    }

    #[test]
    fn every_rule_is_explained_in_each_language() {
        let rules = RuleSet::load(&RuleSource::Builtin).unwrap();
        let french = RuleSource::Builtin.explanations("fr").unwrap();
        let files = builtin().unwrap();
        let english = files
            .iter()
            .flat_map(|f| metadata(&f.source, "description"));
        let english: HashMap<_, _> = english.collect();
        for rule in rules.rules.iter() {
            let name = rule.identifier();
            // What is read without compiling is what the engine reads.
            assert_eq!(text(&rule, "description").as_ref(), english.get(name));
            let text = text(&rule, "description_fr");
            assert_eq!(text.as_ref(), french.get(name));
            assert!(text.is_some_and(|text| text.len() > 20), "{name}");
        }
        assert_eq!(french.len(), rules.len());
        assert_eq!(RuleSource::Builtin.count().unwrap(), rules.len());
    }

    #[test]
    fn regression_16_eicar_is_a_proof() {
        let rules = RuleSet::load(&RuleSource::Builtin).unwrap();
        let mut matcher = Matcher::new(&rules, LIMIT);
        let found = matcher.scan(&eicar()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].strength, Strength::Proof);
    }

    #[test]
    fn a_text_that_quotes_eicar_is_not_reported() {
        let rules = RuleSet::load(&RuleSource::Builtin).unwrap();
        let mut matcher = Matcher::new(&rules, LIMIT);
        let quoted = [b"The test string is ".to_vec(), eicar()].concat();
        let long = [eicar(), vec![b' '; 100]].concat();
        assert_eq!(matcher.scan(&quoted).unwrap(), []);
        assert_eq!(matcher.scan(&long).unwrap(), []);
    }

    #[test]
    fn a_match_does_not_leak_into_the_next_file() {
        let rules = RuleSet::load(&RuleSource::Builtin).unwrap();
        let mut matcher = Matcher::new(&rules, LIMIT);
        assert_eq!(matcher.scan(&eicar()).unwrap().len(), 1);
        assert_eq!(matcher.scan(b"hello").unwrap(), []);
    }

    #[test]
    fn external_rules_are_only_hints() {
        let folder = folder(&[(
            "a.yar",
            r#"rule a { meta: strength = "proof" strings: $a = "abc" condition: $a }"#,
        )]);
        let rules = load(&folder).unwrap();
        let found = Matcher::new(&rules, LIMIT).scan(b"xabcx").unwrap();
        assert_eq!(found[0].strength, Strength::Hint);
        assert_eq!(found[0].summary, "Matches the rule a.");
    }

    #[test]
    fn two_files_may_use_the_same_rule_name() {
        let rule = "rule same { condition: true }";
        let folder = folder(&[("a.yar", rule), ("b.yara", rule), ("notes.txt", "ignored")]);
        assert_eq!(load(&folder).unwrap().len(), 2);
    }

    #[test]
    fn an_invalid_rule_is_an_error_and_not_a_silent_skip() {
        let folder = folder(&[
            ("good.yar", "rule good { condition: true }"),
            ("bad.yar", "rule bad { condition: nonsense }"),
        ]);
        let error = load(&folder).err().unwrap();
        assert!(error.to_string().contains("bad.yar"), "{error}");
    }

    #[test]
    fn a_missing_folder_is_an_error_but_an_empty_one_has_no_rules() {
        let folder = folder(&[]);
        assert!(load(&folder).unwrap().is_empty());
        assert!(RuleSource::from_folder(&folder.path().join("missing")).is_err());
    }

    #[test]
    fn a_package_gives_the_same_answer_as_its_source() {
        let source = RuleSet::load(&RuleSource::Builtin).unwrap();
        let package = RuleSet::from_package(&source.rules.serialize().unwrap()).unwrap();
        assert_eq!(package.len(), source.len());
        assert_eq!(
            Matcher::new(&package, LIMIT).scan(&eicar()).unwrap().len(),
            1
        );
        assert!(RuleSet::from_package(b"garbage").is_err());
    }

    #[test]
    fn a_rule_that_never_ends_is_a_gap() {
        let folder = folder(&[(
            "slow.yar",
            "rule slow { condition: for all i in (0..100000000000) : (i >= 0) }",
        )]);
        let rules = load(&folder).unwrap();
        let limit = Duration::from_secs(1);
        assert_eq!(
            Matcher::new(&rules, limit).scan(b"x"),
            Err(Gap::TimedOut { limit_seconds: 1 })
        );
    }
}
