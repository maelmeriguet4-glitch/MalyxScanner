//! Loads detection rules and applies them with the YARA-X engine.

use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fs, io};

use malyx_core::{Evidence, Gap, Strength};

/// Rules shipped inside the program, as `(file name, source)`.
///
/// They are embedded so that a release can never be published without rules.
/// A test checks that no file of the `rules` folder is missing from this list.
const BUILTIN: &[(&str, &str)] = &[("eicar.yar", include_str!("../../../rules/eicar.yar"))];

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

/// A compiled set of rules.
pub struct RuleSet {
    rules: yara_x::Rules,
    strength: Strength,
}

impl RuleSet {
    /// The rules shipped with Malyx. They are tested, so a match is a proof.
    pub fn builtin() -> Result<Self, RulesError> {
        let mut compiler = yara_x::Compiler::new();
        for (name, source) in BUILTIN {
            add(&mut compiler, name, source)?;
        }
        Ok(Self {
            rules: compiler.build(),
            strength: Strength::Proof,
        })
    }

    /// Every `.yar` and `.yara` file directly inside `folder`.
    ///
    /// These rules come from elsewhere, so a match is only a hint, whatever
    /// their metadata claims.
    pub fn from_folder(folder: &Path) -> Result<Self, RulesError> {
        let read_error = |path: &Path| {
            let path = path.to_owned();
            move |source| RulesError::Read { path, source }
        };
        let mut files = Vec::new();
        for entry in fs::read_dir(folder).map_err(read_error(folder))? {
            let path = entry.map_err(read_error(folder))?.path();
            if path.extension().is_some_and(|e| e == "yar" || e == "yara") {
                files.push(path);
            }
        }
        files.sort();

        let mut compiler = yara_x::Compiler::new();
        for path in files {
            let source = fs::read_to_string(&path).map_err(read_error(&path))?;
            add(&mut compiler, &path.to_string_lossy(), &source)?;
        }
        Ok(Self {
            rules: compiler.build(),
            strength: Strength::Hint,
        })
    }

    /// Rules already compiled and serialized by the same version of YARA-X.
    ///
    /// The package must come from a trusted place: the engine does not defend
    /// itself against a package crafted to attack it. No command uses this yet,
    /// only the benchmarks; signed packages come with rule updates.
    pub fn from_package(package: &[u8]) -> Result<Self, RulesError> {
        Ok(Self {
            rules: yara_x::Rules::deserialize(package)
                .map_err(|e| RulesError::Package(e.to_string()))?,
            strength: Strength::Hint,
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
}

fn add(compiler: &mut yara_x::Compiler<'_>, origin: &str, source: &str) -> Result<(), RulesError> {
    // Two files may use the same rule name.
    compiler.new_namespace(origin);
    compiler
        .add_source(source)
        .map(|_| ())
        .map_err(|e| RulesError::Invalid {
            origin: origin.to_owned(),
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
    /// Prepares the engine. `limit` applies to each piece of data.
    pub fn new(rules: &'r RuleSet, limit: Duration) -> Self {
        let mut scanner = yara_x::Scanner::new(&rules.rules);
        // Only the names of the matching rules are used, so stopping at the
        // first match of a pattern saves memory without changing the result.
        scanner.set_timeout(limit).fast_scan(true);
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
        let strength = self.rules.strength;
        match self.scanner.scan(data) {
            Ok(results) => Ok(results
                .matching_rules()
                .map(|rule| Evidence {
                    id: rule.identifier().to_owned(),
                    strength,
                    summary: description(&rule),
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

fn description(rule: &yara_x::Rule<'_, '_>) -> String {
    rule.metadata()
        .find_map(|(key, value)| match value {
            yara_x::MetaValue::String(text) if key == "description" => Some(text.to_owned()),
            _ => None,
        })
        .unwrap_or_else(|| format!("Matches the rule {}.", rule.identifier()))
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

    #[test]
    fn regression_01_every_rule_file_is_shipped() {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        let mut on_disk: Vec<String> = fs::read_dir(folder)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".yar"))
            .collect();
        on_disk.sort();
        let shipped: Vec<&str> = BUILTIN.iter().map(|(name, _)| *name).collect();
        assert_eq!(on_disk, shipped);
        assert!(!RuleSet::builtin().unwrap().is_empty());
    }

    #[test]
    fn regression_16_eicar_is_a_proof() {
        let rules = RuleSet::builtin().unwrap();
        let mut matcher = Matcher::new(&rules, LIMIT);
        let found = matcher.scan(&eicar()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].strength, Strength::Proof);
    }

    #[test]
    fn a_text_that_quotes_eicar_is_not_reported() {
        let rules = RuleSet::builtin().unwrap();
        let mut matcher = Matcher::new(&rules, LIMIT);
        let quoted = [b"The test string is ".to_vec(), eicar()].concat();
        let long = [eicar(), vec![b' '; 100]].concat();
        assert_eq!(matcher.scan(&quoted).unwrap(), []);
        assert_eq!(matcher.scan(&long).unwrap(), []);
    }

    #[test]
    fn a_match_does_not_leak_into_the_next_file() {
        let rules = RuleSet::builtin().unwrap();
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
        let rules = RuleSet::from_folder(folder.path()).unwrap();
        let found = Matcher::new(&rules, LIMIT).scan(b"xabcx").unwrap();
        assert_eq!(found[0].strength, Strength::Hint);
        assert_eq!(found[0].summary, "Matches the rule a.");
    }

    #[test]
    fn two_files_may_use_the_same_rule_name() {
        let rule = "rule same { condition: true }";
        let folder = folder(&[("a.yar", rule), ("b.yara", rule), ("notes.txt", "ignored")]);
        assert_eq!(RuleSet::from_folder(folder.path()).unwrap().len(), 2);
    }

    #[test]
    fn an_invalid_rule_is_an_error_and_not_a_silent_skip() {
        let folder = folder(&[
            ("good.yar", "rule good { condition: true }"),
            ("bad.yar", "rule bad { condition: nonsense }"),
        ]);
        let error = RuleSet::from_folder(folder.path()).err().unwrap();
        assert!(error.to_string().contains("bad.yar"), "{error}");
    }

    #[test]
    fn a_missing_folder_is_an_error_but_an_empty_one_has_no_rules() {
        let folder = folder(&[]);
        assert!(RuleSet::from_folder(folder.path()).unwrap().is_empty());
        assert!(RuleSet::from_folder(&folder.path().join("missing")).is_err());
    }

    #[test]
    fn a_package_gives_the_same_answer_as_its_source() {
        let source = RuleSet::builtin().unwrap();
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
        let rules = RuleSet::from_folder(folder.path()).unwrap();
        let limit = Duration::from_secs(1);
        assert_eq!(
            Matcher::new(&rules, limit).scan(b"x"),
            Err(Gap::TimedOut { limit_seconds: 1 })
        );
    }
}
