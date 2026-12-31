use serde::{Deserialize, Serialize};

use crate::Coverage;

/// The conclusion of a scan.
///
/// There is deliberately no "clean" or "safe" value: a scanner can only say
/// that it found nothing in what it was able to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// At least one piece of evidence is a proof.
    Malicious,
    /// Only hints were found. A person should look at them.
    NeedsReview,
    /// Nothing was found, but part of the file was not analysed.
    Incomplete,
    /// The whole file was analysed and nothing was found.
    NoThreatFound,
}

/// How much a piece of evidence is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strength {
    /// Enough on its own to call a file malicious.
    Proof,
    /// Unusual, but also seen in legitimate files.
    Hint,
}

/// One thing that was found in a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Stable identifier, such as a rule name.
    pub id: String,
    /// How much it is worth.
    pub strength: Strength,
    /// Explanation meant for a person.
    pub summary: String,
    /// Where it was found inside a container, such as `docs/setup.exe`.
    /// `None` if it is about the file itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inside: Option<String>,
}

impl Verdict {
    /// Computes the verdict. This is the only place where one is decided.
    ///
    /// Hints never add up to [`Verdict::Malicious`], whatever their number.
    pub(crate) fn decide(evidence: &[Evidence], coverage: &Coverage) -> Self {
        if evidence.iter().any(|e| e.strength == Strength::Proof) {
            Self::Malicious
        } else if !evidence.is_empty() {
            Self::NeedsReview
        } else if !coverage.is_complete() {
            Self::Incomplete
        } else {
            Self::NoThreatFound
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Gap;

    fn evidence(strength: Strength) -> Evidence {
        Evidence {
            id: "test".into(),
            strength,
            summary: "test".into(),
            inside: None,
        }
    }

    fn complete() -> Coverage {
        Coverage::new(10, 10, 1, vec![])
    }

    fn incomplete() -> Coverage {
        Coverage::new(10, 10, 1, vec![Gap::ContentNotExtracted])
    }

    #[test]
    fn nothing_found_in_a_fully_read_file() {
        assert_eq!(Verdict::decide(&[], &complete()), Verdict::NoThreatFound);
    }

    #[test]
    fn nothing_found_but_something_was_skipped() {
        assert_eq!(Verdict::decide(&[], &incomplete()), Verdict::Incomplete);
    }

    #[test]
    fn many_hints_never_become_malicious() {
        let hints = vec![evidence(Strength::Hint); 1000];
        assert_eq!(Verdict::decide(&hints, &complete()), Verdict::NeedsReview);
    }

    #[test]
    fn one_proof_is_enough_even_with_a_gap() {
        let found = [evidence(Strength::Hint), evidence(Strength::Proof)];
        assert_eq!(Verdict::decide(&found, &incomplete()), Verdict::Malicious);
    }
}
