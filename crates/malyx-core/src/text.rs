use std::fmt::{self, Display, Formatter};

use crate::Gap;

/// Neutralises characters that could rewrite a terminal or reverse the reading
/// order. File names are chosen by the attacker: with U+202E,
/// `invoice_fdp.exe` is displayed as if it ended in `.pdf`.
pub fn printable(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        let changes_direction = matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        );
        if c.is_control() || changes_direction {
            safe.extend(c.escape_unicode());
        } else {
            safe.push(c);
        }
    }
    safe
}

/// A sentence for a person, that can be shown as it is.
impl Display for Gap {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { reason } => {
                write!(f, "the file could not be read ({}).", printable(reason))
            }
            Self::NotARegularFile => f.write_str("this is not a regular file."),
            Self::NoRulesLoaded => f.write_str("no detection rule is loaded."),
            Self::TimedOut { limit_seconds } => {
                write!(f, "the rules did not finish within {limit_seconds} s.")
            }
            Self::EngineFailed { reason } => {
                write!(f, "the engine failed ({}).", printable(reason))
            }
            Self::WorkerStopped { reason } => write!(
                f,
                "the analysis process stopped on this file ({}).",
                printable(reason)
            ),
            Self::ChangedDuringScan => f.write_str("the file changed during the scan."),
            Self::ContentNotExtracted => {
                f.write_str("the compressed or embedded content is not opened yet by this version.")
            }
            Self::PasswordProtected => f.write_str("a password is needed to open it."),
            Self::Damaged { reason } => write!(
                f,
                "it is damaged, so part of its content may be missing ({}).",
                printable(reason)
            ),
            Self::TooMuchContent => {
                f.write_str("it holds too much content, or too many archives inside each other.")
            }
            Self::PartlyScanned => f.write_str("only part of the file was scanned."),
            Self::Inside { path, gap } => write!(f, "{}: {gap}", printable(path)),
            Self::Others { count } => write!(f, "{count} other files or problems."),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_names_cannot_control_the_terminal() {
        assert_eq!(printable("a\x1b[2Jb\n"), "a\\u{1b}[2Jb\\u{a}");
        assert_eq!(
            printable("invoice_\u{202E}fdp.exe"),
            "invoice_\\u{202e}fdp.exe"
        );
        assert_eq!(
            printable("facture d'été 日本.pdf"),
            "facture d'été 日本.pdf"
        );
        let gap = Gap::Inside {
            path: "a\n".into(),
            gap: Box::new(Gap::Unreadable {
                reason: "\x1b".into(),
            }),
        };
        let text = "a\\u{a}: the file could not be read (\\u{1b}).";
        assert_eq!(gap.to_string(), text);
    }
}
