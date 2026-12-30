use std::io::{self, Write};

use malyx_core::{Gap, Report, Verdict};

/// Totals of a scan.
pub(crate) struct Summary {
    pub(crate) malicious: usize,
    pub(crate) needs_review: usize,
    pub(crate) incomplete: usize,
    pub(crate) no_threat_found: usize,
    pub(crate) links_not_followed: usize,
    rules: usize,
    builtin_rules: bool,
}

impl Summary {
    pub(crate) fn new(rules: usize, builtin_rules: bool) -> Self {
        Self {
            malicious: 0,
            needs_review: 0,
            incomplete: 0,
            no_threat_found: 0,
            links_not_followed: 0,
            rules,
            builtin_rules,
        }
    }

    pub(crate) fn add(&mut self, verdict: Verdict) {
        *match verdict {
            Verdict::Malicious => &mut self.malicious,
            Verdict::NeedsReview => &mut self.needs_review,
            Verdict::Incomplete => &mut self.incomplete,
            Verdict::NoThreatFound => &mut self.no_threat_found,
        } += 1;
    }
}

/// Writes reports as text or as JSON lines.
pub(crate) struct Output<W> {
    writer: W,
    json: bool,
}

impl<W: Write> Output<W> {
    pub(crate) fn new(writer: W, json: bool) -> Self {
        Self { writer, json }
    }

    pub(crate) fn report(&mut self, report: &Report) -> io::Result<()> {
        if self.json {
            let line = serde_json::json!({ "type": "file", "report": report });
            return writeln!(self.writer, "{line}");
        }
        let label = match report.verdict() {
            Verdict::Malicious => "MALICIOUS",
            Verdict::NeedsReview => "NEEDS REVIEW",
            Verdict::Incomplete => "INCOMPLETE",
            Verdict::NoThreatFound => "NO THREAT FOUND",
        };
        let path = printable(&report.path().to_string_lossy());
        writeln!(self.writer, "{label:<16}{path}")?;
        for evidence in report.evidence() {
            let summary = printable(&evidence.summary);
            let id = printable(&evidence.id);
            writeln!(self.writer, "{:16}{summary} [{id}]", "")?;
        }
        for gap in report.coverage().gaps() {
            writeln!(self.writer, "{:16}Not analysed: {}", "", explain(gap))?;
        }
        if let (Some(kind), Some(sha256)) = (report.file_type(), report.sha256()) {
            writeln!(self.writer, "{:16}{}, SHA-256 {sha256}", "", kind.name)?;
        }
        Ok(())
    }

    pub(crate) fn summary(&mut self, summary: &Summary) -> io::Result<&mut W> {
        if self.json {
            let line = serde_json::json!({
                "type": "summary",
                "malicious": summary.malicious,
                "needs_review": summary.needs_review,
                "incomplete": summary.incomplete,
                "no_threat_found": summary.no_threat_found,
                "links_not_followed": summary.links_not_followed,
                "rules_loaded": summary.rules,
            });
            writeln!(self.writer, "{line}")?;
            return Ok(&mut self.writer);
        }
        writeln!(
            self.writer,
            "\n{} malicious, {} to review, {} incomplete, {} without threat found.",
            summary.malicious, summary.needs_review, summary.incomplete, summary.no_threat_found
        )?;
        if summary.links_not_followed > 0 {
            writeln!(
                self.writer,
                "Links not followed: {}.",
                summary.links_not_followed
            )?;
        }
        writeln!(self.writer, "Detection rules loaded: {}.", summary.rules)?;
        if summary.builtin_rules {
            writeln!(
                self.writer,
                "Early preview: the built-in rules only know the EICAR test file, not real malware."
            )?;
        }
        Ok(&mut self.writer)
    }
}

fn explain(gap: &Gap) -> String {
    match gap {
        Gap::Unreadable { reason } => format!("the file could not be read ({reason})."),
        Gap::NotARegularFile => "this is not a regular file.".into(),
        Gap::NoRulesLoaded => "no detection rule is loaded.".into(),
        Gap::TimedOut { limit_seconds } => {
            format!("the rules did not finish within {limit_seconds} s.")
        }
        Gap::EngineFailed { reason } => format!("the engine failed ({}).", printable(reason)),
        Gap::ChangedDuringScan => "the file changed during the scan.".into(),
        Gap::ContentNotExtracted => {
            "the compressed or embedded content is not opened yet by this version.".into()
        }
        Gap::PartlyScanned => "only part of the file was scanned.".into(),
    }
}

/// Neutralises characters that could rewrite the terminal or reverse the
/// reading order. File names are chosen by the attacker: with U+202E,
/// `invoice_fdp.exe` is displayed as if it ended in `.pdf`.
fn printable(text: &str) -> String {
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
    }
}
