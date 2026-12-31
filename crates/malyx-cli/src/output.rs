use std::io::{self, Write};
use std::path::Path;

use malyx_core::{Report, Signature, Verdict, printable};
use malyx_service::Added;
use malyx_update::date;
use malyx_worker::{Attempts, Isolation};

use crate::quarantine;
use crate::sarif::Sarif;
use crate::update;

/// How results are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Text,
    /// One object per line.
    Json,
    /// One document, written at the end.
    Sarif,
}

/// Totals of a scan.
pub(crate) struct Summary {
    pub(crate) malicious: usize,
    pub(crate) needs_review: usize,
    pub(crate) incomplete: usize,
    pub(crate) no_threat_found: usize,
    pub(crate) links_not_followed: usize,
    rules: usize,
    known: usize,
    /// In seconds since 1970.
    last_update: Option<u64>,
    builtin_rules: bool,
    isolation: Isolation,
}

impl Summary {
    pub(crate) fn new(
        rules: usize,
        known: usize,
        last_update: Option<u64>,
        builtin_rules: bool,
        isolation: Isolation,
    ) -> Self {
        Self {
            malicious: 0,
            needs_review: 0,
            incomplete: 0,
            no_threat_found: 0,
            links_not_followed: 0,
            rules,
            known,
            last_update,
            builtin_rules,
            isolation,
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

/// Writes reports.
pub(crate) struct Output<W> {
    writer: W,
    format: Format,
    sarif: Sarif,
}

impl<W: Write> Output<W> {
    pub(crate) fn new(writer: W, format: Format) -> Self {
        Self {
            writer,
            format,
            sarif: Sarif::default(),
        }
    }

    pub(crate) fn report(&mut self, report: &Report) -> io::Result<()> {
        match self.format {
            Format::Text => {}
            Format::Json => {
                let line = serde_json::json!({ "type": "file", "report": report });
                return writeln!(self.writer, "{line}");
            }
            Format::Sarif => {
                self.sarif.add(report);
                return Ok(());
            }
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
            if let Some(inside) = &evidence.inside {
                writeln!(self.writer, "{:18}in {}", "", printable(inside))?;
            }
        }
        for gap in report.coverage().gaps() {
            writeln!(self.writer, "{:16}Not analysed: {}", "", gap)?;
        }
        if let (Some(kind), Some(sha256)) = (report.file_type(), report.sha256()) {
            let kind = printable(&kind.name);
            let sha256 = printable(sha256);
            let inside = match report.coverage().files_inside() {
                0 => String::new(),
                1 => ", 1 file inside".into(),
                count => format!(", {count} files inside"),
            };
            writeln!(self.writer, "{:16}{kind}{inside}, SHA-256 {sha256}", "")?;
        }
        if let Some(signature) = report.signature() {
            writeln!(self.writer, "{:16}{}", "", describe(signature))?;
        }
        Ok(())
    }

    /// Writes something else, only for people.
    pub(crate) fn line(&mut self, text: &str) -> io::Result<()> {
        writeln!(self.writer, "{text}")?;
        self.writer.flush()
    }

    /// Tells what became of a malicious file.
    pub(crate) fn quarantined(
        &mut self,
        path: &Path,
        result: &Result<Added, String>,
    ) -> io::Result<()> {
        if self.format == Format::Json {
            let line = serde_json::json!({
                "type": "quarantine",
                "path": path.to_string_lossy(),
                "id": result.as_ref().ok().map(|added| &added.item.id),
                "name_is_free": result.as_ref().is_ok_and(|added| added.name_is_free),
                "other_names": result.as_ref().ok().map(|added| added.other_names),
                "error": result.as_ref().err(),
            });
            return writeln!(self.writer, "{line}");
        }
        let text = match result {
            Ok(added) => quarantine::describe(added),
            Err(error) => printable(error),
        };
        writeln!(self.writer, "{:16}Quarantine: {text}", "")
    }

    pub(crate) fn summary(&mut self, summary: &Summary) -> io::Result<&mut W> {
        if self.format == Format::Sarif {
            writeln!(self.writer, "{}", self.sarif.document())?;
            return Ok(&mut self.writer);
        }
        if self.format == Format::Json {
            let line = serde_json::json!({
                "type": "summary",
                "malicious": summary.malicious,
                "needs_review": summary.needs_review,
                "incomplete": summary.incomplete,
                "no_threat_found": summary.no_threat_found,
                "links_not_followed": summary.links_not_followed,
                "rules_loaded": summary.rules,
                "known_malware_loaded": summary.known,
                "last_update": summary.last_update.map(date),
                "isolation": summary.isolation,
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
        if summary.known > 0 {
            writeln!(self.writer, "Known malware loaded: {}.", summary.known)?;
        }
        if let Some(created) = summary.last_update {
            let advice = update::age(created).map(|advice| format!(" {advice}"));
            let advice = advice.unwrap_or_default();
            writeln!(self.writer, "Last update: {}.{advice}", date(created))?;
        }
        if !summary.isolation.missing.is_empty() {
            writeln!(
                self.writer,
                "This computer does not offer every protection: {} is missing.",
                summary.isolation.missing.join(", ")
            )?;
        }
        if summary.builtin_rules {
            writeln!(
                self.writer,
                "Early preview: these rules know very few malware. Keep your usual antivirus."
            )?;
        }
        Ok(&mut self.writer)
    }
}

/// Writes the result of `malyx self-test`.
pub(crate) fn self_test(
    writer: &mut impl Write,
    isolation: &Isolation,
    attempts: Attempts,
) -> io::Result<()> {
    writeln!(writer, "Protections of the process that opens files:")?;
    for name in &isolation.active {
        writeln!(writer, "  active    {name}")?;
    }
    for name in &isolation.missing {
        writeln!(writer, "  MISSING   {name}")?;
    }
    writeln!(writer, "What it tried to do just now, on this computer:")?;
    for (what, worked) in [
        ("read a file of the user", attempts.read_a_file),
        ("create a file", attempts.created_a_file),
        ("use the network", attempts.used_the_network),
        ("start a program", attempts.started_a_program),
        ("exceed its memory limit", attempts.exceeded_the_memory),
    ] {
        let result = if worked { "ALLOWED" } else { "refused" };
        writeln!(writer, "  {result}   {what}")?;
    }
    writeln!(
        writer,
        "{}",
        if attempts.all_refused() {
            "The isolation works."
        } else {
            "THE ISOLATION DOES NOT WORK. Please report it."
        }
    )
}

fn describe(signature: &Signature) -> String {
    match signature {
        Signature::Valid { signer } => format!("Signed by {}.", printable(signer)),
        Signature::Altered => "Broken signature: the file was modified after signing.".into(),
        Signature::Untrusted { reason } => {
            format!(
                "Signature not trusted by this computer: {}",
                printable(reason)
            )
        }
        Signature::Unsigned => "Not signed.".into(),
    }
}
