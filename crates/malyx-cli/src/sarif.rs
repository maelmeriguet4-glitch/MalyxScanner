//! SARIF 2.1.0, the format that GitHub and code editors use to show results.
//! <https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html>

use std::fmt::Write;
use std::path::Path;

use malyx_core::{Report, Strength};
use serde_json::{Value, json};

use crate::output::{explain, printable};

/// Results kept until the end, because SARIF is a single document.
#[derive(Default)]
pub(crate) struct Sarif {
    results: Vec<Value>,
    notifications: Vec<Value>,
}

impl Sarif {
    pub(crate) fn add(&mut self, report: &Report) {
        let location = json!([{
            "physicalLocation": { "artifactLocation": { "uri": uri(report.path()) } }
        }]);
        for evidence in report.evidence() {
            self.results.push(json!({
                "ruleId": evidence.id,
                "level": match evidence.strength {
                    Strength::Proof => "error",
                    Strength::Hint => "warning",
                },
                "message": { "text": match &evidence.inside {
                    Some(inside) => format!("{}: {}", printable(inside), printable(&evidence.summary)),
                    None => printable(&evidence.summary),
                } },
                "locations": location,
                "partialFingerprints": { "contentSha256/v1": report.sha256().unwrap_or("") },
            }));
        }
        // What was not analysed is not a result, but must stay visible.
        for gap in report.coverage().gaps() {
            self.notifications.push(json!({
                "level": "warning",
                "descriptor": { "id": "malyx/not-analysed" },
                "message": { "text": format!("Not analysed: {}", explain(gap)) },
                "locations": location,
            }));
        }
    }

    pub(crate) fn document(&self) -> Value {
        json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": {
                    "name": "Malyx",
                    "semanticVersion": env!("CARGO_PKG_VERSION"),
                    "informationUri": env!("CARGO_PKG_REPOSITORY"),
                }},
                "invocations": [{
                    "executionSuccessful": true,
                    "toolExecutionNotifications": self.notifications,
                }],
                "results": self.results,
            }],
        })
    }
}

/// Paths are written with `/`, and every unusual character as `%XX`.
fn uri(path: &Path) -> String {
    let mut text = path.to_string_lossy().into_owned();
    if cfg!(windows) {
        text = text.replace('\\', "/");
    }
    let mut uri = String::new();
    if path.is_absolute() {
        // `//server/folder` already holds its two slashes.
        uri.push_str(match (text.starts_with("//"), text.starts_with('/')) {
            (true, _) => "file:",
            (false, true) => "file://",
            (false, false) => "file:///",
        });
        // The letter of a Windows disk keeps its colon.
        if text.as_bytes().get(1) == Some(&b':') {
            uri.extend(text.drain(..2));
        }
    }
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            uri.push(byte.into());
        } else {
            // Writing to a `String` cannot fail.
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_become_valid_addresses() {
        assert_eq!(uri(Path::new("a b/été.txt")), "a%20b/%C3%A9t%C3%A9.txt");
        // Otherwise, `x:` would be read as the name of a protocol.
        assert_eq!(uri(Path::new("x:y")), "x%3Ay");
    }

    #[cfg(unix)]
    #[test]
    fn absolute_paths_become_valid_addresses() {
        assert_eq!(uri(Path::new("/tmp/a#b")), "file:///tmp/a%23b");
    }

    #[cfg(windows)]
    #[test]
    fn absolute_paths_become_valid_addresses() {
        assert_eq!(uri(Path::new(r"C:\a b\c")), "file:///C:/a%20b/c");
        assert_eq!(uri(Path::new(r"\\server\a\b")), "file://server/a/b");
    }
}
