//! Runs the real program, as a user would.

#![allow(clippy::unwrap_used)] // Helpers of a test file are tests too.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

fn malyx(folder: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_malyx"))
        .current_dir(folder)
        .args(args)
        .output()
        .unwrap()
}

fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

/// Built in two halves, so that this source file is not itself detected.
fn eicar() -> Vec<u8> {
    [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-".as_bytes(),
        b"STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat()
}

#[test]
fn a_file_without_threat_exits_with_0() {
    let folder = tempfile::tempdir().unwrap();
    fs::write(folder.path().join("note.txt"), "hello").unwrap();
    let output = malyx(folder.path(), &["scan", "note.txt"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(text(&output).starts_with("NO THREAT FOUND note.txt"));
}

#[test]
fn a_missing_file_exits_with_4() {
    let folder = tempfile::tempdir().unwrap();
    let output = malyx(folder.path(), &["scan", "missing.exe"]);
    assert_eq!(output.status.code(), Some(4));
    assert!(text(&output).starts_with("INCOMPLETE"));
}

#[test]
fn an_empty_rule_folder_never_reports_no_threat() {
    let folder = tempfile::tempdir().unwrap();
    fs::create_dir(folder.path().join("rules")).unwrap();
    fs::write(folder.path().join("note.txt"), "hello").unwrap();
    let output = malyx(folder.path(), &["scan", "note.txt", "--rules", "rules"]);
    assert_eq!(output.status.code(), Some(4));
    assert!(text(&output).contains("no detection rule is loaded"));
}

#[test]
fn an_invalid_rule_stops_before_scanning() {
    let folder = tempfile::tempdir().unwrap();
    fs::write(folder.path().join("bad.yar"), "rule {").unwrap();
    let output = malyx(folder.path(), &["scan", ".", "--rules", "."]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(text(&output), "");
}

#[test]
fn a_folder_reports_every_file_and_the_worst_verdict_wins() {
    let folder = tempfile::tempdir().unwrap();
    let deep = folder.path().join("a").join("b");
    fs::create_dir_all(&deep).unwrap();
    fs::write(folder.path().join("note.txt"), "hello").unwrap();
    fs::write(folder.path().join("archive.zip"), b"PK\x03\x04").unwrap();
    // On a Windows computer, the antivirus may refuse or remove this file.
    // The scan must then say "incomplete", never "no threat".
    let sample = deep.join("eicar.com");
    let sample_kept = fs::write(&sample, eicar()).is_ok() && fs::read(&sample).is_ok();

    let output = malyx(folder.path(), &["scan", ".", "--json"]);
    let lines: Vec<Value> = text(&output)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let summary = lines.last().unwrap();
    assert_eq!(summary["type"], "summary");
    assert_eq!(summary["no_threat_found"], 1);
    if sample_kept {
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(lines.len(), 4);
        assert_eq!(summary["malicious"], 1);
        assert_eq!(summary["incomplete"], 1);
    } else {
        assert_eq!(output.status.code(), Some(4));
    }
}

#[cfg(unix)]
#[test]
fn links_inside_folders_are_counted_but_not_followed() {
    let folder = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/", folder.path().join("root")).unwrap();
    let output = malyx(folder.path(), &["scan", "."]);
    assert_eq!(output.status.code(), Some(0));
    assert!(text(&output).contains("Links not followed: 1."));
}
