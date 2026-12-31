//! Installs updates signed with the key of the tests, then scans with them.

#![allow(clippy::unwrap_used)] // Helpers of a test file are tests too.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::time::SystemTime;

use malyx_known::Known;
use malyx_rules::RuleFile;
use malyx_update::{Update, date, trial};
use minisign::SecretKeyBox;
use sha2::{Digest, Sha256};

const DAY: u64 = 24 * 60 * 60;

/// Plays the part of a malware that everybody knows.
const MALWARE: &str = "Nobody would write such a sentence in an ordinary file.";

fn malyx(folder: &Path, args: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_malyx"))
        .current_dir(folder)
        .args(args)
        // Where the update is installed.
        .env("LOCALAPPDATA", folder)
        .env("XDG_DATA_HOME", folder)
        .output()
        .unwrap();
    // Only displayed if the test fails.
    print!("{}", String::from_utf8_lossy(&output.stderr));
    output
}

fn installed(folder: &Path) -> std::path::PathBuf {
    folder.join("malyx").join("malyx.update")
}

fn today() -> u64 {
    let time = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    time.unwrap().as_secs()
}

fn rules(source: &str) -> Vec<RuleFile> {
    let file = serde_json::json!([{ "name": "trial.yar", "source": source }]);
    serde_json::from_value(file).unwrap()
}

/// Writes an update that knows [`MALWARE`], signed with the key of the tests.
fn write_update(path: &Path, created: u64, rules: Vec<RuleFile>) {
    let sha256: String = Sha256::digest(MALWARE)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let known = Known::from_text(format!("{sha256} Example\n").as_bytes()).unwrap();
    let content = Update::new(created, rules, known).unwrap().pack().unwrap();
    let key = SecretKeyBox::from_string(trial::SECRET).unwrap();
    let key = key.into_unencrypted_secret_key().unwrap();
    let signature = minisign::sign(None, &key, content.as_slice(), None, None).unwrap();
    let update = Update::seal(content, &signature.into_string()).unwrap();
    fs::write(path, update).unwrap();
}

/// Tries to install the file `a.update`, and checks the exit code.
fn update(folder: &Path, code: i32, message: &str) {
    let output = malyx(folder, &["update", "--from", "a.update"]);
    assert_eq!(output.status.code(), Some(code));
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains(message), "{text}");
}

/// Scans a file with this content, and checks the exit code.
fn scan(folder: &Path, content: &str, code: i32, message: &str) {
    fs::write(folder.join("file.txt"), content).unwrap();
    let output = malyx(folder, &["scan", "file.txt"]);
    assert_eq!(output.status.code(), Some(code));
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains(message), "{text}");
}

#[test]
fn an_update_brings_rules_and_known_malware() {
    let folder = tempfile::tempdir().unwrap();
    let folder = folder.path();
    scan(folder, MALWARE, 0, "NO THREAT FOUND");
    let source =
        r#"rule trial { meta: strength = "proof" strings: $a = "yellow submarine" condition: $a }"#;
    write_update(&folder.join("a.update"), today(), rules(source));
    update(folder, 0, "Rules: 1. Known malware: 1.");
    scan(folder, MALWARE, 1, "Known malware: Example.");
    scan(
        folder,
        "In a yellow submarine",
        1,
        "Matches the rule trial.",
    );
    let last = format!("Last update: {}.\n", date(today()));
    scan(folder, "hello", 0, &last);
    update(folder, 0, "Already up to date.");

    // The rules of the user take the place of those of the update.
    fs::create_dir(folder.join("own")).unwrap();
    fs::write(folder.join("own/a.yar"), "rule own { condition: true }").unwrap();
    let output = malyx(folder, &["scan", "--rules", "own", "file.txt"]);
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn an_update_that_the_project_did_not_sign_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let folder = folder.path();
    let path = folder.join("a.update");
    write_update(&path, today(), malyx_rules::builtin().unwrap());
    let mut bytes = fs::read(&path).unwrap();
    bytes[100] ^= 1;
    fs::write(&path, bytes).unwrap();
    update(folder, 2, "does not come from the Malyx project");
    fs::write(&path, "hello").unwrap();
    update(folder, 2, "this is not an update");
    assert!(!folder.join("malyx").exists());
    scan(folder, MALWARE, 0, "NO THREAT FOUND");
}

#[test]
fn an_older_update_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let folder = folder.path();
    let path = folder.join("a.update");
    write_update(&path, today() - 45 * DAY, malyx_rules::builtin().unwrap());
    update(folder, 0, "Updated");
    scan(folder, "hello", 0, "It is 45 days old: run `malyx update`.");
    write_update(&path, today() - 46 * DAY, malyx_rules::builtin().unwrap());
    update(folder, 2, "before the one that is installed");
    write_update(&path, today() + 2 * DAY, malyx_rules::builtin().unwrap());
    update(folder, 2, "in the future");
    write_update(&path, today(), malyx_rules::builtin().unwrap());
    update(folder, 0, "Updated");
}

#[test]
fn an_update_that_does_not_work_is_not_installed() {
    let folder = tempfile::tempdir().unwrap();
    let folder = folder.path();
    let path = folder.join("a.update");
    write_update(&path, today() - DAY, malyx_rules::builtin().unwrap());
    update(folder, 0, "Updated");
    let before = fs::read(installed(folder)).unwrap();
    write_update(&path, today(), rules("rule trial { condition: unknown }"));
    update(folder, 2, "It may need a newer version of Malyx");
    assert_eq!(fs::read(installed(folder)).unwrap(), before);
    assert_eq!(fs::read_dir(folder.join("malyx")).unwrap().count(), 1);
}

#[test]
fn a_damaged_update_stops_the_scan_until_it_is_replaced() {
    let folder = tempfile::tempdir().unwrap();
    let folder = folder.path();
    write_update(
        &folder.join("a.update"),
        today(),
        malyx_rules::builtin().unwrap(),
    );
    update(folder, 0, "Updated");
    let mut bytes = fs::read(installed(folder)).unwrap();
    bytes[50] ^= 1;
    fs::write(installed(folder), bytes).unwrap();
    scan(folder, "hello", 2, "Run `malyx update` again");
    update(folder, 0, "It is replaced.");
    scan(folder, "hello", 0, "Last update");
}
