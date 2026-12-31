//! Puts files in quarantine and gives them back, as a user would.

#![allow(clippy::unwrap_used)] // Helpers of a test file are tests too.

use std::fs;
use std::path::Path;
use std::process::Command;

/// Runs the program, checks its exit code, and gives everything that it wrote.
fn malyx(folder: &Path, args: &[&str], code: i32) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_malyx"))
        .current_dir(folder)
        .args(args)
        // Where the quarantine is.
        .env("LOCALAPPDATA", folder)
        .env("XDG_DATA_HOME", folder)
        .output()
        .unwrap();
    let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
    assert_eq!(output.status.code(), Some(code), "{text}");
    text
}

/// Built in two halves, so that this source file is not itself detected.
fn eicar() -> Vec<u8> {
    [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-".as_bytes(),
        b"STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat()
}

/// The identifier that follows this word.
fn id_after(text: &str, word: &str) -> String {
    let (_, after) = text.split_once(word).unwrap();
    after.chars().take(8).collect()
}

#[test]
fn a_scan_puts_only_malicious_files_in_quarantine() {
    let folder = tempfile::tempdir().unwrap();
    let files = folder.path().join("files");
    fs::create_dir(&files).unwrap();
    fs::write(files.join("eicar.com"), eicar()).unwrap();
    fs::write(files.join("invoice.pdf.exe"), "only a strange name").unwrap();
    fs::write(files.join("note.txt"), "hello").unwrap();

    malyx(folder.path(), &["scan", "files"], 1);
    assert!(files.join("eicar.com").exists());

    let text = malyx(folder.path(), &["scan", "--quarantine", "files"], 1);
    assert!(!files.join("eicar.com").exists(), "{text}");
    assert!(files.join("invoice.pdf.exe").exists());
    assert!(files.join("note.txt").exists());
    let id = id_after(&text, "Quarantine: in quarantine, as ");

    let list = malyx(folder.path(), &["quarantine", "list"], 0);
    assert!(list.contains(&id) && list.contains("eicar.com"), "{list}");
    assert!(list.contains("EICAR"), "{list}");
    // The copy is not malware any more.
    malyx(folder.path(), &["scan", "malyx"], 0);

    malyx(folder.path(), &["quarantine", "restore", &id], 0);
    assert_eq!(fs::read(files.join("eicar.com")).unwrap(), eicar());
    let list = malyx(folder.path(), &["quarantine", "list"], 0);
    assert!(list.contains("Nothing is in quarantine"), "{list}");

    // Otherwise, a false alarm could never be corrected.
    let args = ["scan", "--quarantine", "files"];
    let text = malyx(folder.path(), &args, 1);
    assert!(text.contains("already restored"), "{text}");
    assert!(files.join("eicar.com").exists());

    malyx(folder.path(), &["quarantine", "add", "files/eicar.com"], 0);
    fs::write(files.join("again.com"), eicar()).unwrap();
    let args = ["scan", "--quarantine", "--json", "files"];
    let text = malyx(folder.path(), &args, 1);
    assert!(!files.join("again.com").exists());
    let mut lines = text.lines();
    let line = lines.find(|line| line.contains(r#""type":"quarantine""#));
    let id = id_after(line.unwrap(), r#""id":""#);
    malyx(folder.path(), &["quarantine", "delete", &id], 0);
    malyx(folder.path(), &["quarantine", "restore", &id], 2);
}

#[test]
fn a_person_can_choose_a_file() {
    let folder = tempfile::tempdir().unwrap();
    fs::write(folder.path().join("one"), "1").unwrap();
    fs::write(folder.path().join("two"), "2").unwrap();
    let text = malyx(
        folder.path(),
        &["quarantine", "add", "one", "missing", "two"],
        2,
    );
    assert!(
        text.contains("missing: the file could not be opened"),
        "{text}"
    );
    assert_eq!(text.matches("in quarantine, as").count(), 2);
    assert!(!folder.path().join("one").exists());
    assert!(!folder.path().join("two").exists());
}
