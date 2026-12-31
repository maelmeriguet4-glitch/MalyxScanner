//! Runs the real program, as a user would.

#![allow(clippy::unwrap_used)] // Helpers of a test file are tests too.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

fn malyx(folder: &Path, args: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_malyx"))
        .current_dir(folder)
        .args(args)
        // An update installed on this computer would change the results.
        .env("LOCALAPPDATA", folder)
        .env("XDG_DATA_HOME", folder)
        .output()
        .unwrap();
    // Only displayed if the test fails.
    print!("{}", String::from_utf8_lossy(&output.stderr));
    output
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

/// Some automatic tasks of Linux run like this.
#[cfg(unix)]
#[test]
fn a_user_without_a_folder_can_scan() {
    let folder = tempfile::tempdir().unwrap();
    fs::write(folder.path().join("note.txt"), "hello").unwrap();
    for home in [None, Some("/dev/null"), Some("/missing")] {
        let mut scan = Command::new(env!("CARGO_BIN_EXE_malyx"));
        scan.current_dir(folder.path()).args(["scan", "note.txt"]);
        scan.env_remove("XDG_DATA_HOME").env_remove("HOME");
        scan.envs(home.map(|home| ("HOME", home)));
        assert_eq!(scan.output().unwrap().status.code(), Some(0), "{home:?}");
    }
}

#[test]
fn malware_inside_an_archive_is_found() {
    let folder = tempfile::tempdir().unwrap();
    let file = fs::File::create(folder.path().join("mail.zip")).unwrap();
    let mut zip = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default();
    zip.start_file("docs/eicar.com", options).unwrap();
    zip.write_all(&eicar()).unwrap();
    zip.finish().unwrap();

    let output = malyx(folder.path(), &["scan", "mail.zip"]);
    assert_eq!(output.status.code(), Some(1));
    let text = text(&output);
    assert!(text.starts_with("MALICIOUS       mail.zip"), "{text}");
    assert!(text.contains("in docs/eicar.com"), "{text}");
    assert!(text.contains("1 file inside"), "{text}");
}

/// The words are cut in two, for the same reason as above.
#[test]
fn trapped_documents_need_a_review() {
    let folder = tempfile::tempdir().unwrap();
    let source = [
        "Attribute VB_Name = \"ThisDocument\"\r\nSub AutoOpen()\r\n",
        "CreateObject(\"WScript",
        ".Shell\").Run \"power",
        "shell calc\"\r\nEnd Sub\r\n",
    ]
    .concat();
    let mut word = cfb::create(folder.path().join("letter.doc")).unwrap();
    word.create_storage_all("Macros/VBA").unwrap();
    word.create_stream("Macros/VBA/ThisDocument")
        .unwrap()
        .write_all(&compressed(source.as_bytes()))
        .unwrap();
    word.flush().unwrap();
    // The word "Launch" is not written in clear.
    let pdf =
        "%PDF-1.7\n1 0 obj << /S /L#61unch /Win << /F <636D642E657865> /P (calc) >> >> endobj";
    fs::write(folder.path().join("invoice.pdf"), pdf).unwrap();

    for (name, rule, place) in [
        ("letter.doc", "malyx_macro_runs_a_program", "in macros.bas"),
        ("invoice.pdf", "malyx_pdf_runs_a_program", "in structure"),
    ] {
        let output = malyx(folder.path(), &["scan", name]);
        assert_eq!(output.status.code(), Some(3));
        let text = text(&output);
        assert!(text.contains(rule), "{text}");
        assert!(text.contains(place), "{text}");
    }
}

/// A macro in the format of Office, but where nothing is really made shorter.
fn compressed(source: &[u8]) -> Vec<u8> {
    let letters: Vec<u8> = source
        .chunks(8)
        .flat_map(|letters| [&[0], letters].concat())
        .collect();
    let header = 0xB000 | u16::try_from(letters.len() - 1).unwrap();
    [&[1][..], &header.to_le_bytes(), &letters].concat()
}

/// Same trap in both files: the second one hides it.
#[test]
fn scripts_are_read_once_decoded() {
    let folder = tempfile::tempdir().unwrap();
    let words = [
        ("vssad", "min dele"),
        ("te shad", "ows & bcdedit /set recovery"),
    ];
    let end = "enabled no";
    let [(a, b), (c, d)] = words;
    fs::write(folder.path().join("plain.vbs"), [a, b, c, d, end].concat()).unwrap();
    let hidden = format!(
        "s = \"{a}\" & \"{b}\" & Chr({}) & \"{}{d}{end}\"",
        't' as u32,
        &c[1..]
    );
    fs::write(folder.path().join("hidden.vbs"), hidden).unwrap();
    for (name, place) in [("plain.vbs", false), ("hidden.vbs", true)] {
        let output = malyx(folder.path(), &["scan", name]);
        assert_eq!(output.status.code(), Some(3), "{name}");
        let text = text(&output);
        // Told once, where it was found first.
        assert_eq!(text.matches("malyx_deletes_backups").count(), 1, "{text}");
        assert_eq!(text.contains("in decoded script"), place, "{text}");
        assert_eq!(text.contains("malyx/hidden-command"), place, "{text}");
        assert!(!text.contains("file inside"), "{text}");
    }
}

#[test]
fn files_of_the_given_list_need_a_review() {
    let folder = tempfile::tempdir().unwrap();
    let content = "This plays the part of a malware that everybody knows.";
    fs::write(folder.path().join("a.txt"), content).unwrap();
    fs::write(folder.path().join("b.txt"), "harmless").unwrap();
    let sha256: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let list = format!("# Seen on a server\n{sha256} Example\n");
    fs::write(folder.path().join("list.txt"), list).unwrap();

    let output = malyx(
        folder.path(),
        &["scan", "--known", "list.txt", "a.txt", "b.txt"],
    );
    assert_eq!(output.status.code(), Some(3));
    let text = text(&output);
    assert!(
        text.contains("In the list that you gave: Example."),
        "{text}"
    );
    assert!(text.contains("NO THREAT FOUND b.txt"), "{text}");
    assert!(text.contains("Known malware loaded: 1."), "{text}");
}

#[test]
fn a_wrong_list_is_an_error() {
    let folder = tempfile::tempdir().unwrap();
    fs::write(folder.path().join("list.txt"), "hello\n").unwrap();
    for list in ["list.txt", "missing.txt"] {
        let output = malyx(folder.path(), &["scan", "--known", list, "list.txt"]);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(text(&output), "");
        assert!(String::from_utf8_lossy(&output.stderr).contains(list));
    }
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

#[test]
fn the_process_that_opens_files_has_no_right() {
    let folder = tempfile::tempdir().unwrap();
    let output = malyx(folder.path(), &["self-test"]);
    let text = text(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert_eq!(text.matches("refused").count(), 5, "{text}");
}

/// A hostile file can stop the analysis process. The file must then be
/// "incomplete", and the next ones must still be scanned.
#[test]
fn a_crash_only_costs_the_result_of_one_file() {
    let folder = tempfile::tempdir().unwrap();
    let rules = folder.path().join("rules");
    let files = folder.path().join("files");
    fs::create_dir(&rules).unwrap();
    fs::create_dir(&files).unwrap();
    // Never ends on the first file, which leaves time to stop the process.
    fs::write(
        rules.join("slow.yar"),
        "rule slow { condition: uint8(0) == 0x31 and for all i in (0..100000000000) : (i >= 0) }",
    )
    .unwrap();
    fs::write(files.join("1"), "1").unwrap();
    fs::write(files.join("2"), "2").unwrap();

    let scan = Command::new(env!("CARGO_BIN_EXE_malyx"))
        .current_dir(folder.path())
        .args(["scan", "files", "--rules", "rules", "--json"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !stop_worker_of(scan.id()) {
        assert!(start.elapsed() < Duration::from_secs(60), "no worker found");
    }
    let output = scan.wait_with_output().unwrap();
    let text = text(&output);
    assert_eq!(output.status.code(), Some(4), "{text}");
    let lines: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        lines[0]["report"]["coverage"]["gaps"][0]["kind"],
        "worker_stopped"
    );
    assert_eq!(lines[1]["report"]["verdict"], "no_threat_found");
}

/// Stops the worker once it is busy with the slow rule.
#[cfg(target_os = "linux")]
fn stop_worker_of(parent: u32) -> bool {
    let children = fs::read_to_string(format!("/proc/{parent}/task/{parent}/children")).unwrap();
    let Some(worker) = children.split_whitespace().next() else {
        return false;
    };
    // Time spent computing, in hundredths of a second.
    let stat = fs::read_to_string(format!("/proc/{worker}/stat")).unwrap();
    let busy: u64 = stat.split(' ').nth(13).unwrap().parse().unwrap();
    busy > 200
        && Command::new("kill")
            .args(["-9", worker])
            .status()
            .unwrap()
            .success()
}

#[cfg(windows)]
fn stop_worker_of(parent: u32) -> bool {
    let script = format!(
        "$w = Get-CimInstance Win32_Process -Filter 'ParentProcessId={parent}'; \
         if ($w -and $w.UserModeTime -gt 20000000) {{ \
         Stop-Process -Force -ErrorAction Stop -Id $w.ProcessId; 'stopped' }}"
    );
    let output = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .unwrap();
    text(&output).contains("stopped")
}

#[test]
fn sarif_lists_what_was_found_and_what_was_not_analysed() {
    let folder = tempfile::tempdir().unwrap();
    fs::write(folder.path().join("invoice.pdf.exe"), "hello").unwrap();
    fs::write(folder.path().join("archive.zip"), b"PK\x03\x04").unwrap();
    let output = malyx(folder.path(), &["scan", ".", "--sarif"]);
    assert_eq!(output.status.code(), Some(3));
    let document: Value = serde_json::from_str(&text(&output)).unwrap();
    let run = &document["runs"][0];
    let result = &run["results"][0];
    assert_eq!(result["ruleId"], "malyx/double-extension");
    assert_eq!(result["level"], "warning");
    assert_eq!(
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "./invoice.pdf.exe"
    );
    let notifications = &run["invocations"][0]["toolExecutionNotifications"];
    assert_eq!(notifications.as_array().unwrap().len(), 1);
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
