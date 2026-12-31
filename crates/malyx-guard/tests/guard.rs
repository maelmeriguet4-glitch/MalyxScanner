//! Real programs that start, or not. This needs the rights of the system:
//! `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo test -p malyx-guard -- --ignored`
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)] // Helpers of a test file are tests too.

use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use malyx_sys::guard::{Line, Word};

struct Guard {
    process: Child,
    place: PathBuf,
}

impl Guard {
    fn start(folder: &Path, patience: u32) -> Self {
        let place = folder.join("guard");
        let process = Command::new(env!("CARGO_BIN_EXE_malyx-guard"))
            .arg(&place)
            .arg(patience.to_string())
            .spawn()
            .unwrap();
        Self { process, place }
    }

    fn line(&self) -> Line {
        let start = Instant::now();
        loop {
            match Line::connect(&self.place) {
                Ok(line) => return line,
                Err(error) => assert!(start.elapsed() < Duration::from_secs(10), "{error}"),
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.process.kill().unwrap();
        self.process.wait().unwrap();
    }
}

fn give(line: &Line, folder: &Path) -> Word {
    let folder = File::open(folder).unwrap();
    line.send(Word::Watch, 7, Some(&folder)).unwrap();
    let answer = line.receive().unwrap().unwrap();
    assert_eq!(answer.number, 7);
    answer.word
}

fn program(place: &Path, text: &str) {
    fs::write(place, text).unwrap();
    fs::set_permissions(place, Permissions::from_mode(0o755)).unwrap();
}

/// Refuses everything that contains `BAD`, and tells how many times it was asked.
fn answer(line: &Line) -> usize {
    let mut count = 0;
    while let Ok(Some(question)) = line.receive() {
        if question.word == Word::Done {
            continue;
        }
        assert_eq!(question.word, Word::Ask);
        count += 1;
        let mut bytes = vec![];
        question.file.unwrap().read_to_end(&mut bytes).unwrap();
        let is_bad = bytes.windows(3).any(|part| part == b"BAD");
        let word = if is_bad { Word::Deny } else { Word::Allow };
        line.send(word, question.number, None).unwrap();
    }
    count
}

fn run(program: &str, words: &[&str], folder: &Path) -> std::io::Result<Output> {
    Command::new(program)
        .args(words)
        .current_dir(folder)
        .output()
}

#[test]
#[ignore = "needs the rights of the system"]
fn nothing_starts_before_the_answer() {
    let folder = tempfile::tempdir().unwrap();
    let guard = Guard::start(folder.path(), 30);
    let watched = folder.path().join("watched");
    fs::create_dir(&watched).unwrap();
    program(&watched.join("good.sh"), "#!/bin/sh\necho good\n");
    program(&watched.join("bad.sh"), "#!/bin/sh\necho BAD\n");
    fs::copy("/bin/true", watched.join("good")).unwrap();
    let mut bytes = fs::read("/bin/true").unwrap();
    bytes.extend(b"BAD");
    fs::write(watched.join("bad"), bytes).unwrap();
    fs::set_permissions(watched.join("bad"), Permissions::from_mode(0o755)).unwrap();

    let line = Arc::new(guard.line());
    assert_eq!(give(&line, &watched), Word::Done);
    let other = Arc::clone(&line);
    let answers = thread::spawn(move || answer(&other));

    let good = watched.join("good.sh");
    let output = run(good.to_str().unwrap(), &[], &watched).unwrap();
    assert_eq!(output.stdout, b"good\n");
    let good = watched.join("good");
    assert!(run(good.to_str().unwrap(), &[], &watched).is_ok());
    for name in ["bad", "bad.sh"] {
        let bad = watched.join(name);
        let error = run(bad.to_str().unwrap(), &[], &watched).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{name}");
    }
    // Not started by the system, but by a program that reads it.
    for words in [["-e", "bad.sh"], ["-e", "./bad.sh"]] {
        let output = run("sh", &words, &watched).unwrap();
        assert!(!output.status.success() && output.stdout.is_empty());
    }
    let output = run("sh", &["good.sh"], &watched).unwrap();
    assert_eq!(output.stdout, b"good\n");
    // Reading is not starting.
    let before = Instant::now();
    let output = run("cat", &["bad.sh"], &watched).unwrap();
    assert_eq!(output.stdout, b"#!/bin/sh\necho BAD\n");
    let output = run("sh", &["-c", "cat < bad.sh; echo 1 > new"], &watched).unwrap();
    assert_eq!(output.stdout, b"#!/bin/sh\necho BAD\n");
    assert_eq!(fs::read(watched.join("new")).unwrap(), b"1\n");
    // A pipe with nobody at the other end.
    assert!(run("mkfifo", &["pipe"], &watched).unwrap().status.success());
    run("timeout", &["1", "cat", "pipe"], &watched).unwrap();
    run("cat", &["bad.sh"], &watched).unwrap();
    assert!(before.elapsed() < Duration::from_secs(10));

    // No longer asked.
    line.send(Word::Leave, 8, Some(&File::open(&watched).unwrap()))
        .unwrap();
    thread::sleep(Duration::from_millis(200));
    assert!(run("sh", &["bad.sh"], &watched).unwrap().status.success());
    line.close();
    // A script is opened by the system, then by the program that reads it.
    assert_eq!(answers.join().unwrap(), 2 + 1 + 1 + 1 + 2 + 1);
}

#[test]
#[ignore = "needs the rights of the system"]
fn everything_starts_when_nobody_answers() {
    let folder = tempfile::tempdir().unwrap();
    let mut guard = Guard::start(folder.path(), 2);
    let watched = folder.path().join("watched");
    fs::create_dir(&watched).unwrap();
    let file = watched.join("a.sh");
    program(&file, "#!/bin/sh\necho a\n");
    let start = || Command::new(&file).output().unwrap().stdout;

    // The watch is too slow.
    let line = guard.line();
    assert_eq!(give(&line, &watched), Word::Done);
    let before = Instant::now();
    assert_eq!(start(), b"a\n");
    assert!(before.elapsed() >= Duration::from_secs(2));
    drop(line);

    // It stops during the question.
    let line = guard.line();
    assert_eq!(give(&line, &watched), Word::Done);
    thread::scope(|scope| {
        let output = scope.spawn(start);
        assert_eq!(line.receive().unwrap().unwrap().word, Word::Ask);
        drop(line);
        assert_eq!(output.join().unwrap(), b"a\n");
    });

    // The service itself stops.
    let line = guard.line();
    assert_eq!(give(&line, &watched), Word::Done);
    thread::scope(|scope| {
        let output = scope.spawn(start);
        assert_eq!(line.receive().unwrap().unwrap().word, Word::Ask);
        guard.process.kill().unwrap();
        assert_eq!(output.join().unwrap(), b"a\n");
        // The answer cannot be written, or nobody reads it.
        while line.receive().is_ok_and(|message| message.is_some()) {}
    });
}

#[test]
#[ignore = "needs the rights of the system"]
fn only_the_folders_of_the_user_can_be_watched() {
    let folder = tempfile::tempdir().unwrap();
    let guard = Guard::start(folder.path(), 30);
    let line = guard.line();
    let other = folder.path().join("other");
    fs::create_dir(&other).unwrap();
    assert_eq!(give(&line, &other), Word::Done);
    chown(&other, Some(12_345), None).unwrap();
    assert_eq!(give(&line, &other), Word::Failed);
    let file = folder.path().join("file");
    fs::write(&file, "").unwrap();
    assert_eq!(give(&line, &file), Word::Failed);
}
