//! Watches a folder with the real program, as a user would.

#![allow(clippy::unwrap_used)] // Helpers of a test file are tests too.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

fn malyx(folder: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_malyx"));
    command
        .current_dir(folder)
        .args(args)
        .env("LOCALAPPDATA", folder)
        .env("XDG_DATA_HOME", folder);
    command
}

/// Stopped at the end of the test, even if it fails.
struct Running(Child, Receiver<String>);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Running {
    fn start(command: &mut Command) -> Self {
        let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            lines
                .map_while(Result::ok)
                .try_for_each(|line| sender.send(line))
        });
        Self(child, receiver)
    }

    /// Waits for a line that contains this text.
    fn wait_for(&self, text: &str) -> String {
        let next = || self.1.recv_timeout(Duration::from_secs(60)).ok();
        std::iter::from_fn(next)
            .inspect(|line| println!("{line}"))
            .find(|line| line.contains(text))
            .unwrap()
    }
}

#[test]
fn malware_that_arrives_is_put_in_quarantine() {
    let folder = tempfile::tempdir().unwrap();
    let downloads = folder.path().join("downloads");
    fs::create_dir(&downloads).unwrap();
    fs::write(downloads.join("old.txt"), "hello").unwrap();
    let args = ["watch", "--quarantine", "downloads", "missing"];
    let watch = Running::start(&mut malyx(folder.path(), &args));
    let line = watch.wait_for("downloads");
    assert!(line.contains("not scanned (1)"), "{line}");
    watch.wait_for("NOT WATCHED");

    fs::write(downloads.join("note.txt"), "hello").unwrap();
    // Built in two halves, so that this source file is not itself detected.
    let eicar = [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-".as_bytes(),
        b"STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ];
    fs::write(downloads.join("eicar.com"), eicar.concat()).unwrap();
    let line = watch.wait_for("MALICIOUS");
    assert!(line.contains("eicar.com"), "{line}");
    watch.wait_for("in quarantine, as");
    assert!(!downloads.join("eicar.com").exists());
    assert!(downloads.join("note.txt").exists());
    drop(watch);

    let history = malyx(folder.path(), &["history"]).output().unwrap();
    let history = String::from_utf8(history.stdout).unwrap();
    assert!(history.contains("MALICIOUS"), "{history}");
    assert!(history.contains("Put in quarantine as"), "{history}");
    assert!(!history.contains("note.txt"), "{history}");
}
