//! The watch in the background, as the window starts it.

#![allow(clippy::unwrap_used)] // Helpers of a test file are tests too.

use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use malyx_service::{Background, Quarantine, Settings};

/// Known by every antivirus, and harmless. In two parts, so that this file is
/// not found by them.
fn eicar() -> String {
    let first = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-";
    format!("{first}STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
}

fn start(folder: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_malyx-app"))
        .arg("background")
        .env("LOCALAPPDATA", folder)
        .env("XDG_DATA_HOME", folder)
        .stdin(Stdio::null())
        .spawn()
        .unwrap()
}

fn wait(what: &str, mut is_done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_done() {
        assert!(start.elapsed() < Duration::from_secs(60), "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_background_watch_follows_the_settings() {
    let folder = tempfile::tempdir().unwrap();
    let (first, second) = (folder.path().join("first"), folder.path().join("second"));
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    let background = Background::new(folder.path().join("malyx"));
    // Otherwise, a window opens when something is found.
    let _window = background.lock("window").unwrap().unwrap();
    let mut settings = Settings {
        watch: true,
        folders: vec![first.clone()],
        ..Settings::default()
    };
    settings.save(&background.settings()).unwrap();
    let mut process = start(folder.path());
    let watched = |count: usize| {
        let status = background.status();
        status.is_some_and(|status| {
            let is_missing = status.folders.iter().any(|one| one.missing.is_some());
            status.folders.len() == count && !is_missing
        })
    };
    wait("the first folder is not watched", || watched(1));

    // There is only one.
    let mut other = start(folder.path());
    wait("two processes watch", || {
        other.try_wait().unwrap().is_some()
    });

    let quarantine = Quarantine::new(folder.path().join("malyx").join("quarantine"));
    fs::write(first.join("a.com"), eicar()).unwrap();
    wait("a.com is not in quarantine", || {
        quarantine.list().unwrap().len() == 1
    });
    assert!(!first.join("a.com").exists());

    settings.folders.push(second.clone());
    settings.save(&background.settings()).unwrap();
    wait("the second folder is not watched", || watched(2));
    fs::write(second.join("b.com"), eicar()).unwrap();
    wait("b.com is not in quarantine", || {
        quarantine.list().unwrap().len() == 2
    });

    settings.watch = false;
    settings.save(&background.settings()).unwrap();
    wait("it does not stop", || process.try_wait().unwrap().is_some());
    assert!(background.status().is_none());
}
