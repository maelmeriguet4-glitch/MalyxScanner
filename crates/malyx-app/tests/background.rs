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

fn start(folder: &Path, argument: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_malyx-app"))
        .arg(argument)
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
    let mut process = start(folder.path(), "background");
    let watched = |count: usize| {
        let status = background.status();
        status.is_some_and(|status| {
            let is_missing = status.folders.iter().any(|one| one.missing.is_some());
            status.folders.len() == count && !is_missing
        })
    };
    wait("the first folder is not watched", || watched(1));

    // There is only one.
    let mut other = start(folder.path(), "background");
    wait("two processes watch", || {
        other.try_wait().unwrap().is_some()
    });

    let quarantine = Quarantine::new(folder.path().join("malyx").join("quarantine"));
    fs::write(first.join("a.com"), eicar()).unwrap();
    wait("a.com is not in quarantine", || {
        quarantine.list().unwrap().len() == 1
    });
    // The copy is complete before the file is removed.
    wait("a.com is still there", || !first.join("a.com").exists());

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

/// What an installer does.
#[test]
fn the_watch_stops_while_the_program_is_replaced() {
    let folder = tempfile::tempdir().unwrap();
    let watched = folder.path().join("watched");
    fs::create_dir(&watched).unwrap();
    let background = Background::new(folder.path().join("malyx"));
    let settings = Settings {
        watch: true,
        folders: vec![watched],
        ..Settings::default()
    };
    settings.save(&background.settings()).unwrap();
    let mut process = start(folder.path(), "background");
    wait("nothing is watched", || {
        background.status().is_some_and(|s| !s.folders.is_empty())
    });

    let mut pause = start(folder.path(), "pause");
    wait("the pause does not end", || {
        pause.try_wait().unwrap().is_some()
    });
    assert!(pause.wait().unwrap().success());
    assert!(process.wait().unwrap().success());
    assert!(!background.is_locked("background"));
    // Not even if the computer starts it.
    assert!(start(folder.path(), "background").wait().unwrap().success());

    background.resume().unwrap();
    let mut process = start(folder.path(), "background");
    wait("nothing is watched after", || background.status().is_some());
    background.pause().unwrap();
    assert!(process.wait().unwrap().success());
}

/// The packages of Linux replace the program while it runs.
#[cfg(target_os = "linux")]
#[test]
fn the_new_version_continues_the_watch() {
    let folder = tempfile::tempdir().unwrap();
    let watched = folder.path().join("watched");
    fs::create_dir(&watched).unwrap();
    let background = Background::new(folder.path().join("malyx"));
    let mut settings = Settings {
        watch: true,
        folders: vec![watched.clone()],
        ..Settings::default()
    };
    settings.save(&background.settings()).unwrap();
    let _window = background.lock("window").unwrap().unwrap();
    let (program, new) = (folder.path().join("app"), folder.path().join("new"));
    fs::copy(env!("CARGO_BIN_EXE_malyx-app"), &program).unwrap();
    fs::copy(&program, &new).unwrap();
    let mut old = Command::new(&program)
        .arg("background")
        .env("XDG_DATA_HOME", folder.path())
        .spawn()
        .unwrap();
    let is_ready = || background.status().is_some_and(|s| !s.folders.is_empty());
    wait("nothing is watched", is_ready);

    fs::rename(&new, &program).unwrap();
    wait("the old version does not stop", || {
        old.try_wait().unwrap().is_some()
    });
    wait("the new version does not start", is_ready);
    fs::write(watched.join("a.com"), eicar()).unwrap();
    let quarantine = Quarantine::new(folder.path().join("malyx").join("quarantine"));
    wait("a.com is not in quarantine", || {
        quarantine.list().unwrap().len() == 1
    });

    settings.watch = false;
    settings.save(&background.settings()).unwrap();
    wait("the new version does not stop", || {
        !background.is_locked("background")
    });
}

/// The watch prevents the start of new files, but it leaves nothing behind.
#[cfg(windows)]
#[test]
fn nothing_is_held_after_the_watch() {
    let folder = tempfile::tempdir().unwrap();
    let watched = folder.path().join("watched");
    fs::create_dir(&watched).unwrap();
    let background = Background::new(folder.path().join("malyx"));
    let mut settings = Settings {
        watch: true,
        folders: vec![watched.clone()],
        ..Settings::default()
    };
    settings.save(&background.settings()).unwrap();
    let system = std::env::var_os("SystemRoot").unwrap();
    let program = Path::new(&system).join("System32").join("whoami.exe");
    let new = |name: &str| {
        let path = watched.join(name);
        fs::copy(&program, &path).unwrap();
        path
    };
    let starts = |path: &Path| Command::new(path).output().is_ok();
    let is_ready = || background.status().is_some_and(|s| !s.folders.is_empty());

    let mut process = start(folder.path(), "background");
    wait("nothing is watched", is_ready);
    assert_eq!(background.status().unwrap().folders[0].not_held, None);
    let first = new("first.exe");
    assert!(!starts(&first));
    wait("it never starts", || starts(&first));

    // Stopped by force: this protects until someone looks at it.
    process.kill().unwrap();
    process.wait().unwrap();
    let second = new("second.exe");
    assert!(!starts(&second));
    background.release().unwrap();
    assert!(starts(&second));
    assert!(starts(&new("third.exe")));

    let mut process = start(folder.path(), "background");
    wait("nothing is watched again", is_ready);
    assert!(!starts(&new("fourth.exe")));
    settings.watch = false;
    settings.save(&background.settings()).unwrap();
    wait("it does not stop", || process.try_wait().unwrap().is_some());
    assert!(starts(&watched.join("fourth.exe")));
    assert!(starts(&new("fifth.exe")));
}
