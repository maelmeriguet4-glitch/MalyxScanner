//! Checks what the system tells about a folder.

#![allow(clippy::unwrap_used, clippy::panic)] // Helpers of a test file are tests too.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use malyx_sys::{Change, Changes, is_being_written};

fn watch(folder: &Path) -> (Changes, Receiver<Change>) {
    let (sender, receiver) = mpsc::channel();
    let changes = Changes::watch(folder, move |change| {
        let _ = sender.send(change);
    });
    (changes.unwrap(), receiver)
}

/// Waits until this path is told.
fn expect(receiver: &Receiver<Change>, path: &Path) {
    loop {
        match receiver.recv_timeout(Duration::from_secs(10)) {
            Ok(Change::At(told)) if told == path => return,
            Ok(Change::At(_)) => {}
            other => panic!("{}: {other:?}", path.display()),
        }
    }
}

#[test]
fn everything_new_is_told() {
    let folder = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir_in(folder.path().parent().unwrap()).unwrap();
    let root = folder.path();
    fs::create_dir_all(root.join("old/deep")).unwrap();
    let (changes, receiver) = watch(root);

    let written = |path: PathBuf| {
        fs::write(&path, "content").unwrap();
        expect(&receiver, &path);
    };
    written(root.join("é à.txt"));
    written(root.join("é à.txt"));
    written(root.join("old/deep/file"));

    fs::rename(root.join("old/deep/file"), root.join("moved")).unwrap();
    expect(&receiver, &root.join("moved"));

    // A folder that comes with everything inside, then changes.
    fs::create_dir_all(outside.path().join("new/deep")).unwrap();
    fs::rename(outside.path().join("new"), root.join("new")).unwrap();
    expect(&receiver, &root.join("new"));
    written(root.join("new/deep/file"));

    // Then a folder that changes its place.
    fs::rename(root.join("new"), root.join("newer")).unwrap();
    expect(&receiver, &root.join("newer"));
    written(root.join("newer/deep/other"));

    // Nothing more is told after the end.
    drop(changes);
    let ended = || receiver.recv().is_err();
    assert!((0..1000).any(|_| ended()));
}

#[test]
fn a_folder_that_goes_away_is_told() {
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path().join("root");
    assert!(Changes::watch(&root, |_| ()).is_err());
    fs::create_dir(&root).unwrap();
    let (_changes, receiver) = watch(&root);
    fs::remove_dir(&root).unwrap();
    loop {
        match receiver.recv_timeout(Duration::from_secs(10)).unwrap() {
            Change::Stopped(_) => break,
            Change::At(_) | Change::Lost => {}
        }
    }
}

#[test]
fn a_file_that_is_being_written_is_known() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("file");
    assert!(!is_being_written(&path));
    let mut file = File::create(&path).unwrap();
    file.write_all(b"begin").unwrap();
    assert!(is_being_written(&path));
    drop(file);
    assert!(!is_being_written(&path));
    let reader = File::open(&path).unwrap();
    assert!(!is_being_written(&path));
    drop(reader);
}
