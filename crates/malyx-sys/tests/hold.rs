//! Checks that Windows refuses to start what was not allowed.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::panic)] // Helpers of a test file are tests too.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::{Command, Stdio};

use malyx_sys::hold::{allow, find, hold, is_held, number, refuse};

/// A small program that every Windows has.
fn program() -> Vec<u8> {
    let system = std::env::var_os("SystemRoot").unwrap();
    fs::read(Path::new(&system).join("System32").join("whoami.exe")).unwrap()
}

/// `None` if Windows refuses.
fn starts(program: &Path) -> Option<bool> {
    match Command::new(program).output() {
        Ok(output) => Some(output.status.success()),
        Err(error) if error.kind() == ErrorKind::PermissionDenied => None,
        Err(error) => panic!("{}: {error}", program.display()),
    }
}

/// As Windows shows them, without the path and the spaces that depend on it.
fn permissions(place: &Path) -> Vec<String> {
    let output = Command::new("icacls").arg(place).output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    let text = text.replace(place.to_str().unwrap(), "");
    text.lines().map(|line| line.trim().to_owned()).collect()
}

#[test]
fn nothing_new_starts_before_it_is_allowed() {
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path();
    let program = program();
    fs::create_dir(root.join("old folder")).unwrap();
    fs::write(root.join("old.exe"), &program).unwrap();
    let before = (permissions(root), permissions(&root.join("old.exe")));

    hold(root).unwrap();
    hold(root).unwrap();
    assert_ne!(permissions(root), before.0);
    // What was there does not change.
    assert_eq!(starts(&root.join("old.exe")), Some(true));
    assert!(!is_held(&root.join("old.exe")).unwrap());

    fs::create_dir_all(root.join("new folder/deep")).unwrap();
    let new = root.join("new.exe");
    let deep = root.join("new folder/deep/é.exe");
    for file in [&new, &deep] {
        fs::write(file, &program).unwrap();
        assert!(is_held(file).unwrap());
        assert_eq!(starts(file), None);
        // Everything else is possible.
        assert_eq!(fs::read(file).unwrap(), program);
        fs::write(file, &program).unwrap();
    }
    // As browsers do at the end of a download.
    let renamed = root.join("renamed.exe");
    fs::rename(&new, &renamed).unwrap();
    assert_eq!(starts(&renamed), None);

    assert!(allow(&renamed).unwrap());
    assert!(!allow(&renamed).unwrap());
    assert_eq!(starts(&renamed), Some(true));
    assert_eq!(permissions(&renamed), before.1);
    // One that comes from elsewhere is held by itself.
    hold(&renamed).unwrap();
    assert_eq!(starts(&renamed), None);
    assert!(allow(&renamed).unwrap());
    assert_eq!(permissions(&renamed), before.1);
    hold(&renamed).unwrap();
    refuse(&renamed).unwrap();
    assert!(!allow(&renamed).unwrap());
    assert_eq!(starts(&renamed), None);
    assert_eq!(starts(&deep), None);

    for place in [
        root,
        &root.join("new folder"),
        &root.join("new folder/deep"),
    ] {
        assert!(allow(place).unwrap());
    }
    assert_eq!(permissions(root), before.0);
    let last = root.join("new folder/deep/last.exe");
    fs::write(&last, &program).unwrap();
    assert_eq!(starts(&last), Some(true));
    fs::remove_file(&deep).unwrap();
}

#[test]
fn a_file_is_found_where_it_went() {
    let folder = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    hold(folder.path()).unwrap();
    let (old, new) = (folder.path().join("a é.exe"), other.path().join("b é.exe"));
    fs::write(&old, program()).unwrap();
    let number = number(&old).unwrap();
    assert_eq!(
        find(folder.path(), number).unwrap().file_name(),
        old.file_name()
    );
    fs::rename(&old, &new).unwrap();
    let found = find(folder.path(), number).unwrap();
    assert_eq!(
        fs::canonicalize(&found).unwrap(),
        fs::canonicalize(&new).unwrap()
    );
    assert!(!found.to_str().unwrap().starts_with(r"\\?\"), "{found:?}");
    // It keeps its permissions with it.
    assert_eq!(starts(&found), None);
    assert!(allow(&found).unwrap());
    assert_eq!(starts(&new), Some(true));
    fs::remove_file(&new).unwrap();
    assert!(find(folder.path(), number).is_err());
}

/// A double click starts a script like a program, but some programs only read it.
/// The documentation must say the same.
#[test]
fn a_script_is_held_too_unless_a_program_reads_it() {
    use std::os::windows::process::CommandExt;

    let folder = tempfile::tempdir().unwrap();
    let root = folder.path();
    hold(root).unwrap();
    let trace = root.join("trace");
    let script = root.join("script.cmd");
    fs::write(&script, format!("@echo x> \"{}\"", trace.display())).unwrap();
    let has_run = |command: &mut Command| {
        let output = command.stdin(Stdio::null()).output().unwrap();
        let has_run = fs::remove_file(&trace).is_ok();
        println!("{command:?}: {has_run}, {output:?}");
        has_run
    };
    let mut double_click = Command::new("powershell");
    let action = "Start-Process -Wait -FilePath $env:FILE";
    double_click.args(["-NoProfile", "-Command", action]);
    double_click.env("FILE", &script);
    assert!(!has_run(&mut double_click));
    let mut typed = Command::new("cmd");
    typed.args(["/d", "/c"]).raw_arg(&script);
    assert!(has_run(&mut typed));

    allow(&script).unwrap();
    assert!(has_run(&mut double_click));
}
