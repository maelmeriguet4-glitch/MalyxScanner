use malyx_core::Strength;
use tempfile::TempDir;

use super::*;

struct Place {
    folder: TempDir,
    quarantine: Quarantine,
}

impl Place {
    fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let quarantine = Quarantine::new(folder.path().join("data").join("quarantine"));
        Self { folder, quarantine }
    }

    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.folder.path().join(name);
        fs::write(&path, content).unwrap();
        path
    }

    /// The copies that are really in the quarantine folder.
    fn copies(&self) -> Vec<PathBuf> {
        let Ok(folder) = fs::read_dir(&self.quarantine.folder) else {
            return vec![];
        };
        folder
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.file_name().unwrap() != RESTORED)
            .collect()
    }

    fn items(&self) -> Vec<Item> {
        let list = self.quarantine.list().unwrap().into_iter();
        list.filter_map(|stored| match stored {
            Stored::Item(item) => Some(item),
            Stored::Damaged { .. } => None,
        })
        .collect()
    }
}

/// Longer than what is read at once, and not a multiple of the key.
fn content() -> Vec<u8> {
    let mut content = b"This program cannot be run in DOS mode".to_vec();
    content.extend((0..=255).cycle().take((1 << 20) + 12_345));
    content
}

#[test]
fn a_file_goes_away_and_comes_back_the_same() {
    let place = Place::new();
    for content in [content(), vec![], b"a".to_vec()] {
        let path = place.file("file.exe", &content);
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let file = File::options().write(true).open(&path).unwrap();
        file.set_modified(old).unwrap();
        drop(file);
        let reasons = [Evidence {
            id: "rule".into(),
            strength: Strength::Proof,
            summary: "A trap".into(),
            inside: Some("a/b".into()),
        }];

        let added = place.quarantine.add(&path, None, &reasons).unwrap();
        assert!(!path.exists());
        assert!(added.name_is_free);
        assert_eq!(added.other_names, 0);
        assert_eq!(place.items(), std::slice::from_ref(&added.item));
        assert_eq!(added.item.path(), path);
        assert_eq!(added.item.size, content.len() as u64);
        assert_eq!(added.item.reasons, reasons);

        let id = added.item.id.to_uppercase();
        assert_eq!(place.quarantine.restore(&id, None).unwrap(), path);
        assert_eq!(fs::read(&path).unwrap(), content);
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(modified, old);
        assert_eq!(place.copies(), [""; 0].map(PathBuf::from));
    }
}

#[test]
fn a_copy_shows_nothing_of_the_file() {
    let place = Place::new();
    let path = place.file("file.exe", &content());
    place.quarantine.add(&path, None, &[]).unwrap();
    let copy = fs::read(&place.copies()[0]).unwrap();
    let clear = &content()[..16];
    assert!(!copy.windows(clear.len()).any(|bytes| bytes == clear));
}

/// The old version said that the file was in quarantine, and it was not.
#[test]
fn regression_04_a_file_that_remains_is_an_error() {
    let place = Place::new();
    let path = place.file("file.exe", b"malware");
    let moved = place.folder.path().join("moved.exe");
    let result = place.quarantine.add_while(&path, None, &[], || {
        // Windows refuses, because the file is open.
        let replaced = fs::rename(&path, &moved).and_then(|()| fs::write(&path, "other"));
        assert_eq!(replaced.is_ok(), cfg!(unix));
    });
    if cfg!(unix) {
        assert!(matches!(result, Err(QuarantineError::StillThere(_))));
        assert_eq!(fs::read(&path).unwrap(), b"other");
        assert_eq!(fs::read(&moved).unwrap(), b"malware");
        assert_eq!(place.copies().len(), 0);
    } else {
        assert!(result.unwrap().name_is_free);
        assert!(!path.exists());
    }

    assert!(matches!(
        place
            .quarantine
            .add(&place.folder.path().join("no"), None, &[]),
        Err(QuarantineError::Open(_))
    ));
}

/// Windows does not remove a program that is running.
#[cfg(windows)]
#[test]
fn regression_04_a_running_program_is_an_error() {
    let place = Place::new();
    let system = std::env::var_os("SystemRoot").unwrap();
    let path = place.folder.path().join("wait.exe");
    fs::copy(Path::new(&system).join("System32\\ping.exe"), &path).unwrap();
    let mut program = std::process::Command::new(&path)
        .args(["-n", "60", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let result = place.quarantine.add(&path, None, &[]);
    assert!(result.is_err(), "{result:?}");
    assert!(path.exists());
    assert_eq!(place.copies().len(), 0);

    program.kill().unwrap();
    program.wait().unwrap();
    place.quarantine.add(&path, None, &[]).unwrap();
    assert!(!path.exists());
}

/// The old version destroyed the file at the other end of the link.
#[test]
fn regression_06_a_link_is_refused() {
    let place = Place::new();
    let target = place.file("target.txt", b"precious");
    let link = place.folder.path().join("link.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&target, &link).unwrap();

    for path in [&link, place.folder.path()] {
        let result = place.quarantine.add(path, None, &[]);
        assert!(matches!(result, Err(QuarantineError::Open(_))));
    }
    assert_eq!(fs::read(&target).unwrap(), b"precious");
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(place.copies().len(), 0);
}

#[test]
fn regression_07_restoring_never_replaces_a_file() {
    let place = Place::new();
    let path = place.file("report.doc", b"infected");
    let id = place.quarantine.add(&path, None, &[]).unwrap().item.id;
    place.file("report.doc", b"new work");
    let result = place.quarantine.restore(&id, None);
    assert!(matches!(result, Err(QuarantineError::AlreadyExists(there)) if there == path));
    assert_eq!(fs::read(&path).unwrap(), b"new work");

    let other = place.folder.path().join("other");
    assert!(matches!(
        place.quarantine.restore(&id, Some(&other)),
        Err(QuarantineError::Restore { .. })
    ));
    fs::create_dir(&other).unwrap();
    let restored = place.quarantine.restore(&id, Some(&other)).unwrap();
    assert_eq!(restored, other.join("report.doc"));
    assert_eq!(fs::read(restored).unwrap(), b"infected");
}

/// Without this mark, Windows opens a dangerous file without any question.
#[cfg(windows)]
#[test]
fn regression_31_a_file_still_comes_from_internet() {
    let place = Place::new();
    let path = place.file("setup.exe", b"program");
    let mark = b"[ZoneTransfer]\r\nZoneId=3\r\n";
    fs::write(origin_of(&path), mark).unwrap();
    let id = place.quarantine.add(&path, None, &[]).unwrap().item.id;
    place.quarantine.restore(&id, None).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"program");
    assert_eq!(fs::read(origin_of(&path)).unwrap(), mark);
}

#[test]
fn only_the_content_that_was_scanned_is_accepted() {
    let place = Place::new();
    let path = place.file("file", b"new content");
    let sha256 = "0".repeat(64);
    let result = place.quarantine.add(&path, Some(&sha256), &[]);
    assert!(matches!(result, Err(QuarantineError::Changed)));
    assert!(path.exists());
    assert_eq!(place.copies().len(), 0);

    let sha256 = storage::hexadecimal(&<sha2::Sha256 as sha2::Digest>::digest(b"new content"));
    place.quarantine.add(&path, Some(&sha256), &[]).unwrap();
    assert!(!path.exists());
}

#[test]
fn a_damaged_copy_is_displayed_and_never_restored() {
    let place = Place::new();
    let path = place.file("file", &content());
    let id = place.quarantine.add(&path, None, &[]).unwrap().item.id;
    let copy = place.copies().remove(0);
    let good = fs::read(&copy).unwrap();

    let mut changed = good.clone();
    changed[5000] ^= 1;
    fs::write(&copy, &changed).unwrap();
    let result = place.quarantine.restore(&id, None);
    assert!(matches!(result, Err(QuarantineError::Damaged(_))));
    assert!(!path.exists());
    assert!(copy.exists());

    for size in [0, 30, 60, 5000, good.len() - 1] {
        fs::write(&copy, &good[..size]).unwrap();
        let list = place.quarantine.list().unwrap();
        assert!(matches!(&list[..], [Stored::Damaged { id: name, .. }] if *name == id));
        assert!(place.quarantine.restore(&id, None).is_err());
        assert!(!path.exists());
    }

    place.quarantine.delete(&id).unwrap();
    assert_eq!(place.copies().len(), 0);
}

#[test]
fn an_identifier_is_never_a_path() {
    let place = Place::new();
    assert_eq!(place.quarantine.list().unwrap().len(), 0);
    place.file("precious.quarantine", b"");
    let path = place.file("file", b"content");
    place.quarantine.add(&path, None, &[]).unwrap();
    for id in ["", "../../precious", "0000000g", "00000000", "é000000"] {
        assert!(matches!(
            place.quarantine.delete(id),
            Err(QuarantineError::Unknown(_))
        ));
    }
    assert_eq!(place.items().len(), 1);
}

#[test]
fn another_name_of_the_file_is_told() {
    let place = Place::new();
    let path = place.file("file", b"content");
    fs::hard_link(&path, place.folder.path().join("again")).unwrap();
    let added = place.quarantine.add(&path, None, &[]).unwrap();
    assert_eq!(added.other_names, 1);
}

#[cfg(unix)]
#[test]
fn names_and_rights_of_linux_are_kept() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let place = Place::new();
    // Not a text in any language.
    let name = std::ffi::OsStr::from_bytes(b"caf\xE9 \xFF.sh");
    let path = place.folder.path().join(name);
    fs::write(&path, "#!/bin/sh").unwrap();
    fs::set_permissions(&path, PermissionsExt::from_mode(0o4751)).unwrap();
    let id = place.quarantine.add(&path, None, &[]).unwrap().item.id;
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&place.copies()[0]), 0o600);
    assert_eq!(mode(&place.quarantine.folder), 0o700);

    place.quarantine.restore(&id, None).unwrap();
    // The right to act as the owner is not given back.
    assert_eq!(mode(&path), 0o751);
}
