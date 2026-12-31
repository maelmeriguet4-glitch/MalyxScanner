//! Prevents the start of the files that are not scanned yet.

use std::io;
use std::path::{Path, PathBuf};

use malyx_core::{Report, Verdict};
use walkdir::WalkDir;

use crate::Quarantine;

/// What the system offers. The tests have their own.
///
/// Windows looks at the permissions of the files, so the watch changes them. Linux
/// asks before each start, so only the folders matter.
pub(super) trait Hold: Send {
    /// Nobody can start the files that will arrive in this folder before the end
    /// of their scan.
    fn hold_folder(&self, folder: &Path) -> io::Result<()>;

    /// Cancels it, for the files that will arrive.
    fn release_folder(&self, folder: &Path) -> io::Result<()>;

    /// Nobody can start this file for now.
    fn hold_file(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    /// Cancels it.
    fn allow_file(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    /// Nobody can start this file, even after [`Hold::allow_file`].
    fn refuse_file(&self, _: &Path) -> io::Result<()> {
        Ok(())
    }

    /// What stays the same when a held file goes elsewhere on the same drive.
    /// `None` if it cannot be held there.
    fn number(&self, _: &Path) -> Option<u64> {
        None
    }

    /// Where it is now, on the same drive as this folder.
    fn find(&self, _folder: &Path, _number: u64) -> io::Result<PathBuf> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// What this needs has just started, or stopped: every folder must be held
    /// again.
    fn has_changed(&mut self) -> bool {
        false
    }
}

#[cfg(windows)]
pub(super) struct Permissions;

#[cfg(windows)]
impl Hold for Permissions {
    fn hold_folder(&self, folder: &Path) -> io::Result<()> {
        malyx_sys::hold::hold(folder)
    }

    fn release_folder(&self, folder: &Path) -> io::Result<()> {
        malyx_sys::hold::allow(folder).map(|_| ())
    }

    fn hold_file(&self, file: &Path) -> io::Result<()> {
        malyx_sys::hold::hold(file)
    }

    fn allow_file(&self, file: &Path) -> io::Result<()> {
        malyx_sys::hold::allow(file).map(|_| ())
    }

    fn refuse_file(&self, file: &Path) -> io::Result<()> {
        malyx_sys::hold::refuse(file)
    }

    fn number(&self, file: &Path) -> Option<u64> {
        malyx_sys::hold::number(file).ok()
    }

    fn find(&self, folder: &Path, number: u64) -> io::Result<PathBuf> {
        malyx_sys::hold::find(folder, number)
    }
}

/// A malicious file cannot start, unless this quarantine gave it back.
pub(super) fn can_start(report: &Report, trusted: &Quarantine) -> bool {
    let is_trusted = |sha256| trusted.was_restored(sha256);
    report.verdict() != Verdict::Malicious || report.sha256().is_some_and(is_trusted)
}

/// This folder, and those that are inside. Links are not followed, unless this
/// folder is one.
pub(super) fn folders(root: &Path) -> impl Iterator<Item = PathBuf> {
    let entries = WalkDir::new(root).into_iter();
    let folders = entries.filter_entry(|entry| {
        let is_root = entry.depth() == 0 && entry.path().is_dir();
        is_root || entry.file_type().is_dir()
    });
    folders.flatten().map(walkdir::DirEntry::into_path)
}

/// Same as [`release_with`], when there is no watch. On Linux, nothing lasts after
/// a watch.
pub(crate) fn release(root: &Path) {
    #[cfg(windows)]
    release_with(&Permissions, root);
    #[cfg(not(windows))]
    let _ = root;
}

/// Everything that waits in this folder can be started, scanned or not. Only what
/// is malicious stays as it is.
pub(super) fn release_with(system: &dyn Hold, root: &Path) {
    // A folder comes before what it contains: what is created meanwhile is free.
    for entry in WalkDir::new(root).into_iter().flatten() {
        // It may have gone away, or belong to someone else, who never held it.
        let _ = match entry.file_type().is_dir() || entry.depth() == 0 {
            true => system.release_folder(entry.path()),
            false => system.allow_file(entry.path()),
        };
    }
}
