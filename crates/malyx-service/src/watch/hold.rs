//! Prevents the start of the files that are not scanned yet.

use std::io;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

/// What the system offers. The tests have their own.
pub(super) trait Hold: Send {
    /// Nobody can start this file, or those that will be created in this folder.
    fn hold(&self, place: &Path) -> io::Result<()>;
    /// Cancels it.
    fn allow(&self, place: &Path) -> io::Result<bool>;
    /// Nobody can start this file, even after [`Hold::allow`].
    fn refuse(&self, file: &Path) -> io::Result<()>;
    /// What stays the same when the file goes elsewhere on the same drive.
    fn number(&self, file: &Path) -> io::Result<u64>;
    /// Where it is now, on the same drive as this folder.
    fn find(&self, folder: &Path, number: u64) -> io::Result<PathBuf>;
}

/// `None` where permissions cannot do that.
pub(super) fn system() -> Option<Box<dyn Hold>> {
    #[cfg(windows)]
    return Some(Box::new(windows::Permissions));
    #[cfg(not(windows))]
    None
}

#[cfg(windows)]
mod windows {
    use super::*;

    pub(super) struct Permissions;

    impl Hold for Permissions {
        fn hold(&self, place: &Path) -> io::Result<()> {
            malyx_sys::hold::hold(place)
        }

        fn allow(&self, place: &Path) -> io::Result<bool> {
            malyx_sys::hold::allow(place)
        }

        fn refuse(&self, file: &Path) -> io::Result<()> {
            malyx_sys::hold::refuse(file)
        }

        fn number(&self, file: &Path) -> io::Result<u64> {
            malyx_sys::hold::number(file)
        }

        fn find(&self, folder: &Path, number: u64) -> io::Result<PathBuf> {
            malyx_sys::hold::find(folder, number)
        }
    }
}

/// This folder, and those that are inside. Links are not followed.
pub(super) fn folders(root: &Path) -> impl Iterator<Item = PathBuf> {
    let entries = WalkDir::new(root).into_iter();
    let folders = entries.filter_entry(|entry| entry.file_type().is_dir());
    folders.flatten().map(walkdir::DirEntry::into_path)
}

/// The same as [`release_with`], when there is no watch.
pub(crate) fn release(root: &Path) {
    if let Some(system) = system() {
        release_with(&*system, root);
    }
}

/// Everything that waits in this folder can be started, scanned or not. Only what
/// is malicious stays as it is.
pub(super) fn release_with(system: &dyn Hold, root: &Path) {
    // A folder comes before what it contains: what is created meanwhile is free.
    for entry in WalkDir::new(root).into_iter().flatten() {
        // It may have gone away, or belong to someone else, who never held it.
        let _ = system.allow(entry.path());
    }
}
