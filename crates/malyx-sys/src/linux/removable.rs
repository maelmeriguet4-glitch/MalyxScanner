use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{AtFlags, Mode, OFlags, fstat, open, openat, statat, unlinkat};
use rustix::io::Errno;

/// A file that can be read, then removed. This is never a link, and it is the
/// same file from the beginning to the end, even if its folders are renamed or
/// replaced by links in the meantime.
#[derive(Debug)]
pub struct Removable {
    file: File,
    folder: OwnedFd,
    name: OsString,
}

impl Removable {
    /// Opens the file, without changing anything.
    pub fn open(path: &Path) -> io::Result<Self> {
        let folder = match path.parent() {
            Some(folder) if folder != Path::new("") => folder,
            _ => Path::new("."),
        };
        let name = path.file_name().unwrap_or(OsStr::new(".")).to_owned();
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let folder = open(folder, flags, Mode::empty())?;
        let flags = OFlags::RDONLY
            | OFlags::NOFOLLOW
            // Opening a pipe must not wait for the program at its other end.
            | OFlags::NONBLOCK
            | OFlags::NOCTTY
            | OFlags::CLOEXEC;
        let file = openat(&folder, &name, flags, Mode::empty()).map_err(|error| match error {
            Errno::LOOP => crate::not_a_file(),
            error => error.into(),
        })?;
        let file = File::from(file);
        if !file.metadata()?.is_file() {
            return Err(crate::not_a_file());
        }
        Ok(Self { file, folder, name })
    }

    /// The open file.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Number of names of this file, usually one. The content stays available
    /// under the others.
    pub fn names(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.nlink())
    }

    /// Removes this file from its folder. Another file that took its name is
    /// left alone, which is an error.
    ///
    /// After an error, the file is still there. After a success, `false` means
    /// that a file with this name exists again.
    pub fn remove(self) -> io::Result<bool> {
        let ours = fstat(&self.file)?;
        let there = statat(&self.folder, &self.name, AtFlags::SYMLINK_NOFOLLOW)?;
        if (ours.st_dev, ours.st_ino) != (there.st_dev, there.st_ino) {
            return Err(io::Error::other("another file took its name"));
        }
        // Linux cannot remove a file from its descriptor. If the name changes
        // hands just now, only a program that can write in this folder did it.
        unlinkat(&self.folder, &self.name, AtFlags::empty())?;
        let there = statat(&self.folder, &self.name, AtFlags::SYMLINK_NOFOLLOW);
        Ok(there.is_err_and(|error| error == Errno::NOENT))
    }
}
