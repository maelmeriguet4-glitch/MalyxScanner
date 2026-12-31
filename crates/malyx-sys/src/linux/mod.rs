mod changes;
pub mod guard;
mod process;
mod removable;
mod sandbox;

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use malyx_core::Signature;

pub use changes::Changes;
pub use process::{Channel, WorkerProcess};
pub use removable::Removable;
pub use sandbox::restrict;

/// Opens a file to read it.
pub fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        // If the file is replaced by a pipe at the last moment, opening it
        // must not wait for someone to write into it.
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
}

/// Another program has this file open and can still write in it. `false` if Linux
/// cannot tell.
#[allow(unsafe_code)]
pub fn is_being_written(path: &Path) -> bool {
    /// Missing from the `libc` crate. The same on every processor.
    const F_SETSIG: i32 = 10;

    // The owner of a file can ask to be warned before anyone writes in it. This
    // is refused if someone already can.
    let Ok(file) = open(path) else { return false };
    let file = std::os::fd::AsRawFd::as_raw_fd(&file);
    // SAFETY: the file is open, and these requests only take numbers. The signal
    // that gives the warning stops a program unless it is one that is ignored by
    // default, such as this one.
    unsafe {
        if libc::fcntl(file, F_SETSIG, libc::SIGURG) != 0 {
            return false;
        }
        let refused = libc::fcntl(file, libc::F_SETLEASE, libc::F_RDLCK) != 0
            && io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN);
        libc::fcntl(file, libc::F_SETLEASE, libc::F_UNLCK);
        refused
    }
}

/// Each desktop of Linux writes it in a file, which is not read here.
pub fn downloads() -> Option<std::path::PathBuf> {
    None
}

/// The language that the user chose for the programs, such as `fr_FR.UTF-8`.
pub fn language() -> Option<String> {
    // The first one that is written wins.
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.is_empty())
}

/// Linux programs carry no signature that the system could check.
pub fn signature(_file: &File, _path: &Path) -> Option<Signature> {
    None
}

#[allow(unsafe_code)]
pub(crate) fn release(mapping: &memmap2::Mmap) {
    // SAFETY: the mapping is shared and read-only, so the dropped pages come
    // back from the file with the same content at the next access.
    let result = unsafe { mapping.unchecked_advise(memmap2::UncheckedAdvice::DontNeed) };
    // This only saves memory: a failure changes nothing to the scan.
    drop(result);
}
