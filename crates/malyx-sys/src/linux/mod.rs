mod process;
mod removable;
mod sandbox;

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use malyx_core::Signature;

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
