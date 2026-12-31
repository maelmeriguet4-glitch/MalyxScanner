//! Windows side. Functions of the system are called directly, so nearly
//! everything here is `unsafe`; keep each block short and explained.

mod process;
mod removable;
mod trust;

use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenIsAppContainer};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::Memory::VirtualUnlock;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::Isolation;

pub use process::{Channel, WorkerProcess};
pub use removable::Removable;
pub use trust::signature;

/// Opens a file to read it.
pub fn open(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Checks that this process really is restricted.
///
/// On Windows the restrictions are put in place by the parent, when it creates
/// the process. Refusing to work without them prevents a silent loss of
/// protection.
pub fn restrict() -> io::Result<Isolation> {
    if !in_app_container()? {
        return Err(io::Error::other(
            "the analysis process was started without its restrictions",
        ));
    }
    // After a crash, no window and no report holding parts of the scanned file.
    // SAFETY: takes plain flags.
    #[allow(unsafe_code)]
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    }
    Ok(process::isolation())
}

#[allow(unsafe_code)]
fn in_app_container() -> io::Result<bool> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `token` is a valid place to write a handle.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    // SAFETY: the call above succeeded, so this handle is open and ours.
    let token = unsafe { process::owned(token) };

    let mut answer = 0_u32;
    let mut written = 0;
    // SAFETY: the pointer and the size describe the same local variable.
    check(unsafe {
        GetTokenInformation(
            process::raw(&token),
            TokenIsAppContainer,
            (&raw mut answer).cast(),
            size_of::<u32>() as u32,
            &mut written,
        )
    })?;
    Ok(answer != 0)
}

#[allow(unsafe_code)]
pub(crate) fn release(mapping: &memmap2::Mmap) {
    // Unlocking pages that are not locked is the documented way to remove them
    // from the memory of the process. The call then reports an error, which is
    // expected. A failure would change nothing to the scan anyway.
    // SAFETY: the pointer and the size describe an existing mapping, and its
    // pages come back from the file at the next access.
    unsafe { VirtualUnlock(mapping.as_ptr().cast(), mapping.len()) };
}

/// Turns the usual "zero means failure" into an error.
fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Text in the form that Windows expects, with its final zero.
fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}
