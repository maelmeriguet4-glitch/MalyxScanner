//! Windows side. Functions of the system are called directly, so nearly
//! everything here is `unsafe`; keep each block short and explained.

mod changes;
pub mod hold;
pub mod login;
mod process;
mod removable;
mod trust;

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SHARING_VIOLATION, HANDLE};
use windows_sys::Win32::Globalization::{GetUserDefaultUILanguage, LCIDToLocaleName};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenIsAppContainer};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::Memory::VirtualUnlock;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::{FOLDERID_Downloads, SHGetKnownFolderPath};

use crate::Isolation;

pub use changes::Changes;
pub use process::{Channel, WorkerProcess, forget_container};
pub use removable::Removable;
pub use trust::signature;

/// Opens a file to read it.
pub fn open(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Another program has this file open and can still write in it, or refuses that
/// anyone reads it.
pub fn is_being_written(path: &Path) -> bool {
    let file = OpenOptions::new()
        .read(true)
        // Windows refuses if someone does more than that.
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .open(path);
    let refusal = Some(ERROR_SHARING_VIOLATION.cast_signed());
    file.is_err_and(|error| error.raw_os_error() == refusal)
}

/// The folder where browsers put files. The user can move it.
#[allow(unsafe_code)]
pub fn downloads() -> Option<PathBuf> {
    let mut path = ptr::null_mut();
    // SAFETY: `path` is a valid place to write a pointer.
    let result =
        unsafe { SHGetKnownFolderPath(&FOLDERID_Downloads, 0, ptr::null_mut(), &mut path) };
    let found = (result == 0 && !path.is_null()).then(|| {
        // SAFETY: Windows wrote a text there, which ends with a zero.
        let text = unsafe {
            let length = (0..).take_while(|i| *path.add(*i) != 0).count();
            std::slice::from_raw_parts(path, length)
        };
        PathBuf::from(OsString::from_wide(text))
    });
    // SAFETY: given by the call above, and not used after this.
    unsafe { CoTaskMemFree(path.cast()) };
    found
}

/// The language of the windows of the system, such as `fr-FR`.
#[allow(unsafe_code)]
pub fn language() -> Option<String> {
    // Longest name, with the zero at the end.
    let mut name = [0_u16; 85];
    // SAFETY: the pointer and the size describe the same local variable.
    let length = unsafe {
        let language = GetUserDefaultUILanguage().into();
        LCIDToLocaleName(language, name.as_mut_ptr(), name.len() as i32, 0)
    };
    let length = usize::try_from(length).ok()?.checked_sub(1)?;
    Some(String::from_utf16_lossy(&name[..length]))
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
