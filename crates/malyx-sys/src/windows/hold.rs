//! Prevents the start of the files that nobody scanned yet.
//!
//! Windows looks at the permissions of a program before it starts it. A folder
//! can carry a permission that everything created in it receives: here, that
//! nobody may start it. Reading, writing and renaming go on as usual. Once a
//! file is scanned, this permission is taken away from it.
//!
//! This needs no driver and no rights of an administrator, as the owner of a
//! file always chooses its permissions. It has the same limits as permissions: a
//! program that reads a script to run it does not "start" it.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, SetKernelObjectSecurity,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_NAME_NORMALIZED,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdType, GetFileInformationByHandle,
    GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, OpenFileById, READ_CONTROL,
    WRITE_DAC,
};
use windows_sys::Win32::System::SystemServices::FILE_PERSISTENT_ACLS;

use super::{check, process};
use crate::permissions::{Kind, allowed, held, refused};

/// From now on, nobody can start this file. For a folder, nobody can start the
/// files that will be created in it, or in the folders that will be created in
/// it: what is already there does not change.
pub fn hold(place: &Path) -> io::Result<()> {
    let (file, kind) = open(place)?;
    if !has_permissions(&file)? {
        let reason = "this drive keeps no permissions";
        return Err(io::Error::new(io::ErrorKind::Unsupported, reason));
    }
    match held(&read(&file)?, kind).map_err(io::Error::other)? {
        Some(new) => write(&file, &new),
        None => Ok(()),
    }
}

/// Nobody can start this file, and [`allow`] changes nothing to it. A copy that
/// the user makes elsewhere can be started.
pub fn refuse(file: &Path) -> io::Result<()> {
    let (file, kind) = open(file)?;
    if kind != Kind::File {
        return Err(crate::not_a_file());
    }
    match refused(&read(&file)?).map_err(io::Error::other)? {
        Some(new) => write(&file, &new),
        None => Ok(()),
    }
}

/// Cancels [`hold`]: a file can be started, or those that will be created in a
/// folder. Gives `false` if there was nothing to cancel.
pub fn allow(place: &Path) -> io::Result<bool> {
    let (file, kind) = open(place)?;
    let Some(new) = allowed(&read(&file)?, kind).map_err(io::Error::other)? else {
        return Ok(false);
    };
    write(&file, &new)?;
    Ok(true)
}

/// Nobody can start this file until [`allow`].
pub fn is_held(file: &Path) -> io::Result<bool> {
    let (file, kind) = open(file)?;
    let answer = allowed(&read(&file)?, kind).map_err(io::Error::other)?;
    Ok(answer.is_some())
}

/// The number that Windows gives to a file. It stays the same when the file is
/// renamed, or moved on the same drive.
#[allow(unsafe_code)]
pub fn number(file: &Path) -> io::Result<u64> {
    let (file, _) = open(file)?;
    let mut answer = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file is open, and `answer` is a valid place for the result.
    check(unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut answer) })?;
    Ok(u64::from(answer.nFileIndexHigh) << 32 | u64::from(answer.nFileIndexLow))
}

/// Where the file with this number is now, on the same drive as `folder`.
#[allow(unsafe_code)]
pub fn find(folder: &Path, number: u64) -> io::Result<PathBuf> {
    let (folder, _) = open(folder)?;
    let number = FILE_ID_DESCRIPTOR {
        dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: FileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            FileId: number.cast_signed(),
        },
    };
    // SAFETY: the folder is open, and the description is complete.
    let file = unsafe {
        OpenFileById(
            folder.as_raw_handle(),
            &number,
            READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
    };
    if file == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call above succeeded, so this handle is open and ours.
    let file = unsafe { process::owned(file) };
    // The longest path, with the zero at the end.
    let mut path = vec![0_u16; 32 * 1024];
    // SAFETY: the file is open, and the size is the one of `path`.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            process::raw(&file),
            path.as_mut_ptr(),
            path.len() as u32,
            FILE_NAME_NORMALIZED,
        )
    };
    match path.get(..length as usize) {
        Some(path) if length > 0 => {
            // `\\?\C:\folder` for `C:\folder`.
            let path = PathBuf::from(OsString::from_wide(path));
            let text = path.to_str().and_then(|path| path.strip_prefix(r"\\?\"));
            let is_usual = |text: &&str| text.as_bytes().get(1) == Some(&b':');
            Ok(text.filter(is_usual).map(PathBuf::from).unwrap_or(path))
        }
        _ => Err(io::Error::last_os_error()),
    }
}

/// Opens it to see and change its permissions. The place that a link leads to is
/// never changed.
fn open(place: &Path) -> io::Result<(File, Kind)> {
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(place)?;
    let metadata = std::fs::symlink_metadata(place)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        && metadata.file_type().is_symlink()
    {
        return Err(crate::not_a_file());
    }
    let kind = if metadata.is_dir() {
        Kind::Folder
    } else {
        Kind::File
    };
    Ok((file, kind))
}

/// Some USB sticks have no permissions, and Windows does not tell when it
/// forgets those that it receives.
#[allow(unsafe_code)]
fn has_permissions(file: &File) -> io::Result<bool> {
    let mut flags = 0;
    // SAFETY: the file is open, and Windows accepts null for what is not asked.
    check(unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut flags,
            ptr::null_mut(),
            0,
        )
    })?;
    Ok(flags & FILE_PERSISTENT_ACLS != 0)
}

#[allow(unsafe_code)]
fn read(file: &File) -> io::Result<Vec<u8>> {
    // Whole numbers, because Windows wants them aligned.
    let mut answer = vec![0_u32; 256];
    loop {
        let size = size_of_val(answer.as_slice()) as u32;
        let mut needed = 0;
        // SAFETY: the file is open, and `size` is the size of `answer`.
        let result = check(unsafe {
            GetKernelObjectSecurity(
                file.as_raw_handle(),
                DACL_SECURITY_INFORMATION,
                answer.as_mut_ptr().cast(),
                size,
                &mut needed,
            )
        });
        match result {
            Ok(()) => return Ok(answer.into_iter().flat_map(u32::to_ne_bytes).collect()),
            Err(error)
                if error.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER.cast_signed())
                    && needed > size =>
            {
                answer = vec![0; needed.div_ceil(4) as usize];
            }
            Err(error) => return Err(error),
        }
    }
}

/// `permissions` were made by [`crate::permissions`], which checks each size.
#[allow(unsafe_code)]
fn write(file: &File, permissions: &[u8]) -> io::Result<()> {
    let (numbers, _) = permissions.as_chunks();
    let permissions: Vec<u32> = numbers.iter().copied().map(u32::from_ne_bytes).collect();
    // SAFETY: the file is open. The permissions are complete, aligned, and in the
    // form in one piece that this call accepts.
    check(unsafe {
        SetKernelObjectSecurity(
            file.as_raw_handle(),
            DACL_SECURITY_INFORMATION,
            permissions.as_ptr().cast_mut().cast(),
        )
    })
}
