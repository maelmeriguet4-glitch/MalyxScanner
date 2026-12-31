use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, GENERIC_READ,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_INFO_BY_HANDLE_CLASS, FILE_SHARE_READ, FileDispositionInfo, FileDispositionInfoEx,
    GetFileInformationByHandle, SetFileInformationByHandle,
};

/// A file that can be read, then removed. This is never a link, and nobody can
/// modify or replace the file as long as this value exists.
#[derive(Debug)]
pub struct Removable {
    file: File,
    path: PathBuf,
}

impl Removable {
    /// Opens the file, without changing anything.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .access_mode(GENERIC_READ | DELETE)
            // The others can only read it.
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let metadata = file.metadata()?;
        // Links, and files whose content is somewhere else.
        let is_special = metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        if !metadata.is_file() || is_special {
            return Err(crate::not_a_file());
        }
        Ok(Self {
            file,
            path: path.to_owned(),
        })
    }

    /// The open file.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Number of names of this file, usually one. The content stays available
    /// under the others.
    #[allow(unsafe_code)]
    pub fn names(&self) -> io::Result<u64> {
        let mut answer = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is open, and `answer` is a valid place to write.
        super::check(unsafe {
            GetFileInformationByHandle(self.file.as_raw_handle(), &mut answer)
        })?;
        Ok(answer.nNumberOfLinks.into())
    }

    /// Removes this file from its folder. Windows refuses if this is a program
    /// that is running.
    ///
    /// After an error, the file is still there. After a success, `false` means
    /// that its name is not free: another program still reads the file, or
    /// created a new one.
    pub fn remove(self) -> io::Result<bool> {
        let modern = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_FLAG_DELETE
                // The name disappears now, and not when the last program that
                // reads the file closes it.
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        };
        if let Err(error) = set(&self.file, FileDispositionInfoEx, &modern) {
            // USB sticks do not know it.
            let code = error.raw_os_error().unwrap_or_default().cast_unsigned();
            let unknown = [
                ERROR_INVALID_FUNCTION,
                ERROR_INVALID_PARAMETER,
                ERROR_NOT_SUPPORTED,
            ];
            if !unknown.contains(&code) {
                return Err(error);
            }
            let simple = FILE_DISPOSITION_INFO { DeleteFile: 1 };
            set(&self.file, FileDispositionInfo, &simple)?;
        }
        let Self { file, path } = self;
        drop(file);
        let there = fs::symlink_metadata(path);
        Ok(there.is_err_and(|error| error.kind() == ErrorKind::NotFound))
    }
}

/// `value` must have the type that goes with `class`.
#[allow(unsafe_code)]
fn set<T>(file: &File, class: FILE_INFO_BY_HANDLE_CLASS, value: &T) -> io::Result<()> {
    // SAFETY: the handle is open, and the pointer and the size describe `value`,
    // which is only read.
    super::check(unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            class,
            (&raw const *value).cast(),
            size_of::<T>() as u32,
        )
    })
}
