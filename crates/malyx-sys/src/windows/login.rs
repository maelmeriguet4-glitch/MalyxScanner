//! Programs that Windows starts when the user logs in.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW,
};

const KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";

/// Longest command that Windows accepts here, in letters.
const LIMIT: usize = 260;

/// The command that is started under this name, if there is one.
#[allow(unsafe_code)]
pub fn get(name: &str) -> io::Result<Option<OsString>> {
    let mut command = vec![0_u16; 32 * 1024];
    let mut size = size_of_val(command.as_slice()) as u32;
    // SAFETY: both names end with a zero, and `size` is the size of `command`.
    let result = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            wide(KEY).as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            command.as_mut_ptr().cast(),
            &mut size,
        )
    };
    match result {
        ERROR_SUCCESS => {
            let text = command.split(|letter| *letter == 0).next();
            Ok(text.map(OsString::from_wide))
        }
        ERROR_FILE_NOT_FOUND => Ok(None),
        error => Err(io::Error::from_raw_os_error(error.cast_signed())),
    }
}

/// Starts this command under this name at each login, or nothing any more.
#[allow(unsafe_code)]
pub fn set(name: &str, command: Option<&OsStr>) -> io::Result<()> {
    let result = if let Some(command) = command {
        let command: Vec<u16> = command.encode_wide().chain([0]).collect();
        if command.len() > LIMIT {
            return Err(io::Error::other("the path of the program is too long"));
        }
        // SAFETY: the texts end with a zero, and the size is the one of `command`.
        unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                wide(KEY).as_ptr(),
                wide(name).as_ptr(),
                REG_SZ,
                command.as_ptr().cast(),
                size_of_val(command.as_slice()) as u32,
            )
        }
    } else {
        // SAFETY: both names end with a zero.
        unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, wide(KEY).as_ptr(), wide(name).as_ptr()) }
    };
    match result {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        error => Err(io::Error::from_raw_os_error(error.cast_signed())),
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_is_written_and_removed() {
        let name = format!("Malyx trial {}", std::process::id());
        assert_eq!(get(&name).unwrap(), None);
        let command = OsStr::new("\"C:\\é\\malyx.exe\" background");
        set(&name, Some(command)).unwrap();
        assert_eq!(get(&name).unwrap().as_deref(), Some(command));
        set(&name, None).unwrap();
        assert_eq!(get(&name).unwrap(), None);
        set(&name, None).unwrap();
        assert!(set(&name, Some(&OsString::from("x".repeat(300)))).is_err());
    }
}
