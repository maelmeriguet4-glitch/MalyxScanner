use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::thread::{self, JoinHandle};

use windows_sys::Win32::Foundation::{ERROR_NOTIFY_ENUM_DIR, WAIT_OBJECT_0};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_RENAMED_NEW_NAME,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
    FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, ReadDirectoryChangesW,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects,
};

use crate::Change;

/// In groups of 4 bytes, as Windows requires. Network folders refuse more.
const BUFFER: usize = 64 * 1024 / 4;

/// Tells what changes in a folder and in all those that it holds, until this
/// value is dropped.
#[derive(Debug)]
pub struct Changes {
    stop: Arc<OwnedHandle>,
    thread: Option<JoinHandle<()>>,
}

impl Changes {
    /// Nothing is missed from the moment when this returns. `tell` is called by
    /// another thread, and must be quick.
    pub fn watch(folder: &Path, tell: impl FnMut(Change) + Send + 'static) -> io::Result<Self> {
        let root = folder.to_owned();
        let folder = OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            // Without the first flag, Windows does not open folders.
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED)
            .open(folder)?;
        let stop = Arc::new(event()?);
        let signal = Arc::clone(&stop);
        let ready = event()?;
        let (sender, started) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("malyx-changes".into())
            .spawn(move || follow(&folder, &root, &signal, &ready, sender, tell))?;
        match started.recv() {
            Ok(Ok(())) => Ok(Self {
                stop,
                thread: Some(thread),
            }),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(io::Error::other("the thread stopped")),
        }
    }
}

impl Drop for Changes {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: the handle is open.
        let asked = super::check(unsafe { SetEvent(self.stop.as_raw_handle()) });
        // If this failed, waiting for the thread would last forever.
        if let (Ok(()), Some(thread)) = (asked, self.thread.take()) {
            let _ = thread.join();
        }
    }
}

/// A signal between threads, which goes off by itself once it was seen.
#[allow(unsafe_code)]
fn event() -> io::Result<OwnedHandle> {
    // SAFETY: every pointer is allowed to be null.
    let handle = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle was just created, and nobody else has it.
    Ok(unsafe { super::process::owned(handle) })
}

/// Runs until `stop`. The first result goes to `started`.
fn follow(
    folder: &File,
    root: &Path,
    stop: &OwnedHandle,
    ready: &OwnedHandle,
    started: Sender<io::Result<()>>,
    mut tell: impl FnMut(Change),
) {
    let mut started = Some(started);
    let mut buffer = vec![0_u32; BUFFER];
    loop {
        let result = wait(folder, stop, ready, &mut buffer, || {
            if let Some(started) = started.take() {
                let _ = started.send(Ok(()));
            }
        });
        match (result, started.take()) {
            (Err(error), Some(started)) => {
                let _ = started.send(Err(error));
                return;
            }
            (Ok(None), _) => return,
            // There were too many changes to keep them all.
            (Ok(Some(0)), _) => tell(Change::Lost),
            (Err(error), _) if error.raw_os_error() == Some(ERROR_NOTIFY_ENUM_DIR as i32) => {
                tell(Change::Lost);
            }
            (Err(error), _) => return tell(Change::Stopped(error)),
            (Ok(Some(_)), _) => {
                let mut last = PathBuf::new();
                for (action, name) in entries(&buffer) {
                    let path = root.join(name);
                    let is_news = match action {
                        FILE_ACTION_ADDED | FILE_ACTION_RENAMED_NEW_NAME => true,
                        // A folder is modified by each change inside, which is
                        // told separately.
                        FILE_ACTION_MODIFIED => {
                            path != last && !fs::metadata(&path).is_ok_and(|there| there.is_dir())
                        }
                        _ => false,
                    };
                    if is_news {
                        last.clone_from(&path);
                        tell(Change::At(path));
                    }
                }
            }
        }
    }
}

/// Waits for changes, and returns the number of bytes written in `buffer`, or
/// `None` if `stop` was set. `asked` is called once nothing can be missed.
#[allow(unsafe_code)]
fn wait(
    folder: &File,
    stop: &OwnedHandle,
    ready: &OwnedHandle,
    buffer: &mut [u32],
    asked: impl FnOnce(),
) -> io::Result<Option<u32>> {
    let folder = folder.as_raw_handle();
    let mut request = OVERLAPPED {
        hEvent: ready.as_raw_handle(),
        ..Default::default()
    };
    // SAFETY: Windows writes in `buffer` and `request` until the request ends.
    // Below, this function never returns before that end.
    super::check(unsafe {
        ReadDirectoryChangesW(
            folder,
            buffer.as_mut_ptr().cast(),
            size_of_val(buffer) as u32,
            1,
            FILE_NOTIFY_CHANGE_FILE_NAME
                | FILE_NOTIFY_CHANGE_DIR_NAME
                | FILE_NOTIFY_CHANGE_SIZE
                | FILE_NOTIFY_CHANGE_LAST_WRITE
                | FILE_NOTIFY_CHANGE_CREATION,
            ptr::null_mut(),
            &raw mut request,
            None,
        )
    })?;
    asked();
    let both = [stop.as_raw_handle(), ready.as_raw_handle()];
    // SAFETY: both handles are open, and the number is right.
    let signal = unsafe { WaitForMultipleObjects(2, both.as_ptr(), 0, INFINITE) };
    let is_ready = signal == WAIT_OBJECT_0 + 1;
    if !is_ready {
        // SAFETY: this is the request made above. If it has just ended, this
        // does nothing.
        unsafe { CancelIoEx(folder, &raw const request) };
    }
    let mut written = 0;
    // SAFETY: same request. The last argument waits for its end.
    let result =
        super::check(unsafe { GetOverlappedResult(folder, &raw const request, &mut written, 1) });
    if is_ready {
        result.map(|()| Some(written))
    } else {
        Ok(None)
    }
}

/// Reads the list written by Windows: for each entry, the distance to the next
/// one, what happened, the size of the name, and the name in UTF-16.
fn entries(buffer: &[u32]) -> Vec<(u32, OsString)> {
    let mut entries = vec![];
    let mut rest = buffer;
    while let [next, action, size, name @ ..] = rest {
        let halves = name
            .iter()
            .flat_map(|two| [*two as u16, (two >> 16) as u16]);
        let name: Vec<u16> = halves.take(*size as usize / 2).collect();
        entries.push((*action, OsString::from_wide(&name)));
        match rest.get(*next as usize / 4..) {
            Some(after) if *next > 0 => rest = after,
            _ => break,
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_of_windows_is_understood() {
        let two = |a: char, b: char| u32::from(a) | u32::from(b) << 16;
        let mut list = vec![20, FILE_ACTION_ADDED, 6, two('a', '.'), two('b', 'x')];
        list.extend([0, FILE_ACTION_MODIFIED, 2, two('c', 'y'), 77]);
        let expected = [
            (FILE_ACTION_ADDED, "a.b".into()),
            (FILE_ACTION_MODIFIED, "c".into()),
        ];
        assert_eq!(entries(&list), expected);
        // Nothing outside of the buffer is read.
        assert_eq!(entries(&[4000, 1, 9000, two('a', 'b')]).len(), 1);
        assert_eq!(entries(&[1, 2]), []);
    }
}
