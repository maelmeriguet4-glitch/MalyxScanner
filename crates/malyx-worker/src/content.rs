use std::fs::File;
use std::io::{self, Read};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use malyx_sys::MappedFile;

/// Files up to this size are copied into memory. It is simpler, safe if
/// another program truncates the file, and faster than mapping it.
const COPY_LIMIT: u64 = 32 * 1024 * 1024;

/// How often the memory of a mapped file is given back while it is read. A
/// recent processor computes a SHA-256 at 2 GB/s, which is 40 MB in this time.
const RELEASE_EVERY: Duration = Duration::from_millis(20);

/// The bytes of an open file.
#[derive(Debug)]
pub(crate) enum Content {
    Copied(Vec<u8>),
    Mapped(MappedFile),
}

impl Content {
    /// `announced` is the size given by the system.
    pub(crate) fn read(file: &File, announced: u64) -> io::Result<Self> {
        if announced <= COPY_LIMIT {
            // The announced size cannot be trusted: files under /proc say 0.
            // One byte over the limit tells a bigger file from one that fits.
            let mut bytes = Vec::with_capacity(announced as usize + 1);
            file.take(COPY_LIMIT + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 <= COPY_LIMIT {
                return Ok(Self::Copied(bytes));
            }
            if announced < bytes.len() as u64 {
                // Endless, or growing while it is read.
                return Err(io::Error::other("the file is bigger than announced"));
            }
        }
        let size = usize::try_from(announced).map_err(io::Error::other)?;
        MappedFile::new(file, size).map(Self::Mapped)
    }

    /// Memory that cannot be given back before the end.
    pub(crate) fn memory(&self) -> usize {
        match self {
            Self::Copied(bytes) => bytes.capacity(),
            Self::Mapped(_) => 0,
        }
    }

    /// Gives the bytes to `work`. The parts of a big file that were already
    /// read do not stay in memory.
    pub(crate) fn with<T>(&self, work: impl FnOnce(&[u8]) -> T) -> T {
        let mapped = match self {
            Self::Copied(bytes) => return work(bytes),
            Self::Mapped(mapped) => mapped,
        };
        thread::scope(|scope| {
            let (working, finished) = mpsc::channel::<()>();
            scope.spawn(move || {
                // Ends as soon as `working` disappears, even after a panic.
                while finished.recv_timeout(RELEASE_EVERY) == Err(RecvTimeoutError::Timeout) {
                    mapped.release();
                }
            });
            let result = work(mapped);
            drop(working);
            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_files_are_copied_and_big_ones_are_mapped() {
        for (size, mapped) in [(0, false), (COPY_LIMIT, false), (COPY_LIMIT + 1, true)] {
            let file = tempfile::tempfile().unwrap();
            file.set_len(size).unwrap();
            let content = Content::read(&file, size).unwrap();
            assert_eq!(content.with(<[u8]>::len) as u64, size);
            assert_eq!(matches!(content, Content::Mapped(_)), mapped, "{size}");
        }
    }

    #[test]
    fn a_file_that_grew_beyond_the_limit_is_refused() {
        let file = tempfile::tempfile().unwrap();
        file.set_len(COPY_LIMIT + 10).unwrap();
        assert!(Content::read(&file, 5).is_err());
    }
}
