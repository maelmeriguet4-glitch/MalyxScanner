use std::fs::File;
use std::io::{self, Read};
use std::ops::Deref;

/// Files up to this size are copied into memory. It is simpler, safe if
/// another program truncates the file, and faster than mapping it.
const COPY_LIMIT: u64 = 32 * 1024 * 1024;

/// The bytes of an open file.
pub(crate) enum Content {
    Copied(Vec<u8>),
    Mapped(memmap2::Mmap),
}

impl Content {
    pub(crate) fn read(file: &File) -> io::Result<Self> {
        let announced = file.metadata()?.len();
        if announced <= COPY_LIMIT {
            // The announced size cannot be trusted: files under /proc say 0.
            // One byte over the limit tells a bigger file from one that fits.
            let mut bytes = Vec::with_capacity(announced as usize + 1);
            file.take(COPY_LIMIT + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 <= COPY_LIMIT {
                return Ok(Self::Copied(bytes));
            }
        }
        map(file).map(Self::Mapped)
    }
}

/// Maps a big file, so that its size does not count as memory in use.
///
/// The mapping is read-only and shared. The one YARA-X would create is
/// copy-on-write, for which Windows reserves memory for the whole file.
#[allow(unsafe_code)]
fn map(file: &File) -> io::Result<memmap2::Mmap> {
    // SAFETY: the bytes are only read, and no reference outlives the mapping.
    // What remains is another program changing the file meanwhile:
    // - changed bytes only affect the result, and the caller checks for that;
    // - a truncated file can stop this process, which is why scans will run in
    //   a separate worker process (docs/architecture.md).
    unsafe { memmap2::Mmap::map(file) }
}

impl Deref for Content {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Copied(bytes) => bytes,
            Self::Mapped(bytes) => bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn small_files_are_copied_and_big_ones_are_mapped() {
        for (size, mapped) in [(0, false), (COPY_LIMIT, false), (COPY_LIMIT + 1, true)] {
            let mut file = tempfile::tempfile().unwrap();
            file.set_len(size).unwrap();
            file.flush().unwrap();
            let content = Content::read(&file).unwrap();
            assert_eq!(content.len() as u64, size);
            assert_eq!(matches!(content, Content::Mapped(_)), mapped, "{size}");
        }
    }
}
