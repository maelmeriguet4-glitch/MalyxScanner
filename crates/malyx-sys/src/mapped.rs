use std::fs::File;
use std::io;
use std::ops::Deref;

/// A file read through the memory of the system, without being copied.
#[derive(Debug)]
pub struct MappedFile(memmap2::Mmap);

impl MappedFile {
    /// Maps the first `size` bytes of `file`.
    ///
    /// The mapping is read-only and shared. A copy-on-write one would make
    /// Windows reserve memory for the whole file.
    #[allow(unsafe_code)]
    pub fn new(file: &File, size: usize) -> io::Result<Self> {
        // SAFETY: the bytes are only read, and no reference outlives the
        // mapping. What remains is another program changing the file meanwhile:
        // - changed bytes only affect the result, and the caller checks for that;
        // - a truncated file can stop this process, which is why it must only
        //   be used in the worker process.
        unsafe { memmap2::MmapOptions::new().len(size).map(file) }.map(Self)
    }

    /// Gives back the memory that holds the parts already read.
    ///
    /// They are read again from the file if needed, so this can be called at
    /// any time, even while another thread is reading.
    pub fn release(&self) {
        crate::platform::release(&self.0);
    }
}

impl Deref for MappedFile {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn content_is_the_same_after_being_released() {
        let bytes: Vec<u8> = (0..1_000_000_u32).map(|i| (i % 251) as u8).collect();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&bytes).unwrap();
        let mapped = MappedFile::new(&file, bytes.len()).unwrap();
        assert!(mapped[..] == bytes);
        mapped.release();
        assert!(mapped[..] == bytes);
    }

    /// What the scan of a 2 GB file relies on to stay light.
    #[cfg(target_os = "linux")]
    #[test]
    fn released_pages_no_longer_count() {
        fn displayed_kb() -> u64 {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let line = status.lines().find(|l| l.starts_with("RssFile:")).unwrap();
            line.split_whitespace().nth(1).unwrap().parse().unwrap()
        }
        const SIZE: usize = 200_000_000;
        let file = tempfile::tempfile().unwrap();
        file.set_len(SIZE as u64).unwrap();
        let mapped = MappedFile::new(&file, SIZE).unwrap();
        assert_eq!(mapped.iter().step_by(4096).filter(|b| **b != 0).count(), 0);
        let before = displayed_kb();
        mapped.release();
        assert!(before - displayed_kb() > 150_000);
    }
}
