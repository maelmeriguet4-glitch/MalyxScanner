use std::collections::HashSet;
use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

const START: &[u8; 8] = b"MALYXS1\0";

/// Sums up a file: its path, its size and its dates. If one of them changes, the
/// file has to be scanned. `None` if this is not an ordinary file.
pub(super) fn state(path: &Path, metadata: &Metadata) -> Option<u64> {
    if !metadata.is_file() {
        return None;
    }
    let mut hash = Sha256::new();
    hash.update(path.as_os_str().as_encoded_bytes());
    hash.update(metadata.len().to_le_bytes());
    let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    for time in [modified, changed(metadata)] {
        let time = time.duration_since(SystemTime::UNIX_EPOCH);
        hash.update(time.map_or(0, |time| time.as_nanos()).to_le_bytes());
    }
    let hash = hash.finalize();
    let (first, _) = hash.split_first_chunk()?;
    Some(u64::from_le_bytes(*first))
}

/// The date that programs cannot choose, on Linux. It also changes when a file
/// is replaced by another one that has the same size and the same date.
#[cfg(unix)]
fn changed(metadata: &Metadata) -> SystemTime {
    use std::os::unix::fs::MetadataExt;
    let seconds = metadata.ctime().try_into().unwrap_or_default();
    let nanoseconds = metadata.ctime_nsec().try_into().unwrap_or_default();
    SystemTime::UNIX_EPOCH + std::time::Duration::new(seconds, nanoseconds)
}

#[cfg(not(unix))]
fn changed(metadata: &Metadata) -> SystemTime {
    metadata.created().unwrap_or(SystemTime::UNIX_EPOCH)
}

/// Remembers the files of each folder until the next start, so that those that
/// arrive meanwhile are scanned.
#[derive(Debug, Clone)]
pub(super) struct Memory {
    pub(super) folder: Option<PathBuf>,
}

impl Memory {
    fn place(&self, root: &Path) -> Option<PathBuf> {
        let name = Sha256::digest(root.as_os_str().as_encoded_bytes());
        let name = crate::quarantine::hexadecimal(&name[..8]);
        Some(self.folder.as_ref()?.join(format!("{name}.seen")))
    }

    /// `None` if this folder was never watched.
    pub(super) fn load(&self, root: &Path) -> Option<HashSet<u64>> {
        match fs::read(self.place(root)?) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            // If the memory is damaged, everything is scanned again: this is
            // long, but nothing is missed.
            Err(_) => Some(HashSet::new()),
            Ok(bytes) => Some(understand(&bytes).unwrap_or_default()),
        }
    }

    pub(super) fn save(&self, root: &Path, seen: &HashSet<u64>) -> io::Result<()> {
        let (Some(folder), Some(place)) = (&self.folder, self.place(root)) else {
            return Ok(());
        };
        let mut bytes = START.to_vec();
        bytes.extend(seen.iter().flat_map(|state| state.to_le_bytes()));
        fs::create_dir_all(folder)?;
        let new = place.with_extension("new");
        fs::write(&new, bytes)?;
        fs::rename(new, place)
    }
}

fn understand(bytes: &[u8]) -> Option<HashSet<u64>> {
    let (states, rest) = bytes.strip_prefix(START)?.as_chunks();
    let states = states.iter().copied().map(u64::from_le_bytes);
    rest.is_empty().then(|| states.collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_damaged_memory_makes_everything_new() {
        let folder = tempfile::tempdir().unwrap();
        let memory = Memory {
            folder: Some(folder.path().join("watched")),
        };
        let root = Path::new("/some/folder");
        assert_eq!(memory.load(root), None);
        let seen = HashSet::from([1, u64::MAX]);
        memory.save(root, &seen).unwrap();
        assert_eq!(memory.load(root), Some(seen));
        assert_eq!(memory.load(Path::new("/other")), None);
        for damage in ["", "MALYXS1", "MALYXS1\0abc", "0123456789abcdef"] {
            fs::write(memory.place(root).unwrap(), damage).unwrap();
            assert_eq!(memory.load(root), Some(HashSet::new()));
        }
    }
}
