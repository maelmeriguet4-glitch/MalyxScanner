//! The form of a file in quarantine.
//!
//! | Bytes | Content |
//! |---|---|
//! | 8 | `MALYXQ1` and a zero |
//! | 32 | The key |
//! | | The file, each byte combined with a byte of the key |
//! | | What is known of the file, in JSON |
//! | 4 | Size of the JSON |
//! | 8 | `MALYXEND`: without it, the copy was not finished |
//!
//! The key is in the file because this hides nothing. It only prevents the
//! system from running the content, and other antivirus programs from finding
//! malware in the quarantine.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use super::Item;

pub(super) type Key = [u8; 32];

const START: &[u8; 8] = b"MALYXQ1\0";
const END: &[u8; 8] = b"MALYXEND";

/// What comes before and after the content and the JSON.
const HEAD: u64 = 8 + 32;
const TAIL: u64 = 4 + 8;

/// Longest JSON that is read.
const LIMIT: u64 = 16 * 1024 * 1024;

const CHUNK: usize = 1024 * 1024;

/// A key that changes each time. It does not have to be a secret.
pub(super) fn key(path: &OsStr, attempt: u32) -> Key {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let mut hash = Sha256::new();
    hash.update(path.as_encoded_bytes());
    hash.update(now.map_or(0, |now| now.as_nanos()).to_le_bytes());
    hash.update(std::process::id().to_le_bytes());
    hash.update(attempt.to_le_bytes());
    hash.finalize().into()
}

pub(super) fn hexadecimal(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing in a text never fails.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Copies `source`, and completes `item` with its size and its SHA-256.
pub(super) fn write(source: &File, copy: &mut File, key: &Key, item: &mut Item) -> io::Result<()> {
    copy.write_all(START)?;
    copy.write_all(key)?;
    let mut hash = Sha256::new();
    item.size = transfer(&mut &*source, copy, key, |clear, _| hash.update(clear))?;
    item.sha256 = hexadecimal(&hash.finalize());
    let json = serde_json::to_vec(item)?;
    copy.write_all(&json)?;
    let size = u32::try_from(json.len()).map_err(io::Error::other)?;
    copy.write_all(&size.to_le_bytes())?;
    copy.write_all(END)
}

/// Copies everything while combining it with the key. The same operation hides
/// and shows. `look` sees each piece before and after it.
fn transfer(
    reader: &mut impl Read,
    writer: &mut impl Write,
    key: &Key,
    mut look: impl FnMut(&[u8], &[u8]),
) -> io::Result<u64> {
    let mut before = vec![0; CHUNK];
    let mut after = vec![];
    let mut total = 0_u64;
    loop {
        let count = match reader.read(&mut before) {
            Ok(0) => return Ok(total),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            count => count?,
        };
        let piece = &before[..count];
        let first = (total % key.len() as u64) as usize;
        let key = key.iter().cycle().skip(first);
        after.clear();
        after.extend(piece.iter().zip(key).map(|(byte, key)| byte ^ key));
        look(piece, &after);
        writer.write_all(&after)?;
        total += count as u64;
    }
}

/// A copy in quarantine.
pub(super) struct Reader {
    file: File,
    key: Key,
    pub(super) item: Item,
}

impl Reader {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        let mut head = [0; HEAD as usize];
        let mut tail = [0; TAIL as usize];
        if size < HEAD + TAIL {
            return Err(damaged("it was not finished"));
        }
        file.read_exact(&mut head)?;
        file.seek(SeekFrom::Start(size - TAIL))?;
        file.read_exact(&mut tail)?;
        let (start, key) = head.split_at(START.len());
        let (json, end) = tail.split_at(4);
        if start != START {
            return Err(damaged("unknown format"));
        }
        if end != END {
            return Err(damaged("it was not finished"));
        }
        let mut number = [0; 4];
        number.copy_from_slice(json);
        let json = u64::from(u32::from_le_bytes(number));
        let content = (size - HEAD - TAIL).checked_sub(json);
        let content = content.filter(|_| json <= LIMIT);
        let content = content.ok_or_else(|| damaged("the size is wrong"))?;
        file.seek(SeekFrom::Start(HEAD + content))?;
        let mut bytes = vec![];
        (&mut file).take(json).read_to_end(&mut bytes)?;
        let item: Item = serde_json::from_slice(&bytes).map_err(damaged)?;
        if item.size != content {
            return Err(damaged("the size is wrong"));
        }
        let mut copy = Self {
            file,
            key: [0; 32],
            item,
        };
        copy.key.copy_from_slice(key);
        Ok(copy)
    }

    /// Writes the original content, and checks it.
    pub(super) fn copy_to(&mut self, writer: &mut impl Write) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(HEAD))?;
        let mut content = (&mut self.file).take(self.item.size);
        let mut hash = Sha256::new();
        transfer(&mut content, writer, &self.key, |_, clear| {
            hash.update(clear);
        })?;
        if hexadecimal(&hash.finalize()) != self.item.sha256 {
            return Err(damaged("its content changed"));
        }
        Ok(())
    }
}

fn damaged(reason: impl std::fmt::Display) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, reason.to_string())
}
