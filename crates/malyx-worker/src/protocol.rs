//! Messages between the two processes: a size on 4 bytes, then JSON.

use std::io::{self, Read, Write};
use std::path::PathBuf;

use malyx_core::Gap;
use malyx_rules::RuleSource;
use malyx_sys::Isolation;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::engine::Analysis;

/// Biggest answer accepted from the worker. A hostile file could take control
/// of it, so its answers are never trusted blindly.
pub(crate) const ANSWER_LIMIT: u32 = 1024 * 1024;

/// Biggest request. This one only prevents mistakes.
pub(crate) const REQUEST_LIMIT: u32 = 256 * 1024 * 1024;

/// Sent to the worker. `Load` comes first, and only once.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Request {
    /// Prepares the rules. The lists of known malware follow this message.
    Load {
        rules: RuleSource,
        /// For each list of known malware: it comes from the Malyx project.
        known: Vec<bool>,
        limit_ms: u64,
    },
    /// Analyses the open file that follows this message.
    Scan { size: u64 },
    /// Tries what must be impossible.
    Attempt(Forbidden),
}

/// Answer to the request that has the same place in the order.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Answer {
    /// The worker is restricted, and its rules and fingerprints are loaded.
    Ready { rules: usize, isolation: Isolation },
    /// The worker cannot work.
    CannotStart { reason: String },
    /// Result of a scan.
    Scanned(Box<Result<Analysis, Gap>>),
    /// Result of the attempts.
    Attempted(Attempts),
}

/// Things that a restricted process must fail to do.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Forbidden {
    /// An existing file that every program of the user can read.
    pub(crate) read: PathBuf,
    /// A file that does not exist, in a folder where the user can write.
    pub(crate) create: PathBuf,
    /// A port of this computer on which someone is listening.
    pub(crate) port: u16,
    /// A program that exists.
    pub(crate) program: PathBuf,
}

/// What a process managed to do. For the worker, everything must be `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempts {
    /// Opened a file of the user.
    pub read_a_file: bool,
    /// Created a file.
    pub created_a_file: bool,
    /// Opened a network connection.
    pub used_the_network: bool,
    /// Started another program.
    pub started_a_program: bool,
    /// Got more memory than the limit.
    pub exceeded_the_memory: bool,
}

impl Attempts {
    /// Nothing worked.
    pub fn all_refused(self) -> bool {
        self == Self::all(false)
    }

    pub(crate) fn all(worked: bool) -> Self {
        Self {
            read_a_file: worked,
            created_a_file: worked,
            used_the_network: worked,
            started_a_program: worked,
            exceeded_the_memory: worked,
        }
    }
}

pub(crate) fn send<T: Serialize>(writer: impl Write, message: &T) -> io::Result<()> {
    send_bytes(writer, &serde_json::to_vec(message)?)
}

pub(crate) fn receive<T: DeserializeOwned>(reader: impl Read, limit: u32) -> io::Result<T> {
    let body = receive_bytes(reader, limit)?;
    serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Same as [`send`], for something that is not JSON.
pub(crate) fn send_bytes(mut writer: impl Write, body: &[u8]) -> io::Result<()> {
    let size = u32::try_from(body.len()).map_err(io::Error::other)?;
    writer.write_all(&size.to_le_bytes())?;
    writer.write_all(body)?;
    writer.flush()
}

pub(crate) fn receive_bytes(mut reader: impl Read, limit: u32) -> io::Result<Vec<u8>> {
    let mut size = [0; 4];
    reader.read_exact(&mut size)?;
    let size = u32::from_le_bytes(size);
    if size > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("message of {size} bytes, over the limit"),
        ));
    }
    let mut body = Vec::new();
    // The memory grows with what really arrives, not with what is announced.
    reader.take(size.into()).read_to_end(&mut body)?;
    if body.len() < size as usize {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "cut message"));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_comes_back_unchanged() {
        let mut bytes = Vec::new();
        send(&mut bytes, &Request::Scan { size: 42 }).unwrap();
        let back = receive(&bytes[..], 100).unwrap();
        assert!(matches!(back, Request::Scan { size: 42 }));
    }

    #[test]
    fn a_hostile_answer_is_not_mistaken_for_the_end() {
        for bytes in [
            &b"\x05\0\0\0nul"[..],
            b"\x04\0\0\0null",
            b"\x01\0\0\0{",
            b"\xff\xff\xff\xff",
        ] {
            let error = receive::<Answer>(bytes, ANSWER_LIMIT).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{bytes:?}");
        }
        let error = receive::<Answer>(&b""[..], ANSWER_LIMIT).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
