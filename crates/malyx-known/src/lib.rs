//! Lists of known malware, recognised by the SHA-256 of their content.
//!
//! A list can hold a million fingerprints, so it is one block of bytes that is
//! searched as it is: 14 bytes for each fingerprint, in order.
//!
//! | Bytes | Content |
//! |---|---|
//! | 8 | `MALYXFP1` |
//! | 4 | Number of names |
//! | 1 + its size | Each name |
//! | 4 | Number of fingerprints |
//! | 14 each | First 12 bytes of the SHA-256, then the number of its name |
//!
//! Numbers start with their smallest byte. Two files with the same first 12
//! bytes do not exist by accident, and making one on purpose is out of reach.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{self, BufRead};
use std::sync::Arc;

const MAGIC: &[u8; 8] = b"MALYXFP1";

/// Bytes kept from a SHA-256.
const KEY: usize = 12;

/// Bytes for one fingerprint.
const RECORD: usize = KEY + 2;

/// Fingerprints that a list can hold: 56 MB of memory.
const MOST: usize = 4_000_000;

/// Longest name of a malware, in bytes.
const NAME: usize = 64;

/// A problem with a list of fingerprints.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KnownError {
    /// The list could not be read.
    #[error(transparent)]
    Read(#[from] io::Error),
    /// A line is not a fingerprint. Ignoring it would silently reduce
    /// protection.
    #[error("line {line} does not start with a SHA-256, which has 64 letters and digits")]
    Line {
        /// Number of the line, from 1.
        line: usize,
    },
    /// The list would need too much memory.
    #[error("there are more than 4,000,000 fingerprints")]
    TooMany,
    /// The list has more than 65,535 different names.
    #[error("there are too many different names")]
    TooManyNames,
    /// The bytes do not follow the format.
    #[error("the list of fingerprints is damaged ({0})")]
    Damaged(&'static str),
}

/// A list of known malware.
#[derive(Debug, Clone)]
pub struct Known {
    // Shared by the copies: they can be big.
    bytes: Arc<Vec<u8>>,
    names: Arc<Vec<String>>,
    /// Where the fingerprints start.
    start: usize,
    trusted: bool,
}

impl Default for Known {
    /// A list with nothing in it.
    fn default() -> Self {
        Self::pack(&[], &[]).trust(false)
    }
}

impl Known {
    /// Reads a text with one SHA-256 per line, that a name can follow after a
    /// space or a comma. Empty lines and those that start with `#` are skipped.
    ///
    /// Nobody checked such a list, so it is not trusted.
    pub fn from_text(mut text: impl BufRead) -> Result<Self, KnownError> {
        let mut names: Vec<String> = vec![];
        let mut numbers: HashMap<String, u16> = HashMap::new();
        let mut records: Vec<([u8; KEY], u16)> = vec![];
        let mut line = vec![];
        for number in 1.. {
            line.clear();
            if text.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            let content = line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&line);
            let content = content.trim_ascii();
            if content.is_empty() || content.starts_with(b"#") {
                continue;
            }
            let (key, name) = read_line(content).ok_or(KnownError::Line { line: number })?;
            let name = match numbers.get(&name) {
                _ if name.is_empty() => 0,
                Some(name) => *name,
                None => {
                    names.push(name.clone());
                    let number = u16::try_from(names.len());
                    let number = number.map_err(|_| KnownError::TooManyNames)?;
                    numbers.insert(name, number);
                    number
                }
            };
            records.push((key, name));
            if records.len() > MOST {
                return Err(KnownError::TooMany);
            }
        }
        // Among lines with the same fingerprint, one with a name is better.
        records.sort_unstable_by_key(|(key, name)| (*key, *name == 0, *name));
        records.dedup_by_key(|(key, _)| *key);
        Ok(Self::pack(&names, &records))
    }

    fn pack(names: &[String], records: &[([u8; KEY], u16)]) -> Self {
        let size = |count: usize| (count as u32).to_le_bytes();
        let mut bytes = MAGIC.to_vec();
        bytes.extend(size(names.len()));
        for name in names {
            bytes.push(name.len() as u8);
            bytes.extend(name.as_bytes());
        }
        bytes.extend(size(records.len()));
        let start = bytes.len();
        bytes.reserve_exact(records.len() * RECORD);
        for (key, name) in records {
            bytes.extend(key);
            bytes.extend(name.to_le_bytes());
        }
        Self {
            bytes: Arc::new(bytes),
            names: Arc::new(names.to_vec()),
            start,
            trusted: false,
        }
    }

    /// Reads a list made by [`Self::as_bytes`]. It is not trusted at first.
    pub fn from_bytes(mut bytes: Vec<u8>) -> Result<Self, KnownError> {
        bytes.shrink_to_fit();
        let mut rest = bytes.as_slice();
        if rest.split_off(..MAGIC.len()) != Some(MAGIC) {
            return Err(KnownError::Damaged("unknown format"));
        }
        let cut = KnownError::Damaged("the end is missing");
        let mut names = vec![];
        for _ in 0..number(&mut rest).ok_or(cut)? {
            let name = rest
                .split_off_first()
                .and_then(|size| rest.split_off(..usize::from(*size)))
                .ok_or(KnownError::Damaged("the end is missing"))?;
            let name = std::str::from_utf8(name);
            names.push(
                name.map_err(|_| KnownError::Damaged("a name is not a text"))?
                    .to_owned(),
            );
        }
        let count = number(&mut rest).ok_or(KnownError::Damaged("the end is missing"))?;
        if count.checked_mul(RECORD) != Some(rest.len()) {
            return Err(KnownError::Damaged("the size is wrong"));
        }
        if count > MOST {
            return Err(KnownError::TooMany);
        }
        let (records, _) = rest.as_chunks::<RECORD>();
        // Otherwise, some fingerprints would never be found.
        if !records.is_sorted_by(|a, b| a[..KEY] < b[..KEY]) {
            return Err(KnownError::Damaged("the order is wrong"));
        }
        if records.iter().any(|record| name_of(record) > names.len()) {
            return Err(KnownError::Damaged("a name is missing"));
        }
        let start = bytes.len() - rest.len();
        Ok(Self {
            bytes: Arc::new(bytes),
            names: Arc::new(names),
            start,
            trusted: false,
        })
    }

    /// The list as one block, to keep it or to send it.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Says if this list comes from the Malyx project, and was checked.
    pub fn trust(mut self, trusted: bool) -> Self {
        self.trusted = trusted;
        self
    }

    /// The list comes from the Malyx project.
    pub fn is_trusted(&self) -> bool {
        self.trusted
    }

    /// Number of fingerprints.
    pub fn len(&self) -> usize {
        self.records().len()
    }

    /// There is no fingerprint at all.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Name of the malware that has this SHA-256, which can be empty. `None` if
    /// it is not in the list.
    pub fn find(&self, sha256: &[u8; 32]) -> Option<&str> {
        let records = self.records();
        let place = records.binary_search_by(|record| record[..KEY].cmp(&sha256[..KEY]));
        let name = name_of(&records[place.ok()?]);
        let name = name.checked_sub(1).and_then(|index| self.names.get(index));
        Some(name.map_or("", String::as_str))
    }

    fn records(&self) -> &[[u8; RECORD]] {
        self.bytes[self.start..].as_chunks().0
    }
}

/// Number of the name of a fingerprint, from 1. Zero if it has none.
fn name_of(record: &[u8; RECORD]) -> usize {
    usize::from(u16::from_le_bytes([record[KEY], record[KEY + 1]]))
}

fn number(rest: &mut &[u8]) -> Option<usize> {
    let bytes = rest.split_off(..4)?.try_into().ok()?;
    usize::try_from(u32::from_le_bytes(bytes)).ok()
}

/// The start of a SHA-256, and the name that follows.
fn read_line(line: &[u8]) -> Option<([u8; KEY], String)> {
    let (sha256, rest) = line.split_at_checked(64)?;
    let is_separator = |byte: &u8| byte.is_ascii_whitespace() || matches!(byte, b',' | b';');
    if !sha256.iter().all(u8::is_ascii_hexdigit) || !rest.first().is_none_or(is_separator) {
        return None;
    }
    let digit = |byte: u8| char::from(byte).to_digit(16).map(|digit| digit as u8);
    let mut key = [0; KEY];
    for (byte, pair) in key.iter_mut().zip(sha256.as_chunks::<2>().0) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    let start = rest.iter().position(|byte| !is_separator(byte));
    let name = String::from_utf8_lossy(&rest[start.unwrap_or(rest.len())..]).into_owned();
    let mut size = name.len().min(NAME);
    while !name.is_char_boundary(size) {
        size -= 1;
    }
    Some((key, name[..size].trim_end().to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256 that only differ by one byte.
    fn sha256(index: usize, value: u8) -> [u8; 32] {
        let mut bytes = [0x55; 32];
        bytes[index] = value;
        bytes
    }

    fn hex(bytes: [u8; 32]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn list(text: &str) -> Known {
        Known::from_text(text.as_bytes()).unwrap()
    }

    #[test]
    fn every_fingerprint_is_found_with_its_name() {
        let text = format!(
            "# Comment\r\n{}\n\n{}  Emotet \n{},Agent Tesla\n{};Emotet\n",
            hex(sha256(0, 9)).to_uppercase(),
            hex(sha256(0, 1)),
            hex(sha256(11, 7)),
            hex(sha256(3, 200)),
        );
        let first = list(&text);
        let second = Known::from_bytes(first.as_bytes().to_vec()).unwrap();
        for known in [first, second] {
            assert_eq!(known.len(), 4);
            assert_eq!(known.find(&sha256(0, 9)), Some(""));
            assert_eq!(known.find(&sha256(0, 1)), Some("Emotet"));
            assert_eq!(known.find(&sha256(11, 7)), Some("Agent Tesla"));
            assert_eq!(known.find(&sha256(3, 200)), Some("Emotet"));
            for (index, value) in [(0, 2), (3, 199), (11, 8), (31, 85)] {
                assert_eq!(known.find(&sha256(index, value)), None);
            }
            assert!(!known.is_trusted());
        }
    }

    #[test]
    fn an_empty_list_finds_nothing() {
        for known in [Known::default(), list(""), list("# nothing\n")] {
            assert!(known.is_empty());
            assert_eq!(known.find(&[0; 32]), None);
        }
    }

    #[test]
    fn the_same_fingerprint_twice_keeps_its_name() {
        let line = hex(sha256(0, 1));
        let known = list(&format!("{line}\n{line} Emotet\n{line}\n"));
        assert_eq!(known.len(), 1);
        assert_eq!(known.find(&sha256(0, 1)), Some("Emotet"));
    }

    #[test]
    fn a_wrong_line_is_an_error_and_not_a_silent_skip() {
        let good = hex(sha256(0, 1));
        for bad in [
            "hello",
            &good[1..],
            &format!("{good}a"),
            &good.replace('5', "x"),
        ] {
            let text = format!("{good}\n{bad}\n");
            let error = Known::from_text(text.as_bytes()).unwrap_err();
            assert!(matches!(error, KnownError::Line { line: 2 }), "{bad}");
        }
    }

    #[test]
    fn long_names_are_cut_between_two_letters() {
        let known = list(&format!("{} {}", hex(sha256(0, 1)), "é".repeat(100)));
        assert_eq!(known.find(&sha256(0, 1)), Some("é".repeat(32).as_str()));
    }

    #[test]
    fn a_damaged_list_is_refused() {
        let text = format!("{} Emotet\n{}\n", hex(sha256(0, 1)), hex(sha256(0, 2)));
        let bytes = list(&text).as_bytes().to_vec();
        for size in 0..bytes.len() {
            assert!(Known::from_bytes(bytes[..size].to_vec()).is_err(), "{size}");
        }
        assert!(Known::from_bytes([&bytes[..], b"x"].concat()).is_err());
        // The order of the fingerprints, then the number of a name.
        for (from_end, value) in [(2 * RECORD, 3), (1, 1)] {
            let mut bytes = bytes.clone();
            let place = bytes.len() - from_end;
            bytes[place] = value;
            assert!(Known::from_bytes(bytes).is_err());
        }
    }
}
