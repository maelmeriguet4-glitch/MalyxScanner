use std::io::Cursor;
use std::ops::Range;

use malyx_core::{Evidence, Gap};
use memchr::memmem;
use zip::read::Config;
use zip::unstable::read::ZipIterable;
use zip::{SUPPORTED_COMPRESSION_METHODS, ZipReadOptions};

use super::{Budget, FILES, Visitor, damaged, deliver};

const FILE_HEADER: &[u8] = b"PK\x03\x04";
const END: &[u8] = b"PK\x05\x06";

/// Size of the end record, followed by a comment of 65,535 bytes at most.
const END_SIZE: usize = 22;

/// The end of a ZIP is there, whatever comes first.
pub(super) fn has_end(bytes: &[u8]) -> bool {
    end(bytes).is_some()
}

fn end(bytes: &[u8]) -> Option<usize> {
    let start = bytes.len().saturating_sub(END_SIZE + 0xFFFF);
    memmem::rfind(&bytes[start..], END)
        .map(|position| start + position)
        .filter(|position| position + END_SIZE <= bytes.len())
}

/// `sure` tells that `bytes` start like a ZIP, so not being able to read it is
/// a problem worth mentioning.
pub(super) fn open(bytes: &[u8], sure: bool, budget: &Budget, visitor: &mut dyn Visitor) {
    // A ZIP is read from its end, so programs only see the last one when
    // several are glued together. Attackers use it to hide the others.
    let mut rest = bytes;
    let mut opened = false;
    let mut complete = true;
    while !rest.is_empty() && budget.exhausted().is_none() {
        let mut archive = match ZipIterable::try_new(Cursor::new(rest), Config::default()) {
            Ok(archive) => archive,
            Err(error) => {
                let hidden = || opened && complete && has_unlisted_file(rest, 0, vec![]);
                if (sure && !opened) || hidden() {
                    visitor.gap(None, damaged(error));
                }
                break;
            }
        };
        opened = true;
        let list = read_entries(rest, &mut archive, budget, visitor);
        // An empty archive is only made of its end.
        let start = list.places.iter().map(|place| place.start).min();
        let start = start.or_else(|| end(rest)).unwrap_or(0).min(rest.len() - 1);
        complete &= list.complete;
        if complete && has_unlisted_file(rest, start, list.places) {
            let reason = "it holds a file that is not in its list".to_owned();
            visitor.gap(None, Gap::Damaged { reason });
        }
        rest = &rest[..start];
    }
}

/// Reads a ZIP that may be glued after another container. That container can
/// also hold a ZIP in pieces, which looks the same but cannot be read here: the
/// problems are not worth mentioning.
pub(super) fn open_glued(bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    struct FilesOnly<'v>(&'v mut dyn Visitor);
    impl Visitor for FilesOnly<'_> {
        fn file(&mut self, name: &str, bytes: &[u8]) {
            self.0.file(name, bytes);
        }
        fn part(&mut self, name: &str, bytes: &[u8]) {
            self.0.part(name, bytes);
        }
        fn decoded(&mut self, name: &str, bytes: &[u8]) {
            self.0.decoded(name, bytes);
        }
        fn evidence(&mut self, evidence: Evidence) {
            self.0.evidence(evidence);
        }
        fn gap(&mut self, _: Option<&str>, _: Gap) {}
    }
    if let Ok(mut archive) = ZipIterable::try_new(Cursor::new(bytes), Config::default()) {
        read_entries(bytes, &mut archive, budget, &mut FilesOnly(visitor));
    }
}

/// The files that an archive announces.
struct List {
    /// Every file could be read from the list.
    complete: bool,
    /// Bytes used by each file.
    places: Vec<Range<usize>>,
}

fn read_entries(
    bytes: &[u8],
    archive: &mut ZipIterable<Cursor<&[u8]>>,
    budget: &Budget,
    visitor: &mut dyn Visitor,
) -> List {
    let mut list = List {
        complete: false,
        places: Vec::new(),
    };
    let entries = match archive.files() {
        Ok(entries) => entries,
        Err(error) => {
            visitor.gap(None, damaged(error));
            return list;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                visitor.gap(None, damaged(error));
                return list;
            }
        };
        if budget.exhausted().is_some() {
            return list;
        }
        if list.places.len() == FILES as usize {
            visitor.gap(None, Gap::TooMuchContent);
            return list;
        }
        list.places
            .extend(place(bytes, entry.header_start(), entry.compressed_size()));
        let name = match entry.name() {
            Ok(name) => name.into_owned(),
            Err(_) => String::from_utf8_lossy(entry.name_raw()).into_owned(),
        };
        // A folder has no content, unless someone wants to hide it.
        if entry.is_dir() && entry.compressed_size() == 0 {
            continue;
        }
        if entry.encrypted() {
            visitor.gap(Some(&name), Gap::PasswordProtected);
            continue;
        }
        if !SUPPORTED_COMPRESSION_METHODS.contains(&entry.compression()) {
            visitor.gap(Some(&name), Gap::ContentNotExtracted);
            continue;
        }
        let size = entry.size();
        let mut reader = Cursor::new(bytes);
        match entry.with_reader(&mut reader, ZipReadOptions::default()) {
            Ok(mut file) => {
                if !deliver(&name, &mut file, Some(size), budget, visitor) {
                    return list;
                }
            }
            Err(error) => visitor.gap(Some(&name), damaged(error)),
        }
    }
    list.complete = true;
    list
}

/// Bytes used by a file: its header, its name and its content.
fn place(bytes: &[u8], header: u64, size: u64) -> Option<Range<usize>> {
    let start = usize::try_from(header).ok()?;
    let header = bytes.get(start..)?.get(..30)?;
    let length = |at: usize| usize::from(u16::from_le_bytes([header[at], header[at + 1]]));
    let end = (start + 30 + length(26) + length(28))
        .saturating_add(usize::try_from(size).unwrap_or(usize::MAX));
    header
        .starts_with(FILE_HEADER)
        .then(|| start..end.min(bytes.len()))
}

/// Looks for the header of a file outside the places in `listed`. Programs
/// that repair archives, and some others, would extract that file.
fn has_unlisted_file(bytes: &[u8], from: usize, mut listed: Vec<Range<usize>>) -> bool {
    listed.sort_unstable_by_key(|place| place.start);
    listed.push(bytes.len()..bytes.len());
    let mut start = from;
    listed.into_iter().any(|place| {
        // What is between the listed files, if there is something.
        let between = bytes.get(start..place.start).unwrap_or_default();
        let hidden = memmem::find_iter(between, FILE_HEADER)
            .any(|position| is_file_header(&bytes[start + position..]));
        start = start.max(place.end);
        hidden
    })
}

/// The four letters alone also exist in programs that read ZIP files.
fn is_file_header(bytes: &[u8]) -> bool {
    let Some(header) = bytes.get(..30) else {
        return false;
    };
    let number = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
    let (version, method, name) = (number(4) & 0xFF, number(8), usize::from(number(26)));
    version <= 63
        && matches!(method, 0 | 8 | 9 | 12 | 14 | 93 | 95 | 98 | 99)
        && (1..=4096).contains(&name)
        && bytes
            .get(30..30 + name)
            .is_some_and(|name| !name.iter().any(u8::is_ascii_control))
}
