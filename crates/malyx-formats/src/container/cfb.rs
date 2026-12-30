//! Compound files: old Office documents, macros of all Office documents,
//! Outlook messages and MSI packages. They are small disks in one file, with a
//! table of sectors, folders ("storages") and files ("streams").
//!
//! Every stream of the directory is read, even one that no folder mentions:
//! Office ignores it, but attackers hide things there.

use std::io::{self, Read};

use malyx_core::Gap;

use super::office::{self, Macros};
use super::{Budget, Visitor, damaged, read};

pub(super) const START: &[u8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";

/// From this number, a sector is a mark such as "end" or "free".
const LAST_SECTOR: u32 = 0xFFFF_FFFA;

/// Streams and storages of one file. Real files have a few thousand at most.
const ENTRIES: usize = 50_000;

/// Memory booked for them, and for the macros.
const DIRECTORY: usize = 16 * 1024 * 1024;

/// Folders shown before the name of a stream.
const FOLDERS: usize = 50;

const MINI_SECTOR: usize = 64;

pub(super) fn open(bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    // Each of the three lists takes 4 bytes for 512 bytes of file, at most.
    let Some(_held) = budget.hold(DIRECTORY + bytes.len() / 32) else {
        return visitor.gap(None, Gap::TooMuchContent);
    };
    let Some(file) = Compound::new(bytes) else {
        return visitor.gap(None, damaged("its header is not valid"));
    };
    let entries = file.directory();
    if entries.len() == ENTRIES {
        visitor.gap(None, Gap::TooMuchContent);
    }

    let mut macros = Macros::default();
    for (index, entry) in entries.iter().enumerate() {
        if entry.kind != Kind::Stream || entry.size == 0 {
            continue;
        }
        if entry.name == "EncryptedPackage" {
            // The whole document, protected by a password.
            visitor.gap(None, Gap::PasswordProtected);
            continue;
        }
        let path = path(&entries, index);
        let mut stream = file.stream(entry);
        let parent = entry.parent.map(|parent| entries[parent].name.as_str());
        let in_macros = parent.is_some_and(|name| name.eq_ignore_ascii_case("VBA"));
        let size = Some(entry.size);
        let going_on = read(
            &path,
            &mut stream,
            size,
            budget,
            visitor,
            |content, visitor| {
                let name = &entry.name;
                office::open_stream(
                    name,
                    in_macros,
                    &path,
                    content,
                    &mut macros,
                    budget,
                    visitor,
                );
            },
        );
        if !going_on {
            return;
        }
    }
    macros.flush(budget, visitor);
}

/// Folders and name of a stream, as in `Macros/VBA/Module1`.
fn path(entries: &[Entry], mut index: usize) -> String {
    let mut names = vec![entries[index].name.as_str()];
    // Parents are found while going down from the root, so there is no loop.
    while let Some(parent) = entries[index].parent {
        index = parent;
        names.push(&entries[index].name);
        if names.len() > FOLDERS {
            break;
        }
    }
    names.reverse();
    names.join("/")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Storage,
    Stream,
    Root,
    Unused,
}

struct Entry {
    name: String,
    kind: Kind,
    /// Neighbours in the same storage, and first entry inside this one.
    links: [u32; 3],
    /// Storage that holds this entry. `None` in the root, or if it is lost.
    parent: Option<usize>,
    start: u32,
    size: u64,
}

struct Compound<'a> {
    bytes: &'a [u8],
    sector_size: usize,
    /// Streams below this size are stored in small sectors.
    mini_limit: u64,
    /// Sectors that hold the table: for each sector, the one that follows.
    table: Vec<u32>,
    /// Same for small sectors.
    mini_table: Vec<u32>,
    /// Sectors that hold the small sectors.
    mini_content: Vec<u32>,
    first_of_directory: u32,
}

impl<'a> Compound<'a> {
    fn new(bytes: &'a [u8]) -> Option<Self> {
        let header = bytes.get(..512)?;
        let number = |at: usize| u32_at(header, at).unwrap_or(LAST_SECTOR);
        let sector_size = match u16::from_le_bytes([header[30], header[31]]) {
            12 => 4096,
            _ => 512,
        };
        let mut file = Self {
            bytes,
            sector_size,
            mini_limit: u64::from(number(56)),
            table: vec![],
            mini_table: vec![],
            mini_content: vec![],
            first_of_directory: number(48),
        };

        // The table is itself in sectors, listed in the header first.
        let most = file.sector_count();
        let mut list = (0..109).map(|i| number(76 + i * 4)).collect::<Vec<_>>();
        let mut next = number(68);
        let mut read = 0;
        loop {
            let used = list.iter().filter(|sector| **sector < LAST_SECTOR);
            file.table.extend(used);
            read += 1;
            if next >= LAST_SECTOR || read > most || file.table.len() > most {
                break;
            }
            let sector = file.sector(next).as_chunks::<4>().0;
            let mut numbers = sector.iter().map(|number| u32::from_le_bytes(*number));
            list = numbers.by_ref().take(sector_size / 4 - 1).collect();
            next = numbers.next().unwrap_or(LAST_SECTOR);
        }

        file.mini_table = file.chain(number(60));
        let root = file.sector(file.first_of_directory).get(..128)?;
        file.mini_content = file.chain(u32_at(root, 116)?);
        Some(file)
    }

    fn sector_count(&self) -> usize {
        self.bytes.len() / self.sector_size
    }

    /// Content of a sector, cut or empty if the file ends before.
    fn sector(&self, number: u32) -> &'a [u8] {
        let start = (number as usize + 1).saturating_mul(self.sector_size);
        let end = start.saturating_add(self.sector_size).min(self.bytes.len());
        self.bytes.get(start..end).unwrap_or_default()
    }

    fn mini_sector(&self, number: u32) -> &'a [u8] {
        let position = number as usize * MINI_SECTOR;
        let Some(sector) = self.mini_content.get(position / self.sector_size) else {
            return &[];
        };
        let start = position % self.sector_size;
        let sector = self.sector(*sector);
        let end = (start + MINI_SECTOR).min(sector.len());
        sector.get(start..end).unwrap_or_default()
    }

    /// The sector that comes after `number`, according to `table`.
    fn after(&self, table: &[u32], number: u32) -> u32 {
        let in_one = self.sector_size / 4;
        table
            .get(number as usize / in_one)
            .and_then(|sector| u32_at(self.sector(*sector), number as usize % in_one * 4))
            .unwrap_or(LAST_SECTOR)
    }

    /// All the sectors that follow `first`.
    fn chain(&self, first: u32) -> Vec<u32> {
        let mut chain = Vec::new();
        let mut next = first;
        // More sectors than the file has means that it turns in circles.
        while next < LAST_SECTOR && chain.len() < self.sector_count() {
            chain.push(next);
            next = self.after(&self.table, next);
        }
        chain
    }

    fn directory(&self) -> Vec<Entry> {
        let sectors = self.chain(self.first_of_directory);
        let mut entries: Vec<_> = sectors
            .into_iter()
            .flat_map(|sector| self.sector(sector).as_chunks::<128>().0)
            .take(ENTRIES)
            .map(|entry| self.entry(entry))
            .collect();

        // Finds which storage holds each entry.
        let mut seen = vec![false; entries.len()];
        let mut waiting: Vec<(u32, Option<usize>)> = vec![];
        if let Some(root) = entries.first() {
            waiting.push((root.links[2], None));
            seen[0] = true;
        }
        while let Some((index, parent)) = waiting.pop() {
            let index = index as usize;
            if index >= entries.len() || std::mem::replace(&mut seen[index], true) {
                continue;
            }
            let entry = &mut entries[index];
            entry.parent = parent;
            let [left, right, inside] = entry.links;
            waiting.extend([(left, parent), (right, parent)]);
            if entry.kind == Kind::Storage {
                waiting.push((inside, Some(index)));
            }
        }
        entries
    }

    fn entry(&self, bytes: &[u8; 128]) -> Entry {
        let number = |at: usize| u32_at(bytes, at).unwrap_or_default();
        let length = usize::from(u16::from_le_bytes([bytes[64], bytes[65]]));
        // The zero at the end counts in the length.
        let units = bytes[..length.clamp(2, 64) - 2].as_chunks::<2>().0;
        let units: Vec<_> = units.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
        let high = if self.sector_size == 512 {
            // Old programs left anything there.
            0
        } else {
            u64::from(number(124)) << 32
        };
        Entry {
            name: readable_name(&units),
            kind: match bytes[66] {
                1 => Kind::Storage,
                2 => Kind::Stream,
                5 => Kind::Root,
                _ => Kind::Unused,
            },
            links: [number(68), number(72), number(76)],
            parent: None,
            start: number(116),
            size: high | u64::from(number(120)),
        }
    }

    fn stream(&self, entry: &Entry) -> Stream<'_> {
        Stream {
            file: self,
            mini: entry.size < self.mini_limit,
            sector: entry.start,
            position: 0,
            left: entry.size,
        }
    }
}

struct Stream<'c> {
    file: &'c Compound<'c>,
    mini: bool,
    sector: u32,
    /// Where to continue in this sector.
    position: usize,
    left: u64,
}

impl Read for Stream<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || buffer.is_empty() {
            return Ok(0);
        }
        let file = self.file;
        let (size, table) = if self.mini {
            (MINI_SECTOR, &file.mini_table)
        } else {
            (file.sector_size, &file.table)
        };
        if self.position == size {
            self.sector = file.after(table, self.sector);
            self.position = 0;
        }
        let sector = match self.sector {
            LAST_SECTOR.. => &[],
            number if self.mini => file.mini_sector(number),
            number => file.sector(number),
        };
        let content = sector.get(self.position..).unwrap_or_default();
        let left = usize::try_from(self.left).unwrap_or(usize::MAX);
        let count = content.len().min(buffer.len()).min(left);
        if count == 0 {
            return Err(io::Error::other("a stream is cut"));
        }
        buffer[..count].copy_from_slice(&content[..count]);
        self.position += count;
        self.left -= count as u64;
        Ok(count)
    }
}

/// MSI packages pack two letters in one character, to allow longer names.
fn readable_name(units: &[u16]) -> String {
    const LETTERS: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    let mut name = String::new();
    for unit in char::decode_utf16(units.iter().copied()) {
        let unit = unit.unwrap_or(char::REPLACEMENT_CHARACTER);
        let letter = |number: u32| char::from(LETTERS[number as usize % 64]);
        match u32::from(unit) {
            code @ 0x3800..0x4800 => {
                name.push(letter(code - 0x3800));
                name.push(letter((code - 0x3800) >> 6));
            }
            code @ 0x4800..0x4840 => name.push(letter(code - 0x4800)),
            // Marks a table of the package.
            0x4840 => {}
            _ => name.push(unit),
        }
    }
    name
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..)?.first_chunk::<4>()?;
    Some(u32::from_le_bytes(*bytes))
}
