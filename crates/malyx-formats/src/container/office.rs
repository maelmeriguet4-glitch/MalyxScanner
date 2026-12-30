//! What old Office documents hide inside their streams: macros, attached files
//! and passwords.

use std::io::{self, Read};

use flate2::bufread::ZlibDecoder;
use malyx_core::Gap;
use memchr::memmem;

use super::{Budget, Visitor, damaged, deliver};

/// Looks inside one stream of a compound file. `in_macros` tells that it is in
/// the folder of the macros.
pub(super) fn open_stream(
    name: &str,
    in_macros: bool,
    path: &str,
    content: &[u8],
    macros: &mut Macros,
    budget: &Budget,
    visitor: &mut dyn Visitor,
) {
    if in_macros || is_part(name) {
        visitor.part(path, content);
    } else {
        visitor.file(path, content);
    }
    match name {
        "\u{1}Ole10Native" => open_attached_file(content, budget, visitor),
        "PowerPoint Document" => open_presentation(content, budget, visitor),
        "Workbook" | "Book" => look_at_workbook(content, visitor),
        // Bit "encrypted" of the header.
        "WordDocument" if content.get(11).is_some_and(|flags| flags & 1 != 0) => {
            visitor.gap(None, Gap::PasswordProtected);
        }
        // Mark of an encrypted presentation.
        "Current User" if content.get(12..16) == Some(b"\xDF\xC4\xD1\xF3") => {
            visitor.gap(None, Gap::PasswordProtected);
        }
        _ => {}
    }

    if let Some(start) = find_macro(content) {
        macros.add(&content[start..], budget, visitor);
    } else if in_macros && is_module(name) {
        // Office can still run the compiled form of the macro. Attackers remove
        // the source so that nobody can read it.
        let reason = "the source of this macro is missing";
        visitor.gap(Some(path), damaged(reason));
    }
}

/// The source of all the macros of a document, put together: one often starts
/// by itself, and calls another one that does the harm.
#[derive(Default)]
pub(super) struct Macros {
    source: Vec<u8>,
}

impl Macros {
    /// No honest document has more. The rest is given separately.
    const MOST: usize = 2 * 1024 * 1024;

    fn add(&mut self, compressed: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
        // The first byte only says that it is compressed.
        let mut rest = compressed.get(1..).unwrap_or_default();
        let mut chunk = vec![];
        while let Some((content, is_compressed, after)) = split_chunk(rest) {
            chunk.clear();
            if is_compressed {
                decompress(content, &mut chunk);
            } else {
                chunk.extend(content);
            }
            self.source.append(&mut chunk);
            rest = after;
            if self.source.len() > Self::MOST && !self.flush(budget, visitor) {
                return;
            }
        }
    }

    /// Returns `false` when everything must stop.
    pub(super) fn flush(&mut self, budget: &Budget, visitor: &mut dyn Visitor) -> bool {
        let size = Some(self.source.len() as u64);
        let going_on = self.source.is_empty()
            || deliver("macros.bas", &mut &*self.source, size, budget, visitor);
        self.source.clear();
        going_on
    }
}

/// Streams that only make sense for the program that wrote the document.
fn is_part(name: &str) -> bool {
    const PARTS: &[&str] = &[
        "0Table",
        "1Table",
        "Book",
        "Contents",
        "Current User",
        "Data",
        "ObjInfo",
        "PROJECT",
        "PROJECTwm",
        "Pictures",
        "PowerPoint Document",
        "WordDocument",
        "Workbook",
    ];
    // The properties of a document start with a control character.
    name.starts_with(char::is_control) || PARTS.contains(&name)
}

/// The other streams of the folder describe the project.
fn is_module(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name != "dir" && name != "_vba_project" && !name.starts_with("__srp_")
}

/// The source of a macro always starts with the word "Attribute". Once
/// compressed, its eight first letters are left as they are.
fn find_macro(content: &[u8]) -> Option<usize> {
    memmem::find_iter(content, b"\0Attribut")
        .filter_map(|position| position.checked_sub(3))
        .find(|start| content[*start] == 1 && content[start + 2] & 0x70 == 0x30)
}

/// First chunk of a compressed macro, whether it is really compressed, and the
/// rest.
fn split_chunk(bytes: &[u8]) -> Option<(&[u8], bool, &[u8])> {
    let (header, rest) = bytes.split_first_chunk::<2>()?;
    let header = u16::from_le_bytes(*header);
    if header & 0x7000 != 0x3000 {
        return None;
    }
    let size = usize::from(header & 0x0FFF) + 1;
    let (content, rest) = rest.split_at(size.min(rest.len()));
    Some((content, header & 0x8000 != 0, rest))
}

/// Decompresses a chunk of a macro, as [MS-OVBA] 2.4.1 describes. It gives
/// 4,096 bytes at most.
pub(super) fn decompress(mut content: &[u8], chunk: &mut Vec<u8>) {
    while let Some((flags, rest)) = content.split_first() {
        content = rest;
        for bit in 0..8 {
            if chunk.len() >= 4096 {
                return;
            }
            if flags >> bit & 1 == 0 {
                let Some((letter, rest)) = content.split_first() else {
                    return;
                };
                chunk.push(*letter);
                content = rest;
                continue;
            }
            // Copies something that was already written.
            let Some((token, rest)) = content.split_first_chunk::<2>() else {
                return;
            };
            content = rest;
            let token = u16::from_le_bytes(*token);
            let bits = chunk.len().next_power_of_two().ilog2().max(4);
            let length = usize::from(token & (0xFFFF >> bits)) + 3;
            let distance = usize::from(token >> (16 - bits)) + 1;
            let Some(start) = chunk.len().checked_sub(distance) else {
                return;
            };
            // The copy can overlap what it writes: it is then a repetition.
            let end = chunk.len() + length;
            while chunk.len() < end {
                let size = (chunk.len() - start).min(end - chunk.len());
                chunk.extend_from_within(start..start + size);
            }
        }
    }
}

/// A file dropped into a document. It keeps its name.
pub(super) fn open_attached_file(content: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    if let Some((name, file)) = attached_file(content) {
        let announced = Some(file.len() as u64);
        deliver(&name, &mut &*file, announced, budget, visitor);
    }
}

fn attached_file(content: &[u8]) -> Option<(String, &[u8])> {
    // Size of the rest, then a number that is always 2.
    let rest = content.get(4..)?.strip_prefix(b"\x02\0")?;
    let (label, rest) = split_text(rest)?;
    let (path, rest) = split_text(rest)?;
    // Then a mark, and the path of a temporary copy, with its length.
    let (length, rest) = rest.get(4..)?.split_first_chunk::<4>()?;
    let rest = rest.get(u32::from_le_bytes(*length) as usize..)?;
    let (size, rest) = rest.split_first_chunk::<4>()?;
    let size = u32::from_le_bytes(*size) as usize;
    let file = rest.get(..size).unwrap_or(rest);

    let name = if label.is_empty() { path } else { label };
    let name = name.rsplit(['\\', '/']).next().unwrap_or_default();
    let name = if name.is_empty() {
        "attached file"
    } else {
        name
    };
    Some((name.to_owned(), file))
}

fn split_text(bytes: &[u8]) -> Option<(String, &[u8])> {
    let end = memchr::memchr(0, bytes)?;
    let text = String::from_utf8_lossy(&bytes[..end]).into_owned();
    Some((text, &bytes[end + 1..]))
}

/// Presentations keep their macros and objects in records, usually compressed.
fn open_presentation(content: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    const OBJECT: u16 = 0x1011;
    let mut rest = content;
    let mut count = 0;
    while let Some((header, after)) = rest.split_first_chunk::<8>() {
        let [i0, i1, k0, k1, size @ ..] = *header;
        let size = u32::from_le_bytes(size) as usize;
        let record = after.get(..size).unwrap_or(after);
        if u16::from_le_bytes([k0, k1]) == OBJECT {
            count += 1;
            let name = format!("object {count}");
            let compressed = u16::from_le_bytes([i0, i1]) >> 4 == 1;
            let going_on = if let Some((size, content)) =
                record.split_first_chunk::<4>().filter(|_| compressed)
            {
                let mut reader = Lenient {
                    reader: ZlibDecoder::new(content),
                    announced: u32::from_le_bytes(*size).into(),
                };
                deliver(&name, &mut reader, None, budget, visitor)
            } else {
                let announced = Some(record.len() as u64);
                deliver(&name, &mut &*record, announced, budget, visitor)
            };
            if !going_on {
                return;
            }
        }
        rest = after.get(size..).unwrap_or_default();
    }
}

/// PowerPoint often forgets the last bytes, which only say that it is the end.
/// This is no problem when all the content announced is there.
struct Lenient<R> {
    reader: R,
    /// Bytes still expected.
    announced: u64,
}

impl<R: Read> Read for Lenient<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.reader.read(buffer) {
            Ok(count) => {
                self.announced = self.announced.saturating_sub(count as u64);
                Ok(count)
            }
            Err(_) if self.announced == 0 => Ok(0),
            Err(error) => Err(error),
        }
    }
}

fn look_at_workbook(content: &[u8], visitor: &mut dyn Visitor) {
    const END: u16 = 0x0A;
    const PASSWORD: u16 = 0x2F;
    const SHEET: u16 = 0x85;
    let mut rest = content;
    while let Some((header, after)) = rest.split_first_chunk::<4>() {
        let [k0, k1, s0, s1] = *header;
        let size = usize::from(u16::from_le_bytes([s0, s1]));
        match u16::from_le_bytes([k0, k1]) {
            END => return,
            PASSWORD => return visitor.gap(None, Gap::PasswordProtected),
            // The type of the sheet: 1 for the macros of Excel 4.0.
            SHEET if after.get(5) == Some(&1) => {
                visitor.gap(Some("Excel 4.0 macros"), Gap::ContentNotExtracted);
            }
            _ => {}
        }
        rest = after.get(size..).unwrap_or_default();
    }
}
