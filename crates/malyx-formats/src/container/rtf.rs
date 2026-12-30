//! RTF documents. They are texts where objects and pictures are written in
//! hexadecimal.
//!
//! Word is very tolerant, and attackers use it to hide objects: this reader
//! follows what Word does, as described by the oletools project.

use std::io::{self, Read};

use memchr::{memchr3, memmem};

use super::{Budget, Visitor, cfb, deliver, office, read};

pub(super) const START: &[u8] = b"{\\rt";

/// Longest control word for Word, number included.
const LONGEST_WORD: usize = 253;

pub(super) fn open(bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    let mut parser = Parser {
        bytes,
        position: 0,
        depth: 0,
    };
    let mut objects = 0;
    let mut others = 0;
    while let Some(token) = parser.next() {
        let Token::Word(word) = token else {
            continue;
        };
        let going_on = match word {
            b"objdata" => {
                objects += 1;
                let name = format!("object {objects}");
                let mut content = Hexadecimal::new(&mut parser);
                read(
                    &name,
                    &mut content,
                    None,
                    budget,
                    visitor,
                    |content, visitor| {
                        open_object(&name, content, budget, visitor);
                    },
                )
            }
            b"pict" | b"datastore" | b"themedata" => {
                others += 1;
                let name = format!("{} {others}", String::from_utf8_lossy(word));
                let mut content = Hexadecimal::new(&mut parser);
                deliver(&name, &mut content, None, budget, visitor)
            }
            _ => true,
        };
        if !going_on {
            return;
        }
    }
}

/// An object starts with the name of its program, before its own data.
fn open_object(name: &str, content: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    visitor.part(name, content);
    if let Some((program, data)) = object(content) {
        if program.eq_ignore_ascii_case(b"package") {
            return office::open_attached_file(data, budget, visitor);
        }
        if !data.starts_with(cfb::START) {
            visitor.file(&format!("{name}/data"), data);
        }
    }
    // Found even if what comes before is wrong on purpose.
    if let Some(start) = memmem::find(content, cfb::START) {
        visitor.file(&format!("{name}/data"), &content[start..]);
    }
}

/// Name of the program and data of an embedded object.
fn object(content: &[u8]) -> Option<(&[u8], &[u8])> {
    const EMBEDDED: u32 = 2;
    // Version, then format.
    let (format, mut rest) = content.get(4..)?.split_first_chunk::<4>()?;
    if u32::from_le_bytes(*format) != EMBEDDED {
        return None;
    }
    // Then the program, a subject and an item, each with its length.
    let mut texts = [&[][..]; 3];
    for text in &mut texts {
        let (length, after) = rest.split_first_chunk::<4>()?;
        (*text, rest) = after.split_at_checked(u32::from_le_bytes(*length) as usize)?;
    }
    let program = texts[0].strip_suffix(b"\0").unwrap_or(texts[0]);
    let (size, data) = rest.split_first_chunk::<4>()?;
    let size = u32::from_le_bytes(*size) as usize;
    Some((program, data.get(..size).unwrap_or(data)))
}

enum Token<'a> {
    Open,
    Close,
    /// A control word, without its number.
    Word(&'a [u8]),
    /// `\'` and two characters: a letter written in hexadecimal.
    Letter,
    Text(&'a [u8]),
    Binary(&'a [u8]),
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn next(&mut self) -> Option<Token<'a>> {
        let rest = self.bytes.get(self.position..)?;
        let (used, token) = match rest.first()? {
            b'{' => {
                self.depth += 1;
                (1, Token::Open)
            }
            b'}' => {
                self.depth = self.depth.saturating_sub(1);
                (1, Token::Close)
            }
            b'\\' if rest.get(1) == Some(&b'\'') => (4, Token::Letter),
            b'\\' if rest.get(1).is_some_and(u8::is_ascii_alphabetic) => word(rest),
            // Any other symbol is ignored, with its character.
            b'\\' => (2, Token::Text(&[])),
            _ => {
                let end = memchr3(b'{', b'}', b'\\', rest).unwrap_or(rest.len());
                (end, Token::Text(&rest[..end]))
            }
        };
        self.position += used;
        Some(token)
    }
}

fn word(rest: &[u8]) -> (usize, Token<'_>) {
    let count = |from: usize, accepted: fn(&u8) -> bool| {
        let most = &rest[from..rest.len().min(LONGEST_WORD + 1)];
        most.iter().take_while(|byte| accepted(byte)).count()
    };
    let mut end = 1 + count(1, u8::is_ascii_alphabetic);
    let word = &rest[1..end];
    let sign = usize::from(rest.get(end) == Some(&b'-'));
    let digits = count((end + sign).min(rest.len()), u8::is_ascii_digit);
    let mut number = None;
    if digits > 0 {
        let start = end;
        end += sign + digits;
        let text = std::str::from_utf8(&rest[start..end]).unwrap_or_default();
        number = Some(text.parse().unwrap_or(i64::MAX));
    }
    // One space belongs to the word.
    end += usize::from(rest.get(end) == Some(&b' '));
    if word != b"bin" {
        return (end, Token::Word(word));
    }
    let size = usize::try_from(number.unwrap_or(0)).unwrap_or(0);
    let after = end.saturating_add(size).min(rest.len());
    (after, Token::Binary(&rest[end..after]))
}

/// Decodes a group written in hexadecimal, until it is closed.
struct Hexadecimal<'p, 'a> {
    parser: &'p mut Parser<'a>,
    /// Depth of the group.
    depth: usize,
    is_closed: bool,
    /// First half of the next byte.
    half: Option<u8>,
    text: &'a [u8],
    binary: &'a [u8],
}

impl<'p, 'a> Hexadecimal<'p, 'a> {
    fn new(parser: &'p mut Parser<'a>) -> Self {
        Self {
            depth: parser.depth,
            parser,
            is_closed: false,
            half: None,
            text: &[],
            binary: &[],
        }
    }
}

impl Read for Hexadecimal<'_, '_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut count = 0;
        while count < buffer.len() && !self.is_closed {
            if let Some((first, rest)) = self.binary.split_first() {
                // Binary data can come after half a byte.
                buffer[count] = match self.half {
                    Some(half) => {
                        self.half = Some(first & 0xF);
                        half << 4 | first >> 4
                    }
                    None => *first,
                };
                count += 1;
                self.binary = rest;
                continue;
            }
            if let Some((first, rest)) = self.text.split_first() {
                self.text = rest;
                // Anything else than a digit is ignored.
                let digit = char::from(*first).to_digit(16);
                if let Some(digit) = digit.and_then(|digit| u8::try_from(digit).ok()) {
                    if let Some(half) = self.half.take() {
                        buffer[count] = half << 4 | digit;
                        count += 1;
                    } else {
                        self.half = Some(digit);
                    }
                }
                continue;
            }
            match self.parser.next() {
                None => break,
                Some(Token::Close) if self.parser.depth < self.depth => {
                    self.is_closed = true;
                }
                Some(Token::Text(text)) => self.text = text,
                Some(Token::Binary(binary)) => self.binary = binary,
                // Word also loses the digit that comes before.
                Some(Token::Letter) => self.half = None,
                Some(Token::Open | Token::Close | Token::Word(_)) => {}
            }
        }
        Ok(count)
    }
}
