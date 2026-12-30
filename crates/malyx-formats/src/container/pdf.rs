//! PDF documents. They are lists of numbered objects, some of which are
//! followed by a stream of data, usually compressed.
//!
//! A PDF ends with a table that gives the position of its objects. It is not
//! used here: programs repair wrong tables, each in its own way, and attackers
//! play with it. Every object of the file is read instead, wherever it is, even
//! if it is not used any more.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{self, Cursor, Read};

use malyx_core::Gap;
use memchr::{memchr, memchr2, memchr3, memmem};

use super::pdf_filters::{self, FILTERS, Parameters, Reader};
use super::pdf_password::Protection;
use super::{Budget, Container, FILES, Visitor, damaged, deliver, read};

const START: &[u8] = b"%PDF";

/// Programs accept something else before the start, in this limit.
const JUNK: usize = 1024;

/// Memory for the lists and the buffers of one document.
const BUFFERS: usize = 16 * 1024 * 1024;

/// Small contents are put together in blocks of this size, because looking at
/// thousands of them one by one is slow.
const BLOCK: usize = 1024 * 1024;
const SMALL: usize = 64 * 1024;

/// What is enough to know that a stream is a file of its own.
const START_SIZE: u64 = 64 * 1024;

/// Other streams are read by pieces of this size.
const PIECE: u64 = 32 * 1024 * 1024;

/// Attached files and scripts whose place is remembered.
const NOTES: usize = 10_000;

/// Longest name kept for an attached file.
const NAME: usize = 500;

/// Dictionaries inside each other.
const DEPTH: usize = 500;

/// Letters kept from a key or another name of the format.
const WORD: usize = 1000;

/// Objects that can hold the same attached file, one for each system.
const COPIES: usize = 10;

pub(super) fn is_pdf(bytes: &[u8]) -> bool {
    let start = &bytes[..bytes.len().min(JUNK + START.len())];
    memmem::find(start, START).is_some()
}

pub(super) fn open(bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    let Some(_held) = budget.hold(BUFFERS) else {
        return visitor.gap(None, Gap::TooMuchContent);
    };
    if bytes.starts_with(START) && objects(bytes).next().is_none() {
        return visitor.gap(None, damaged("it holds no object"));
    }
    let mut document = Document::default();
    // The name can be written in another way, but it is then noticed later.
    if memmem::find(bytes, b"/Encrypt").is_some() {
        document.find_protection(bytes, budget);
    }
    if document.read_objects(bytes, budget, visitor) {
        // Without the password, there is nothing to see in the streams.
        if !document.is_locked {
            document.read_streams(bytes, budget, visitor);
        }
    }
}

/// Words "obj" that start an object, and "trailer".
fn objects(bytes: &[u8]) -> impl Iterator<Item = usize> {
    // Not at the end of another word, such as "endobj".
    memmem::find_iter(bytes, b"obj")
        .filter(|start| *start == 0 || !bytes[start - 1].is_ascii_alphabetic())
}

fn trailers(bytes: &[u8]) -> impl Iterator<Item = usize> {
    memmem::find_iter(bytes, b"trailer").map(|start| start + 7)
}

/// Position of the content of an object. The last one replaces the others.
fn find_object(bytes: &[u8], number: u32) -> Option<usize> {
    memmem::rfind_iter(bytes, b"obj")
        .find(|start| matches!(object_before(bytes, *start), Some((found, _)) if found == number))
        .map(|start| start + 3)
}

#[derive(Default)]
struct Document {
    /// All the objects in clear text: names and texts can be written in several
    /// ways, which hides them from the rules.
    structure: Block,
    /// Small contents.
    contents: Block,
    streams: Vec<Stream>,
    /// What other objects say about a stream.
    notes: BTreeMap<u32, Note>,
    scripts: usize,
    protection: Option<Protection>,
    /// It is encrypted, and needs a password.
    is_locked: bool,
    /// Bytes that can still be read to find the objects.
    effort: usize,
}

struct Stream {
    object: Object,
    /// Where its dictionary starts.
    position: usize,
}

/// Number of an object, and its version.
type Object = (u32, u32);

enum Note {
    Script,
    /// An attached file, with its name.
    File(String),
}

impl Document {
    /// Returns `false` when objects that overlap make the reading too long.
    fn spend(&mut self, bytes: usize) -> bool {
        let left = self.effort.checked_sub(bytes);
        self.effort = left.unwrap_or(0);
        left.is_some()
    }

    /// Finds whether the document is encrypted, and how to decrypt it if it
    /// needs no password.
    fn find_protection(&mut self, bytes: &[u8], budget: &Budget) {
        self.effort = effort(bytes);
        let objects = objects(bytes).map(|start| start + 3);
        for position in trailers(bytes).chain(objects) {
            let dictionary = walk(bytes, position, false, &mut |_| {});
            if budget.exhausted().is_some() || !self.spend(dictionary.end - position) {
                return;
            }
            let settings = match dictionary.encryption {
                Some(Encryption::Here(position)) => Some(position),
                Some(Encryption::In(object)) => {
                    // The whole document is searched.
                    if !self.spend(bytes.len()) {
                        return;
                    }
                    find_object(bytes, object)
                }
                None => continue,
            };
            self.is_locked = true;
            self.protection =
                settings.and_then(|settings| Protection::new(bytes, settings, &dictionary.id));
            if self.protection.is_some() {
                return;
            }
        }
    }

    /// Reads all the objects, and keeps their streams for later. Returns
    /// `false` when everything must stop.
    fn read_objects(&mut self, bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) -> bool {
        self.effort = effort(bytes);
        for start in objects(bytes) {
            let position = start + 3;
            let object = object_before(bytes, start).unwrap_or_default();
            let dictionary = self.read_object(bytes, position, Some(object), budget, visitor);
            if budget.exhausted().is_some() {
                return false;
            }
            if !self.spend(dictionary.end - position) {
                visitor.gap(None, Gap::TooMuchContent);
                return false;
            }
            self.is_locked |= dictionary.encryption.is_some();
            if dictionary.content.is_none() {
                continue;
            }
            if self.is_locked && self.protection.is_none() {
                continue;
            }
            if dictionary.holds_objects() {
                if !self.read_more_objects(bytes, object, &dictionary, budget, visitor) {
                    return false;
                }
            } else if self.streams.len() < FILES as usize {
                self.streams.push(Stream { object, position });
            } else {
                visitor.gap(None, Gap::TooMuchContent);
                return false;
            }
        }
        for position in trailers(bytes) {
            let trailer = self.read_object(bytes, position, None, budget, visitor);
            self.is_locked |= trailer.encryption.is_some();
        }
        self.is_locked &= self.protection.is_none();
        if self.is_locked {
            visitor.gap(None, Gap::PasswordProtected);
        }
        self.structure.flush("structure", budget, visitor)
    }

    /// Some streams hold objects, to compress them.
    fn read_more_objects(
        &mut self,
        bytes: &[u8],
        object: Object,
        dictionary: &Dictionary,
        budget: &Budget,
        visitor: &mut dyn Visitor,
    ) -> bool {
        let name = format!("object {}", object.0);
        let (data, _) = stream(bytes, dictionary);
        let data = self.decrypt(object, data, dictionary);
        let Ok(mut reader) = pdf_filters::decode(data, &dictionary.filters) else {
            return true;
        };
        read(
            &name,
            &mut *reader,
            None,
            budget,
            visitor,
            |objects, visitor| {
                self.effort = self.effort.saturating_add(2 * objects.len());
                // It starts with the number and the position of each object.
                let mut lexer = Lexer::new(objects, 0);
                let mut read_number = || match lexer.next() {
                    Some(Token::Number(number)) => usize::try_from(number).ok(),
                    _ => None,
                };
                for _ in 0..dictionary.count.unwrap_or(0) {
                    let (Some(_), Some(position)) = (read_number(), read_number()) else {
                        break;
                    };
                    let position = position.saturating_add(dictionary.first.unwrap_or(0));
                    let read = self.read_object(objects, position, None, budget, visitor);
                    if budget.exhausted().is_some() {
                        break;
                    }
                    if !self.spend(read.end - position) {
                        visitor.gap(Some(&name), Gap::TooMuchContent);
                        break;
                    }
                }
            },
        )
    }

    /// `object` is known when its texts can be encrypted.
    fn read_object(
        &mut self,
        bytes: &[u8],
        position: usize,
        object: Option<Object>,
        budget: &Budget,
        visitor: &mut dyn Visitor,
    ) -> Dictionary {
        let protection = self.protection.as_ref().zip(object);
        let is_locked = self.is_locked && self.protection.is_none();
        let only_one = object.is_none();
        let dictionary = walk(bytes, position, only_one, &mut |event| match event {
            Event::Token(token) => {
                let output = &mut self.structure.bytes;
                match token {
                    Token::Text(text) => {
                        output.push(b'(');
                        // A very long text is a script, or data.
                        output.extend(text.letters(protection, SMALL).take(SMALL));
                        output.extend(b") ");
                    }
                    _ => token.write(output),
                }
                if self.structure.bytes.len() >= BLOCK {
                    self.structure.flush("structure", budget, visitor);
                }
            }
            Event::Script(_) if is_locked => {}
            Event::Script(text) => {
                self.scripts += 1;
                let name = format!("script {}", self.scripts);
                // It is decrypted in memory.
                let size = protection.map_or(0, |_| text.raw.len() * 2);
                if let Some(_held) = budget.hold(size) {
                    let mut letters = Letters(text.letters(protection, usize::MAX));
                    deliver(&name, &mut letters, None, budget, visitor);
                } else {
                    visitor.gap(Some(&name), Gap::TooMuchContent);
                }
            }
            Event::ScriptIn(object) if self.notes.len() < NOTES => {
                self.notes.insert(object, Note::Script);
            }
            Event::File(object, name) if self.notes.len() < NOTES => {
                let name = Note::File(name.file_name(protection));
                self.notes.insert(object, name);
            }
            Event::ScriptIn(_) | Event::File(..) => {}
        });
        self.structure.bytes.push(b'\n');
        dictionary
    }

    fn decrypt<'a>(&self, object: Object, data: &'a [u8], dictionary: &Dictionary) -> Reader<'a> {
        let is_clear = |protection: &Protection| {
            dictionary.kind == Kind::Table
                || dictionary.kind == Kind::Metadata && !protection.metadata
                || dictionary.filters.iter().any(|(name, _)| name == b"Crypt")
        };
        match &self.protection {
            Some(protection) if !is_clear(protection) => protection.stream(object, data),
            _ => Box::new(data),
        }
    }

    /// Returns `false` when everything must stop.
    fn read_stream(
        &mut self,
        object: u32,
        name: &str,
        is_file: bool,
        reader: &mut dyn Read,
        budget: &Budget,
        visitor: &mut dyn Visitor,
    ) -> bool {
        let mut start = vec![];
        let mut nothing = io::empty();
        let mut rest = reader;
        if let Err(error) = (&mut *rest).take(START_SIZE).read_to_end(&mut start) {
            visitor.gap(Some(name), damaged(error));
            rest = &mut nothing;
        }
        let is_file = is_file || is_a_file(&start);
        let start_size = start.len();
        let mut reader = Cursor::new(start).chain(rest);
        if is_file {
            return read(
                name,
                &mut reader,
                None,
                budget,
                visitor,
                |content, visitor| {
                    visitor.file(name, content);
                },
            );
        }
        // Big pictures would fill the memory.
        loop {
            let mut size = 0;
            let mut piece = (&mut reader).take(PIECE);
            let going_on = read(
                name,
                &mut piece,
                None,
                budget,
                visitor,
                |content, visitor| {
                    size = content.len() as u64;
                    if content.len() < SMALL && start_size < SMALL {
                        self.contents.add(object, content);
                    } else if !content.is_empty() {
                        visitor.part(name, content);
                    }
                },
            );
            if !going_on || size < PIECE {
                return going_on;
            }
        }
    }

    fn read_streams(&mut self, bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
        for Stream { object, position } in std::mem::take(&mut self.streams) {
            if budget.exhausted().is_some() {
                return;
            }
            let mut dictionary = walk(bytes, position, false, &mut |_| {});
            if let Some(filter) = dictionary.filter_object {
                dictionary.filters = filters_of_object(bytes, filter);
            }
            let note = self.notes.remove(&object.0);
            let is_file = dictionary.kind == Kind::File || note.is_some();
            let name = match note {
                Some(Note::Script) => {
                    self.scripts += 1;
                    format!("script {}", self.scripts)
                }
                Some(Note::File(name)) => name,
                None => format!("object {}", object.0),
            };
            let (data, complete) = stream(bytes, &dictionary);
            if !complete {
                visitor.gap(Some(&name), damaged("a stream is cut"));
            }
            let data = self.decrypt(object, data, &dictionary);
            let mut reader = match pdf_filters::decode(data, &dictionary.filters) {
                Ok(reader) => reader,
                Err(gap) => {
                    // Decoded pictures hold nothing more than what is already
                    // visible in the file.
                    if let Some(gap) = gap {
                        visitor.gap(Some(&name), gap);
                    }
                    continue;
                }
            };
            if !self.read_stream(object.0, &name, is_file, &mut *reader, budget, visitor)
                || self.contents.bytes.len() + SMALL > BLOCK
                    && !self.contents.flush("objects", budget, visitor)
            {
                return;
            }
        }
        self.contents.flush("objects", budget, visitor);
    }
}

/// Bytes that can be read to find the objects. They do not overlap in an honest
/// document, but wrong words inside pictures can look like the start of one.
fn effort(bytes: &[u8]) -> usize {
    bytes.len().saturating_mul(10).max(1024 * 1024)
}

/// Something that must not be mixed with the rest.
fn is_a_file(content: &[u8]) -> bool {
    content.starts_with(b"MZ")
        || content.starts_with(b"\x7FELF")
        || Container::at_start(content).is_some()
}

/// Contents put together.
#[derive(Default)]
struct Block {
    bytes: Vec<u8>,
    /// First and last objects.
    objects: Option<(u32, u32)>,
}

impl Block {
    fn add(&mut self, object: u32, content: &[u8]) {
        let first = self.objects.map_or(object, |(first, _)| first);
        self.objects = Some((first, object));
        self.bytes.extend(content);
        self.bytes.push(b'\n');
    }

    fn flush(&mut self, name: &str, budget: &Budget, visitor: &mut dyn Visitor) -> bool {
        let name = match self.objects.take() {
            Some((first, last)) => format!("{name} {first} to {last}"),
            None => name.to_owned(),
        };
        let size = Some(self.bytes.len() as u64);
        let going_on = self.bytes.is_empty()
            || read(
                &name,
                &mut &*self.bytes,
                size,
                budget,
                visitor,
                |bytes, visitor| {
                    visitor.part(&name, bytes);
                },
            );
        self.bytes.clear();
        going_on
    }
}

/// The object whose word "obj" is at `end`.
fn object_before(bytes: &[u8], end: usize) -> Option<Object> {
    let before = bytes[end.saturating_sub(40)..end].trim_ascii_end();
    let digits = |bytes: &[u8]| {
        bytes
            .iter()
            .rev()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    let number = |bytes: &[u8]| std::str::from_utf8(bytes).ok()?.parse().ok();
    let (before, version) = before.split_at(before.len() - digits(before));
    let before = before.trim_ascii_end();
    let (_, object) = before.split_at(before.len() - digits(before));
    Some((number(object)?, number(version)?))
}

/// Data of a stream, and whether its end was found.
fn stream<'a>(bytes: &'a [u8], dictionary: &Dictionary) -> (&'a [u8], bool) {
    const END: &[u8] = b"endstream";
    let start = dictionary.content.unwrap_or(bytes.len());
    let rest = bytes.get(start..).unwrap_or_default();
    let announced = dictionary.length.and_then(|length| {
        let (data, after) = rest.split_at_checked(length)?;
        after.trim_ascii_start().starts_with(END).then_some(data)
    });
    if let Some(data) = announced {
        return (data, true);
    }
    // The length is often in another object, or wrong.
    match memmem::find(rest, END).or_else(|| memmem::find(rest, b"endobj")) {
        Some(end) => (&rest[..end], true),
        None => (rest, false),
    }
}

/// The filters of a stream can be written in another object.
fn filters_of_object(bytes: &[u8], object: u32) -> Vec<(Vec<u8>, Parameters)> {
    let mut filters = vec![];
    if let Some(position) = find_object(bytes, object) {
        let mut lexer = Lexer::new(bytes, position);
        while let Some(token @ (Token::Name(_) | Token::OpenArray)) = lexer.next() {
            if let Token::Name(name) = token {
                filters.push((name.into_owned(), Parameters::default()));
            }
        }
    }
    filters
}

/// What a dictionary says about the stream that follows it.
#[derive(Default)]
struct Dictionary {
    /// Where the reading stopped.
    end: usize,
    /// Where the stream starts, if there is one.
    content: Option<usize>,
    length: Option<usize>,
    filters: Vec<(Vec<u8>, Parameters)>,
    filter_object: Option<u32>,
    /// Number of objects in the stream, and position of the first one.
    count: Option<usize>,
    first: Option<usize>,
    kind: Kind,
    encryption: Option<Encryption>,
    /// Identifier of the document.
    id: Vec<u8>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Kind {
    #[default]
    Other,
    File,
    Metadata,
    /// The table of the objects.
    Table,
}

/// Place of the encryption settings.
#[derive(Clone, Copy)]
enum Encryption {
    Here(usize),
    In(u32),
}

impl Dictionary {
    fn holds_objects(&self) -> bool {
        self.count.is_some() && self.first.is_some()
    }
}

/// The keys of a stream that matter here.
#[derive(Clone, Copy)]
enum Key {
    Filter,
    Parameters,
    Length,
    Type,
    /// Number of objects in the stream.
    Count,
    First,
    Encryption,
    Identifier,
    Other,
}

impl Key {
    fn new(name: &[u8]) -> Self {
        match name {
            b"Filter" => Self::Filter,
            b"DecodeParms" | b"DP" => Self::Parameters,
            b"Length" => Self::Length,
            b"Type" => Self::Type,
            b"N" => Self::Count,
            b"First" => Self::First,
            b"Encrypt" => Self::Encryption,
            b"ID" => Self::Identifier,
            _ => Self::Other,
        }
    }
}

enum Event<'e, 'a> {
    Token(&'e Token<'a>),
    /// A script written in the document itself.
    Script(Text<'a>),
    /// A script that is in the stream of another object.
    ScriptIn(u32),
    /// The object that holds an attached file, and its name.
    File(u32, Text<'a>),
}

/// A dictionary or an array that is not closed yet.
#[derive(Default)]
struct Level<'a> {
    is_array: bool,
    /// Last key of the dictionary. In an array, the one of its parent.
    key: Cow<'a, [u8]>,
    /// The value that follows the key has started.
    has_value: bool,
    file_name: Option<Text<'a>>,
    /// Objects that hold the attached file.
    files: Vec<u32>,
}

/// Reads one object, from the byte that follows the word "obj". `only_one`
/// stops after one value, when nothing marks the end of the object.
fn walk<'a>(
    bytes: &'a [u8],
    position: usize,
    only_one: bool,
    on_event: &mut dyn FnMut(Event<'_, 'a>),
) -> Dictionary {
    let mut dictionary = Dictionary::default();
    let mut parameters: Vec<Parameters> = vec![];
    let mut levels: Vec<Level> = vec![];
    // The two last numbers: a reference to another object is "12 0 R".
    let mut numbers = [None; 2];
    let mut lexer = Lexer::new(bytes, position);

    while let Some(token) = lexer.next() {
        if let Token::Word(word) = token
            && is_the_end(word)
        {
            if word == b"stream" {
                dictionary.content = Some(after_line(bytes, lexer.position));
            }
            break;
        }
        on_event(Event::Token(&token));

        // In a dictionary, a name is a key when the last one has its value.
        let depth = levels.len();
        if let Some(level) = levels.last_mut() {
            if let Token::Name(name) = &token
                && !level.is_array
                && (level.has_value || level.key.is_empty())
            {
                level.key.clone_from(name);
                level.has_value = false;
                numbers = [None; 2];
                continue;
            }
            level.has_value = true;
        }

        let reference = match token {
            Token::Word(b"R") => numbers[0].and_then(|number| u32::try_from(number).ok()),
            _ => None,
        };
        let number = match token {
            Token::Number(number) => usize::try_from(number).ok(),
            _ => None,
        };
        let is_closing = matches!(token, Token::CloseDictionary | Token::CloseArray);
        let is_top = !is_closing && (depth == 1 || depth == 2 && levels[1].is_array);
        let top = levels
            .first()
            .map_or(Key::Other, |level| Key::new(&level.key));
        let is_attached = depth >= 2 && *levels[depth - 2].key == *b"EF";
        if let Some(level) = levels.last_mut() {
            match (&*level.key, &token) {
                (b"JS", Token::Text(text)) => on_event(Event::Script(*text)),
                (b"JS", _) if let Some(object) = reference => {
                    on_event(Event::ScriptIn(object));
                }
                (b"UF", Token::Text(text)) => level.file_name = Some(*text),
                (b"F" | b"DOS" | b"Unix" | b"Mac", Token::Text(text)) => {
                    level.file_name.get_or_insert(*text);
                }
                _ => {}
            }
            if is_attached && level.files.len() < COPIES {
                level.files.extend(reference);
            }
            if let (Key::Parameters, Some(last), Some(value)) = (top, parameters.last_mut(), number)
            {
                last.set(&level.key, value);
            }
        }
        if is_top {
            match (top, &token) {
                (Key::Filter, Token::Name(name)) if dictionary.filters.len() <= FILTERS => {
                    let name = name.to_vec();
                    dictionary.filters.push((name, Parameters::default()));
                }
                (Key::Filter, _) => dictionary.filter_object = reference,
                // Not in the first number of a reference.
                (Key::Length, _) => dictionary.length = number.filter(|_| numbers[1].is_none()),
                (Key::Count, _) => dictionary.count = number,
                (Key::First, _) => dictionary.first = number,
                (Key::Type, Token::Name(name)) => {
                    dictionary.kind = match &**name {
                        b"EmbeddedFile" => Kind::File,
                        b"Metadata" => Kind::Metadata,
                        b"XRef" => Kind::Table,
                        _ => Kind::Other,
                    };
                }
                (Key::Encryption, Token::OpenDictionary) => {
                    dictionary.encryption = Some(Encryption::Here(lexer.position - 2));
                }
                (Key::Encryption, _) => dictionary.encryption = reference.map(Encryption::In),
                (Key::Identifier, Token::Text(text)) if dictionary.id.is_empty() => {
                    dictionary.id = text.bytes().take(200).collect();
                }
                (Key::Parameters, Token::OpenDictionary | Token::Word(b"null"))
                    if parameters.len() <= FILTERS =>
                {
                    parameters.push(Parameters::default());
                }
                _ => {}
            }
        }
        numbers = match token {
            Token::Number(number) => [numbers[1], Some(number)],
            _ => [None; 2],
        };

        match token {
            Token::OpenDictionary if depth < DEPTH => levels.push(Level::default()),
            Token::OpenArray if depth < DEPTH => {
                let key = levels.last().map(|level| level.key.clone());
                levels.push(Level {
                    is_array: true,
                    key: key.unwrap_or_default(),
                    ..Level::default()
                });
            }
            Token::OpenDictionary | Token::OpenArray => break,
            Token::CloseDictionary | Token::CloseArray => {
                let Some(level) = levels.pop() else {
                    break;
                };
                if let Some(name) = level.file_name {
                    for object in &level.files {
                        on_event(Event::File(*object, name));
                    }
                } else if let Some(parent) = levels.last_mut() {
                    parent.files.extend(level.files);
                    parent.files.truncate(COPIES);
                }
            }
            _ => {}
        }
        let is_closed = matches!(
            token,
            Token::CloseDictionary | Token::CloseArray | Token::Text(_)
        );
        if levels.is_empty() && (is_closed || only_one) {
            // Only a stream can follow.
            if !only_one && matches!(lexer.next(), Some(Token::Word(b"stream"))) {
                dictionary.content = Some(after_line(bytes, lexer.position));
            }
            break;
        }
    }

    dictionary.end = lexer.position.max(position);
    for (filter, parameters) in dictionary.filters.iter_mut().zip(parameters) {
        filter.1 = parameters;
    }
    dictionary
}

/// Words that cannot be inside an object.
fn is_the_end(word: &[u8]) -> bool {
    const WORDS: &[&[u8]] = &[
        b"endobj",
        b"endstream",
        b"obj",
        b"startxref",
        b"stream",
        b"trailer",
        b"xref",
    ];
    WORDS.contains(&word)
}

/// The data of a stream starts on the next line.
fn after_line(bytes: &[u8], position: usize) -> usize {
    let rest = bytes.get(position..).unwrap_or_default();
    let spaces = rest.iter().take_while(|byte| matches!(byte, b' ' | b'\t'));
    let spaces = spaces.count();
    match rest[spaces..] {
        [b'\r', b'\n', ..] => position + spaces + 2,
        [b'\r' | b'\n', ..] => position + spaces + 1,
        _ => position,
    }
}

pub(super) enum Token<'a> {
    Name(Cow<'a, [u8]>),
    Text(Text<'a>),
    Number(i64),
    Word(&'a [u8]),
    OpenDictionary,
    CloseDictionary,
    OpenArray,
    CloseArray,
}

impl Token<'_> {
    fn write(&self, output: &mut Vec<u8>) {
        match self {
            Self::Name(name) => {
                output.push(b'/');
                output.extend(&**name);
            }
            Self::Text(text) => output.extend(text.raw),
            Self::Number(number) => output.extend(number.to_string().bytes()),
            Self::Word(word) => output.extend(&word[..word.len().min(WORD)]),
            Self::OpenDictionary => output.extend(b"<<"),
            Self::CloseDictionary => output.extend(b">>"),
            Self::OpenArray => output.push(b'['),
            Self::CloseArray => output.push(b']'),
        }
        output.push(b' ');
    }
}

pub(super) struct Lexer<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Lexer<'a> {
    pub(super) fn new(bytes: &'a [u8], position: usize) -> Self {
        Self { bytes, position }
    }

    pub(super) fn next(&mut self) -> Option<Token<'a>> {
        self.skip_spaces();
        let rest = self.bytes.get(self.position..)?;
        let (used, token) = match rest {
            [b'<', b'<', ..] => (2, Token::OpenDictionary),
            [b'>', b'>', ..] => (2, Token::CloseDictionary),
            [b'[', ..] => (1, Token::OpenArray),
            [b']', ..] => (1, Token::CloseArray),
            [b'/', rest @ ..] => {
                let end = word_end(rest);
                (1 + end, Token::Name(decode_name(&rest[..end.min(WORD)])))
            }
            [b'(', rest @ ..] => {
                let Some(end) = text_end(rest) else {
                    self.position = self.bytes.len();
                    return None;
                };
                let hexadecimal = false;
                let raw = &rest[..end];
                (end + 2, Token::Text(Text { raw, hexadecimal }))
            }
            [b'<', rest @ ..] => {
                let Some(end) = memchr(b'>', rest) else {
                    self.position = self.bytes.len();
                    return None;
                };
                let hexadecimal = true;
                let raw = &rest[..end];
                (end + 2, Token::Text(Text { raw, hexadecimal }))
            }
            [] => return None,
            _ => {
                let end = word_end(rest).max(1);
                let word = &rest[..end];
                let number = std::str::from_utf8(word).ok().and_then(|w| w.parse().ok());
                (end, number.map_or(Token::Word(word), Token::Number))
            }
        };
        self.position += used;
        Some(token)
    }

    fn skip_spaces(&mut self) {
        while let Some(rest) = self.bytes.get(self.position..) {
            let spaces = rest.iter().take_while(|byte| is_space(**byte)).count();
            self.position += spaces;
            if rest.get(spaces) != Some(&b'%') {
                break;
            }
            // A comment, until the end of the line.
            let rest = &rest[spaces..];
            self.position += memchr2(b'\r', b'\n', rest).unwrap_or(rest.len());
        }
    }
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b'\0' | b'\t' | b'\n' | b'\x0C' | b'\r' | b' ')
}

fn word_end(rest: &[u8]) -> usize {
    let is_end = |byte: &u8| is_space(*byte) || b"()<>[]{}/%".contains(byte);
    rest.iter().position(is_end).unwrap_or(rest.len())
}

/// Any letter of a name can be written as `#` and two digits.
fn decode_name(name: &[u8]) -> Cow<'_, [u8]> {
    if memchr(b'#', name).is_none() {
        return Cow::Borrowed(name);
    }
    let mut decoded = Vec::with_capacity(name.len());
    let mut rest = name;
    while let Some((first, after)) = rest.split_first() {
        let code = after.first_chunk::<2>().and_then(|[a, b]| byte(*a, *b));
        if let (b'#', Some(code)) = (first, code) {
            decoded.push(code);
            rest = &after[2..];
        } else {
            decoded.push(*first);
            rest = after;
        }
    }
    Cow::Owned(decoded)
}

pub(super) fn digit(letter: u8) -> Option<u8> {
    let digit = char::from(letter).to_digit(16)?;
    u8::try_from(digit).ok()
}

fn byte(high: u8, low: u8) -> Option<u8> {
    Some(digit(high)? << 4 | digit(low)?)
}

/// Position of the parenthesis that closes a text.
fn text_end(rest: &[u8]) -> Option<usize> {
    let mut depth = 0;
    let mut position = 0;
    loop {
        position += memchr3(b'(', b')', b'\\', rest.get(position..)?)?;
        match rest[position] {
            b'(' => depth += 1,
            b')' if depth == 0 => return Some(position),
            b')' => depth -= 1,
            _ => position += 1,
        }
        position += 1;
    }
}

/// A text as it is written in the document.
#[derive(Clone, Copy)]
pub(super) struct Text<'a> {
    raw: &'a [u8],
    hexadecimal: bool,
}

impl<'a> Text<'a> {
    pub(super) fn bytes(self) -> impl Iterator<Item = u8> + Clone + 'a {
        Decoded { text: self }
    }

    /// The text itself, in UTF-8 when its encoding is known.
    /// If it is encrypted, `limit` bytes are read at most.
    fn letters(
        self,
        protection: Option<(&Protection, Object)>,
        limit: usize,
    ) -> Box<dyn Iterator<Item = u8> + 'a> {
        match protection {
            Some((protection, object)) => {
                let encrypted: Vec<u8> = self.bytes().take(limit).collect();
                readable(protection.text(object, &encrypted).into_iter())
            }
            None => readable(self.bytes()),
        }
    }

    fn file_name(self, protection: Option<(&Protection, Object)>) -> String {
        let name: Vec<u8> = self.letters(protection, NAME).take(NAME).collect();
        let name = String::from_utf8_lossy(&name);
        let name = name.rsplit(['/', '\\']).next().unwrap_or_default();
        if name.is_empty() {
            "attached file".to_owned()
        } else {
            name.to_owned()
        }
    }
}

/// Converts UTF-16 to UTF-8.
fn readable<'a>(
    mut text: impl Iterator<Item = u8> + Clone + 'a,
) -> Box<dyn Iterator<Item = u8> + 'a> {
    let start = text.clone();
    // This mark only tells the encoding.
    if (text.next(), text.next()) != (Some(0xFE), Some(0xFF)) {
        return Box::new(start);
    }
    let units = std::iter::from_fn(move || {
        let pair = [text.next()?, text.next().unwrap_or_default()];
        Some(u16::from_be_bytes(pair))
    });
    Box::new(char::decode_utf16(units).flat_map(|letter| {
        let letter = letter.unwrap_or(char::REPLACEMENT_CHARACTER);
        let mut bytes = [0; 4];
        let count = letter.encode_utf8(&mut bytes).len();
        bytes.into_iter().take(count)
    }))
}

#[derive(Clone)]
struct Decoded<'a> {
    text: Text<'a>,
}

impl Decoded<'_> {
    fn take(&mut self) -> Option<u8> {
        let (first, rest) = self.text.raw.split_first()?;
        self.text.raw = rest;
        Some(*first)
    }

    fn take_digit(&mut self) -> Option<u8> {
        loop {
            // Anything else is ignored.
            if let Some(digit) = digit(self.take()?) {
                return Some(digit);
            }
        }
    }
}

impl Iterator for Decoded<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        if self.text.hexadecimal {
            let high = self.take_digit()?;
            return Some(high << 4 | self.take_digit().unwrap_or_default());
        }
        loop {
            let first = self.take()?;
            if first != b'\\' {
                return Some(first);
            }
            return Some(match self.take()? {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'b' => b'\x08',
                b'f' => b'\x0C',
                // The text continues on the next line.
                b'\n' => continue,
                b'\r' => {
                    if self.text.raw.first() == Some(&b'\n') {
                        self.take();
                    }
                    continue;
                }
                // Three digits in base 8 at most.
                first @ b'0'..=b'7' => {
                    let mut code = first - b'0';
                    for _ in 0..2 {
                        if let Some(digit @ b'0'..=b'7') = self.text.raw.first() {
                            code = code << 3 | (digit - b'0');
                            self.take();
                        }
                    }
                    code
                }
                other => other,
            });
        }
    }
}

struct Letters<I>(I);

impl<I: Iterator<Item = u8>> Read for Letters<I> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut count = 0;
        for (place, letter) in buffer.iter_mut().zip(&mut self.0) {
            *place = letter;
            count += 1;
        }
        Ok(count)
    }
}
