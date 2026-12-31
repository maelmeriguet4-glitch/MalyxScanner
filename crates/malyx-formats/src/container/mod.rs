//! Takes files out of archives and compressed files, without writing anything
//! to the disk.
//!
//! Everything here reads data prepared by an attacker. The rules are:
//! - nothing is silently skipped: what cannot be read is told to the visitor;
//! - what was read before a problem is given anyway, because a damaged archive
//!   can still be opened by other programs;
//! - memory, time and size are limited by a [`Budget`] shared by all levels.

mod ar;
mod asar;
mod cfb;
mod office;
mod one_note;
mod pdf;
mod pdf_filters;
mod pdf_password;
mod rtf;
mod script;
mod seven_zip;
mod stream;
mod zip;

use std::cell::Cell;
use std::io::{self, Read};
use std::time::{Duration, Instant};

use malyx_core::{Evidence, Gap};

/// Memory for the content of containers, all levels together. With the rules
/// and the rest, the process stays under 200 MB.
const MEMORY: usize = 112 * 1024 * 1024;

/// Bytes taken out of one scanned file, all levels together.
const TOTAL: u64 = 4 * 1024 * 1024 * 1024;

/// Files taken out of one scanned file, all levels together.
const FILES: u32 = 500_000;

/// Read at once. The time limit is checked in between.
const CHUNK: usize = 1024 * 1024;

/// Memory for a file whose size is unknown, doubled as long as needed.
const FIRST_READ: usize = 64 * 1024;

/// From this size, a file whose size is unknown gets all the memory left.
const BIG: usize = 8 * 1024 * 1024;

/// Receives what is found in a container.
pub trait Visitor {
    /// A file, complete unless a call to [`Visitor::gap`] follows for the same
    /// name.
    fn file(&mut self, name: &str, bytes: &[u8]);

    /// A part of a document, such as its text or its styles. It is no file of
    /// its own: a container is only looked for at its beginning.
    fn part(&mut self, name: &str, bytes: &[u8]);

    /// The same content as the container, once what it hides was decoded. What
    /// the rules already found is not told twice.
    fn decoded(&mut self, name: &str, bytes: &[u8]);

    /// Something suspicious in the way the container is made.
    fn evidence(&mut self, evidence: Evidence);

    /// Something that could not be read: the file `name`, or the container
    /// itself.
    fn gap(&mut self, name: Option<&str>, gap: Gap);
}

/// Resources that remain for one scanned file. Containers can hold other
/// containers, so all of them share the same budget.
#[derive(Debug)]
pub struct Budget {
    deadline: Instant,
    limit: Duration,
    memory: Cell<usize>,
    total: Cell<u64>,
    files: Cell<u32>,
}

impl Budget {
    /// `limit` is the time allowed from now on.
    pub fn new(limit: Duration) -> Self {
        Self {
            deadline: Instant::now() + limit,
            limit,
            memory: Cell::new(MEMORY),
            total: Cell::new(TOTAL),
            files: Cell::new(FILES),
        }
    }

    /// When everything must stop.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Why nothing more can be opened, if this is the case.
    pub fn exhausted(&self) -> Option<Gap> {
        if self.total.get() == 0 || self.files.get() == 0 {
            Some(Gap::TooMuchContent)
        } else if Instant::now() >= self.deadline {
            Some(Gap::TimedOut {
                limit_seconds: self.limit.as_secs(),
            })
        } else {
            None
        }
    }

    /// Books memory until the result is dropped. `None` if there is not enough.
    pub fn hold(&self, size: usize) -> Option<Held<'_>> {
        let mut held = Held {
            budget: self,
            size: 0,
        };
        held.grow(size).then_some(held)
    }

    fn spend(&self, bytes: usize) {
        self.total
            .set(self.total.get().saturating_sub(bytes as u64));
    }
}

/// Memory booked in a [`Budget`].
#[derive(Debug)]
pub struct Held<'b> {
    budget: &'b Budget,
    size: usize,
}

impl Held<'_> {
    fn grow(&mut self, more: usize) -> bool {
        let Some(left) = self.budget.memory.get().checked_sub(more) else {
            return false;
        };
        self.budget.memory.set(left);
        self.size += more;
        true
    }

    fn shrink_to(&mut self, size: usize) {
        let extra = self.size.saturating_sub(size);
        self.budget.memory.set(self.budget.memory.get() + extra);
        self.size -= extra;
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.budget.memory.set(self.budget.memory.get() + self.size);
    }
}

/// A format that can be opened, and where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Container {
    /// ZIP, and the many formats based on it: Office, OpenDocument, JAR, APK...
    Zip,
    /// 7z.
    SevenZip,
    /// TAR.
    Tar,
    /// Static libraries and Debian packages.
    Ar,
    /// Scripts of Electron programs.
    Asar,
    /// One compressed file, or one compressed TAR.
    Gzip,
    /// Same as `Gzip`.
    Bzip2,
    /// Same as `Gzip`.
    Xz,
    /// Same as `Gzip`.
    Zstd,
    /// Old Office documents, Outlook messages, MSI packages, and the macros of
    /// new Office documents.
    Compound,
    /// Text documents, with objects written in hexadecimal.
    Rtf,
    /// A section of OneNote.
    OneNote,
    /// PDF documents, with their scripts and attached files.
    Pdf,
    /// A ZIP placed after something else, such as the program that extracts it.
    ZipAtEnd,
    /// A 7z placed after something else, at this position.
    SevenZipAt(usize),
    /// Text, which can be a script that hides what it does.
    Script,
}

impl Container {
    /// Everything in `bytes` that can be opened. The start of the file comes
    /// first, but it can be followed by an archive.
    pub fn all(bytes: &[u8]) -> Vec<Self> {
        let first = Self::at_start(bytes);
        let mut all = Vec::from_iter(first);
        // The other formats are read until the end of the file, and complain
        // about what does not belong to them.
        let has_an_end = matches!(
            first,
            Some(Self::SevenZip | Self::Asar | Self::Compound | Self::Pdf)
        );
        if first.is_none() || has_an_end {
            if zip::has_end(bytes) {
                all.push(Self::ZipAtEnd);
            }
            if first.is_none() {
                all.extend(seven_zip::find(bytes).map(Self::SevenZipAt));
            }
        }
        if first.is_none() && script::is_text(bytes) {
            all.push(Self::Script);
        }
        all
    }

    /// The whole file is this container, and not only a part of it.
    pub fn is_whole(self) -> bool {
        !matches!(self, Self::ZipAtEnd | Self::SevenZipAt(_) | Self::Script)
    }

    /// What starts with the first byte, whatever follows.
    pub fn at_start(bytes: &[u8]) -> Option<Self> {
        const START: &[(&[u8], Container)] = &[
            (b"PK\x03\x04", Container::Zip),
            (b"PK\x05\x06", Container::Zip),
            (b"PK\x07\x08PK\x03\x04", Container::Zip),
            (seven_zip::START, Container::SevenZip),
            (ar::START, Container::Ar),
            (cfb::START, Container::Compound),
            (rtf::START, Container::Rtf),
            (one_note::START, Container::OneNote),
            (b"\x1F\x8B\x08", Container::Gzip),
            (b"\xFD7zXZ\0", Container::Xz),
            (b"\x28\xB5\x2F\xFD", Container::Zstd),
        ];
        let known = START.iter().find(|(start, _)| bytes.starts_with(start));
        if let Some((_, container)) = known {
            Some(*container)
        } else if bytes.starts_with(b"BZh") && bytes.get(4..10) == Some(b"1AY&SY") {
            Some(Self::Bzip2)
        } else if stream::is_tar(bytes) {
            Some(Self::Tar)
        } else if asar::is_asar(bytes) {
            Some(Self::Asar)
        } else if pdf::is_pdf(bytes) {
            Some(Self::Pdf)
        } else {
            None
        }
    }

    /// Gives every file to `visitor`.
    pub fn open(self, bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
        match self {
            Self::ZipAtEnd if bytes.starts_with(cfb::START) || pdf::is_pdf(bytes) => {
                zip::open_glued(bytes, budget, visitor);
            }
            Self::Zip | Self::ZipAtEnd => zip::open(bytes, self.is_whole(), budget, visitor),
            Self::SevenZip => seven_zip::open(bytes, budget, visitor),
            Self::SevenZipAt(position) => seven_zip::open(&bytes[position..], budget, visitor),
            Self::Ar => ar::open(bytes, budget, visitor),
            Self::Asar => asar::open(bytes, budget, visitor),
            Self::Compound => cfb::open(bytes, budget, visitor),
            Self::Rtf => rtf::open(bytes, budget, visitor),
            Self::OneNote => one_note::open(bytes, budget, visitor),
            Self::Pdf => pdf::open(bytes, budget, visitor),
            Self::Script => script::open(bytes, budget, visitor),
            Self::Tar => stream::open_tar(bytes, budget, visitor),
            Self::Gzip | Self::Bzip2 | Self::Xz | Self::Zstd => {
                stream::open_compressed(self, bytes, budget, visitor);
            }
        }
    }
}

/// Reads one file and gives it to `visitor`, with the reason if it is not
/// complete. Returns `false` when everything must stop.
fn deliver(
    name: &str,
    reader: &mut dyn Read,
    announced: Option<u64>,
    budget: &Budget,
    visitor: &mut dyn Visitor,
) -> bool {
    read(
        name,
        reader,
        announced,
        budget,
        visitor,
        |bytes, visitor| {
            visitor.file(name, bytes);
        },
    )
}

/// Same as [`deliver`], but `work` decides what to do with the content.
fn read(
    name: &str,
    reader: &mut dyn Read,
    announced: Option<u64>,
    budget: &Budget,
    visitor: &mut dyn Visitor,
    work: impl FnOnce(&[u8], &mut dyn Visitor),
) -> bool {
    if budget.exhausted().is_some() {
        return false;
    }
    budget.files.set(budget.files.get() - 1);
    let mut content = Content::new(budget);
    let problem = content.fill(reader, announced);
    content.shrink();
    work(&content.bytes, visitor);
    drop(content);
    if budget.exhausted().is_some() {
        return false;
    }
    if let Err(gap) = problem {
        visitor.gap(Some(name), gap);
    }
    true
}

/// Something that is decoded piece by piece.
trait Source {
    /// Adds the next piece to `chunk`, which is empty. Nothing is the end.
    fn more(&mut self, chunk: &mut Vec<u8>) -> io::Result<()>;
}

/// Reads a [`Source`] as a file.
struct Chunks<S> {
    source: S,
    chunk: Vec<u8>,
    /// Bytes of `chunk` already given.
    given: usize,
}

impl<S> Chunks<S> {
    fn new(source: S) -> Self {
        Self {
            source,
            chunk: vec![],
            given: 0,
        }
    }
}

impl<S: Source> Read for Chunks<S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.given == self.chunk.len() {
            self.given = 0;
            self.chunk.clear();
            self.source.more(&mut self.chunk)?;
        }
        let count = (&self.chunk[self.given..]).read(buffer)?;
        self.given += count;
        Ok(count)
    }
}

/// Bytes that count in the budget.
struct Content<'b> {
    bytes: Vec<u8>,
    held: Held<'b>,
}

impl<'b> Content<'b> {
    fn new(budget: &'b Budget) -> Self {
        let held = Held { budget, size: 0 };
        let bytes = Vec::new();
        Self { bytes, held }
    }

    /// Reads until the end, or tells why it stopped before.
    fn fill(&mut self, reader: &mut dyn Read, announced: Option<u64>) -> Result<(), Gap> {
        // The announced size avoids moving the data, but it can be a lie.
        let first = announced.and_then(|size| usize::try_from(size).ok());
        self.grow(first.unwrap_or(FIRST_READ));
        loop {
            let before = self.bytes.len();
            let room = (self.bytes.capacity() - before).min(CHUNK);
            let result = reader.take(room as u64).read_to_end(&mut self.bytes);
            let count = self.bytes.len() - before;
            self.held.budget.spend(count);
            result.map_err(damaged)?;
            if count < room {
                return Ok(());
            }
            if let Some(reason) = self.held.budget.exhausted() {
                return Err(reason);
            }
            if self.bytes.len() == self.bytes.capacity() {
                let mut next = Vec::with_capacity(1);
                reader.take(1).read_to_end(&mut next).map_err(damaged)?;
                if next.is_empty() {
                    return Ok(());
                }
                // Moving a big file would need twice its memory for a moment,
                // so it gets everything at once, and gives the rest back.
                let more = match self.bytes.capacity() {
                    small @ ..BIG => small,
                    _ => usize::MAX,
                };
                if !self.grow(more) {
                    return Err(Gap::PartlyScanned);
                }
                self.bytes.append(&mut next);
            }
        }
    }

    /// Gives back what was booked for nothing.
    fn shrink(&mut self) {
        self.bytes.shrink_to_fit();
        self.held.shrink_to(self.bytes.capacity());
    }

    /// Makes room for `more` bytes, or for as many as the budget allows.
    /// Returns `false` if there is no room at all.
    fn grow(&mut self, more: usize) -> bool {
        let more = more.max(1).min(self.held.budget.memory.get());
        more > 0 && self.bytes.try_reserve_exact(more).is_ok() && self.held.grow(more)
    }
}

fn damaged(error: impl std::fmt::Display) -> Gap {
    Gap::Damaged {
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod document_tests;
#[cfg(test)]
mod tests;
