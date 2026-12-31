use std::cell::Cell;
use std::io::{self, BufReader, Read};

use bzip2::read::MultiBzDecoder;
use flate2::bufread::MultiGzDecoder;
use lzma_rust2::XzReader;
use malyx_core::Gap;
use ruzstd::decoding::StreamingDecoder;
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};

use super::{Budget, CHUNK, Container, Visitor, damaged, deliver};

/// Size of the headers of a TAR, and of the blocks that follow.
const BLOCK: usize = 512;

/// Long names and other details about a file are stored before it, and the `tar`
/// library keeps them in memory whatever their size. No system accepts names of
/// more than a few kilobytes.
const NAMES: usize = 1024 * 1024;

/// Biggest memory that the decoder of a Zstandard file may ask for. The format
/// recommends that every program accepts 8 MB. Only the strongest setting of
/// `zstd` goes over 64 MB.
const ZSTD_WINDOWS: [usize; 2] = [8 << 20, 64 << 20];

/// Same for XZ, whose usual settings go from 256 kB to 64 MB.
const XZ_DICTIONARIES: [usize; 3] = [10 << 20, 34 << 20, 68 << 20];

/// Old TAR files have no signature, but every header has a checksum.
pub(super) fn is_tar(bytes: &[u8]) -> bool {
    let Some(header) = bytes.first_chunk::<BLOCK>() else {
        return false;
    };
    let field = header[148..156].trim_ascii_start();
    let digits = field.iter().take_while(|byte| (b'0'..=b'7').contains(byte));
    let expected = digits.fold(0, |sum, digit| sum * 8 + u32::from(digit - b'0'));
    // The checksum itself counts as eight spaces.
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    let own: u32 = header[148..156].iter().map(|byte| u32::from(*byte)).sum();
    header[0] != 0 && expected == sum - own + 8 * 32
}

pub(super) fn open_tar(bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    read_tar(bytes, budget, visitor);
}

fn read_tar(reader: impl Read, budget: &Budget, visitor: &mut dyn Visitor) {
    let names = Cell::new(NAMES);
    let mut archive = tar::Archive::new(Metered {
        reader,
        budget,
        names: &names,
    });
    // Several archives can follow each other. Most programs only read the
    // first one, but the others must not stay hidden.
    archive.set_ignore_zeros(true);
    let entries = match archive.entries() {
        Ok(entries) => entries,
        Err(error) => return visitor.gap(None, damaged(error)),
    };
    for entry in entries {
        let mut entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                if budget.exhausted().is_none() {
                    visitor.gap(None, damaged(error));
                }
                return;
            }
        };
        let kind = entry.header().entry_type();
        let size = entry.size();
        if kind.is_dir() || kind.is_symlink() || kind.is_hard_link() || size == 0 {
            continue;
        }
        let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        names.set(usize::MAX);
        let going_on = deliver(&name, &mut entry, Some(size), budget, visitor);
        // Goes to the end of the file, even if it was too big for the memory.
        let end = io::copy(&mut entry, &mut io::sink());
        if !going_on || budget.exhausted().is_some() {
            return;
        }
        if let Err(error) = end {
            return visitor.gap(None, damaged(error));
        }
        names.set(NAMES);
    }
}

pub(super) fn open_compressed(
    container: Container,
    bytes: &[u8],
    budget: &Budget,
    visitor: &mut dyn Visitor,
) {
    match container {
        Container::Gzip => {
            let reader = MultiGzDecoder::new(bytes);
            let name = reader
                .header()
                .and_then(|header| header.filename())
                .map(|name| String::from_utf8_lossy(name).into_owned());
            read_compressed(reader, name.as_deref(), budget, visitor);
        }
        Container::Bzip2 => read_compressed(MultiBzDecoder::new(bytes), None, budget, visitor),
        Container::Xz => with_memory(&XZ_DICTIONARIES, budget, visitor, |size, visitor| {
            let limit = u32::try_from(size / 1024).unwrap_or(u32::MAX);
            let mut reader = XzReader::new_mem_limit(bytes, true, limit);
            let mut start = [0];
            match reader.read(&mut start) {
                Err(error) if error.kind() == io::ErrorKind::OutOfMemory => return false,
                Err(error) => visitor.gap(None, damaged(error)),
                Ok(count) => {
                    let reader = start[..count].chain(reader);
                    read_compressed(reader, None, budget, visitor);
                }
            }
            true
        }),
        Container::Zstd => with_memory(&ZSTD_WINDOWS, budget, visitor, |size, visitor| {
            match Zstd::new(bytes, size) {
                Err(FrameDecoderError::WindowSizeTooBig { .. }) => return false,
                Err(error) => visitor.gap(None, damaged(error)),
                Ok(reader) => read_compressed(reader, None, budget, visitor),
            }
            true
        }),
        _ => {}
    }
}

/// Calls `work` with more and more memory until it returns `true`.
fn with_memory(
    sizes: &[usize],
    budget: &Budget,
    visitor: &mut dyn Visitor,
    mut work: impl FnMut(usize, &mut dyn Visitor) -> bool,
) {
    for size in sizes {
        let Some(_held) = budget.hold(*size) else {
            break;
        };
        if work(*size, visitor) {
            return;
        }
    }
    visitor.gap(None, Gap::TooMuchContent);
}

/// One compressed file is given under its own name, but a compressed TAR is
/// opened at once: it can be much bigger than the memory.
fn read_compressed(
    reader: impl Read,
    name: Option<&str>,
    budget: &Budget,
    visitor: &mut dyn Visitor,
) {
    let mut start = Vec::with_capacity(BLOCK);
    let reader = UntilError {
        reader,
        error: None,
    };
    let mut reader = BufReader::with_capacity(CHUNK / 16, reader);
    // An error comes back at the next read.
    let result = reader.by_ref().take(BLOCK as u64).read_to_end(&mut start);
    let tar = is_tar(&start);
    let mut reader = start.chain(reader);
    match result {
        Err(error) if start.is_empty() => visitor.gap(None, damaged(error)),
        _ if tar => read_tar(reader, budget, visitor),
        _ => {
            let name = name.unwrap_or("content");
            deliver(name, &mut reader, None, budget, visitor);
        }
    }
}

/// Gives the same error again rather than read after it: the decoder of XZ would
/// then repeat the same step without end.
struct UntilError<R> {
    reader: R,
    error: Option<(io::ErrorKind, String)>,
}

impl<R: Read> Read for UntilError<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if let Some((kind, message)) = &self.error {
            return Err(io::Error::new(*kind, message.clone()));
        }
        self.reader
            .read(buffer)
            .inspect_err(|error| self.error = Some((error.kind(), error.to_string())))
    }
}

/// Counts what is read. The contents of the files in a TAR are counted twice,
/// but what is between them must not be free.
struct Metered<'b, R> {
    reader: R,
    budget: &'b Budget,
    /// Bytes that the names before the next file can still use.
    names: &'b Cell<usize>,
}

impl<R: Read> Read for Metered<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.budget.exhausted().is_some() {
            return Err(io::Error::other("over the limits"));
        }
        let count = self.reader.read(buffer)?;
        self.budget.spend(count);
        // Headers are read one by one, and names with a bigger buffer.
        if buffer.len() > BLOCK {
            let Some(left) = self.names.get().checked_sub(count) else {
                return Err(io::Error::other("a name is too long"));
            };
            self.names.set(left);
        }
        Ok(count)
    }
}

/// Reads all the frames of a Zstandard file, one after another.
struct Zstd<'a> {
    frame: Option<StreamingDecoder<&'a [u8], ruzstd::decoding::FrameDecoder>>,
    window: usize,
}

impl<'a> Zstd<'a> {
    fn new(bytes: &'a [u8], window: usize) -> Result<Self, FrameDecoderError> {
        let frame = Self::next(bytes, window)?;
        Ok(Self { frame, window })
    }

    /// Next frame that holds data, if any.
    fn next(
        mut bytes: &'a [u8],
        window: usize,
    ) -> Result<Option<StreamingDecoder<&'a [u8], ruzstd::decoding::FrameDecoder>>, FrameDecoderError>
    {
        while !bytes.is_empty() {
            match StreamingDecoder::new_with_max_window_size(bytes, window as u64) {
                Ok(frame) => return Ok(Some(frame)),
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    let skipped = 8_usize.saturating_add(length as usize);
                    bytes = bytes.get(skipped..).unwrap_or_default();
                }
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }
}

impl Read for Zstd<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        while let Some(mut frame) = self.frame.take() {
            let count = frame.read(buffer)?;
            if count > 0 || buffer.is_empty() {
                self.frame = Some(frame);
                return Ok(count);
            }
            self.frame = Self::next(frame.into_inner(), self.window).map_err(io::Error::other)?;
        }
        Ok(0)
    }
}
