use std::io::Cursor;

use flate2::Crc;
use malyx_core::Gap;
use memchr::memmem;
use sevenz_rust2::{Archive, Block, BlockDecoder, EncoderMethod, Error, Password};

use super::{Budget, Visitor, damaged, deliver};

pub(super) const START: &[u8] = b"7z\xBC\xAF\x27\x1C";

/// Memory for the list of files.
const LIST: usize = 16 * 1024 * 1024;

/// Memory of a decoder besides its dictionary.
const DECODER: usize = 1024 * 1024;

/// Where an archive can start when something comes first. 7-Zip looks no
/// further, and reading all of a big file would cost time and memory.
const FIND: usize = 8 * 1024 * 1024;

/// Looks for an archive placed after something else.
pub(super) fn find(bytes: &[u8]) -> Option<usize> {
    memmem::find_iter(&bytes[..bytes.len().min(FIND)], START).find(|position| {
        let header = bytes.get(position + 8..position + 32);
        header
            .and_then(<[u8]>::split_first_chunk::<4>)
            .is_some_and(|(expected, header)| {
                let mut crc = Crc::new();
                crc.update(header);
                crc.sum() == u32::from_le_bytes(*expected)
            })
    })
}

pub(super) fn open(bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    let Some(_held) = budget.hold(LIST) else {
        return visitor.gap(None, Gap::TooMuchContent);
    };
    let password = Password::empty();
    let mut source = Cursor::new(bytes);
    let archive = Archive::read_with_memory_limit(&mut source, &password, LIST / 1024);
    let archive = match archive {
        Ok(archive) => archive,
        Err(error) => return visitor.gap(None, explain(error)),
    };

    for (index, block) in archive.blocks.iter().enumerate() {
        if budget.exhausted().is_some() {
            return;
        }
        let size = dictionaries(block) + DECODER;
        let limit = size / 1024;
        let decoder =
            BlockDecoder::new_with_memory_limit(1, limit, index, &archive, &password, &mut source);
        let problem = if is_encrypted(block) {
            Some(Gap::PasswordProtected)
        } else if let Some(_held) = budget.hold(size) {
            let mut done = 0;
            let result = decoder.for_each_entries(&mut |entry, reader| {
                done += 1;
                let size = Some(entry.size());
                Ok(entry.is_directory() || deliver(entry.name(), reader, size, budget, visitor))
            });
            match result {
                Ok(_) => None,
                Err(_) if budget.exhausted().is_some() => return,
                Err(error) => {
                    visitor.gap(None, explain(error));
                    // Files that were not reached.
                    let decoder = BlockDecoder::new(1, index, &archive, &password, &mut source);
                    for entry in decoder.entries().iter().skip(done) {
                        visitor.gap(Some(entry.name()), Gap::ContentNotExtracted);
                    }
                    None
                }
            }
        } else {
            Some(Gap::TooMuchContent)
        };
        if let Some(problem) = problem {
            let decoder = BlockDecoder::new(1, index, &archive, &password, &mut source);
            for entry in decoder.entries() {
                visitor.gap(Some(entry.name()), problem.clone());
            }
        }
    }
}

fn is_encrypted(block: &Block) -> bool {
    let mut coders = block.coders.iter();
    coders.any(|coder| coder.encoder_method_id() == EncoderMethod::ID_AES256_SHA256)
}

/// Memory that the decoders of this block ask for.
fn dictionaries(block: &Block) -> usize {
    let mut total = 0_usize;
    for coder in &block.coders {
        let properties = coder.properties();
        let four_bytes = || {
            let bytes = properties.get(1..5)?.first_chunk::<4>()?;
            Some(u32::from_le_bytes(*bytes) as usize)
        };
        let size = match coder.encoder_method_id() {
            // The size is announced in full.
            EncoderMethod::ID_LZMA | EncoderMethod::ID_PPMD => four_bytes(),
            // 0 means 4 kB, 1 means 6 kB, 2 means 8 kB, 3 means 12 kB...
            EncoderMethod::ID_LZMA2 => properties
                .first()
                .filter(|code| **code <= 40)
                .map(|code| (2 | usize::from(code & 1)) << (code / 2 + 11)),
            _ => Some(4 * 1024 * 1024),
        };
        total = total.saturating_add(size.unwrap_or(0));
    }
    total
}

fn explain(error: Error) -> Gap {
    let aes = EncoderMethod::AES256_SHA256.name();
    match error {
        // Even the list of files can be encrypted.
        Error::UnsupportedCompressionMethod(name) if name == aes => Gap::PasswordProtected,
        Error::PasswordRequired | Error::MaybeBadPassword(_) => Gap::PasswordProtected,
        Error::MaxMemLimited { .. } | Error::EntryLimitExceeded { .. } => Gap::TooMuchContent,
        Error::UnsupportedCompressionMethod(_)
        | Error::Unsupported(_)
        | Error::ExternalUnsupported
        | Error::UnsupportedVersion { .. } => Gap::ContentNotExtracted,
        error => damaged(error),
    }
}
