//! OneNote sections. The files added to a page are stored as they are, each one
//! after a mark: [MS-ONESTORE] 2.6.13.

use malyx_core::Gap;
use memchr::memmem;

use super::{Budget, Visitor, damaged, deliver};

pub(super) const START: &[u8] = b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3";
/// Follows two identifiers of the file.
const FORMAT: &[u8] = b"\x3F\xDD\x9A\x10\x1B\x91\xF5\x49\xA5\xD0\x17\x91\xED\xC8\xAE\xD8";
const FILE: &[u8] = b"\xE7\x16\xE3\xBD\x65\x26\x11\x45\xA4\xC4\x8D\x4D\x0B\x7A\x9E\xAC";

/// The names are kept elsewhere, in a format of its own, and are not read.
pub(super) fn open(bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    // OneNote on the web gives another format, which cuts files in pieces.
    if bytes.get(48..64) != Some(FORMAT) {
        visitor.gap(None, Gap::ContentNotExtracted);
    }
    for (index, position) in memmem::find_iter(bytes, FILE).enumerate() {
        let name = format!("attached file {}", index + 1);
        let rest = &bytes[position + FILE.len()..];
        // The length, then twelve bytes without use.
        let file = rest.split_first_chunk::<8>().and_then(|(length, rest)| {
            let length = usize::try_from(u64::from_le_bytes(*length)).ok()?;
            Some((rest.get(12..)?, length))
        });
        let Some((rest, length)) = file else {
            visitor.gap(Some(&name), damaged("its length is missing"));
            continue;
        };
        let content = rest.get(..length).unwrap_or_else(|| {
            visitor.gap(Some(&name), damaged("its end is missing"));
            rest
        });
        let announced = Some(content.len() as u64);
        if !deliver(&name, &mut &*content, announced, budget, visitor) {
            return;
        }
    }
}
