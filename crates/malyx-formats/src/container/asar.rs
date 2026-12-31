//! ASAR, the archive that holds the scripts of Electron programs.
//!
//! | Bytes | Content |
//! |---|---|
//! | 4 | The number 4 |
//! | 4 | Size of what follows, up to the first file |
//! | 4 | The same without these 4 bytes |
//! | 4 | Size of the list |
//! | | The list of folders and files, in JSON, then zeros up to a multiple of 4 |
//! | | The files, one after the other |

use std::fmt;

use malyx_core::Gap;
use serde::de::{DeserializeSeed, Error, IgnoredAny, MapAccess, Visitor as JsonVisitor};
use serde::{Deserialize, Deserializer};

use super::{Budget, Visitor, damaged, deliver};

/// Longest list that is read. The biggest programs need a few megabytes.
const LIST: usize = 16 * 1024 * 1024;

/// Copies of a name that can exist at the same time.
const COPIES: usize = 3;

/// Position and size of the list, and position of the files.
struct Header {
    list: usize,
    size: usize,
    files: usize,
}

fn header(bytes: &[u8]) -> Option<Header> {
    let (numbers, _) = bytes.as_chunks::<4>();
    let number = |index: usize| usize::try_from(u32::from_le_bytes(*numbers.get(index)?)).ok();
    let (all, inner, size) = (number(1)?, number(2)?, number(3)?);
    let zeros = inner.checked_sub(4)?.checked_sub(size)?;
    let is_valid = number(0)? == 4 && all.checked_sub(4) == Some(inner) && zeros < 4 && size > 0;
    is_valid.then_some(Header {
        list: 16,
        size,
        files: all.checked_add(8)?,
    })
}

/// The first 16 bytes are enough to know.
pub(super) fn is_asar(bytes: &[u8]) -> bool {
    header(bytes).is_some()
}

pub(super) fn open(bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    let Some(header) = header(bytes) else { return };
    let list = bytes.get(header.list..).unwrap_or_default();
    let list = &list[..list.len().min(header.size)];
    let held = budget.hold(list.len() * COPIES);
    if list.len() > LIST || held.is_none() {
        return visitor.gap(None, Gap::TooMuchContent);
    }
    let mut archive = Archive {
        files: bytes.get(header.files..).unwrap_or_default(),
        path: String::new(),
        is_over: false,
        budget,
        visitor,
    };
    let mut json = serde_json::Deserializer::from_slice(list);
    let result = Entry(&mut archive).deserialize(&mut json);
    if let Err(error) = result
        && !archive.is_over
    {
        visitor.gap(None, damaged(error));
    }
}

struct Archive<'a> {
    /// The content of all the files.
    files: &'a [u8],
    /// Of the entry that is read.
    path: String,
    /// Nothing more can be read.
    is_over: bool,
    budget: &'a Budget,
    visitor: &'a mut dyn Visitor,
}

impl Archive<'_> {
    fn deliver(&mut self, offset: &str, size: Option<u64>) {
        let place = offset.parse().ok().zip(size);
        let Some((start, size)) = place.and_then(|(start, size): (u64, u64)| {
            Some((usize::try_from(start).ok()?, usize::try_from(size).ok()?))
        }) else {
            let reason = "its position is not valid".to_owned();
            self.visitor.gap(Some(&self.path), Gap::Damaged { reason });
            return;
        };
        let content = self.files.get(start..).unwrap_or_default();
        let is_cut = content.len() < size;
        let mut content = &content[..content.len().min(size)];
        let announced = Some(content.len() as u64);
        if !deliver(
            &self.path,
            &mut content,
            announced,
            self.budget,
            self.visitor,
        ) {
            self.is_over = true;
        } else if is_cut {
            let reason = "the archive stops before its end".to_owned();
            self.visitor.gap(Some(&self.path), Gap::Damaged { reason });
        }
    }
}

/// A file, a folder, or the whole list, which is a folder without a name.
/// Nothing is kept, because a list can hold millions of them.
struct Entry<'a, 'b>(&'a mut Archive<'b>);

impl<'de> DeserializeSeed<'de> for Entry<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> JsonVisitor<'de> for Entry<'_, '_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a file or a folder")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut size = None;
        let mut offset: Option<String> = None;
        while let Some(key) = map.next_key::<Key>()? {
            match key {
                Key::Files => map.next_value_seed(Folder(self.0))?,
                Key::Size => size = Some(map.next_value()?),
                Key::Offset => offset = Some(map.next_value()?),
                Key::Other => _ = map.next_value::<IgnoredAny>()?,
            }
        }
        // The others are links, or files that are next to the archive.
        if let Some(offset) = offset {
            self.0.deliver(&offset, size);
        }
        match self.0.is_over {
            true => Err(A::Error::custom("too much content")),
            false => Ok(()),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Key {
    Files,
    Size,
    Offset,
    #[serde(other)]
    Other,
}

/// What a folder holds.
struct Folder<'a, 'b>(&'a mut Archive<'b>);

impl<'de> DeserializeSeed<'de> for Folder<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> JsonVisitor<'de> for Folder<'_, '_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("the content of a folder")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let length = self.0.path.len();
        while let Some(name) = map.next_key::<String>()? {
            if length > 0 {
                self.0.path.push('/');
            }
            self.0.path.push_str(&name);
            drop(name);
            map.next_value_seed(Entry(self.0))?;
            self.0.path.truncate(length);
        }
        Ok(())
    }
}
