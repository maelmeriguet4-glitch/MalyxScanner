//! Reads and writes the permissions of Windows, in the form in one piece that is
//! called "self-relative security descriptor" (MS-DTYP, 2.4.6).
//!
//! This is only about bytes, so nothing here is `unsafe`, and the tests run on
//! every system.

/// Size of what comes before the list of permissions.
const START: usize = 20;
/// Size of what comes before the first permission of the list.
const LIST: usize = 8;

const DACL_PRESENT: u16 = 0x0004;
const AUTO_INHERIT_REQUESTED: u16 = 0x0100;
const AUTO_INHERITED: u16 = 0x0400;
const PROTECTED: u16 = 0x1000;
const SELF_RELATIVE: u16 = 0x8000;

const DENIED: u8 = 1;
/// Given to the files that are created in the folder.
const TO_FILES: u8 = 0x01;
/// Does not count for the folder itself.
const NOT_HERE: u8 = 0x08;
/// Received from the folder.
const RECEIVED: u8 = 0x10;

/// The right to start a file.
const START_IT: u32 = 0x20;
/// The same, with a right that means something only for a folder. This is how the
/// refusals of [`held`] are recognised: nobody writes that, and Windows does not
/// always tell which ones come from the folder.
const HELD: u32 = 0x60;
/// Everyone, `S-1-1-0`.
const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Folder,
}

/// "Everyone: may not start it", with these flags.
fn refusal(rights: u32, flags: u8) -> Vec<u8> {
    let size = 8 + EVERYONE.len();
    let mut entry = vec![DENIED, flags];
    entry.extend((size as u16).to_le_bytes());
    entry.extend(rights.to_le_bytes());
    entry.extend(EVERYONE);
    entry
}

/// Added by [`held`], or received from it.
fn is_held(entry: &[u8], kind: Kind) -> bool {
    let flags = match kind {
        Kind::File => 0,
        Kind::Folder => TO_FILES | NOT_HERE,
    };
    entry == refusal(HELD, flags) || entry == refusal(HELD, flags | RECEIVED)
}

/// Nobody can start this file, or what will be created in this folder. `None` if
/// this is already so.
pub(crate) fn held(permissions: &[u8], kind: Kind) -> Result<Option<Vec<u8>>, &'static str> {
    let new = match kind {
        Kind::File => refusal(HELD, 0),
        Kind::Folder => refusal(HELD, TO_FILES | NOT_HERE),
    };
    put_first(permissions, &new, |one| is_held(one, kind))
}

/// Nobody can start this file, even after [`allowed`]. `None` if this is already
/// so.
pub(crate) fn refused(permissions: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
    let new = refusal(START_IT, 0);
    let without = allowed(permissions, Kind::File)?;
    put_first(without.as_deref().unwrap_or(permissions), &new, |one| {
        one == new
    })
}

/// Adds this refusal, unless there is already one like it that counts: Windows
/// reads the list in order, and stops at the first entry that answers.
fn put_first(
    permissions: &[u8],
    new: &[u8],
    is_like: impl Fn(&[u8]) -> bool,
) -> Result<Option<Vec<u8>>, &'static str> {
    let permissions = Permissions::read(permissions)?;
    let entries = permissions.entries()?;
    let mut first = entries.iter().take_while(|one| one[0] == DENIED);
    if first.any(|one| is_like(one)) {
        return Ok(None);
    }
    let mut all = vec![new];
    all.extend(entries.iter().filter(|one| !is_like(one)));
    permissions.write(&all).map(Some)
}

/// Without what [`held`] added, or what was received from it. `None` if there is
/// nothing to take away.
pub(crate) fn allowed(permissions: &[u8], kind: Kind) -> Result<Option<Vec<u8>>, &'static str> {
    let permissions = Permissions::read(permissions)?;
    let entries = permissions.entries.as_deref().unwrap_or_default();
    let mut left = entries.to_vec();
    left.retain(|entry| !is_held(entry, kind));
    if left.len() == entries.len() {
        return Ok(None);
    }
    permissions.write(&left).map(Some)
}

struct Permissions<'a> {
    control: u16,
    revision: u8,
    /// `None` if there is no list, which gives every right to everyone.
    entries: Option<Vec<&'a [u8]>>,
}

const DAMAGED: &str = "the permissions cannot be understood";

impl<'a> Permissions<'a> {
    /// To add a refusal: a list with nothing else would refuse everything.
    fn entries(&self) -> Result<&[&'a [u8]], &'static str> {
        let entries = self.entries.as_deref();
        entries.ok_or("everyone has every right there")
    }

    fn read(bytes: &'a [u8]) -> Result<Self, &'static str> {
        Self::try_read(bytes).ok_or(DAMAGED)
    }

    fn try_read(bytes: &'a [u8]) -> Option<Self> {
        let control = u16::from_le_bytes(*bytes.get(2..)?.first_chunk()?);
        let place = u32::from_le_bytes(*bytes.get(16..)?.first_chunk()?) as usize;
        if control & SELF_RELATIVE == 0 {
            return None;
        }
        if control & DACL_PRESENT == 0 || place == 0 {
            return Some(Self {
                control,
                revision: 2,
                entries: None,
            });
        }
        let list = bytes.get(place..)?;
        let revision = *list.first()?;
        let size = u16::from_le_bytes(*list.get(2..)?.first_chunk()?);
        let count = u16::from_le_bytes(*list.get(4..)?.first_chunk()?);
        let mut rest = list.get(LIST..size.into())?;
        let mut entries = Vec::with_capacity(count.into());
        for _ in 0..count {
            let size = u16::from_le_bytes(*rest.get(2..)?.first_chunk()?);
            if size < 4 {
                return None;
            }
            let (entry, others) = rest.split_at_checked(size.into())?;
            entries.push(entry);
            rest = others;
        }
        Some(Self {
            control,
            revision,
            entries: Some(entries),
        })
    }

    /// The same permissions, with another list.
    fn write(&self, entries: &[&[u8]]) -> Result<Vec<u8>, &'static str> {
        let size = LIST + entries.iter().map(|entry| entry.len()).sum::<usize>();
        let (Ok(size), Ok(count)) = (u16::try_from(size), u16::try_from(entries.len())) else {
            return Err("there are too many permissions");
        };
        let mut control = SELF_RELATIVE | DACL_PRESENT;
        control |= self.control & (PROTECTED | AUTO_INHERITED);
        if self.control & AUTO_INHERITED != 0 {
            // Otherwise, Windows forgets that the folder above gave some of them.
            control |= AUTO_INHERIT_REQUESTED;
        }
        let mut bytes = vec![1, 0];
        bytes.extend(control.to_le_bytes());
        // No owner, no group and no audit: only the list changes.
        bytes.extend([0; 12]);
        bytes.extend((START as u32).to_le_bytes());
        bytes.extend([self.revision, 0]);
        bytes.extend(size.to_le_bytes());
        bytes.extend(count.to_le_bytes());
        bytes.extend([0; 2]);
        for entry in entries {
            bytes.extend(*entry);
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "Administrators: every right", received from the folder above.
    const OTHER: &[u8] = &[
        0, 0x13, 24, 0, 0xFF, 1, 0x1F, 0, 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0,
    ];

    fn permissions(control: u16, entries: &[&[u8]]) -> Vec<u8> {
        let empty = Permissions {
            control,
            revision: 2,
            entries: None,
        };
        empty.write(entries).unwrap()
    }

    fn entries(bytes: &[u8]) -> Vec<Vec<u8>> {
        let read = Permissions::read(bytes).unwrap().entries.unwrap();
        read.into_iter().map(<[u8]>::to_vec).collect()
    }

    #[test]
    fn a_folder_is_held_then_released() {
        let before = permissions(AUTO_INHERITED, &[OTHER]);
        let during = held(&before, Kind::Folder).unwrap().unwrap();
        assert_eq!(entries(&during), [&refusal(HELD, 0x09), OTHER]);
        assert_eq!(held(&during, Kind::Folder).unwrap(), None);
        let after = allowed(&during, Kind::Folder).unwrap().unwrap();
        assert_eq!(after, before);
        assert_eq!(allowed(&after, Kind::Folder).unwrap(), None);
    }

    #[test]
    fn what_a_file_received_is_taken_away_and_nothing_else() {
        let own = refusal(START_IT, 0);
        // Some folders give permissions without telling that they do.
        for flags in [RECEIVED, 0] {
            let received = refusal(HELD, flags);
            let before = permissions(0, &[&own, &received, OTHER]);
            let after = allowed(&before, Kind::File).unwrap().unwrap();
            assert_eq!(entries(&after), [&own, OTHER]);
        }
        let before = permissions(PROTECTED, &[&own, &refusal(HELD, RECEIVED), OTHER]);
        let after = allowed(&before, Kind::File).unwrap().unwrap();
        assert_eq!(allowed(&after, Kind::File).unwrap(), None);
        // The one of a file means something else on a folder.
        assert_eq!(allowed(&before, Kind::Folder).unwrap(), None);
        let control = |bytes: &[u8]| Permissions::read(bytes).unwrap().control;
        assert_ne!(control(&after) & PROTECTED, 0);
        assert_eq!(control(&after) & AUTO_INHERITED, 0);
    }

    #[test]
    fn a_file_is_held_then_refused_for_good() {
        let own = refusal(START_IT, 0x02);
        let before = permissions(AUTO_INHERITED, &[&own, OTHER, OTHER]);
        let during = held(&before, Kind::File).unwrap().unwrap();
        assert_eq!(entries(&during), [&refusal(HELD, 0), &own, OTHER, OTHER]);
        assert_eq!(held(&during, Kind::File).unwrap(), None);
        assert_eq!(allowed(&during, Kind::File).unwrap(), Some(before));

        let after = refused(&during).unwrap().unwrap();
        assert_eq!(entries(&after), [&refusal(START_IT, 0), &own, OTHER, OTHER]);
        assert_eq!(refused(&after).unwrap(), None);
        assert_eq!(allowed(&after, Kind::File).unwrap(), None);
    }

    /// Such a file comes from elsewhere, or was created with its own permissions.
    #[test]
    fn a_refusal_that_comes_too_late_is_moved() {
        for flags in [0, RECEIVED] {
            let late = permissions(0, &[OTHER, &refusal(HELD, flags), OTHER]);
            let after = held(&late, Kind::File).unwrap().unwrap();
            assert_eq!(entries(&after), [&refusal(HELD, 0), OTHER, OTHER]);
        }
        let late = permissions(0, &[OTHER, &refusal(START_IT, 0)]);
        let after = refused(&late).unwrap().unwrap();
        assert_eq!(entries(&after), [&refusal(START_IT, 0), OTHER]);
        let others = [&refusal(START_IT, 2), &refusal(HELD, RECEIVED), OTHER];
        assert_eq!(held(&permissions(0, &others), Kind::File).unwrap(), None);
    }

    #[test]
    fn a_folder_without_a_list_is_left_alone() {
        let mut open = permissions(0, &[]);
        open[16..20].fill(0);
        assert!(held(&open, Kind::Folder).is_err() && refused(&open).is_err());
        assert_eq!(allowed(&open, Kind::Folder).unwrap(), None);
        // An empty list is the contrary: nobody has any right.
        let empty = permissions(0, &[]);
        assert!(held(&empty, Kind::Folder).unwrap().is_some());
    }

    #[test]
    fn damaged_permissions_are_refused() {
        let good = permissions(0, &[OTHER, OTHER]);
        for length in 0..good.len() {
            assert!(refused(&good[..length]).is_err(), "{length}");
        }
        for place in 0..good.len() {
            for value in [0, 1, 0x7F, 0xFF] {
                let mut bytes = good.clone();
                bytes[place] = value;
                let _ = (refused(&bytes), allowed(&bytes, Kind::File));
                let _ = (held(&bytes, Kind::File), held(&bytes, Kind::Folder));
            }
        }
        let many = vec![OTHER; 3000];
        assert!(Permissions::read(&good).unwrap().write(&many).is_err());
    }
}
