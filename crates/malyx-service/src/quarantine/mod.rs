//! Keeps dangerous files where they can do nothing.
//!
//! A quarantined file is copied in the folder of Malyx, in a form that no
//! program can run or open, then removed from its place. It can be given back,
//! because a scanner can be wrong.
//!
//! Nothing here says "done" before checking it: the copy is read again before
//! the file is removed, and a file that cannot be removed is an error.

mod storage;

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use malyx_core::{Evidence, Report};
use malyx_sys::Removable;
use serde::{Deserialize, Serialize};

use storage::{Key, Reader};

pub(crate) use storage::hexadecimal;

/// End of the names of quarantined files.
const EXTENSION: &str = "quarantine";

/// SHA-256 of the files that a person gave back, one per line.
const RESTORED: &str = "restored.txt";

/// Letters and digits that identify a quarantined file.
const ID: usize = 8;

/// Why something could not be done. Nothing was changed, unless the text says
/// otherwise.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum QuarantineError {
    /// The user has no folder of their own.
    #[error("the folder of your applications was not found")]
    NoFolder,
    /// The file could not be opened.
    #[error("the file could not be opened: {0}")]
    Open(io::Error),
    /// The file is not the one that was scanned.
    #[error("the file changed since it was scanned")]
    Changed,
    /// Without this file, the computer could stop working, so only a person can
    /// decide.
    #[error(
        "not done, because this is a file of the system: without it, this computer could stop \
         working"
    )]
    PartOfTheSystem,
    /// A person already gave this very content back.
    #[error("not done, because you have already restored this file")]
    GivenBack,
    /// The copy could not be made.
    #[error("the copy in the quarantine folder could not be made: {0}")]
    Copy(io::Error),
    /// The file could not be removed from its folder.
    #[error("THE FILE IS STILL THERE, because it could not be removed: {0}")]
    StillThere(io::Error),
    /// No quarantined file has this identifier.
    #[error("nothing in quarantine is named {0}")]
    Unknown(String),
    /// The quarantined copy cannot be read.
    #[error("the copy in quarantine is damaged ({0})")]
    Damaged(String),
    /// Restoring would destroy another file.
    #[error("{} already exists, and it would be lost", .0.display())]
    AlreadyExists(PathBuf),
    /// The file could not be written back.
    #[error("the file could not be written in {}: {error}", .folder.display())]
    Restore {
        /// Where it had to go.
        folder: PathBuf,
        /// The reason.
        error: io::Error,
    },
    /// The file was restored, but its copy could not be removed.
    #[error("the file was restored, but it is still in quarantine too: {0}")]
    CopyRemains(io::Error),
    /// The quarantine folder could not be read or changed.
    #[error("the quarantine folder cannot be used: {0}")]
    Folder(io::Error),
}

/// A file in quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    /// Name given to it by the quarantine.
    #[serde(skip)]
    pub id: String,
    /// Where it was.
    #[serde(with = "crate::text")]
    path: OsString,
    /// When it was put in quarantine, in seconds since 1970.
    pub date: u64,
    /// In bytes.
    pub size: u64,
    /// SHA-256 of its content.
    pub sha256: String,
    /// What was found in it. Empty if a person chose the file.
    pub reasons: Vec<Evidence>,
    /// Last change of its content, in seconds since 1970.
    modified: Option<u64>,
    /// Who can read, write and run it, on Linux.
    mode: Option<u32>,
    /// What Windows writes next to a file that comes from Internet, to ask for a
    /// confirmation before it is opened.
    origin: Option<Vec<u8>>,
}

impl Item {
    /// Where the file was.
    pub fn path(&self) -> &Path {
        Path::new(&self.path)
    }
}

/// What the quarantine folder holds.
#[derive(Debug)]
pub enum Stored {
    /// A file that can be given back.
    Item(Item),
    /// A copy that cannot be read, or that was not finished.
    Damaged {
        /// Name of the copy.
        id: String,
        /// The problem.
        reason: String,
    },
}

/// The result of [`Quarantine::add`].
#[derive(Debug)]
pub struct Added {
    /// The quarantined file.
    pub item: Item,
    /// `false` if a file with this name still exists: it was created again at
    /// once, or another program is still reading the old one.
    pub name_is_free: bool,
    /// Other names of the same file, in other places, that still exist.
    pub other_names: u64,
}

/// The folder that holds the files in quarantine.
#[derive(Debug, Clone)]
pub struct Quarantine {
    folder: PathBuf,
}

impl Quarantine {
    /// The quarantine of this user.
    pub fn of_user() -> Result<Self, QuarantineError> {
        let data = crate::data_folder().ok_or(QuarantineError::NoFolder)?;
        Ok(Self::new(data.join("quarantine")))
    }

    /// The folder is created when it is needed.
    pub fn new(folder: PathBuf) -> Self {
        Self { folder }
    }

    /// Puts a file in quarantine without asking anyone, because the scan proved
    /// that it is malicious.
    pub fn add_malicious(&self, report: &Report) -> Result<Added, QuarantineError> {
        if crate::is_part_of_the_system(report.path()) {
            return Err(QuarantineError::PartOfTheSystem);
        }
        if report
            .sha256()
            .is_some_and(|sha256| self.was_restored(sha256))
        {
            return Err(QuarantineError::GivenBack);
        }
        self.add(report.path(), report.sha256(), report.evidence())
    }

    /// A person gave this content back, and has not put it in quarantine since.
    pub fn was_restored(&self, sha256: &str) -> bool {
        let list = fs::read_to_string(self.folder.join(RESTORED));
        list.is_ok_and(|list| list.lines().any(|line| line == sha256))
    }

    /// Changes the answer of [`Self::was_restored`].
    fn set_restored(&self, sha256: &str, restored: bool) -> io::Result<()> {
        if self.was_restored(sha256) == restored {
            return Ok(());
        }
        let place = self.folder.join(RESTORED);
        let list = fs::read_to_string(&place).unwrap_or_default();
        let others = list.lines().filter(|line| *line != sha256);
        let list: Vec<&str> = others.chain(restored.then_some(sha256)).collect();
        let new = place.with_extension("new");
        fs::write(&new, list.join("\n"))?;
        fs::rename(new, place)
    }

    /// Puts a file in quarantine. `reasons` tell what was found in it, and
    /// `sha256` is what was scanned: another content is refused.
    pub fn add(
        &self,
        path: &Path,
        sha256: Option<&str>,
        reasons: &[Evidence],
    ) -> Result<Added, QuarantineError> {
        self.add_while(path, sha256, reasons, || {})
    }

    /// `meanwhile` runs just before the file is removed, for the tests.
    fn add_while(
        &self,
        path: &Path,
        sha256: Option<&str>,
        reasons: &[Evidence],
        meanwhile: impl FnOnce(),
    ) -> Result<Added, QuarantineError> {
        let path = std::path::absolute(path).map_err(QuarantineError::Open)?;
        let source = Removable::open(&path).map_err(QuarantineError::Open)?;
        let metadata = source.file().metadata().map_err(QuarantineError::Open)?;
        let names = source.names().map_err(QuarantineError::Open)?;
        let mut item = Item {
            id: String::new(),
            date: crate::now(),
            size: 0,
            sha256: String::new(),
            reasons: reasons.to_vec(),
            modified: metadata.modified().ok().map(seconds),
            mode: mode(&metadata),
            origin: origin(&path),
            path: path.into_os_string(),
        };

        let (copy, mut file, key) = self.create(&mut item)?;
        let mut write = || {
            storage::write(source.file(), &mut file, &key, &mut item)?;
            file.sync_all()?;
            sync_folder(&self.folder)?;
            // What was written, and not what should have been.
            Reader::open(&copy)?.copy_to(&mut io::sink())
        };
        let result = write().map_err(QuarantineError::Copy).and_then(|()| {
            let same_time = |after: fs::Metadata| after.modified().ok() == metadata.modified().ok();
            let unchanged = source.file().metadata().is_ok_and(same_time);
            if !unchanged || sha256.is_some_and(|sha256| sha256 != item.sha256) {
                return Err(QuarantineError::Changed);
            }
            meanwhile();
            source.remove().map_err(QuarantineError::StillThere)
        });
        match result {
            Ok(name_is_free) => {
                // At worst, the next one that arrives is left in place.
                let _ = self.set_restored(&item.sha256, false);
                Ok(Added {
                    item,
                    name_is_free,
                    other_names: names.saturating_sub(1),
                })
            }
            Err(error) => {
                drop(file);
                // The original is still there, so the copy is useless. If this
                // fails too, it stays in the list, where it can be deleted.
                let _ = fs::remove_file(copy);
                Err(error)
            }
        }
    }

    /// Creates an empty copy with a new identifier.
    fn create(&self, item: &mut Item) -> Result<(PathBuf, File, Key), QuarantineError> {
        let mut folder = fs::DirBuilder::new();
        folder.recursive(true);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            std::os::unix::fs::DirBuilderExt::mode(&mut folder, 0o700);
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        }
        folder
            .create(&self.folder)
            .map_err(QuarantineError::Folder)?;
        for attempt in 0_u32.. {
            let key = storage::key(&item.path, attempt);
            item.id = storage::hexadecimal(&key)[..ID].to_owned();
            let copy = self.place(&item.id);
            match options.open(&copy) {
                Ok(file) => return Ok((copy, file, key)),
                Err(error) if error.kind() == ErrorKind::AlreadyExists && attempt < 100 => {}
                Err(error) => return Err(QuarantineError::Folder(error)),
            }
        }
        Err(QuarantineError::Folder(ErrorKind::AlreadyExists.into()))
    }

    fn place(&self, id: &str) -> PathBuf {
        self.folder.join(format!("{id}.{EXTENSION}"))
    }

    /// The copy with this identifier, which was typed by a person.
    fn find(&self, id: &str) -> Result<PathBuf, QuarantineError> {
        let id = id.to_ascii_lowercase();
        let is_valid = id.len() == ID && id.bytes().all(|byte| byte.is_ascii_hexdigit());
        let place = self.place(&id);
        if is_valid && place.is_file() {
            Ok(place)
        } else {
            Err(QuarantineError::Unknown(id))
        }
    }

    /// Everything in quarantine, the oldest first.
    pub fn list(&self) -> Result<Vec<Stored>, QuarantineError> {
        let folder = match fs::read_dir(&self.folder) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(vec![]),
            folder => folder.map_err(QuarantineError::Folder)?,
        };
        let mut all = vec![];
        for entry in folder {
            let path = entry.map_err(QuarantineError::Folder)?.path();
            let id = path.file_stem().unwrap_or_default().to_string_lossy();
            if path.extension().is_some_and(|end| end == EXTENSION) {
                all.push(match Reader::open(&path) {
                    Ok(reader) => Stored::Item(Item {
                        id: id.into_owned(),
                        ..reader.item
                    }),
                    Err(error) => Stored::Damaged {
                        id: id.into_owned(),
                        reason: error.to_string(),
                    },
                });
            }
        }
        all.sort_by_key(|stored| match stored {
            Stored::Item(item) => (item.date, item.id.clone()),
            Stored::Damaged { id, .. } => (u64::MAX, id.clone()),
        });
        Ok(all)
    }

    /// Gives a file back, in its place or in the folder `to`, and returns its
    /// new path. An existing file is never replaced.
    pub fn restore(&self, id: &str, to: Option<&Path>) -> Result<PathBuf, QuarantineError> {
        let copy = self.find(id)?;
        let mut reader =
            Reader::open(&copy).map_err(|error| QuarantineError::Damaged(error.to_string()))?;
        let mut path = reader.item.path().to_owned();
        if let Some(folder) = to {
            path = folder.join(path.file_name().unwrap_or_default());
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        // For nobody else, until the rights of the file are given back.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = match options.open(&path) {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                return Err(QuarantineError::AlreadyExists(path));
            }
            file => file.map_err(|error| QuarantineError::Restore {
                folder: path.parent().unwrap_or(&path).to_owned(),
                error,
            })?,
        };
        // First, so that no watch catches the file again as soon as it is back.
        let sha256 = reader.item.sha256.clone();
        let result = self.set_restored(&sha256, true);
        if let Err(error) = result.and_then(|()| give_back(&mut reader, file, &path)) {
            // Half a file is worse than none, and the copy is still there.
            let _ = fs::remove_file(&path);
            let _ = self.set_restored(&sha256, false);
            return Err(match error.kind() {
                ErrorKind::InvalidData => QuarantineError::Damaged(error.to_string()),
                _ => QuarantineError::Restore {
                    folder: path.parent().unwrap_or(&path).to_owned(),
                    error,
                },
            });
        }
        drop(reader);
        fs::remove_file(copy).map_err(QuarantineError::CopyRemains)?;
        Ok(path)
    }

    /// Destroys a file in quarantine. Nobody can give it back afterwards.
    pub fn delete(&self, id: &str) -> Result<(), QuarantineError> {
        fs::remove_file(self.find(id)?).map_err(QuarantineError::Folder)
    }
}

/// Writes the content and what comes with it in `file`, which is empty.
fn give_back(reader: &mut Reader, mut file: File, path: &Path) -> io::Result<()> {
    // First: nobody must see the file without this warning.
    if let Some(origin) = reader.item.origin.as_ref().filter(|_| cfg!(windows)) {
        fs::write(origin_of(path), origin)?;
    }
    reader.copy_to(&mut file)?;
    #[cfg(unix)]
    if let Some(mode) = reader.item.mode {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode & 0o777);
        file.set_permissions(mode)?;
    }
    if let Some(modified) = reader.item.modified {
        file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(modified))?;
    }
    file.sync_all()?;
    sync_folder(path.parent().unwrap_or(path))
}

/// Without this, a power cut could make Linux forget a new file, while its other
/// copy is already removed. Windows writes the names by itself.
fn sync_folder(folder: &Path) -> io::Result<()> {
    if !cfg!(unix) {
        return Ok(());
    }
    match File::open(folder).and_then(|folder| folder.sync_all()) {
        // Some network folders do not offer it, or cannot be read.
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::InvalidInput | ErrorKind::Unsupported | ErrorKind::PermissionDenied
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

#[cfg(unix)]
fn mode(metadata: &fs::Metadata) -> Option<u32> {
    Some(std::os::unix::fs::MetadataExt::mode(metadata))
}

#[cfg(not(unix))]
fn mode(_: &fs::Metadata) -> Option<u32> {
    None
}

/// The place where Windows writes that a file comes from Internet.
fn origin_of(path: &Path) -> PathBuf {
    let mut path = path.as_os_str().to_owned();
    path.push(":Zone.Identifier");
    path.into()
}

fn origin(path: &Path) -> Option<Vec<u8>> {
    let bytes = cfg!(windows).then(|| fs::read(origin_of(path)))?;
    // Windows writes a few lines there.
    bytes.ok().filter(|bytes| bytes.len() < 64 * 1024)
}

#[cfg(test)]
mod tests;
