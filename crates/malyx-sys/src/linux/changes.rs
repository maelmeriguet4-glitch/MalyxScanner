use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use rustix::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::Errno;

use crate::Change;

/// Tells what changes in a folder and in all those that it holds, until this
/// value is dropped.
#[derive(Debug)]
pub struct Changes {
    stop: Arc<OwnedFd>,
    thread: Option<JoinHandle<()>>,
}

impl Changes {
    /// Nothing is missed from the moment when this returns. `tell` is called by
    /// another thread, and must be quick.
    pub fn watch(folder: &Path, tell: impl FnMut(Change) + Send + 'static) -> io::Result<Self> {
        let mut tree = Tree {
            inotify: inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)?,
            root: folder.to_owned(),
            root_id: -1,
            folders: HashMap::new(),
        };
        tree.add_root()?;
        let stop = Arc::new(eventfd(0, EventfdFlags::CLOEXEC)?);
        let signal = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("malyx-changes".into())
            .spawn(move || tree.follow(&signal, tell))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Changes {
    fn drop(&mut self) {
        // If this fails, waiting for the thread would last forever.
        let asked = rustix::io::write(&*self.stop, &1_u64.to_ne_bytes());
        if let (Ok(_), Some(thread)) = (asked, self.thread.take()) {
            let _ = thread.join();
        }
    }
}

/// Linux only tells what happens directly in a folder, so each folder inside
/// has to be added.
struct Tree {
    inotify: OwnedFd,
    root: PathBuf,
    root_id: i32,
    folders: HashMap<i32, PathBuf>,
}

/// Something that happened: the folder, what, and the name inside.
type Event = (i32, ReadFlags, Option<OsString>);

impl Tree {
    fn add_root(&mut self) -> io::Result<()> {
        let root = self.root.clone();
        // This one can be a link, if it is what the user asked for.
        self.root_id = self.add_one(&root, WatchFlags::empty())?;
        self.add_inside(root)
    }

    fn add_one(&mut self, folder: &Path, more: WatchFlags) -> io::Result<i32> {
        let flags = WatchFlags::CREATE
            | WatchFlags::CLOSE_WRITE
            | WatchFlags::MOVED_TO
            | WatchFlags::MOVED_FROM
            | WatchFlags::DELETE_SELF
            | WatchFlags::MOVE_SELF
            | WatchFlags::ONLYDIR
            | more;
        let id = inotify::add_watch(&self.inotify, folder, flags).map_err(|error| match error {
            Errno::NOSPC => io::Error::other(
                "Linux refuses to follow so many folders (fs.inotify.max_user_watches)",
            ),
            error => error.into(),
        })?;
        self.folders.insert(id, folder.to_owned());
        Ok(id)
    }

    /// Adds everything inside a folder that was added just before. In this
    /// order, a folder created meanwhile is either listed or told.
    fn add_inside(&mut self, folder: PathBuf) -> io::Result<()> {
        let mut waiting = vec![folder];
        while let Some(folder) = waiting.pop() {
            // It may be gone already, or belong to somebody else.
            let Ok(entries) = fs::read_dir(&folder) else {
                continue;
            };
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) && self.add(&entry.path())? {
                    waiting.push(entry.path());
                }
            }
        }
        Ok(())
    }

    /// `false` if this folder cannot be followed. Only an error that concerns
    /// all the folders is an error.
    fn add(&mut self, folder: &Path) -> io::Result<bool> {
        match self.add_one(folder, WatchFlags::DONT_FOLLOW) {
            Ok(_) => Ok(true),
            Err(error) if error.raw_os_error().is_some() => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Forgets a folder that was moved away. If its new place is watched too, it
    /// is added again there.
    fn remove(&mut self, folder: &Path) {
        let inotify = &self.inotify;
        self.folders.retain(|id, path| {
            let gone = path.starts_with(folder);
            if gone {
                // It fails if the folder is already destroyed.
                let _ = inotify::remove_watch(inotify, *id);
            }
            !gone
        });
    }

    fn follow(mut self, stop: &OwnedFd, mut tell: impl FnMut(Change)) {
        loop {
            let mut both = [
                PollFd::new(stop, PollFlags::IN),
                PollFd::new(&self.inotify, PollFlags::IN),
            ];
            let result = match poll(&mut both, None) {
                Err(Errno::INTR) => continue,
                Err(error) => Err(error.into()),
                Ok(_) if !both[0].revents().is_empty() => return,
                Ok(_) => self.read(),
            };
            let result = result.and_then(|events| {
                events
                    .into_iter()
                    .try_for_each(|event| self.understand(event, &mut tell))
            });
            if let Err(error) = result {
                return tell(Change::Stopped(error));
            }
        }
    }

    fn read(&self) -> io::Result<Vec<Event>> {
        let mut buffer = [MaybeUninit::uninit(); 16 * 1024];
        let mut reader = inotify::Reader::new(&self.inotify, &mut buffer);
        let mut events = vec![];
        loop {
            match reader.next() {
                Ok(event) => events.push((
                    event.wd(),
                    event.events(),
                    event
                        .file_name()
                        .map(|name| OsStr::from_bytes(name.to_bytes()).to_owned()),
                )),
                Err(Errno::AGAIN) => return Ok(events),
                Err(Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
            // The rest is read next time, without keeping it all in memory.
            if events.len() >= 1000 && reader.is_buffer_empty() {
                return Ok(events);
            }
        }
    }

    fn understand(
        &mut self,
        (id, what, name): Event,
        tell: &mut impl FnMut(Change),
    ) -> io::Result<()> {
        if what.contains(ReadFlags::QUEUE_OVERFLOW) {
            // Some folders may be new.
            self.add_root()?;
            tell(Change::Lost);
            return Ok(());
        }
        let gone = ReadFlags::DELETE_SELF | ReadFlags::MOVE_SELF | ReadFlags::UNMOUNT;
        if id == self.root_id && what.intersects(gone) {
            return Err(io::Error::other("the folder was moved or removed"));
        }
        if what.contains(ReadFlags::IGNORED) {
            self.folders.remove(&id);
            return Ok(());
        }
        let (Some(folder), Some(name)) = (self.folders.get(&id), name) else {
            return Ok(());
        };
        let path = folder.join(name);
        let is_folder = what.contains(ReadFlags::ISDIR);
        if what.contains(ReadFlags::MOVED_FROM) {
            if is_folder {
                self.remove(&path);
            }
            return Ok(());
        }
        if is_folder && self.add(&path)? {
            self.add_inside(path.clone())?;
        }
        tell(Change::At(path));
        Ok(())
    }
}
