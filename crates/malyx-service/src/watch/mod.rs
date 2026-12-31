//! Watches folders, and scans the files that arrive in them.
//!
//! The system tells what changes, so nothing is done while nothing happens. As
//! this can miss something (too many changes at once, network folders), each
//! folder is also compared from time to time with what was already seen.
//!
//! No name is ever left out: this is how the old version missed files.

mod inbox;
mod seen;

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use malyx_core::{Gap, Report, Verdict};
use malyx_sys::Changes;
use walkdir::WalkDir;

use crate::history::{Entry, History};
use crate::quarantine::{Added, Quarantine};
use inbox::{Inbox, News, Told};
use seen::{Memory, state};

/// What the watch does and remembers.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Where to put malicious files. `None` leaves them in place.
    pub quarantine: Option<Quarantine>,
    /// Folder that remembers which files were already seen, so that those that
    /// arrive while Malyx is stopped are scanned at the next start.
    pub memory: Option<PathBuf>,
    /// Where detections are written, before anyone is told.
    pub history: Option<History>,
}

/// What the watch tells.
#[derive(Debug)]
pub enum Event {
    /// This folder is watched from now on.
    Watched {
        /// The folder.
        folder: PathBuf,
        /// Files that are not scanned, because they were there before the first
        /// watch of this folder.
        already_there: usize,
        /// Files that arrived since the last watch, and that will be scanned.
        waiting: usize,
        /// Why changes are only noticed after some time.
        slow: Option<String>,
    },
    /// This folder cannot be watched for now. It will be as soon as it is back.
    Missing {
        /// The folder.
        folder: PathBuf,
        /// The problem.
        reason: String,
    },
    /// A file was scanned.
    Scanned {
        /// The result.
        report: Box<Report>,
        /// What was done with a malicious file, if the quarantine is active.
        quarantine: Option<Result<Added, String>>,
    },
    /// Something else failed, and the watch goes on.
    Problem(String),
}

/// How long things last. Only the tests change it.
#[derive(Debug, Clone, Copy)]
struct Pace {
    /// A file that did not change since this time is complete, unless a program
    /// can still write in it.
    quiet: Duration,
    /// In that case, it must not change during this time.
    quiet_open: Duration,
    /// After this time, it is scanned as it is.
    patience: Duration,
    /// Time between two checks that the folder still exists.
    check: Duration,
    /// Shortest time between two comparisons of a whole folder, when the system
    /// tells what changes, and when it does not.
    compare: Duration,
    compare_slow: Duration,
    /// Shortest time between two writings of the memory.
    save: Duration,
    /// As if the system could not tell what changes.
    is_deaf: bool,
}

const PACE: Pace = Pace {
    quiet: Duration::from_millis(500),
    quiet_open: Duration::from_secs(30),
    patience: Duration::from_secs(600),
    check: Duration::from_secs(5),
    compare: Duration::from_secs(60),
    compare_slow: Duration::from_secs(5),
    save: Duration::from_secs(30),
    is_deaf: false,
};

/// Longest time between two comparisons, whatever the size of the folder.
const COMPARE_LIMIT: Duration = Duration::from_secs(3600);

/// Watches folders in another thread, until this value is dropped.
#[derive(Debug)]
pub struct Watch {
    inbox: Arc<Inbox>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Inbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Inbox")
    }
}

impl Watch {
    /// Starts with no folder. The other thread calls `scan` for each file, then
    /// `tell`. Both are dropped when it ends.
    pub fn start(
        scan: impl FnMut(&Path) -> Report + Send + 'static,
        options: Options,
        tell: impl FnMut(Event) + Send + 'static,
    ) -> std::io::Result<Self> {
        Self::with_pace(scan, options, PACE, tell)
    }

    fn with_pace(
        scan: impl FnMut(&Path) -> Report + Send + 'static,
        options: Options,
        pace: Pace,
        tell: impl FnMut(Event) + Send + 'static,
    ) -> std::io::Result<Self> {
        let inbox = Arc::new(Inbox::default());
        let watcher = Watcher {
            inbox: Arc::clone(&inbox),
            scan,
            quarantine: options.quarantine,
            memory: Memory {
                folder: options.memory,
            },
            history: options.history,
            pace,
            tell,
            folders: vec![],
            number: 0,
            pending: HashMap::new(),
            ready: VecDeque::new(),
        };
        let thread = thread::Builder::new()
            .name("malyx-watch".into())
            .spawn(move || watcher.run())?;
        Ok(Self {
            inbox,
            thread: Some(thread),
        })
    }

    /// Replaces the list of watched folders. An empty list is a pause. The last
    /// call always wins, even if a file is being scanned.
    pub fn set_folders(&self, folders: Vec<PathBuf>) {
        self.inbox.put(|news| news.folders = Some(folders));
    }
}

impl Drop for Watch {
    /// Waits for the end of the scan in progress.
    fn drop(&mut self) {
        self.inbox.put(|news| news.stop = true);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Folder {
    root: PathBuf,
    /// Changes each time the folder is opened, to ignore what the previous
    /// watch still tells.
    number: u64,
    /// `None` if the folder is missing, or if the system tells nothing.
    changes: Option<Changes>,
    is_missing: bool,
    /// Why changes are only noticed after some time.
    slow: Option<String>,
    /// To notice that another folder took its place.
    identity: (u64, u64),
    /// State of the files that need no scan. `None` before the first watch.
    seen: Option<HashSet<u64>>,
    is_saved: bool,
    /// Last time it was saved.
    saved: Option<Instant>,
    next_check: Instant,
    next_comparison: Instant,
}

/// A file that may still be changing.
struct Pending {
    state: u64,
    first: Instant,
    /// Last time the state changed.
    changed: Instant,
    next: Instant,
}

/// A file to scan.
struct Ready {
    path: PathBuf,
    state: u64,
    /// It never stops changing, so its result is given anyway.
    is_final: bool,
}

struct Watcher<S, T> {
    inbox: Arc<Inbox>,
    scan: S,
    quarantine: Option<Quarantine>,
    memory: Memory,
    history: Option<History>,
    pace: Pace,
    tell: T,
    folders: Vec<Folder>,
    number: u64,
    pending: HashMap<PathBuf, Pending>,
    ready: VecDeque<Ready>,
}

impl<S: FnMut(&Path) -> Report, T: FnMut(Event)> Watcher<S, T> {
    fn run(mut self) {
        loop {
            let News {
                stop,
                folders,
                changes,
            } = self.inbox.take(self.pause());
            if stop {
                break;
            }
            if let Some(folders) = folders {
                self.set_folders(folders);
            }
            for (number, told) in changes {
                self.understand(number, told);
            }
            self.check_folders();
            self.sort_pending();
            if let Some(file) = self.ready.pop_front() {
                self.finish(file);
            } else {
                self.save(false);
            }
        }
        self.save(true);
    }

    /// Time during which there is nothing to do.
    fn pause(&self) -> Duration {
        if !self.ready.is_empty() {
            return Duration::ZERO;
        }
        let folders = self.folders.iter().flat_map(|folder| {
            let saved = folder.saved.filter(|_| !folder.is_saved);
            let save = saved.map(|saved| saved + self.pace.save);
            [Some(folder.next_check), save].into_iter().flatten()
        });
        let next = self.pending.values().map(|file| file.next).chain(folders);
        next.min().map_or(COMPARE_LIMIT, |next| {
            next.saturating_duration_since(Instant::now())
        })
    }

    fn set_folders(&mut self, folders: Vec<PathBuf>) {
        let mut roots: Vec<PathBuf> = vec![];
        for folder in folders {
            // Another place must not appear when the program changes its own.
            let root = std::path::absolute(&folder).unwrap_or(folder);
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
        // A folder that is inside another one is watched with it.
        let all = roots.clone();
        let is_inside = |root: &PathBuf, other: &PathBuf| root != other && root.starts_with(other);
        roots.retain(|root| !all.iter().any(|other| is_inside(root, other)));

        // Those that leave: what they hold was seen, except what is waiting.
        self.save(true);
        self.folders.retain(|folder| roots.contains(&folder.root));
        let is_watched = |path: &Path| roots.iter().any(|root| path.starts_with(root));
        self.pending.retain(|path, _| is_watched(path));
        self.ready.retain(|file| is_watched(&file.path));

        for root in roots {
            if self.folders.iter().any(|folder| folder.root == root) {
                continue;
            }
            let now = Instant::now();
            self.folders.push(Folder {
                seen: self.memory.load(&root),
                root,
                number: 0,
                changes: None,
                is_missing: false,
                slow: None,
                identity: (0, 0),
                is_saved: true,
                saved: None,
                next_check: now,
                next_comparison: now,
            });
        }
    }

    fn check_folders(&mut self) {
        for index in 0..self.folders.len() {
            let now = Instant::now();
            let folder = &mut self.folders[index];
            if folder.next_check > now {
                continue;
            }
            folder.next_check = now + self.pace.check;
            let there = fs::metadata(&folder.root).and_then(|metadata| {
                if metadata.is_dir() {
                    // The right to look at it is a different one.
                    fs::read_dir(&folder.root)?;
                    Ok(identity(&metadata))
                } else {
                    Err(std::io::Error::other("this is not a folder"))
                }
            });
            match there {
                Err(error) => {
                    folder.changes = None;
                    folder.number = 0;
                    if !folder.is_missing {
                        folder.is_missing = true;
                        // All that comes back is new, except what was seen.
                        folder.seen.get_or_insert_default();
                        (self.tell)(Event::Missing {
                            folder: folder.root.clone(),
                            reason: error.to_string(),
                        });
                    }
                }
                Ok(identity) => {
                    let is_open = folder.number != 0 && folder.identity == identity;
                    if !is_open {
                        self.open(index, identity);
                    } else if folder.next_comparison <= now {
                        self.compare(index);
                    }
                }
            }
        }
    }

    /// Starts to watch a folder that exists.
    fn open(&mut self, index: usize, identity: (u64, u64)) {
        self.number += 1;
        let number = self.number;
        let inbox = Arc::clone(&self.inbox);
        let folder = &mut self.folders[index];
        // Before reading what is there, so that nothing falls in between.
        let changes = if self.pace.is_deaf {
            Err(std::io::Error::other("trial"))
        } else {
            Changes::watch(&folder.root, move |change| inbox.tell(number, change))
        };
        let is_first = folder.number == 0;
        folder.number = number;
        folder.identity = identity;
        let slow = changes.as_ref().err().map(ToString::to_string);
        folder.changes = changes.ok();
        let is_news = is_first || slow != folder.slow;
        folder.slow = slow.clone();
        folder.is_missing = false;
        let root = folder.root.clone();
        let is_new = folder.seen.is_none();
        let known = self.compare(index);
        if is_news {
            let waiting = self.waiting(&root);
            (self.tell)(Event::Watched {
                waiting,
                folder: root,
                already_there: if is_new { known } else { 0 },
                slow,
            });
        }
    }

    fn waiting(&self, root: &Path) -> usize {
        let pending = self.pending.keys().filter(|path| path.starts_with(root));
        pending.count()
    }

    /// Reads the whole folder, and returns the number of files that need no
    /// scan. The others will be scanned.
    fn compare(&mut self, index: usize) -> usize {
        let start = Instant::now();
        let folder = &mut self.folders[index];
        let old = folder.seen.take();
        let root = folder.root.clone();
        let mut seen = HashSet::new();
        for (path, state) in files(&root) {
            if old.as_ref().is_none_or(|old| old.contains(&state)) {
                seen.insert(state);
            } else {
                self.wait_for(path, state);
            }
        }
        let folder = &mut self.folders[index];
        let known = seen.len();
        // What is only forgotten can wait for the next writing.
        folder.is_saved &= old.is_some();
        // If the folder went away just now, nothing must be forgotten.
        folder.seen = match old {
            Some(old) if fs::metadata(&root).is_err() => Some(old),
            _ => Some(seen),
        };
        // One hundredth of the time at most, even for huge folders.
        let shortest = match folder.slow {
            Some(_) => self.pace.compare_slow,
            None => self.pace.compare,
        };
        let rest = (start.elapsed() * 100).clamp(shortest, COMPARE_LIMIT.max(shortest));
        folder.next_comparison = Instant::now() + rest;
        known
    }

    fn understand(&mut self, number: u64, told: Told) {
        let Some(index) = self.folders.iter().position(|one| one.number == number) else {
            return;
        };
        if told.lost {
            self.compare(index);
        }
        for path in told.paths {
            for (path, state) in files(&path) {
                self.wait_for(path, state);
            }
        }
        if told.stopped.is_some() {
            // Opened again at the next check, if it still exists.
            let folder = &mut self.folders[index];
            folder.changes = None;
            folder.identity = (0, 0);
        }
    }

    /// The folder that holds this file.
    fn folder_of(&mut self, path: &Path) -> Option<&mut Folder> {
        self.folders
            .iter_mut()
            .find(|folder| path.starts_with(&folder.root))
    }

    /// This file will be scanned as soon as it is complete.
    fn wait_for(&mut self, path: PathBuf, state: u64) {
        let folder = self.folder_of(&path);
        let seen = folder.and_then(|folder| folder.seen.as_ref());
        if seen.is_some_and(|seen| seen.contains(&state)) {
            return;
        }
        let now = Instant::now();
        let next = now + self.pace.quiet;
        let file = self.pending.entry(path).or_insert(Pending {
            state,
            first: now,
            changed: now,
            next,
        });
        if file.state != state {
            file.state = state;
            file.changed = now;
        }
    }

    /// Finds the files that are complete.
    fn sort_pending(&mut self) {
        let now = Instant::now();
        let pace = self.pace;
        let ready = &mut self.ready;
        self.pending.retain(|path, file| {
            if file.next > now {
                return true;
            }
            let Some(state) = look(path) else {
                // Many programs create files that only live for a moment.
                return false;
            };
            if state != file.state {
                file.state = state;
                file.changed = now;
            }
            let age = now - file.changed;
            let is_final = now - file.first >= pace.patience;
            let is_complete =
                age >= pace.quiet && (age >= pace.quiet_open || !malyx_sys::is_being_written(path));
            if is_complete || is_final {
                ready.push_back(Ready {
                    path: path.clone(),
                    state,
                    is_final,
                });
                return false;
            }
            // Less and less often, for the long downloads.
            file.next = now + (pace.quiet + (now - file.first) / 10).min(pace.check);
            true
        });
    }

    /// Scans a file, and does what follows.
    fn finish(&mut self, file: Ready) {
        let Ready {
            path,
            state,
            is_final,
        } = file;
        match look(&path) {
            Some(now) if now == state || is_final => {}
            Some(now) => return self.wait_for(path, now),
            None => return,
        }
        let Some(seen) = self
            .folder_of(&path)
            .and_then(|folder| folder.seen.as_ref())
        else {
            return;
        };
        if seen.contains(&state) {
            return;
        }

        let report = (self.scan)(&path);
        let is_malicious = report.verdict() == Verdict::Malicious;
        if !is_malicious {
            match look(&path) {
                Some(now) if now != state && !is_final => return self.wait_for(path, now),
                // A file that went away meanwhile could not be read.
                None if is_unreadable(&report) => return,
                _ => {}
            }
        }
        // Writing the memory because the memory was written would never end.
        let is_memory = |folder: &PathBuf| path.starts_with(folder);
        let is_memory = self.memory.folder.as_ref().is_some_and(is_memory);
        if let Some(folder) = self.folder_of(&path) {
            folder.seen.get_or_insert_default().insert(state);
            folder.is_saved &= is_memory;
        }

        let quarantine = self.quarantine.as_ref().filter(|_| is_malicious);
        let quarantine = quarantine.map(|quarantine| {
            let result = quarantine.add_malicious(&report);
            result.map_err(|error| error.to_string())
        });
        if let Some(history) = &self.history
            && matches!(report.verdict(), Verdict::Malicious | Verdict::NeedsReview)
        {
            let quarantine = quarantine.as_ref().and_then(|result| result.as_ref().ok());
            let entry = Entry::new(&report, quarantine.map(|added| added.item.id.clone()));
            if let Err(error) = history.add(&entry) {
                let problem = format!("the history could not be written: {error}");
                (self.tell)(Event::Problem(problem));
            }
        }
        (self.tell)(Event::Scanned {
            report: Box::new(report),
            quarantine,
        });
    }

    fn save(&mut self, now: bool) {
        for folder in &mut self.folders {
            let last = folder.saved.map(|saved| saved.elapsed());
            let is_time = now || last.is_none_or(|last| last >= self.pace.save);
            let Some(seen) = folder.seen.as_ref().filter(|_| !folder.is_saved && is_time) else {
                continue;
            };
            folder.is_saved = true;
            folder.saved = Some(Instant::now());
            if let Err(error) = self.memory.save(&folder.root, seen) {
                let problem = format!("the list of the files already seen was not saved: {error}");
                (self.tell)(Event::Problem(problem));
            }
        }
    }
}

/// The state of a file, or `None` if it is not there or not an ordinary file.
fn look(path: &Path) -> Option<u64> {
    state(path, &fs::symlink_metadata(path).ok()?)
}

/// The files at this place: one file, or all those of a folder. Links are not
/// followed, unless the folder that is asked is one.
fn files(place: &Path) -> impl Iterator<Item = (PathBuf, u64)> {
    let entries = WalkDir::new(place).into_iter().flatten();
    entries
        .filter(|entry| entry.file_type().is_file() && !entry.path_is_symlink())
        .filter_map(|entry| {
            // On Windows, what the folder says of its files can be late.
            let state = look(entry.path())?;
            Some((entry.into_path(), state))
        })
}

fn is_unreadable(report: &Report) -> bool {
    let gaps = report.coverage().gaps();
    gaps.iter().any(|gap| matches!(gap, Gap::Unreadable { .. }))
}

#[cfg(unix)]
fn identity(metadata: &Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}

#[cfg(windows)]
fn identity(metadata: &Metadata) -> (u64, u64) {
    use std::os::windows::fs::MetadataExt;
    (1, metadata.creation_time())
}

#[cfg(test)]
mod tests;
