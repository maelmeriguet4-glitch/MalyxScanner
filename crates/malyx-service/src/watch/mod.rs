//! Watches folders, and scans the files that arrive in them.
//!
//! The system tells what changes, so nothing is done while nothing happens. As
//! this can miss something (too many changes at once, network folders), each
//! folder is also compared from time to time with what was already seen.
//!
//! No name is ever left out: this is how the old version missed files.

#[cfg(target_os = "linux")]
mod gate;
mod hold;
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
use malyx_worker::Scanner;
use walkdir::WalkDir;

use crate::history::{Entry, History};
use crate::quarantine::{Added, Quarantine};
use hold::Hold;
use inbox::{Inbox, News, Told};
use seen::{Memory, state};

pub(crate) use hold::release;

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
    /// Nobody can start a file before the end of its scan. On Windows, this lasts
    /// after the watch.
    pub hold: Option<Holding>,
}

/// Why files can start before their scan when the service of Linux is missing.
pub(crate) const NO_SERVICE: &str = "the service malyx-guard does not run";

/// How to prevent the start of files.
#[derive(Clone)]
pub struct Holding {
    /// A malicious file can start only if this quarantine gave it back.
    pub quarantine: Quarantine,
    /// Prepares another scanner, for the files that someone starts on Linux.
    pub scanner: Arc<dyn Fn() -> Result<Scanner, String> + Send + Sync>,
}

impl std::fmt::Debug for Holding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.quarantine.fmt(f)
    }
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
        /// Why files can be started before their scan, although this was asked.
        not_held: Option<String>,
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

/// When more files are waiting, scripts are not scanned twice.
const EARLY_LIMIT: usize = 100;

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
        let holding = options.hold.clone();
        let system = |inbox: &Arc<Inbox>| system(holding?, inbox);
        Self::with_pace(scan, options, PACE, system, tell)
    }

    fn with_pace(
        scan: impl FnMut(&Path) -> Report + Send + 'static,
        options: Options,
        pace: Pace,
        system: impl FnOnce(&Arc<Inbox>) -> Option<Box<dyn Hold>>,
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
            hold: system(&inbox),
            trusted: options.hold.map(|holding| holding.quarantine),
            pace,
            tell,
            folders: vec![],
            number: 0,
            pending: HashMap::new(),
            programs: VecDeque::new(),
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

/// `None` if this system cannot prevent the start of a file.
fn system(holding: Holding, inbox: &Arc<Inbox>) -> Option<Box<dyn Hold>> {
    #[cfg(target_os = "linux")]
    {
        let scanner = holding.scanner;
        let prepare = move || {
            let mut scanner = scanner().ok()?;
            Some(Box::new(move |file: &_, path: &_| scanner.scan_file(file, path)) as gate::Scan)
        };
        let place = Path::new(malyx_sys::guard::PLACE);
        let gate = gate::Gate::new(place, Box::new(prepare), holding.quarantine, inbox);
        Some(Box::new(gate.ok()?))
    }
    #[cfg(windows)]
    {
        let _ = (holding, inbox);
        Some(Box::new(hold::Permissions))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (holding, inbox);
        None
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
    /// Why files can be started before their scan.
    not_held: Option<String>,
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
    /// See [`Hold::number`]. `None` if it is not held.
    number: Option<u64>,
    first: Instant,
    /// Last time the state changed.
    changed: Instant,
    /// `None` if it just arrived. All those that arrive together get the same time,
    /// so that programs can come first.
    next: Option<Instant>,
    /// For a script, time of the scan that does not wait until it is complete.
    early: Option<Instant>,
    /// There is no such scan before this time.
    rest: Instant,
}

/// A file to scan.
struct Ready {
    path: PathBuf,
    state: u64,
    number: Option<u64>,
    /// It never stops changing, so its result is given anyway.
    is_final: bool,
}

struct Watcher<S, T> {
    inbox: Arc<Inbox>,
    scan: S,
    quarantine: Option<Quarantine>,
    memory: Memory,
    history: Option<History>,
    hold: Option<Box<dyn Hold>>,
    trusted: Option<Quarantine>,
    pace: Pace,
    tell: T,
    folders: Vec<Folder>,
    number: u64,
    pending: HashMap<PathBuf, Pending>,
    /// Scanned first: someone may want to start them.
    programs: VecDeque<Ready>,
    ready: VecDeque<Ready>,
}

impl<S: FnMut(&Path) -> Report, T: FnMut(Event)> Watcher<S, T> {
    fn run(mut self) {
        loop {
            let News {
                stop,
                folders,
                changes,
                started,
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
            for (state, report) in started {
                self.start(state, report);
            }
            self.check_folders();
            self.sort_pending();
            if let Some(file) = self.programs.pop_front() {
                self.finish(file);
            } else if self.scan_early() {
                // The next turn may bring a program.
            } else if let Some(file) = self.ready.pop_front() {
                self.finish(file);
            } else {
                self.save(false);
            }
        }
        self.save(true);
    }

    /// Time during which there is nothing to do.
    fn pause(&self) -> Duration {
        if !self.programs.is_empty() || !self.ready.is_empty() {
            return Duration::ZERO;
        }
        let folders = self.folders.iter().flat_map(|folder| {
            let saved = folder.saved.filter(|_| !folder.is_saved);
            let save = saved.map(|saved| saved + self.pace.save);
            [Some(folder.next_check), save].into_iter().flatten()
        });
        let now = Instant::now();
        let files = self.pending.values().map(|file| {
            let next = file.next.unwrap_or(now);
            file.early.map_or(next, |early| early.min(next))
        });
        files
            .chain(folders)
            .min()
            .map_or(COMPARE_LIMIT, |next| next.saturating_duration_since(now))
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
        let (stay, leave) = std::mem::take(&mut self.folders)
            .into_iter()
            .partition(|folder| roots.contains(&folder.root));
        self.folders = stay;
        let is_watched = |path: &Path| roots.iter().any(|root| path.starts_with(root));
        self.pending.retain(|path, _| is_watched(path));
        self.programs.retain(|file| is_watched(&file.path));
        self.ready.retain(|file| is_watched(&file.path));

        if let Some(system) = &self.hold {
            let leave: Vec<Folder> = leave;
            for folder in leave.iter().filter(|folder| !is_watched(&folder.root)) {
                hold::release_with(&**system, &folder.root);
            }
        }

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
                not_held: None,
                identity: (0, 0),
                is_saved: true,
                saved: None,
                next_check: now,
                next_comparison: now,
            });
        }
    }

    fn check_folders(&mut self) {
        let next = self.folders.iter().map(|folder| folder.next_check).min();
        if next.is_some_and(|next| next <= Instant::now())
            && let Some(system) = &mut self.hold
            && system.has_changed()
        {
            for folder in &mut self.folders {
                // As if it was another one.
                folder.identity = (0, 0);
                folder.next_check = Instant::now();
            }
        }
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
        let not_held = self.hold.as_ref().and_then(|system| {
            let result = system.hold_folder(&folder.root);
            result.err().map(|error| error.to_string())
        });
        let is_news = is_first || slow != folder.slow || not_held != folder.not_held;
        folder.slow = slow.clone();
        folder.not_held = not_held.clone();
        folder.is_missing = false;
        let root = folder.root.clone();
        let is_new = folder.seen.is_none();
        self.hold_folders(&root);
        let known = self.compare(index);
        if is_news {
            let waiting = self.waiting(&root);
            (self.tell)(Event::Watched {
                waiting,
                folder: root,
                already_there: if is_new { known } else { 0 },
                slow,
                not_held,
            });
        }
    }

    /// The system that holds the files at this place.
    fn holds(&self, path: &Path) -> Option<&dyn Hold> {
        let mut folders = self.folders.iter();
        let folder = folders.find(|folder| path.starts_with(&folder.root))?;
        let is_held = folder.not_held.is_none();
        self.hold.as_deref().filter(|_| is_held)
    }

    /// The folders created later receive it from this one.
    fn hold_folders(&self, root: &Path) {
        let Some(system) = self.holds(root) else {
            return;
        };
        for folder in hold::folders(root) {
            // One that belongs to someone else is still watched.
            let _ = system.hold_folder(&folder);
        }
    }

    /// This file needs no scan, or no longer.
    fn allow(&self, path: &Path) {
        if let Some(system) = self.holds(path) {
            // If this fails, it belongs to someone else, or it went away.
            let _ = system.allow_file(path);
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
                self.allow(&path);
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
            let root = self.folders[index].root.clone();
            self.hold_folders(&root);
            self.compare(index);
        }
        for path in told.paths {
            // What a link shows is not in this folder.
            let is_link = fs::symlink_metadata(&path).is_ok_and(|one| one.is_symlink());
            if is_link && path != self.folders[index].root {
                continue;
            }
            self.hold_folders(&path);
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
            // Some browsers give the permissions of the folder again at the end.
            return self.allow(&path);
        }
        // It may come from a folder that is not watched, or have changed.
        let is_new = !self.pending.contains_key(&path);
        let number = self.holds(&path).filter(|_| is_new).and_then(|system| {
            system.hold_file(&path).ok()?;
            system.number(&path)
        });
        let now = Instant::now();
        let is_script = is_script(&path);
        let file = self.pending.entry(path).or_insert(Pending {
            state,
            number,
            first: now,
            changed: now,
            next: None,
            early: None,
            rest: now,
        });
        if file.state != state {
            file.state = state;
            file.changed = now;
        }
        if is_script {
            file.early = Some(file.rest);
        }
    }

    /// Scans a script that just arrived: Windows cannot prevent its start. Only a
    /// proof counts now, the other results are given when the file is complete.
    /// Returns `false` if there was nothing to do.
    fn scan_early(&mut self) -> bool {
        let now = Instant::now();
        let is_due = |file: &Pending| file.early.is_some_and(|early| early <= now);
        if self.pending.len() > EARLY_LIMIT {
            self.pending.values_mut().for_each(|file| file.early = None);
            return false;
        }
        let Some((path, file)) = self.pending.iter_mut().find(|(_, file)| is_due(file)) else {
            return false;
        };
        let report = (self.scan)(path);
        // A big file that is still being written must not keep the computer busy.
        file.rest = Instant::now() + (now.elapsed() * 10).max(self.pace.quiet / 10);
        file.early = None;
        if report.verdict() == Verdict::Malicious
            && let Some(state) = look(path)
        {
            // It cannot be moved yet.
            if malyx_sys::is_being_written(path) {
                file.early = Some(file.rest);
                return true;
            }
            let path = path.clone();
            let number = file.number;
            self.pending.remove(&path);
            self.programs.push_front(Ready {
                path,
                state,
                number,
                is_final: false,
            });
        }
        true
    }

    /// Finds the files that are complete.
    fn sort_pending(&mut self) {
        let now = Instant::now();
        let pace = self.pace;
        let (programs, ready) = (&mut self.programs, &mut self.ready);
        let mut gone = vec![];
        self.pending.retain(|path, file| {
            if *file.next.get_or_insert(now + pace.quiet) > now {
                return true;
            }
            let Some(state) = look(path) else {
                // Many programs create files that only live for a moment.
                gone.push((path.clone(), file.number));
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
                let queue = if is_program(path) {
                    &mut *programs
                } else {
                    &mut *ready
                };
                queue.push_back(Ready {
                    path: path.clone(),
                    state,
                    number: file.number,
                    is_final,
                });
                return false;
            }
            // Less and less often, for the long downloads.
            let wait = (pace.quiet + (now - file.first) / 10).min(pace.check);
            file.next = Some(now + wait);
            true
        });
        for (path, number) in gone {
            self.follow(&path, number);
        }
    }

    /// This file left before the end of its scan. If it is still held where it
    /// went, nobody could ever start it.
    fn follow(&mut self, path: &Path, number: Option<u64>) {
        let Some(folder) = self.folder_of(path).map(|folder| folder.root.clone()) else {
            return;
        };
        let place = match (self.holds(path), number) {
            (Some(system), Some(number)) => system.find(&folder, number),
            _ => return,
        };
        let Ok(place) = place else { return };
        // In a watched folder, it is scanned under its new name.
        if self.folder_of(&place).is_none() {
            let report = (self.scan)(&place);
            self.conclude(report);
        }
    }

    /// Scans a file, and does what follows.
    fn finish(&mut self, file: Ready) {
        let Ready {
            path,
            state,
            number,
            is_final,
        } = file;
        match look(&path) {
            Some(now) if now == state || is_final => {}
            Some(now) => return self.wait_for(path, now),
            None => return self.follow(&path, number),
        }
        let Some(seen) = self
            .folder_of(&path)
            .and_then(|folder| folder.seen.as_ref())
        else {
            return;
        };
        if seen.contains(&state) {
            return self.allow(&path);
        }

        let report = (self.scan)(&path);
        let is_malicious = report.verdict() == Verdict::Malicious;
        if !is_malicious {
            match look(&path) {
                Some(now) if now != state && !is_final => return self.wait_for(path, now),
                // A file that went away meanwhile could not be read.
                None if is_unreadable(&report) => return self.follow(&path, number),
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
        // Otherwise, someone started it meanwhile, and `start` tells it.
        if self.inbox.decide(state, self.can_start(&report)) {
            self.conclude(report);
        }
    }

    /// Someone started this file, so it was scanned at once.
    fn start(&mut self, state: u64, report: Report) {
        let is_new = self.folder_of(report.path()).is_some_and(|folder| {
            let is_new = folder.seen.get_or_insert_default().insert(state);
            folder.is_saved &= !is_new;
            is_new
        });
        // Nobody wants to know that an old file is still harmless.
        if is_new || report.verdict() == Verdict::Malicious {
            self.conclude(report);
        }
    }

    fn can_start(&self, report: &Report) -> bool {
        let trusted = self.trusted.as_ref();
        trusted.is_none_or(|trusted| hold::can_start(report, trusted))
    }

    /// Does what follows a scan.
    fn conclude(&mut self, report: Report) {
        let path = report.path();
        let is_malicious = report.verdict() == Verdict::Malicious;
        let quarantine = self.quarantine.as_ref().filter(|_| is_malicious);
        let quarantine = quarantine.map(|quarantine| {
            let result = quarantine.add_malicious(&report);
            result.map_err(|error| error.to_string())
        });
        if let Some(system) = &self.hold {
            // It may be gone, or belong to someone else.
            let _ = match self.can_start(&report) {
                true => system.allow_file(path),
                // It is still there if the quarantine is not automatic, or fails.
                false => system.refuse_file(path),
            };
        }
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

/// Windows starts these files, or a program loads them.
fn is_program(path: &Path) -> bool {
    const ENDS: [&str; 10] = [
        "exe", "com", "scr", "pif", "bat", "cmd", "dll", "cpl", "ocx", "drv",
    ];
    has_end(path, &ENDS)
}

/// Another program reads these files and does what they say, so nothing can hold
/// them on Windows.
fn is_script(path: &Path) -> bool {
    const ENDS: [&str; 20] = [
        "bat", "chm", "cmd", "hta", "inf", "jar", "js", "jse", "lnk", "msi", "msp", "ps1", "py",
        "pyw", "reg", "url", "vbe", "vbs", "wsf", "wsh",
    ];
    has_end(path, &ENDS)
}

fn has_end(path: &Path, ends: &[&str]) -> bool {
    let end = path.extension().and_then(|end| end.to_str());
    end.is_some_and(|end| ends.iter().any(|one| end.eq_ignore_ascii_case(one)))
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
