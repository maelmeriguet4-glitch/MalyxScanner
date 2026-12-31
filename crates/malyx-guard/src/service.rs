//! Listens to the watches, and asks them.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use malyx_sys::guard::{Entrance, Line, Message, Opening, Openings, Word};

use crate::reader;

/// The most files that wait at the same time, for one watch.
const WAITING: usize = 100;

/// The most watches of one user, and of everyone.
const LINES_OF_ONE: usize = 4;
const LINES: usize = 64;

/// The most failures in a row before giving up.
const FAILURES: usize = 100;

/// Never ends by itself. Nobody waits longer than `patience`, whatever the watch
/// does.
pub(crate) fn run(place: &Path, patience: Duration) -> io::Result<()> {
    // Tells at once that the rights are missing.
    drop(Openings::new()?);
    if let Err(error) = fs::remove_file(place)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error);
    }
    let entrance = Entrance::open(place)?;
    // Everyone can ask, but only for their own folders.
    fs::set_permissions(place, Permissions::from_mode(0o666))?;
    let lines = Arc::new(Mutex::new(HashMap::<u32, usize>::new()));
    let mut failures = 0;
    loop {
        let (line, user) = match entrance.accept() {
            Ok(new) => new,
            Err(error) => {
                failures += 1;
                if failures > FAILURES {
                    return Err(error);
                }
                // Too many open files, for example.
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        failures = 0;
        let Some(place) = Place::take(&lines, user) else {
            eprintln!("malyx-guard: too many watches for the user {user}");
            continue;
        };
        let start = thread::Builder::new().spawn(move || {
            if let Err(error) = serve(&line, user, patience) {
                eprintln!("malyx-guard: user {user}: {error}");
            }
            drop(place);
        });
        if let Err(error) = start {
            eprintln!("malyx-guard: {error}");
        }
    }
}

/// One of the lines that are allowed at the same time.
struct Place {
    lines: Arc<Mutex<HashMap<u32, usize>>>,
    user: u32,
}

impl Place {
    fn take(lines: &Arc<Mutex<HashMap<u32, usize>>>, user: u32) -> Option<Self> {
        let mut all = lines.lock().unwrap_or_else(PoisonError::into_inner);
        let total: usize = all.values().sum();
        let mine = all.entry(user).or_default();
        if *mine >= LINES_OF_ONE || total >= LINES {
            return None;
        }
        *mine += 1;
        Some(Self {
            lines: Arc::clone(lines),
            user,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut all = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(mine) = all.get_mut(&self.user) {
            *mine -= 1;
            if *mine == 0 {
                all.remove(&self.user);
            }
        }
    }
}

/// Someone waits for the answer of the watch.
struct Waiting {
    number: u64,
    limit: Instant,
    opening: Opening,
}

/// Until the watch ends. Those who still wait then get their file.
fn serve(line: &Line, user: u32, patience: Duration) -> io::Result<()> {
    let openings = Openings::new()?;
    let mut waiting = VecDeque::<Waiting>::new();
    let mut number = 0;
    let mut failures = 0;
    loop {
        let next = waiting.front().map(|one| one.limit);
        let next = next.map(|limit| limit.saturating_duration_since(Instant::now()));
        let (has_openings, has_message) = line.wait(&openings, next)?;
        if has_openings {
            let new = match openings.take() {
                Ok(new) => new,
                Err(error) => {
                    failures += 1;
                    if failures > FAILURES {
                        return Err(error);
                    }
                    continue;
                }
            };
            failures = 0;
            for opening in new {
                number += 1;
                let must_wait = waiting.len() < WAITING
                    && must_ask(&opening, user)
                    && line.send(Word::Ask, number, Some(opening.file())).is_ok();
                // Without an answer, the file is given when `opening` goes away.
                if must_wait {
                    waiting.push_back(Waiting {
                        number,
                        limit: Instant::now() + patience,
                        opening,
                    });
                }
            }
        }
        if has_message {
            let Some(message) = line.receive()? else {
                return Ok(());
            };
            match message.word {
                Word::Watch | Word::Leave => {
                    let word = match set(&openings, &message, user) {
                        Ok(()) => Word::Done,
                        Err(_) => Word::Failed,
                    };
                    line.send(word, message.number, None)?;
                }
                Word::Allow | Word::Deny => {
                    let mut all = waiting.iter();
                    // It can come too late.
                    let one = all.position(|one| one.number == message.number);
                    if let Some(one) = one.and_then(|index| waiting.remove(index)) {
                        one.opening.answer(message.word == Word::Allow)?;
                    }
                }
                Word::Done | Word::Failed | Word::Ask => {
                    return Err(io::Error::other("the watch says something strange"));
                }
            }
        }
        while waiting
            .front()
            .is_some_and(|one| one.limit <= Instant::now())
        {
            waiting.pop_front();
        }
    }
}

/// The user can only decide for the folders that belong to them.
fn set(openings: &Openings, message: &Message, user: u32) -> io::Result<()> {
    let folder = message.file.as_ref();
    let folder = folder.ok_or_else(|| io::Error::other("there is no folder"))?;
    if message.word == Word::Leave {
        return openings.remove(folder);
    }
    let metadata = folder.metadata()?;
    if !metadata.is_dir() || metadata.uid() != user {
        return Err(io::Error::other("this folder belongs to someone else"));
    }
    openings.add(folder)
}

/// This file is being started, and not only read.
fn must_ask(opening: &Opening, user: u32) -> bool {
    let Ok(metadata) = opening.file().metadata() else {
        return false;
    };
    // The watch can read the file that it receives: never one that the user could
    // not read before.
    let is_readable = metadata.uid() == user || metadata.mode() & 0o004 != 0;
    metadata.is_file()
        && is_readable
        && (opening.is_start()
            || name(opening.file()).is_some_and(|name| reader::runs(opening.process(), &name)))
}

/// Where the file is. Only its name counts: the folders of the user can be hidden
/// from this service.
fn name(file: &File) -> Option<std::path::PathBuf> {
    let place = Path::new("/proc/self/fd").join(file.as_raw_fd().to_string());
    fs::read_link(place).ok()
}
