use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use malyx_core::Report;
use malyx_sys::Change;

/// Above, reading the whole folder again costs less than keeping the names.
const LIMIT: usize = 20_000;

/// What the other threads tell to the one that watches.
#[derive(Default)]
pub(super) struct Inbox {
    news: Mutex<News>,
    signal: Condvar,
    decisions: Mutex<Decisions>,
}

#[derive(Default)]
pub(super) struct News {
    pub(super) stop: bool,
    /// The new list of folders, chosen by the user.
    pub(super) folders: Option<Vec<PathBuf>>,
    /// By number of folder.
    pub(super) changes: HashMap<u64, Told>,
    /// Files that were scanned because someone started them, and their state.
    pub(super) started: Vec<(u64, Report)>,
}

/// What was decided for each state of a file, since the start of the watch.
#[derive(Default)]
struct Decisions {
    allowed: HashMap<u64, bool>,
    /// Those that are in [`News::started`].
    untold: HashSet<u64>,
}

/// More files than this were scanned: they will be scanned again if they start.
const DECISIONS: usize = 100_000;

/// What happened in a folder. It never takes much memory, even if thousands of
/// files change while a big one is being scanned.
#[derive(Default)]
pub(super) struct Told {
    pub(super) paths: HashSet<PathBuf>,
    pub(super) lost: bool,
    pub(super) stopped: Option<String>,
}

impl Inbox {
    pub(super) fn put(&self, write: impl FnOnce(&mut News)) {
        write(&mut self.lock());
        self.signal.notify_one();
    }

    pub(super) fn tell(&self, folder: u64, change: Change) {
        self.put(|news| {
            let told = news.changes.entry(folder).or_default();
            match change {
                Change::At(path) if !told.lost => {
                    told.paths.insert(path);
                    told.lost = told.paths.len() > LIMIT;
                }
                Change::At(_) => {}
                Change::Lost => told.lost = true,
                Change::Stopped(error) => told.stopped = Some(error.to_string()),
            }
            if told.lost {
                told.paths = HashSet::new();
            }
        });
    }

    /// Takes everything, after waiting for something if there is nothing.
    pub(super) fn take(&self, wait: Duration) -> News {
        let nothing = |news: &mut News| {
            let is_quiet = news.changes.is_empty() && news.started.is_empty();
            !news.stop && news.folders.is_none() && is_quiet
        };
        let result = self.signal.wait_timeout_while(self.lock(), wait, nothing);
        let (mut news, _) = result.unwrap_or_else(PoisonError::into_inner);
        let news = std::mem::take(&mut *news);
        for (state, _) in &news.started {
            self.decisions().untold.remove(state);
        }
        news
    }

    /// Can this file start? `None` if it was not scanned.
    #[cfg(target_os = "linux")]
    pub(super) fn decision(&self, state: u64) -> Option<bool> {
        self.decisions().allowed.get(&state).copied()
    }

    /// The watch scanned this file. Returns `false` if it was started meanwhile:
    /// then its report is among the news.
    pub(super) fn decide(&self, state: u64, is_allowed: bool) -> bool {
        let mut decisions = self.decisions();
        decisions.keep(state, is_allowed);
        !decisions.untold.contains(&state)
    }

    /// This file was scanned because someone started it.
    #[cfg(target_os = "linux")]
    pub(super) fn tell_start(&self, state: u64, is_allowed: bool, report: Report) {
        let mut decisions = self.decisions();
        // The watch was faster, and told it.
        if decisions.keep(state, is_allowed) {
            decisions.untold.insert(state);
            drop(decisions);
            self.put(|news| news.started.push((state, report)));
        }
    }

    fn decisions(&self) -> MutexGuard<'_, Decisions> {
        self.decisions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Everything here stays valid even if a thread stopped while writing.
    fn lock(&self) -> MutexGuard<'_, News> {
        self.news.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Decisions {
    /// Returns `true` if there was none.
    fn keep(&mut self, state: u64, is_allowed: bool) -> bool {
        if self.allowed.len() >= DECISIONS {
            self.allowed.clear();
        }
        self.allowed.insert(state, is_allowed).is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn too_many_changes_take_no_memory() {
        let inbox = Inbox::default();
        for number in 0..LIMIT * 2 {
            inbox.tell(1, Change::At(number.to_string().into()));
        }
        inbox.tell(2, Change::At("file".into()));
        inbox.tell(2, Change::At("file".into()));
        let news = inbox.take(Duration::ZERO);
        assert!(news.changes[&1].lost && news.changes[&1].paths.is_empty());
        assert!(!news.changes[&2].lost && news.changes[&2].paths.len() == 1);
        assert!(inbox.take(Duration::ZERO).changes.is_empty());
    }
}
