use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use malyx_sys::Change;

/// Above, reading the whole folder again costs less than keeping the names.
const LIMIT: usize = 20_000;

/// What the other threads tell to the one that watches.
#[derive(Default)]
pub(super) struct Inbox {
    news: Mutex<News>,
    signal: Condvar,
}

#[derive(Default)]
pub(super) struct News {
    pub(super) stop: bool,
    /// The new list of folders, chosen by the user.
    pub(super) folders: Option<Vec<PathBuf>>,
    /// By number of folder.
    pub(super) changes: HashMap<u64, Told>,
}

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
        let nothing =
            |news: &mut News| !news.stop && news.folders.is_none() && news.changes.is_empty();
        let result = self.signal.wait_timeout_while(self.lock(), wait, nothing);
        let (mut news, _) = result.unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *news)
    }

    /// Everything here stays valid even if a thread stopped while writing.
    fn lock(&self) -> MutexGuard<'_, News> {
        self.news.lock().unwrap_or_else(PoisonError::into_inner)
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
