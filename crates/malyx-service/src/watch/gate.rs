//! On Linux, the service `malyx-guard` asks before a file of the watched folders
//! starts. This scans the file, and answers.
//!
//! Someone waits for the answer, so it does not wait for the end of the scan in
//! progress: it has its own scanner, which stops when nothing starts any more.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use malyx_core::Report;
use malyx_sys::guard::{Line, Word, folder};

use super::NO_SERVICE;
use super::hold::{self, Hold};
use super::inbox::Inbox;
use super::seen::state;
use crate::Quarantine;

/// After this time, the scanner takes memory for nothing.
const IDLE: Duration = Duration::from_secs(300);

/// Time given to the service to say that a folder is watched.
const ANSWER: Duration = Duration::from_secs(5);

/// Scans a file that is open, and that was at this place.
pub(super) type Scan = Box<dyn FnMut(&File, &Path) -> Report>;

/// Prepares a scanner. `None` if this is not possible: then everything starts.
pub(super) type Prepare = Box<dyn Fn() -> Option<Scan> + Send>;

pub(super) struct Gate {
    place: PathBuf,
    shared: Arc<Shared>,
    link: Option<Link>,
    /// `None` only at the end.
    questions: Option<Sender<Question>>,
    scans: Option<JoinHandle<()>>,
}

struct Shared {
    inbox: Arc<Inbox>,
    /// The real name of a folder, if it has another one here because of a link.
    names: Mutex<HashMap<PathBuf, PathBuf>>,
}

/// The connection with the service.
struct Link {
    line: Arc<Line>,
    /// If the last folder was accepted.
    answers: Receiver<bool>,
    thread: JoinHandle<()>,
}

/// Someone waits for this file.
struct Question {
    line: Arc<Line>,
    number: u64,
    file: File,
    path: PathBuf,
}

impl Gate {
    /// Works without the service too: it can start later.
    pub(super) fn new(
        place: &Path,
        prepare: Prepare,
        trusted: Quarantine,
        inbox: &Arc<Inbox>,
    ) -> io::Result<Self> {
        let (sender, questions) = mpsc::channel();
        let shared = Arc::new(Shared {
            inbox: Arc::clone(inbox),
            names: Mutex::default(),
        });
        let inbox = Arc::clone(inbox);
        let scans = thread::Builder::new()
            .name("malyx-start".into())
            .spawn(move || answer_all(&questions, &prepare, &trusted, &inbox))?;
        let mut gate = Self {
            place: place.to_owned(),
            shared,
            link: None,
            questions: Some(sender),
            scans: Some(scans),
        };
        gate.connect();
        Ok(gate)
    }

    fn connect(&mut self) {
        let Some(questions) = self.questions.clone() else {
            return;
        };
        let Ok(line) = Line::connect(&self.place) else {
            return;
        };
        let line = Arc::new(line);
        let (sender, answers) = mpsc::channel();
        let shared = Arc::clone(&self.shared);
        let other = Arc::clone(&line);
        let thread = thread::Builder::new()
            .name("malyx-gate".into())
            .spawn(move || shared.listen(&other, &questions, &sender));
        self.link = thread.ok().map(|thread| Link {
            line,
            answers,
            thread,
        });
    }

    fn say(&self, word: Word, place: &Path) -> io::Result<()> {
        let link = self.link.as_ref();
        let link = link.ok_or_else(|| io::Error::other(NO_SERVICE))?;
        let folder = folder(place)?;
        if let Some(real) = place_of(&folder)
            && real != place
        {
            let mut names = self.shared.names();
            match word {
                Word::Watch => names.insert(real, place.to_owned()),
                _ => names.remove(&real),
            };
        }
        // An answer that came too late.
        while link.answers.try_recv().is_ok() {}
        link.line.send(word, 0, Some(&folder))?;
        match link.answers.recv_timeout(ANSWER) {
            Ok(true) => Ok(()),
            Ok(false) => Err(io::Error::other("the service malyx-guard refuses it")),
            Err(_) => {
                // Not one wait for each folder: `has_changed` tries again later.
                link.line.close();
                Err(io::Error::other("the service malyx-guard does not answer"))
            }
        }
    }
}

impl Hold for Gate {
    fn hold_folder(&self, folder: &Path) -> io::Result<()> {
        self.say(Word::Watch, folder)
    }

    fn release_folder(&self, folder: &Path) -> io::Result<()> {
        self.say(Word::Leave, folder)
    }

    fn has_changed(&mut self) -> bool {
        let is_lost = |link: &mut Link| link.thread.is_finished();
        let was_lost = self.link.take_if(is_lost).is_some();
        if self.link.is_none() {
            self.connect();
            return was_lost || self.link.is_some();
        }
        false
    }
}

impl Drop for Gate {
    /// Those who wait get their file. The scan in progress ends.
    fn drop(&mut self) {
        if let Some(link) = self.link.take() {
            link.line.close();
            let _ = link.thread.join();
        }
        self.questions = None;
        if let Some(scans) = self.scans.take() {
            let _ = scans.join();
        }
    }
}

impl Shared {
    fn names(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, PathBuf>> {
        self.names.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Until the service stops, or something strange happens.
    fn listen(&self, line: &Arc<Line>, questions: &Sender<Question>, answers: &Sender<bool>) {
        while let Ok(Some(message)) = line.receive() {
            let result = match message.word {
                Word::Done | Word::Failed => {
                    answers.send(message.word == Word::Done).map_err(|_| ())
                }
                Word::Ask => self.ask(line, message.number, message.file, questions),
                _ => Err(()),
            };
            if result.is_err() {
                break;
            }
        }
        line.close();
    }

    /// Answers at once if the file is known. The others wait for their turn.
    fn ask(
        &self,
        line: &Arc<Line>,
        number: u64,
        file: Option<File>,
        questions: &Sender<Question>,
    ) -> Result<(), ()> {
        let file = file.ok_or(())?;
        let path = self.name(&file).ok_or(())?;
        let known = state_of(&file, &path).and_then(|state| self.inbox.decision(state));
        match known {
            Some(is_allowed) => answer(line, number, is_allowed),
            None => questions
                .send(Question {
                    line: Arc::clone(line),
                    number,
                    file,
                    path,
                })
                .map_err(|_| ()),
        }
    }

    /// Where this file is, with the name that the user gave to the folder.
    fn name(&self, file: &File) -> Option<PathBuf> {
        let real = place_of(file)?;
        let name = real.file_name()?;
        let names = self.names();
        let folder = names.get(real.parent()?);
        Some(folder.map_or_else(|| real.clone(), |folder| folder.join(name)))
    }
}

fn place_of(file: &File) -> Option<PathBuf> {
    fs::read_link(Path::new("/proc/self/fd").join(file.as_raw_fd().to_string())).ok()
}

fn state_of(file: &File, path: &Path) -> Option<u64> {
    state(path, &file.metadata().ok()?)
}

fn answer(line: &Line, number: u64, is_allowed: bool) -> Result<(), ()> {
    let word = if is_allowed { Word::Allow } else { Word::Deny };
    line.send(word, number, None).map_err(|_| ())
}

fn answer_all(
    questions: &Receiver<Question>,
    prepare: &Prepare,
    trusted: &Quarantine,
    inbox: &Inbox,
) {
    let mut scan = None;
    loop {
        let question = match questions.recv_timeout(IDLE) {
            Ok(question) => question,
            Err(RecvTimeoutError::Timeout) => {
                scan = None;
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let Question {
            line,
            number,
            file,
            path,
        } = question;
        let state = state_of(&file, &path);
        // The same file can be asked several times in a row.
        let known = state.and_then(|state| inbox.decision(state));
        if scan.is_none() && known.is_none() {
            scan = prepare();
        }
        let report = match (known, &mut scan) {
            (None, Some(scan)) => Some(scan(&file, &path)),
            _ => None,
        };
        let is_allowed = match &report {
            Some(report) => hold::can_start(report, trusted),
            None => known.unwrap_or(true),
        };
        // If this fails, the service stopped, and nobody waits.
        let _ = answer(&line, number, is_allowed);
        if let (Some(report), Some(state)) = (report, state)
            // Something else is written in it now: it must be scanned again.
            && state_of(&file, &path) == Some(state)
        {
            inbox.tell_start(state, is_allowed, report);
        }
    }
}
