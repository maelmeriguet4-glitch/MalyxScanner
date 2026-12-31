//! The watch that goes on when the application is closed.
//!
//! It is another process, so closing the window never stops it, and it can never
//! prevent the window from closing. Both only share files: the choices of the
//! user, the state of the watch, the history and the quarantine.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use malyx_core::Verdict;
use malyx_worker::{Detections, Scanner};
use serde::{Deserialize, Serialize};

use crate::settings::write_at_once;
use crate::watch::{Event, Holding, Options, Watch};
use crate::{History, Quarantine, Settings, Updates};

/// Time between two looks at the files that can change.
const LOOK: Duration = Duration::from_secs(2);

/// Time before trying again after a failure.
const RETRY: Duration = Duration::from_secs(30);

/// Time given to an installer to replace the program.
const PAUSE: Duration = Duration::from_secs(10 * 60);

/// Time given to the window and to the watch to stop.
const STOP: Duration = Duration::from_secs(30);

/// Why [`Background::run`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The user turned it off.
    Off,
    /// Another process already watches.
    AlreadyRuns,
    /// See [`Background::pause`].
    Paused,
    /// The program was replaced or removed: the new one must be started.
    Replaced,
}

/// What the background watch is doing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The folders, in the order of the choices of the user.
    pub folders: Vec<FolderState>,
    /// Why nothing is watched, or what fails while watching.
    pub problem: Option<String>,
}

/// What the background watch does with a folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderState {
    #[serde(with = "crate::text")]
    path: std::ffi::OsString,
    /// Why it cannot be watched for now.
    pub missing: Option<String>,
    /// Why changes are only noticed after some time.
    pub slow: Option<String>,
    /// Why files can be started before their scan, although this was asked.
    #[serde(default)]
    pub not_held: Option<String>,
}

impl FolderState {
    /// The folder.
    pub fn path(&self) -> &Path {
        Path::new(&self.path)
    }

    /// Files can be started before their scan because the service that prevents it
    /// on Linux does not run.
    pub fn needs_service(&self) -> bool {
        self.not_held.as_deref() == Some(crate::watch::NO_SERVICE)
    }
}

/// The files shared with the application.
#[derive(Debug, Clone)]
pub struct Background {
    folder: PathBuf,
}

/// A list of paths, in a file that another process reads.
#[derive(Serialize, Deserialize)]
struct Request {
    #[serde(with = "crate::text::list")]
    paths: Vec<PathBuf>,
}

/// Proves that only one process does something. The system releases it when the
/// process ends, however it ends.
#[derive(Debug)]
pub struct Lock(#[expect(dead_code, reason = "closing the file releases it")] File);

impl Background {
    /// `folder` is where Malyx keeps what belongs to the user.
    pub fn new(folder: PathBuf) -> Self {
        Self { folder }
    }

    /// The file with the choices of the user.
    pub fn settings(&self) -> PathBuf {
        self.folder.join("settings.json")
    }

    fn status_file(&self) -> PathBuf {
        self.folder.join("status.json")
    }

    /// Becomes the only process that does this, such as `window`. `None` if
    /// there is already one.
    pub fn lock(&self, name: &str) -> io::Result<Option<Lock>> {
        // Asking if there is one takes it for a very short time.
        for _ in 0..10 {
            let file = self.lock_file(name)?;
            match file.try_lock() {
                Ok(()) => return Ok(Some(Lock(file))),
                Err(fs::TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(20)),
                Err(fs::TryLockError::Error(error)) => return Err(error),
            }
        }
        Ok(None)
    }

    /// A process holds this lock.
    pub fn is_locked(&self, name: &str) -> bool {
        let file = self.lock_file(name);
        let result = file.map(|file| file.try_lock_shared().is_err());
        result.unwrap_or(false)
    }

    fn lock_file(&self, name: &str) -> io::Result<File> {
        fs::create_dir_all(&self.folder)?;
        let mut options = File::options();
        // Never emptied: nothing is ever written in it.
        options.write(true).create(true).truncate(false);
        options.open(self.folder.join(format!("{name}.lock")))
    }

    /// What the watch is doing, or `None` if it does not run.
    pub fn status(&self) -> Option<Status> {
        if !self.is_locked("background") {
            return None;
        }
        // Not written yet just after the start.
        let status = fs::read(self.status_file()).ok();
        let status = status.and_then(|bytes| serde_json::from_slice(&bytes).ok());
        Some(status.unwrap_or_default())
    }

    /// Asks the window that is already open to show itself, and to scan these
    /// files. [`Background::requests`] gives them to it.
    pub fn ask(&self, paths: &[PathBuf]) -> io::Result<()> {
        let folder = self.folder.join("requests");
        fs::create_dir_all(&folder)?;
        let request = Request {
            paths: paths.to_vec(),
        };
        let file = folder.join(format!("{}.json", std::process::id()));
        write_at_once(&file, &serde_json::to_vec(&request)?)
    }

    /// What was asked since the last call, in no particular order. An empty list
    /// only asks to show the window.
    pub fn requests(&self) -> Vec<Vec<PathBuf>> {
        let Ok(files) = fs::read_dir(self.folder.join("requests")) else {
            return vec![];
        };
        files
            .flatten()
            .map(|file| file.path())
            .filter(|path| path.extension().is_some_and(|end| end == "json"))
            .filter_map(|path| {
                let bytes = fs::read(&path).ok()?;
                // If it stayed, it would be asked again and again.
                fs::remove_file(&path).ok()?;
                let request: Request = serde_json::from_slice(&bytes).ok()?;
                Some(request.paths)
            })
            .collect()
    }

    fn pause_file(&self) -> PathBuf {
        self.folder.join("paused")
    }

    /// Asks the window and the watch to stop, and waits for them: on Windows, a
    /// program that runs cannot be replaced. They can start again after
    /// [`Background::resume`], or after ten minutes if nobody calls it.
    pub fn pause(&self) -> io::Result<()> {
        if !self.folder.exists() {
            return Ok(());
        }
        fs::write(self.pause_file(), "")?;
        let start = Instant::now();
        while self.is_locked("window") || self.is_locked("background") {
            if start.elapsed() > STOP {
                return Err(io::Error::other("Malyx is still running"));
            }
            thread::sleep(Duration::from_millis(100));
        }
        // The watch did it, unless something stopped it before.
        self.release()
    }

    /// The folders where the watch prevents the start of new files. This list stays
    /// if the watch is stopped by force, so that nothing is held for ever.
    fn held(&self) -> Vec<PathBuf> {
        let bytes = fs::read(self.folder.join("held.json")).ok();
        let list = bytes.and_then(|bytes| serde_json::from_slice::<Request>(&bytes).ok());
        list.map_or_else(Vec::new, |list| list.paths)
    }

    /// Writes the list before the watch holds anything, and releases the folders
    /// that are no longer in it. There must be no watch at that time.
    fn hold(&self, folders: &[PathBuf]) {
        let old = self.held();
        for folder in &old {
            if !folders.iter().any(|other| folder.starts_with(other)) {
                crate::watch::release(folder);
            }
        }
        if old != folders {
            self.write_held(folders.to_vec());
        }
    }

    fn write_held(&self, paths: Vec<PathBuf>) {
        // If this fails, only a watch that is stopped by force leaves something.
        if let Ok(bytes) = serde_json::to_vec(&Request { paths }) {
            let _ = write_at_once(&self.folder.join("held.json"), &bytes);
        }
    }

    /// Lets everything start again after a watch that was stopped by force, unless
    /// there is another one.
    pub fn release(&self) -> io::Result<()> {
        if !self.held().is_empty()
            && let Some(_lock) = self.lock("background")?
        {
            self.hold(&[]);
        }
        Ok(())
    }

    /// Cancels [`Background::pause`].
    pub fn resume(&self) -> io::Result<()> {
        match fs::remove_file(self.pause_file()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    /// The program is being replaced: it must stop.
    pub fn is_paused(&self) -> bool {
        let date = date(&self.pause_file());
        let age = date.and_then(|date| date.elapsed().ok());
        age.is_some_and(|age| age < PAUSE)
    }

    /// Starts the watch in another process, which survives this one. `program`
    /// must call [`Background::run`] when its argument is `background`.
    pub fn start(program: &Path) -> io::Result<()> {
        let mut command = Command::new(program);
        command
            .arg(crate::login::ARGUMENT)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Otherwise, Ctrl+C in the terminal of the window would stop it too.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let mut child = command.spawn()?;
        // Linux keeps a trace of a process until someone waits for it.
        thread::spawn(move || child.wait());
        Ok(())
    }

    /// Watches in this process, until one of the reasons of [`End`]. `alert` is
    /// called after something was found and written in the history.
    pub fn run(
        &self,
        start: impl Fn(Detections) -> Result<Scanner, String> + Clone + Send + Sync + 'static,
        alert: impl Fn(),
    ) -> io::Result<End> {
        let Some(_lock) = self.lock("background")? else {
            return Ok(End::AlreadyRuns);
        };
        let program = Program::this();
        // From the last time, or from a process that was stopped.
        let _ = fs::remove_file(self.status_file());
        let mut settings = Settings::load(&self.settings())?;
        let end = loop {
            let must_stop = || self.is_paused() || program.has_changed();
            if self.is_paused() {
                break End::Paused;
            }
            if program.has_changed() {
                break End::Replaced;
            }
            if !settings.watch {
                break End::Off;
            }
            let result = self.watch(&mut settings, &start, &alert, &must_stop);
            if let Err(problem) = result {
                // Nothing would ever be allowed.
                self.hold(&[]);
                let problem = Some(problem);
                self.tell(&Status {
                    folders: vec![],
                    problem,
                });
                self.wait_for_a_change(&must_stop);
            }
            if let Ok(new) = Settings::load(&self.settings()) {
                settings = new;
            }
        };
        self.hold(&[]);
        let _ = fs::remove_file(self.status_file());
        Ok(end)
    }

    /// Before trying again: at once if the user changes something.
    fn wait_for_a_change(&self, must_stop: &impl Fn() -> bool) {
        let update = Updates::in_folder(&self.folder);
        let dates = || (date(&self.settings()), date(update.file()));
        let (start, before) = (Instant::now(), dates());
        while start.elapsed() < RETRY && dates() == before && !must_stop() {
            thread::sleep(LOOK);
        }
    }

    /// Nobody can be told of a failure here.
    fn tell(&self, status: &Status) {
        if let Ok(bytes) = serde_json::to_vec(status) {
            let _ = write_at_once(&self.status_file(), &bytes);
        }
    }

    /// Returns when everything has to be prepared again: other detections, or
    /// other choices.
    fn watch(
        &self,
        settings: &mut Settings,
        start: &(impl Fn(Detections) -> Result<Scanner, String> + Clone + Send + Sync + 'static),
        alert: &impl Fn(),
        must_stop: &impl Fn() -> bool,
    ) -> Result<(), String> {
        let update = Updates::in_folder(&self.folder);
        let update_date = date(update.file());
        let (detections, _) = update.detections().map_err(|error| error.to_string())?;
        let mut scanner = start(detections.clone())?;
        let quarantine = Quarantine::new(self.folder.join("quarantine"));
        let held = |settings: &Settings| match settings.hold {
            true => settings.folders.clone(),
            false => vec![],
        };
        self.hold(&held(settings));
        let start = start.clone();
        let holding = Holding {
            quarantine: quarantine.clone(),
            scanner: Arc::new(move || start(detections.clone())),
        };
        let options = Options {
            hold: settings.hold.then_some(holding),
            quarantine: settings.quarantine.then_some(quarantine),
            memory: Some(self.folder.join("watched")),
            history: Some(History::new(self.folder.join("history.jsonl"))),
        };
        let (sender, events) = mpsc::channel();
        let tell = move |event| {
            // Only fails while this is stopping.
            let _ = sender.send(event);
        };
        let watch = Watch::start(move |path| scanner.scan(path), options, tell);
        let watch = watch.map_err(|error| error.to_string())?;
        watch.set_folders(settings.folders.clone());

        let mut status = Status::default();
        self.tell(&status);
        let mut settings_date = date(&self.settings());
        loop {
            match events.recv_timeout(LOOK) {
                Ok(Event::Scanned { report, .. }) => {
                    if matches!(report.verdict(), Verdict::Malicious | Verdict::NeedsReview) {
                        alert();
                    }
                }
                Ok(event) => {
                    status.update(event);
                    self.tell(&status);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err("the watch stopped by itself".into());
                }
            }
            if date(update.file()) != update_date || must_stop() {
                return Ok(());
            }
            let new_date = date(&self.settings());
            if new_date != settings_date {
                settings_date = new_date;
                // A file that cannot be read never stops the watch.
                let Ok(new) = Settings::load(&self.settings()) else {
                    continue;
                };
                let is_same =
                    |a: &Settings, b: &Settings| (a.quarantine, a.hold) == (b.quarantine, b.hold);
                if !new.watch || !is_same(&new, settings) {
                    return Ok(());
                }
                if new.folders != settings.folders {
                    status
                        .folders
                        .retain(|one| new.folders.iter().any(|f| f == one.path()));
                    // The watch releases those that leave.
                    let mut all = self.held();
                    all.extend(held(&new));
                    self.write_held(all);
                    watch.set_folders(new.folders.clone());
                    self.tell(&status);
                }
                *settings = new;
            }
        }
    }
}

impl Status {
    fn update(&mut self, event: Event) {
        let (path, missing, slow, not_held) = match event {
            Event::Watched {
                folder,
                slow,
                not_held,
                ..
            } => (folder, None, slow, not_held),
            Event::Missing { folder, reason } => (folder, Some(reason), None, None),
            Event::Problem(problem) => {
                self.problem = Some(problem);
                return;
            }
            Event::Scanned { .. } => return,
        };
        self.folders.retain(|one| one.path() != path);
        self.folders.push(FolderState {
            path: path.into(),
            missing,
            slow,
            not_held,
        });
        self.folders.sort_by(|a, b| a.path.cmp(&b.path));
    }
}

/// The file of a program that runs. On Linux, a new version can replace it.
struct Program {
    file: Option<(PathBuf, Option<SystemTime>)>,
}

impl Program {
    fn this() -> Self {
        let file = std::env::current_exe().ok();
        Self {
            file: file.map(|file| (file.clone(), date(&file))),
        }
    }

    fn has_changed(&self) -> bool {
        let file = self.file.as_ref();
        file.is_some_and(|(file, before)| date(file) != *before)
    }
}

fn date(file: &Path) -> Option<SystemTime> {
    fs::metadata(file).ok()?.modified().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_process_does_it() {
        let folder = tempfile::tempdir().unwrap();
        let background = Background::new(folder.path().join("new"));
        assert!(!background.is_locked("window"));
        let lock = background.lock("window").unwrap().unwrap();
        assert!(background.is_locked("window"));
        assert!(background.lock("window").unwrap().is_none());
        assert!(!background.is_locked("background"));
        assert_eq!(background.status(), None);
        drop(lock);
        assert!(!background.is_locked("window"));
        assert!(background.lock("window").unwrap().is_some());
    }

    #[test]
    fn a_window_is_asked_once() {
        let folder = tempfile::tempdir().unwrap();
        let background = Background::new(folder.path().into());
        assert_eq!(background.requests(), Vec::<Vec<PathBuf>>::new());
        let paths = vec![PathBuf::from("é"), PathBuf::from("b")];
        background.ask(&paths).unwrap();
        assert_eq!(background.requests(), [paths]);
        assert_eq!(background.requests(), Vec::<Vec<PathBuf>>::new());
    }

    #[test]
    fn nothing_runs_unless_the_user_asked() {
        let folder = tempfile::tempdir().unwrap();
        let background = Background::new(folder.path().into());
        let start = |_| Err("never called".to_owned());
        background.run(start, || ()).unwrap();
        assert!(!background.status_file().exists());
        fs::write(background.settings(), "damaged").unwrap();
        assert!(background.run(start, || ()).is_err());
    }
}
