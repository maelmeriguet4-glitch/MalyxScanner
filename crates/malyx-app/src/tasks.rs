//! Everything that takes time, in other threads.
//!
//! The window only reads and changes [`Shared`], which is never locked during a
//! slow operation: the window stays alive whatever happens to a file.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use std::{fs, io};

use malyx_core::{Report, Verdict};
use malyx_rules::RuleSource;
use malyx_service::{
    Background, Entry, History, Installed, Quarantine, QuarantineError, Settings, Status, Step,
    Stored, UpdateProblem, Updates, scan_all, set_starts_at_login,
};
use malyx_worker::{Detections, Scanner};

use crate::dialog::{self, Purpose};

/// Argument that starts the process that opens dangerous files.
pub(crate) const WORKER: &str = "worker";

/// Time allowed for the rules on each file.
const LIMIT: Duration = Duration::from_secs(120);

/// Time after which the scan process is stopped if nothing is scanned.
const IDLE: Duration = Duration::from_secs(60);

/// Results that are kept for each verdict. The others are only counted.
const KEPT: usize = 500;

/// Time between two looks at the files that the background watch changes.
const LOOK: Duration = Duration::from_secs(1);

/// Time between two attempts to start the background watch.
const RESTART: Duration = Duration::from_secs(10);

/// What the window shows.
#[derive(Default)]
pub(crate) struct Shared {
    pub(crate) scan: Scan,
    /// What happens to the files, by path or by identifier in the quarantine.
    pub(crate) actions: HashMap<String, Action>,
    pub(crate) stored: Vec<Stored>,
    /// From the newest to the oldest.
    pub(crate) history: Vec<Entry>,
    /// Paths of the history where a file still exists.
    pub(crate) still_there: HashSet<PathBuf>,
    /// What was found since the history was last shown.
    pub(crate) news: usize,
    pub(crate) status: Option<Status>,
    pub(crate) settings: Settings,
    pub(crate) list: List,
    /// French explanations of the rules.
    pub(crate) explanations: HashMap<String, String>,
    pub(crate) problems: Vec<Problem>,
    /// The window must be seen.
    attention: Option<Attention>,
    /// How many times the user stopped a scan.
    stops: u64,
    /// Another process asked for a scan: the page must be shown.
    pub(crate) scan_was_asked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Attention {
    /// Something was found.
    Signal,
    /// The user opened the application again.
    Show,
    /// An installer replaces the application.
    Close,
}

/// Something to tell at the top of the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Problem {
    NoDialog,
    SettingsDamaged,
    SettingsNotSaved(String),
    LoginFailed(String),
}

#[derive(Default)]
pub(crate) struct Scan {
    pub(crate) state: ScanState,
    /// The file that is being scanned.
    pub(crate) current: PathBuf,
    /// Numbers of files, by verdict.
    counts: [u64; 4],
    results: [Vec<Report>; 4],
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) enum ScanState {
    #[default]
    Never,
    /// The process and the rules are being prepared.
    Starting,
    Running,
    /// The user asked to stop.
    Stopping,
    Finished,
    Stopped,
    Failed(String),
}

impl Scan {
    /// From the worst to the least bad.
    pub(crate) const ORDER: [Verdict; 4] = [
        Verdict::Malicious,
        Verdict::NeedsReview,
        Verdict::Incomplete,
        Verdict::NoThreatFound,
    ];

    fn place(verdict: Verdict) -> usize {
        match verdict {
            Verdict::Malicious => 0,
            Verdict::NeedsReview => 1,
            Verdict::Incomplete => 2,
            Verdict::NoThreatFound => 3,
        }
    }

    pub(crate) fn count(&self, verdict: Verdict) -> u64 {
        self.counts[Self::place(verdict)]
    }

    pub(crate) fn results(&self, verdict: Verdict) -> &[Report] {
        &self.results[Self::place(verdict)]
    }

    pub(crate) fn total(&self) -> u64 {
        self.counts.iter().sum()
    }

    pub(crate) fn is_busy(&self) -> bool {
        matches!(
            self.state,
            ScanState::Starting | ScanState::Running | ScanState::Stopping
        )
    }

    pub(crate) fn add(&mut self, report: Report) {
        let place = Self::place(report.verdict());
        self.counts[place] += 1;
        if self.results[place].len() < KEPT {
            self.results[place].push(report);
        }
    }
}

/// What happens to a file after the user pressed a button.
#[derive(Debug)]
pub(crate) enum Action {
    Running,
    /// It is in quarantine.
    Quarantined {
        name_is_free: bool,
        other_names: u64,
    },
    /// It went back there.
    Restored(PathBuf),
    Failed(QuarantineError),
}

/// The known malware and the rules.
#[derive(Default)]
pub(crate) struct List {
    pub(crate) state: ListState,
    /// Numbers of rules and of known malware, and when they were made.
    pub(crate) content: Option<(usize, usize, Option<u64>)>,
    pub(crate) last: Option<Result<Installed, UpdateProblem>>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) enum ListState {
    #[default]
    Unknown,
    /// Only the rules of the program.
    Missing,
    Installed,
    Damaged(String),
    Updating,
}

/// What must be scanned.
struct ScanOrder {
    paths: Vec<PathBuf>,
    /// [`Shared::stops`] at that time: what was asked before the user stopped
    /// is given up, not what was asked after.
    stops: u64,
}

/// Asks the window to draw itself again.
pub(crate) type Wake = Arc<dyn Fn() + Send + Sync>;

/// Starts the operations and gives their results.
#[derive(Clone)]
pub(crate) struct Tasks {
    pub(crate) shared: Arc<Mutex<Shared>>,
    wake: Wake,
    scans: Sender<ScanOrder>,
    stop: Arc<AtomicBool>,
    login_change: Arc<Mutex<()>>,
    /// `None` if the user has no folder of their own: nothing can be kept.
    folder: Option<PathBuf>,
}

pub(crate) fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    // A thread that failed never leaves half of a change.
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Tasks {
    /// `folder` is where Malyx keeps what belongs to the user.
    pub(crate) fn start(folder: Option<PathBuf>, wake: Wake) -> io::Result<Self> {
        let mut first = Shared::default();
        if let Some(folder) = &folder {
            match Settings::load(&Background::new(folder.clone()).settings()) {
                Ok(settings) => first.settings = settings,
                Err(_) => first.problems.push(Problem::SettingsDamaged),
            }
        }
        let shared = Arc::new(Mutex::new(first));
        let stop = Arc::new(AtomicBool::new(false));
        let (scans, orders) = mpsc::channel();
        let scans_thread = Scans {
            orders,
            shared: Arc::clone(&shared),
            stop: Arc::clone(&stop),
            wake: Arc::clone(&wake),
            folder: folder.clone(),
        };
        let name = |name: &str| thread::Builder::new().name(name.into());
        name("malyx-scans").spawn(move || scans_thread.run())?;
        if let Some(folder) = folder.clone() {
            let look = Look {
                background: Background::new(folder.clone()),
                folder,
                shared: Arc::clone(&shared),
                wake: Arc::clone(&wake),
                scans: scans.clone(),
            };
            name("malyx-look").spawn(move || look.run())?;
        }
        Ok(Self {
            shared,
            wake,
            scans,
            stop,
            login_change: Arc::default(),
            folder,
        })
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Shared> {
        lock(&self.shared)
    }

    pub(crate) fn take_attention(&self) -> Option<Attention> {
        self.lock().attention.take()
    }

    /// Runs something slow, then draws the window again.
    fn run(&self, task: impl FnOnce(&Mutex<Shared>) + Send + 'static) {
        let (shared, wake) = (Arc::clone(&self.shared), Arc::clone(&self.wake));
        let task = move || {
            task(&shared);
            wake();
        };
        // Without any new thread, the computer cannot do much more.
        let _ = thread::Builder::new().spawn(task);
    }

    /// Adds these files to the scan in progress, or starts a new one.
    pub(crate) fn scan(&self, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        ask(&mut self.lock(), &self.scans, paths);
    }

    pub(crate) fn stop_scan(&self) {
        let mut shared = self.lock();
        if shared.scan.is_busy() {
            shared.scan.state = ScanState::Stopping;
            shared.stops += 1;
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    fn quarantine(&self) -> Option<Quarantine> {
        let folder = self.folder.as_ref()?;
        Some(Quarantine::new(folder.join("quarantine")))
    }

    /// `false` if something is already happening to this file.
    fn begin(&self, key: &str) -> bool {
        let mut shared = self.lock();
        if matches!(shared.actions.get(key), Some(Action::Running)) {
            return false;
        }
        shared.actions.insert(key.to_owned(), Action::Running);
        true
    }

    /// Does something slow to a file, and writes how it ended.
    fn act(
        &self,
        key: String,
        action: impl FnOnce(Quarantine) -> Result<Option<Action>, QuarantineError> + Send + 'static,
    ) {
        if !self.begin(&key) {
            return;
        }
        let quarantine = self.quarantine();
        self.run(move |shared| {
            let quarantine = quarantine.ok_or(QuarantineError::NoFolder);
            let result = quarantine.and_then(action);
            let mut shared = lock(shared);
            match result {
                Ok(Some(action)) => shared.actions.insert(key, action),
                Ok(None) => shared.actions.remove(&key),
                Err(error) => shared.actions.insert(key, Action::Failed(error)),
            };
        });
    }

    /// The user looked at this result and decided.
    pub(crate) fn put_in_quarantine(&self, report: Report) {
        self.act(key(report.path()), move |quarantine| {
            let added = quarantine.add(report.path(), report.sha256(), report.evidence())?;
            Ok(Some(Action::Quarantined {
                name_is_free: added.name_is_free,
                other_names: added.other_names,
            }))
        });
    }

    pub(crate) fn restore(&self, id: String) {
        self.act(id.clone(), move |quarantine| {
            Ok(Some(Action::Restored(quarantine.restore(&id, None)?)))
        });
    }

    pub(crate) fn destroy(&self, id: String) {
        self.act(id.clone(), move |quarantine| {
            quarantine.delete(&id)?;
            Ok(None)
        });
    }

    /// Changes the choices of the user, and starts what they ask for.
    pub(crate) fn change(&self, change: impl FnOnce(&mut Settings)) {
        let mut shared = self.lock();
        let before = shared.settings.clone();
        change(&mut shared.settings);
        let settings = shared.settings.clone();
        shared.problems.clear();
        if settings == before {
            return;
        }
        let Some(folder) = &self.folder else {
            return;
        };
        // Short, and in the order of the clicks.
        if let Err(error) = settings.save(&Background::new(folder.clone()).settings()) {
            let problem = Problem::SettingsNotSaved(error.to_string());
            shared.problems.push(problem);
            shared.settings = before;
            return;
        }
        if settings.watch == before.watch {
            return;
        }
        drop(shared);
        let login_change = Arc::clone(&self.login_change);
        self.run(move |shared| {
            // One at a time, and always the last choice: clicks can be faster
            // than the system.
            let _one = login_change.lock().unwrap_or_else(PoisonError::into_inner);
            let watch = lock(shared).settings.watch;
            let program = std::env::current_exe();
            let login = program.and_then(|p| set_starts_at_login(&p, watch));
            if let Err(error) = login {
                let problem = Problem::LoginFailed(error.to_string());
                lock(shared).problems.push(problem);
            }
        });
    }

    /// Downloads the last update, or takes it from a file.
    pub(crate) fn update(&self, from: Option<PathBuf>) {
        let mut shared = self.lock();
        if shared.list.state == ListState::Updating {
            return;
        }
        shared.list.state = ListState::Updating;
        shared.list.last = None;
        drop(shared);
        let folder = self.folder.clone();
        self.run(move |shared| {
            let updates = folder.as_deref().map(Updates::in_folder);
            let result = updates.ok_or(UpdateProblem::NoFolder).and_then(|updates| {
                let bytes = match &from {
                    Some(path) => Updates::read(path)?,
                    None => Updates::download()?,
                };
                updates.install(&bytes, start_scanner)
            });
            let (list, explanations) = read_list(folder.as_deref());
            let mut shared = lock(shared);
            shared.list = list;
            shared.explanations = explanations;
            shared.list.last = Some(result);
        });
    }

    /// Opens the window of the system that chooses files.
    pub(crate) fn choose(&self, purpose: Purpose) {
        let chosen = self.clone();
        self.run(move |shared| match dialog::choose(purpose) {
            Ok(paths) => match purpose {
                Purpose::ScanFiles | Purpose::ScanFolder => chosen.scan(paths),
                Purpose::Watch => chosen.change(|settings| {
                    for path in paths {
                        if !settings.folders.contains(&path) {
                            settings.folders.push(path);
                        }
                    }
                }),
                Purpose::Update => {
                    if let Some(path) = paths.into_iter().next() {
                        chosen.update(Some(path));
                    }
                }
            },
            Err(dialog::Missing) => lock(shared).problems.push(Problem::NoDialog),
        });
    }

    /// Opens the folder that holds this file.
    pub(crate) fn show_in_folder(&self, path: PathBuf) {
        self.run(move |_| dialog::show_in_folder(&path));
    }
}

/// How the file is named in [`Shared::actions`].
pub(crate) fn key(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Adds these files to the scan in progress, or to a new one. The lock is held
/// meanwhile: see [`Scans::finish`].
fn ask(shared: &mut Shared, scans: &Sender<ScanOrder>, paths: Vec<PathBuf>) {
    if !shared.scan.is_busy() {
        shared.start_again();
    }
    let stops = shared.stops;
    // Only fails at the end of the program.
    let _ = scans.send(ScanOrder { paths, stops });
}

impl Shared {
    /// Forgets the results of the scan before.
    fn start_again(&mut self) {
        self.scan = Scan {
            state: ScanState::Starting,
            ..Scan::default()
        };
        self.actions.clear();
    }
}

/// Starts the process that opens dangerous files.
pub(crate) fn start_scanner(detections: Detections) -> Result<Scanner, String> {
    let program = std::env::current_exe().map_err(|error| error.to_string())?;
    Scanner::start(program, WORKER, detections, LIMIT).map_err(|error| error.to_string())
}

/// The thread that scans what the user chose.
struct Scans {
    orders: Receiver<ScanOrder>,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    wake: Wake,
    folder: Option<PathBuf>,
}

impl Scans {
    fn run(self) {
        // With the date of the list that it uses.
        let mut scanner: Option<(Scanner, Option<SystemTime>)> = None;
        loop {
            // The process is kept for some time, because its start is slow, but
            // not for ever, because it uses memory.
            let paths = match self.orders.recv_timeout(IDLE) {
                Ok(order) => order.paths,
                Err(RecvTimeoutError::Timeout) => {
                    scanner = None;
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => return,
            };
            let date = self.list_date();
            if scanner.as_ref().is_none_or(|(_, used)| *used != date) {
                scanner = None;
                match self.start() {
                    Ok(started) => scanner = Some((started, date)),
                    Err(problem) => {
                        // What was asked meanwhile would fail in the same way.
                        while self.finish(ScanState::Failed(problem.clone())).is_some() {}
                    }
                }
            }
            let Some((scanner, _)) = &mut scanner else {
                continue;
            };
            let mut next = Some(paths);
            while let Some(paths) = next {
                next = match scan_all(&paths, scanner, |step| self.tell(step)) {
                    ControlFlow::Continue(()) => self.finish(ScanState::Finished),
                    ControlFlow::Break(()) => self.finish(ScanState::Stopped),
                };
            }
        }
    }

    fn list_date(&self) -> Option<SystemTime> {
        date(Updates::in_folder(self.folder.as_ref()?).file())
    }

    fn start(&self) -> Result<Scanner, String> {
        let detections = match &self.folder {
            None => Updates::builtin(),
            Some(folder) => {
                let detections = Updates::in_folder(folder).detections();
                detections.map_err(|error| error.to_string())?.0
            }
        };
        start_scanner(detections)
    }

    /// Writes how the scan ended, unless something else was asked: it is then
    /// returned. Nothing can be asked during this, because of the lock.
    fn finish(&self, state: ScanState) -> Option<Vec<PathBuf>> {
        let mut shared = lock(&self.shared);
        self.stop.store(false, Ordering::Relaxed);
        let stops = shared.stops;
        let next = self.orders.try_iter().find(|order| order.stops == stops);
        if next.is_none() {
            shared.scan.state = state;
        } else if shared.scan.state == ScanState::Stopping {
            shared.start_again();
        }
        drop(shared);
        (self.wake)();
        next.map(|order| order.paths)
    }

    fn tell(&self, step: Step) -> ControlFlow<()> {
        if self.stop.load(Ordering::Relaxed) {
            return ControlFlow::Break(());
        }
        let mut shared = lock(&self.shared);
        match step {
            Step::Next(path) => {
                shared.scan.current = path;
                if shared.scan.state == ScanState::Starting {
                    shared.scan.state = ScanState::Running;
                }
            }
            Step::Scanned { report, .. } => shared.scan.add(*report),
            Step::LinkNotFollowed => return ControlFlow::Continue(()),
        }
        drop(shared);
        // The window itself does not draw more often than the screen.
        (self.wake)();
        ControlFlow::Continue(())
    }
}

/// The thread that looks at what the background watch does.
struct Look {
    background: Background,
    folder: PathBuf,
    shared: Arc<Mutex<Shared>>,
    wake: Wake,
    scans: Sender<ScanOrder>,
}

impl Look {
    fn run(self) {
        let (list, explanations) = read_list(Some(&self.folder));
        let mut shared = lock(&self.shared);
        shared.list = list;
        shared.explanations = explanations;
        let is_off = !shared.settings.watch;
        drop(shared);
        if is_off {
            // Nothing can be done about a failure, and it is tried again next time.
            let _ = self.background.release();
        }
        let quarantine = Quarantine::new(self.folder.join("quarantine"));
        let quarantine_folder = self.folder.join("quarantine");
        let history_file = self.folder.join("history.jsonl");
        let history = History::new(history_file.clone());

        let mut dates = None;
        let mut known: Option<usize> = None;
        let mut last_start: Option<Instant> = None;
        loop {
            let mut changed = false;
            if self.background.is_paused() {
                lock(&self.shared).attention = Some(Attention::Close);
                (self.wake)();
                return;
            }
            for paths in self.background.requests() {
                changed = true;
                let mut shared = lock(&self.shared);
                shared.attention = Some(Attention::Show);
                if !paths.is_empty() {
                    shared.scan_was_asked = true;
                    ask(&mut shared, &self.scans, paths);
                }
            }

            let status = self.background.status();
            let mut shared = lock(&self.shared);
            if shared.settings.watch
                && status.is_none()
                && last_start.is_none_or(|time| time.elapsed() > RESTART)
            {
                last_start = Some(Instant::now());
                // Tried again later, and the window shows that it does not run.
                let _ = std::env::current_exe().and_then(|p| Background::start(&p));
            }
            if shared.status != status {
                shared.status = status;
                changed = true;
            }
            drop(shared);

            let new_dates = Some((date(&quarantine_folder), date(&history_file)));
            if new_dates != dates {
                dates = new_dates;
                let mut stored = quarantine.list().unwrap_or_default();
                stored.sort_by_key(|one| match one {
                    Stored::Item(item) => std::cmp::Reverse(item.date),
                    Stored::Damaged { .. } => std::cmp::Reverse(0),
                });
                let mut entries = history.list().unwrap_or_default();
                entries.reverse();
                let new = known.map_or(0, |known| entries.len().saturating_sub(known));
                known = Some(entries.len());
                let mut shared = lock(&self.shared);
                shared.stored = stored;
                shared.history = entries;
                shared.news += new;
                if new > 0 {
                    shared.attention = shared.attention.max(Some(Attention::Signal));
                }
                changed = true;
            }
            changed |= self.look_at_found_files();
            if changed {
                (self.wake)();
            }
            thread::sleep(LOOK);
        }
    }

    /// Tells if something changed.
    fn look_at_found_files(&self) -> bool {
        // Only those that the window shows first: there can be thousands.
        let shared = lock(&self.shared);
        let entries = shared.history.iter().filter(|e| e.quarantine.is_none());
        let paths: Vec<PathBuf> = entries.take(KEPT).map(|e| e.path().to_owned()).collect();
        drop(shared);
        let there = paths
            .into_iter()
            .filter(|path| fs::symlink_metadata(path).is_ok())
            .collect();
        let mut shared = lock(&self.shared);
        let changed = shared.still_there != there;
        shared.still_there = there;
        changed
    }
}

fn date(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).ok()?.modified().ok()
}

/// The installed rules and known malware, and the French explanations.
fn read_list(folder: Option<&Path>) -> (List, HashMap<String, String>) {
    let french = |rules: &RuleSource| rules.explanations("fr").unwrap_or_default();
    // Older updates do not have all of them.
    let mut explanations = french(&RuleSource::Builtin);
    let count = |rules: &RuleSource| rules.count().unwrap_or(0);
    let updates = folder.map(Updates::in_folder);
    let installed = updates.map_or_else(|| Ok(None), |updates| updates.installed().map(Some));
    let (state, content) = match installed {
        Ok(Some(Some(update))) => {
            let created = update.created();
            match update.into_detections() {
                Ok((rules, known)) => {
                    explanations.extend(french(&rules));
                    let content = (count(&rules), known.len(), Some(created));
                    (ListState::Installed, Some(content))
                }
                Err(error) => (ListState::Damaged(error.to_string()), None),
            }
        }
        Ok(_) => {
            let content = (count(&RuleSource::Builtin), 0, None);
            (ListState::Missing, Some(content))
        }
        Err(error) => (ListState::Damaged(error.to_string()), None),
    };
    let list = List {
        state,
        content,
        last: None,
    };
    (list, explanations)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scan that has found one file, and the way to ask for others.
    fn running() -> (Scans, Tasks) {
        let (scans, orders) = mpsc::channel();
        let tasks = Tasks {
            shared: Arc::default(),
            wake: Arc::new(|| ()),
            scans,
            stop: Arc::default(),
            login_change: Arc::default(),
            folder: None,
        };
        let coverage = malyx_core::Coverage::new(1, 1, 1, vec![]);
        let report = Report::new("a".into(), None, None, vec![], coverage);
        let mut shared = tasks.lock();
        shared.scan.state = ScanState::Running;
        shared.scan.add(report);
        drop(shared);
        let thread = Scans {
            orders,
            shared: Arc::clone(&tasks.shared),
            stop: Arc::clone(&tasks.stop),
            wake: Arc::clone(&tasks.wake),
            folder: None,
        };
        (thread, tasks)
    }

    #[test]
    fn what_is_asked_at_the_end_of_a_scan_is_added_to_it() {
        let (thread, tasks) = running();
        tasks.scan(vec!["b".into()]);
        assert_eq!(thread.finish(ScanState::Finished), Some(vec!["b".into()]));
        assert_eq!(tasks.lock().scan.state, ScanState::Running);
        assert_eq!(tasks.lock().scan.total(), 1);
        assert_eq!(thread.finish(ScanState::Finished), None);
        assert_eq!(tasks.lock().scan.state, ScanState::Finished);
        // Then, it is another scan.
        tasks.scan(vec!["c".into()]);
        assert_eq!(tasks.lock().scan.total(), 0);
    }

    #[test]
    fn a_stop_gives_up_what_was_asked_before_only() {
        let (thread, tasks) = running();
        tasks.scan(vec!["b".into()]);
        tasks.stop_scan();
        tasks.scan(vec!["c".into()]);
        assert!(thread.tell(Step::Next("d".into())).is_break());
        assert_eq!(thread.finish(ScanState::Stopped), Some(vec!["c".into()]));
        assert_eq!(tasks.lock().scan.state, ScanState::Starting);
        assert_eq!(tasks.lock().scan.total(), 0);
        assert!(thread.tell(Step::Next("c".into())).is_continue());
        tasks.stop_scan();
        assert_eq!(thread.finish(ScanState::Stopped), None);
        assert_eq!(tasks.lock().scan.state, ScanState::Stopped);
    }
}
