use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};

use malyx_core::{Coverage, Evidence, Strength};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use super::*;

#[cfg(target_os = "linux")]
#[path = "gate_tests.rs"]
mod gate;

/// Time given to the watch to do something, even on a slow computer.
const LONG: Duration = Duration::from_secs(20);

const FAST: Pace = Pace {
    quiet: Duration::from_millis(60),
    quiet_open: Duration::from_secs(60),
    patience: Duration::from_secs(60),
    check: Duration::from_millis(100),
    compare: Duration::from_secs(3600),
    compare_slow: Duration::from_millis(100),
    save: Duration::from_millis(1),
    is_deaf: false,
};

/// Plays the part of the scanner: a file is malicious if it says so.
fn scan(path: &Path) -> Report {
    let content = match fs::read(path) {
        Ok(content) => content,
        Err(error) => {
            let reason = error.to_string();
            let coverage = Coverage::new(0, 0, 1, vec![Gap::Unreadable { reason }]);
            return Report::new(path.into(), None, None, vec![], coverage);
        }
    };
    let evidence = content.starts_with(b"MALWARE").then(|| Evidence {
        id: "trial".into(),
        strength: Strength::Proof,
        summary: "It says so".into(),
        inside: None,
    });
    let size = content.len() as u64;
    let sha256 = crate::quarantine::hexadecimal(&Sha256::digest(&content));
    let coverage = Coverage::new(size, size, 1, vec![]);
    let evidence = evidence.into_iter().collect();
    Report::new(path.into(), Some(sha256), None, evidence, coverage)
}

struct Place {
    data: TempDir,
    downloads: TempDir,
}

impl Place {
    fn new() -> Self {
        Self {
            data: tempfile::tempdir().unwrap(),
            downloads: tempfile::tempdir().unwrap(),
        }
    }

    fn options(&self) -> Options {
        Options {
            quarantine: None,
            memory: Some(self.data.path().join("watched")),
            history: Some(History::new(self.data.path().join("history.jsonl"))),
            hold: Some(Holding {
                quarantine: self.quarantine(),
                scanner: Arc::new(|| Err("trial".into())),
            }),
        }
    }

    fn quarantine(&self) -> Quarantine {
        Quarantine::new(self.data.path().join("quarantine"))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.downloads.path().join(name)
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, content).unwrap();
        path
    }

    /// Watches the folder, and waits until this is true.
    fn watch(&self) -> (Watch, Receiver<Event>) {
        let (watch, events) = start(self.options(), FAST, scan);
        watch.set_folders(vec![self.downloads.path().into()]);
        watched(&events, self.downloads.path());
        (watch, events)
    }
}

fn start(
    options: Options,
    pace: Pace,
    scan: impl FnMut(&Path) -> Report + Send + 'static,
) -> (Watch, Receiver<Event>) {
    start_with(options, pace, |_| None, scan)
}

fn start_with(
    options: Options,
    pace: Pace,
    system: impl FnOnce(&Arc<Inbox>) -> Option<Box<dyn Hold>>,
    scan: impl FnMut(&Path) -> Report + Send + 'static,
) -> (Watch, Receiver<Event>) {
    let (sender, events) = mpsc::channel();
    let tell = move |event| {
        let _ = sender.send(event);
    };
    let watch = Watch::with_pace(scan, options, pace, system, tell);
    (watch.unwrap(), events)
}

/// The next event must be the start of the watch of this folder. Returns the
/// numbers of files already there and waiting.
fn watched(events: &Receiver<Event>, expected: &Path) -> (usize, usize) {
    match events.recv_timeout(LONG).unwrap() {
        Event::Watched {
            folder,
            already_there,
            waiting,
            slow: None,
            not_held: None,
        } if folder == expected => (already_there, waiting),
        other => panic!("{other:?}"),
    }
}

/// The next event must be the scan of this file.
fn scanned(events: &Receiver<Event>, expected: &Path) -> Option<Result<Added, String>> {
    match events.recv_timeout(LONG).unwrap() {
        Event::Scanned { report, quarantine } if report.path() == expected => quarantine,
        other => panic!("{} was expected: {other:?}", expected.display()),
    }
}

fn nothing_more(events: &Receiver<Event>) {
    let event = events.recv_timeout(FAST.quiet * 5);
    assert!(event.is_err(), "{event:?}");
}

#[test]
fn what_arrives_is_scanned_once() {
    let place = Place::new();
    place.write("old", "before");
    let (_watch, events) = place.watch();
    scanned(&events, &place.write("new", "hello"));
    nothing_more(&events);

    // The end of a download is a new name.
    let part = place.path("file.crdownload");
    let end = place.path("file.zip");
    fs::write(&part, "hello").unwrap();
    fs::rename(&part, &end).unwrap();
    scanned(&events, &end);
    nothing_more(&events);

    // Changed, even if this was already there.
    scanned(&events, &place.write("old", "changed"));
    // This program had no time to be seen.
    fs::remove_file(place.write("short", "life")).unwrap();
    nothing_more(&events);
}

#[test]
fn a_folder_arrives_with_its_files() {
    let place = Place::new();
    let other = tempfile::tempdir().unwrap();
    fs::create_dir_all(other.path().join("a/b")).unwrap();
    fs::write(other.path().join("a/b/deep"), "1").unwrap();
    let (_watch, events) = place.watch();
    fs::rename(other.path().join("a"), place.path("a")).unwrap();
    scanned(&events, &place.path("a").join("b").join("deep"));
    scanned(&events, &place.write("a/b/next", "2"));
}

#[test]
fn a_file_is_scanned_when_it_is_complete() {
    let place = Place::new();
    let (_watch, events) = place.watch();
    let path = place.path("long");
    let mut file = fs::File::create(&path).unwrap();
    for _ in 0..10 {
        file.write_all(b"slow").unwrap();
        thread::sleep(FAST.quiet);
    }
    nothing_more(&events);
    drop(file);
    match events.recv_timeout(LONG).unwrap() {
        Event::Scanned { report, .. } => {
            let complete = crate::quarantine::hexadecimal(&Sha256::digest(b"slow".repeat(10)));
            assert_eq!(report.sha256(), Some(&*complete));
        }
        other => panic!("{other:?}"),
    }
    nothing_more(&events);
}

#[test]
fn a_file_that_never_ends_is_scanned_too() {
    let place = Place::new();
    let pace = Pace {
        patience: Duration::from_millis(300),
        ..FAST
    };
    let (watch, events) = start(place.options(), pace, scan);
    watch.set_folders(vec![place.downloads.path().into()]);
    watched(&events, place.downloads.path());
    let path = place.path("log");
    let mut file = fs::File::create(&path).unwrap();
    let mut write = || {
        file.write_all(b"line").unwrap();
        file.flush().unwrap();
        thread::sleep(Duration::from_millis(20));
        events.try_recv()
    };
    let event = (0..1000).find_map(|_| write().ok()).unwrap();
    assert!(matches!(event, Event::Scanned { report, .. } if report.path() == path));
}

/// The old version left out every name that contained `_part`.
#[test]
fn regression_08_no_name_is_left_out() {
    let place = Place::new();
    let (_watch, events) = place.watch();
    for name in ["invoice_part1.exe", "a.part", "b.tmp", ".hidden", "~$c.doc"] {
        scanned(&events, &place.write(name, "content"));
    }
}

/// The old version ignored a change back to the first folder.
#[test]
fn regression_09_going_back_to_a_folder_works() {
    let place = Place::new();
    let other = tempfile::tempdir().unwrap();
    let (watch, events) = place.watch();
    watch.set_folders(vec![other.path().into()]);
    watched(&events, other.path());
    let away = place.write("while away", "1");
    nothing_more(&events);

    watch.set_folders(vec![place.downloads.path().into()]);
    assert_eq!(watched(&events, place.downloads.path()), (0, 1));
    scanned(&events, &away);
    scanned(&events, &place.write("back", "2"));
}

/// The old version could stay off after being switched off then on.
#[test]
fn regression_10_the_last_choice_wins() {
    let place = Place::new();
    let (watch, events) = place.watch();
    let on = vec![place.downloads.path().to_owned()];
    for _ in 0..50 {
        watch.set_folders(vec![]);
        watch.set_folders(on.clone());
    }
    let next_scan = || {
        while !matches!(events.recv_timeout(LONG).unwrap(), Event::Scanned { .. }) {}
    };
    place.write("file", "content");
    next_scan();

    // Off is off, and nothing is lost when it is on again.
    watch.set_folders(vec![]);
    thread::sleep(FAST.quiet * 5);
    while events.try_recv().is_ok() {}
    place.write("other", "content");
    nothing_more(&events);
    watch.set_folders(on);
    next_scan();
}

/// The old version only told what it found in a notification.
#[test]
fn regression_20_detections_are_written_even_if_nobody_listens() {
    let place = Place::new();
    let (watch, events) = place.watch();
    drop(events);
    let path = place.write("bad.exe", "MALWARE");
    let history = History::new(place.data.path().join("history.jsonl"));
    let wait = || {
        thread::sleep(FAST.quiet);
        history.list().unwrap().pop()
    };
    let entry = (0..200).find_map(|_| wait()).unwrap();
    assert_eq!(entry.path(), path);
    assert_eq!(entry.verdict, Verdict::Malicious);
    drop(watch);
}

/// The old version took everything for new when the folder changed during a scan.
#[test]
fn regression_27_changing_the_folder_during_a_scan_makes_nothing_new() {
    let place = Place::new();
    let other = tempfile::tempdir().unwrap();
    for number in 0..20 {
        place.write(&number.to_string(), "old");
        fs::write(other.path().join(number.to_string()), "old").unwrap();
    }
    let (started, wait_start): (Sender<()>, _) = mpsc::channel();
    let (finish, wait_finish) = mpsc::channel::<()>();
    let slow_scan = move |path: &Path| {
        let _ = started.send(());
        let _ = wait_finish.recv();
        scan(path)
    };
    let (watch, events) = start(place.options(), FAST, slow_scan);
    watch.set_folders(vec![place.downloads.path().into()]);
    assert_eq!(watched(&events, place.downloads.path()), (20, 0));
    let path = place.write("new", "content");
    wait_start.recv().unwrap();
    watch.set_folders(vec![other.path().into()]);
    finish.send(()).unwrap();
    scanned(&events, &path);
    assert_eq!(watched(&events, other.path()), (20, 0));
    nothing_more(&events);
}

/// The old version watched nothing, without saying so.
#[test]
fn regression_28_a_missing_folder_is_told() {
    let place = Place::new();
    let folder = place.path("usb");
    let (watch, events) = start(place.options(), FAST, scan);
    let missing = || match events.recv_timeout(LONG).unwrap() {
        Event::Missing { folder: told, .. } => assert_eq!(told, folder),
        other => panic!("{other:?}"),
    };
    watch.set_folders(vec![folder.clone()]);
    missing();
    nothing_more(&events);

    // What it holds when it arrives is new.
    let ready = place.path("ready");
    fs::create_dir(&ready).unwrap();
    fs::write(ready.join("file"), "1").unwrap();
    fs::rename(&ready, &folder).unwrap();
    assert_eq!(watched(&events, &folder), (0, 1));
    scanned(&events, &folder.join("file"));

    fs::rename(&folder, &ready).unwrap();
    missing();
    fs::write(ready.join("other"), "2").unwrap();
    fs::rename(&ready, &folder).unwrap();
    assert_eq!(watched(&events, &folder), (0, 1));
    scanned(&events, &folder.join("other"));
    nothing_more(&events);
}

/// The old version searched for "virus" in the text of the error.
#[cfg(unix)]
#[test]
fn regression_29_a_name_is_not_an_alert() {
    let place = Place::new();
    let refuse = |path: &Path| {
        let reason = format!("permission denied: {}", path.display());
        let coverage = Coverage::new(0, 0, 1, vec![Gap::Unreadable { reason }]);
        Report::new(path.into(), None, None, vec![], coverage)
    };
    let (watch, events) = start(place.options(), FAST, refuse);
    watch.set_folders(vec![place.downloads.path().into()]);
    watched(&events, place.downloads.path());
    let path = place.write("antivirus malicious trojan.exe", "content");
    match events.recv_timeout(LONG).unwrap() {
        Event::Scanned { report, .. } => {
            assert_eq!(report.path(), path);
            assert_eq!(report.verdict(), Verdict::Incomplete);
        }
        other => panic!("{other:?}"),
    }
    let history = History::new(place.data.path().join("history.jsonl"));
    assert_eq!(history.list().unwrap(), []);
}

#[test]
fn malicious_files_go_to_quarantine_unless_they_were_given_back() {
    let place = Place::new();
    let quarantine = Quarantine::new(place.data.path().join("quarantine"));
    let options = Options {
        quarantine: Some(quarantine.clone()),
        ..place.options()
    };
    let (watch, events) = start(options, FAST, scan);
    watch.set_folders(vec![place.downloads.path().into()]);
    watched(&events, place.downloads.path());

    let path = place.write("bad.exe", "MALWARE");
    let added = scanned(&events, &path).unwrap().unwrap();
    assert!(!path.exists());
    assert!(scanned(&events, &place.write("good.exe", "hello")).is_none());

    // Otherwise, a false alarm could never be corrected.
    quarantine.restore(&added.item.id, None).unwrap();
    let error = scanned(&events, &path).unwrap().unwrap_err();
    assert!(error.contains("already restored"), "{error}");
    assert!(path.exists());

    // The person changed their mind.
    quarantine.add(&path, None, &[]).unwrap();
    scanned(&events, &place.write("again.exe", "MALWARE"))
        .unwrap()
        .unwrap();
}

#[test]
fn what_arrives_while_stopped_is_scanned_at_the_next_start() {
    let place = Place::new();
    place.write("old", "1");
    let (watch, events) = place.watch();
    scanned(&events, &place.write("seen", "2"));
    drop(watch);
    let path = place.write("meanwhile", "3");
    let (watch, events) = start(place.options(), FAST, scan);
    watch.set_folders(vec![place.downloads.path().into()]);
    assert_eq!(watched(&events, place.downloads.path()), (0, 1));
    scanned(&events, &path);
    nothing_more(&events);
}

/// The memory of the watch is itself in the folder of the user.
#[test]
fn the_watch_does_not_react_to_itself_forever() {
    let place = Place::new();
    let options = Options {
        memory: Some(place.path("watched")),
        history: Some(History::new(place.path("history.jsonl"))),
        quarantine: Some(Quarantine::new(place.path("quarantine"))),
        hold: None,
    };
    let (watch, events) = start(options, FAST, scan);
    watch.set_folders(vec![place.downloads.path().into()]);
    watched(&events, place.downloads.path());
    place.write("bad.exe", "MALWARE");
    let quiet = || events.recv_timeout(FAST.quiet * 10).is_err();
    // The copy, the history, and the memory after each of them.
    assert!((0..12).any(|_| quiet()));
}

/// Some folders do not tell what changes.
#[test]
fn a_folder_is_compared_when_the_system_tells_nothing() {
    let place = Place::new();
    let root = place.downloads.path().to_owned();
    let watch_deaf = |compare_slow| {
        let pace = Pace {
            compare_slow,
            is_deaf: true,
            ..FAST
        };
        let (watch, events) = start(place.options(), pace, scan);
        watch.set_folders(vec![root.clone()]);
        match events.recv_timeout(LONG).unwrap() {
            Event::Watched { slow, .. } => assert!(slow.is_some()),
            other => panic!("{other:?}"),
        }
        (watch, events)
    };
    let (watch, events) = watch_deaf(FAST.compare_slow);
    scanned(&events, &place.write("one", "1"));
    drop(watch);

    // Too many changes at once: only this message tells it.
    let (watch, events) = watch_deaf(FAST.compare);
    let path = place.write("two", "2");
    nothing_more(&events);
    watch.inbox.tell(1, malyx_sys::Change::Lost);
    scanned(&events, &path);
    nothing_more(&events);
}

#[test]
fn a_folder_inside_another_one_is_watched_once() {
    let place = Place::new();
    let inside = place.path("inside");
    fs::create_dir(&inside).unwrap();
    let (watch, events) = start(place.options(), FAST, scan);
    let root = place.downloads.path().to_owned();
    watch.set_folders(vec![inside.clone(), root.clone(), root.clone()]);
    watched(&events, &root);
    fs::write(inside.join("file"), "content").unwrap();
    scanned(&events, &inside.join("file"));
    nothing_more(&events);
}

/// Plays the part of Windows, but nothing is given to new files.
#[derive(Clone, Default)]
struct Trial {
    places: Arc<std::sync::Mutex<HashMap<PathBuf, &'static str>>>,
    moved: Arc<std::sync::Mutex<Option<PathBuf>>>,
}

impl Trial {
    fn state(&self, place: &Path) -> &'static str {
        let places = self.places.lock().unwrap();
        places.get(place).copied().unwrap_or("free")
    }
}

impl Hold for Trial {
    fn hold_folder(&self, folder: &Path) -> std::io::Result<()> {
        self.hold_file(folder)
    }

    fn release_folder(&self, folder: &Path) -> std::io::Result<()> {
        self.allow_file(folder)
    }

    fn hold_file(&self, place: &Path) -> std::io::Result<()> {
        let mut places = self.places.lock().unwrap();
        places.entry(place.into()).or_insert("held");
        Ok(())
    }

    fn allow_file(&self, place: &Path) -> std::io::Result<()> {
        let mut places = self.places.lock().unwrap();
        if places.get(place) == Some(&"held") {
            places.remove(place);
        }
        Ok(())
    }

    fn refuse_file(&self, file: &Path) -> std::io::Result<()> {
        self.places.lock().unwrap().insert(file.into(), "refused");
        Ok(())
    }

    fn number(&self, _: &Path) -> Option<u64> {
        Some(7)
    }

    fn find(&self, _: &Path, number: u64) -> std::io::Result<PathBuf> {
        assert_eq!(number, 7);
        let moved = self.moved.lock().unwrap().clone();
        moved.ok_or(std::io::ErrorKind::NotFound.into())
    }
}

#[test]
fn nothing_starts_before_its_scan() {
    let place = Place::new();
    let old = place.write("old", "before");
    let system = Trial::default();
    let during = system.clone();
    let looked = move |path: &Path| {
        assert_eq!(during.state(path), "held", "{}", path.display());
        scan(path)
    };
    let hold = system.clone();
    let hold = |_: &_| Some(Box::new(hold) as _);
    let (watch, events) = start_with(place.options(), FAST, hold, looked);
    let root = place.downloads.path();
    watch.set_folders(vec![root.into()]);
    watched(&events, root);
    assert_eq!(system.state(root), "held");
    assert_eq!(system.state(&old), "free");

    let good = place.write("good.exe", "hello");
    scanned(&events, &good);
    assert_eq!(system.state(&good), "free");
    // Without the quarantine, it stays, and nobody can start it.
    let bad = place.write("bad.exe", "MALWARE");
    scanned(&events, &bad);
    assert_eq!(system.state(&bad), "refused");

    // The person decided.
    let quarantine = place.quarantine();
    let added = quarantine.add_malicious(&scan(&bad)).unwrap();
    // Permissions go away with the file.
    system.places.lock().unwrap().remove(&bad);
    quarantine.restore(&added.item.id, None).unwrap();
    scanned(&events, &bad);
    assert_eq!(system.state(&bad), "free");

    // A folder that comes from elsewhere has other permissions.
    let other = tempfile::tempdir().unwrap();
    fs::create_dir_all(other.path().join("a/b")).unwrap();
    fs::write(other.path().join("a/b/file"), "1").unwrap();
    fs::rename(other.path().join("a"), place.path("a")).unwrap();
    scanned(&events, &place.path("a").join("b").join("file"));
    let inside = place.path("a").join("b");
    assert_eq!(system.state(&inside), "held");

    watch.set_folders(vec![]);
    watch.set_folders(vec![other.path().into()]);
    watched(&events, other.path());
    assert_eq!(system.state(root), "free");
    assert_eq!(system.state(&inside), "free");
}

#[test]
fn a_file_that_leaves_before_its_scan_is_not_held_for_ever() {
    let place = Place::new();
    let elsewhere = tempfile::tempdir().unwrap();
    let new = elsewhere.path().join("setup.exe");
    fs::write(&new, "hello").unwrap();
    let system = Trial::default();
    *system.moved.lock().unwrap() = Some(new.clone());
    system.hold_file(&new).unwrap();
    let hold = system.clone();
    let hold = |_: &_| Some(Box::new(hold) as _);
    let (watch, events) = start_with(place.options(), FAST, hold, scan);
    watch.set_folders(vec![place.downloads.path().into()]);
    watched(&events, place.downloads.path());
    let old = place.write("setup.exe", "hello");
    while system.state(&old) == "free" {
        thread::sleep(Duration::from_millis(1));
    }
    fs::remove_file(&old).unwrap();
    scanned(&events, &new);
    assert_eq!(system.state(&new), "free");
}

#[test]
fn programs_come_first() {
    let place = Place::new();
    let other = tempfile::tempdir().unwrap();
    // Enough of them for the last ones to be seen well after the first ones.
    let mut names: Vec<_> = (0..2000).map(|number| format!("{number}.txt")).collect();
    names.extend(["c.EXE".to_owned(), "e.dll".to_owned()]);
    for name in &names {
        fs::write(other.path().join(name), name).unwrap();
    }
    let (_watch, events) = place.watch();
    fs::rename(other.path(), place.path("all")).unwrap();
    let mut order = vec![];
    while order.len() < 3 {
        match events.recv_timeout(LONG).unwrap() {
            Event::Scanned { report, .. } => order.push(report.path().to_owned()),
            other => panic!("{other:?}"),
        }
    }
    let programs: Vec<_> = order.iter().map(|path| is_program(path)).collect();
    assert_eq!(programs, [true, true, false], "{order:?}");
    fs::create_dir(other.path()).unwrap();
}

/// Windows cannot prevent the start of a script that another program reads.
#[test]
fn a_malicious_script_goes_away_before_it_is_complete() {
    let place = Place::new();
    let options = Options {
        quarantine: Some(place.quarantine()),
        ..place.options()
    };
    let slow = Pace {
        quiet: Duration::from_secs(5),
        ..FAST
    };
    let (watch, events) = start(options, slow, scan);
    watch.set_folders(vec![place.downloads.path().into()]);
    watched(&events, place.downloads.path());

    let time = Instant::now();
    // The others wait: they are held, or do nothing by themselves.
    for name in ["good.js", "bad.exe", "bad.txt"] {
        let is_bad = name.starts_with("bad");
        place.write(name, if is_bad { "MALWARE" } else { "hello" });
    }
    for name in ["bad.js", "BAD.VBS", "bad.msi"] {
        let path = place.write(name, "MALWARE");
        scanned(&events, &path).unwrap().unwrap();
        assert!(!path.exists());
    }
    // The browser still writes in it.
    let path = place.path("open.js");
    let mut file = fs::File::create(&path).unwrap();
    file.write_all(b"MALWARE").unwrap();
    nothing_more(&events);
    drop(file);
    scanned(&events, &path).unwrap().unwrap();
    assert!(time.elapsed() < slow.quiet, "{:?}", time.elapsed());
}

/// Otherwise, a folder with thousands of them would take twice as long.
#[test]
fn many_scripts_are_scanned_once() {
    let place = Place::new();
    let other = tempfile::tempdir().unwrap();
    for number in 0..300 {
        fs::write(other.path().join(format!("{number}.js")), "hello").unwrap();
    }
    let count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&count);
    let (watch, events) = start(place.options(), FAST, move |path| {
        counter.fetch_add(1, Ordering::Relaxed);
        scan(path)
    });
    watch.set_folders(vec![place.downloads.path().into()]);
    watched(&events, place.downloads.path());
    fs::rename(other.path(), place.path("all")).unwrap();
    for _ in 0..300 {
        let event = events.recv_timeout(LONG).unwrap();
        assert!(matches!(event, Event::Scanned { .. }), "{event:?}");
    }
    nothing_more(&events);
    assert_eq!(count.load(Ordering::Relaxed), 300);
    fs::create_dir(other.path()).unwrap();
}

/// The same, with the real permissions of Windows.
#[cfg(windows)]
#[test]
fn windows_refuses_to_start_what_is_not_scanned() {
    let place = Place::new();
    let program = std::env::var_os("SystemRoot").unwrap();
    let program = PathBuf::from(program).join("System32").join("whoami.exe");
    let program = fs::read(program).unwrap();
    let starts = |path: &Path| match std::process::Command::new(path).output() {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => false,
        Err(error) => panic!("{error}"),
    };
    let during = |path: &Path| {
        let is_started = std::process::Command::new(path).output().is_ok();
        assert!(!is_started, "{}", path.display());
        scan(path)
    };
    let (watch, events) = start_with(
        place.options(),
        FAST,
        |_| Some(Box::new(hold::Permissions)),
        during,
    );
    watch.set_folders(vec![place.downloads.path().into()]);
    watched(&events, place.downloads.path());
    for name in ["a.exe", "b.exe"] {
        let path = place.path(name);
        fs::write(&path, &program).unwrap();
        assert!(!starts(&path));
        scanned(&events, &path);
        assert!(starts(&path));
    }
    drop(watch);
    // A watch that ends does not know if there will be another one.
    let path = place.path("c.exe");
    fs::write(&path, &program).unwrap();
    assert!(!starts(&path));
    release(place.downloads.path());
    assert!(starts(&path));
}

/// What the link shows is somewhere else.
#[cfg(unix)]
#[test]
fn a_link_that_arrives_is_not_followed() {
    let place = Place::new();
    let other = tempfile::tempdir().unwrap();
    fs::write(other.path().join("elsewhere"), "1").unwrap();
    let (_watch, events) = place.watch();
    std::os::unix::fs::symlink(other.path(), place.path("link")).unwrap();
    std::os::unix::fs::symlink(other.path().join("elsewhere"), place.path("one")).unwrap();
    let last = place.write("last", "2");
    scanned(&events, &last);
    thread::sleep(FAST.quiet * 3);
    assert!(events.try_recv().is_err());
}
