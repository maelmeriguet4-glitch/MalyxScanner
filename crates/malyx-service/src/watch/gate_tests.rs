//! The watch, with a service that asks nothing by itself. The real one has its own
//! tests, which need the rights of the system.

use std::collections::VecDeque;
use std::os::unix::fs::symlink;

use malyx_sys::guard::{Entrance, Line, Word};

use super::super::gate::{Gate, Scan};
use super::*;

/// Plays the part of `malyx-guard`.
struct Service {
    line: Line,
    /// The folders that the watch gave, in order.
    folders: VecDeque<PathBuf>,
    number: u64,
}

impl Service {
    fn meet(entrance: &Entrance) -> Self {
        Self {
            line: entrance.accept().unwrap().0,
            folders: VecDeque::new(),
            number: 0,
        }
    }

    /// Accepts folders until this one.
    fn wait_for(&mut self, folder: &Path) {
        while self.folders.back().is_none_or(|last| last != folder) {
            let message = self.line.receive().unwrap().unwrap();
            self.accept(&message);
        }
    }

    fn wait_for_again(&mut self, folder: &Path) {
        self.folders.clear();
        self.wait_for(folder);
    }

    fn accept(&mut self, message: &malyx_sys::guard::Message) {
        assert_eq!(message.word, Word::Watch);
        let place = place_of(message.file.as_ref().unwrap());
        self.folders.push_back(place);
        self.line.send(Word::Done, message.number, None).unwrap();
    }

    /// Someone starts this file. Can they?
    fn start(&mut self, path: &Path) -> bool {
        self.number += 1;
        let file = fs::File::open(path).unwrap();
        self.line.send(Word::Ask, self.number, Some(&file)).unwrap();
        loop {
            let message = self.line.receive().unwrap().unwrap();
            if message.word == Word::Watch {
                self.accept(&message);
                continue;
            }
            assert_eq!(message.number, self.number);
            return message.word == Word::Allow;
        }
    }
}

fn place_of(file: &fs::File) -> PathBuf {
    use std::os::fd::AsRawFd;
    fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap()
}

/// Never finishes to look at a file, so that only the starts matter.
const SLOW: Pace = Pace {
    quiet: Duration::from_secs(3600),
    ..FAST
};

/// A watch that asks the service at this place, and the scans that starts need.
fn guarded(
    place: &Place,
    pace: Pace,
    entrance: &Path,
) -> (Watch, Receiver<Event>, Receiver<PathBuf>) {
    let (sender, scans) = mpsc::channel();
    let prepare = move || {
        let sender = sender.clone();
        let scan: Scan = Box::new(move |file, path| {
            assert_eq!(fs::canonicalize(path).unwrap(), place_of(file));
            sender.send(path.to_owned()).unwrap();
            scan(path)
        });
        Some(scan)
    };
    let (trusted, entrance) = (place.quarantine(), entrance.to_owned());
    let hold = move |inbox: &Arc<Inbox>| {
        let gate = Gate::new(&entrance, Box::new(prepare), trusted, inbox).unwrap();
        Some(Box::new(gate) as Box<dyn Hold>)
    };
    let (watch, events) = start_with(place.options(), pace, hold, scan);
    (watch, events, scans)
}

#[test]
fn a_file_waits_for_its_scan_to_start() {
    let place = Place::new();
    let old = place.write("old", "before");
    let old_bad = place.write("old-bad", "MALWARE 1");
    fs::create_dir(place.path("inside")).unwrap();
    let entrance_place = place.data.path().join("guard");
    let entrance = Entrance::open(&entrance_place).unwrap();
    let (watch, events, scans) = guarded(&place, SLOW, &entrance_place);
    let mut service = Service::meet(&entrance);
    let root = place.downloads.path();
    watch.set_folders(vec![root.into()]);
    service.wait_for(&place.path("inside"));
    watched(&events, root);

    let good = place.write("good", "hello");
    assert!(service.start(&good));
    scanned(&events, &good);
    let bad = place.write("bad", "MALWARE 2");
    assert!(!service.start(&bad));
    scanned(&events, &bad);
    // An old file is scanned too, and only a danger is told.
    assert!(service.start(&old));
    assert!(!service.start(&old_bad));
    scanned(&events, &old_bad);
    // Nothing is scanned twice.
    for _ in 0..3 {
        assert!(service.start(&good) && service.start(&old));
        assert!(!service.start(&bad) && !service.start(&old_bad));
    }
    let done: Vec<PathBuf> = scans.try_iter().collect();
    assert_eq!(done, [good.clone(), bad.clone(), old, old_bad]);
    assert!(events.try_recv().is_err());

    // The person decided.
    let quarantine = place.quarantine();
    let added = quarantine.add_malicious(&scan(&bad)).unwrap();
    quarantine.restore(&added.item.id, None).unwrap();
    assert!(service.start(&bad));

    // What changed is another file.
    fs::write(&good, "MALWARE 3").unwrap();
    assert!(!service.start(&good));

    fs::create_dir(place.path("new")).unwrap();
    service.wait_for(&place.path("new"));
}

#[test]
fn a_file_that_the_watch_scanned_starts_at_once() {
    let place = Place::new();
    let entrance_place = place.data.path().join("guard");
    let entrance = Entrance::open(&entrance_place).unwrap();
    let (watch, events, scans) = guarded(&place, FAST, &entrance_place);
    let mut service = Service::meet(&entrance);
    let root = place.downloads.path();
    watch.set_folders(vec![root.into()]);
    service.wait_for(root);
    // Each folder is given twice: first alone, to know if this is possible.
    service.wait_for_again(root);
    watched(&events, root);
    let good = place.write("good", "hello");
    scanned(&events, &good);
    let bad = place.write("bad", "MALWARE");
    scanned(&events, &bad);
    assert!(service.start(&good));
    assert!(!service.start(&bad));
    assert!(scans.try_recv().is_err());
}

#[test]
fn a_folder_that_is_a_link_keeps_its_name() {
    let place = Place::new();
    let entrance_place = place.data.path().join("guard");
    let entrance = Entrance::open(&entrance_place).unwrap();
    let (watch, events, _scans) = guarded(&place, SLOW, &entrance_place);
    let mut service = Service::meet(&entrance);
    let link = place.data.path().join("link");
    symlink(place.downloads.path(), &link).unwrap();
    watch.set_folders(vec![link.clone()]);
    service.wait_for(place.downloads.path());
    service.wait_for_again(place.downloads.path());
    watched(&events, &link);
    let bad = place.write("bad", "MALWARE");
    assert!(!service.start(&bad));
    scanned(&events, &link.join("bad"));
}

#[test]
fn the_service_can_start_later_or_stop() {
    let place = Place::new();
    let entrance_place = place.data.path().join("guard");
    let (watch, events, _scans) = guarded(&place, FAST, &entrance_place);
    let root = place.downloads.path();
    watch.set_folders(vec![root.into()]);
    let not_held = || match events.recv_timeout(LONG).unwrap() {
        Event::Watched { not_held, .. } => not_held,
        other => panic!("{other:?}"),
    };
    assert!(not_held().unwrap().contains("does not run"));
    for _ in 0..2 {
        let entrance = Entrance::open(&entrance_place).unwrap();
        let mut service = Service::meet(&entrance);
        service.wait_for(root);
        service.wait_for_again(root);
        assert_eq!(not_held(), None);
        fs::remove_file(&entrance_place).unwrap();
        drop((service, entrance));
        assert!(not_held().is_some());
    }
}
