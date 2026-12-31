//! Uses the real window, like a person. This needs a screen, and moves the
//! mouse: `cargo test -p malyx-app --test window -- --ignored`.
//!
//! With `MALYX_SCREENS`, the images of the screen are kept in this folder.

#![allow(clippy::unwrap_used)] // Helpers of a test file are tests too.

#[cfg_attr(windows, path = "window/windows.rs")]
#[cfg_attr(not(windows), path = "window/linux.rs")]
mod screen;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use malyx_service::{Background, Quarantine, Settings};
use screen::Screen;

/// The drawing of a malicious file, in the light and in the dark.
const RED: [u8; 3] = [0xB3, 0x30, 0x1F];
/// The band at the top, when the protection is on, and when it is not.
const GREEN: [u8; 3] = [0x1C, 0x6B, 0x4A];
const YELLOW: [u8; 3] = [0xEF, 0xB6, 0x2E];

/// The colours of the screen, as red, green and blue.
struct Picture {
    width: usize,
    pixels: Vec<[u8; 3]>,
}

impl Picture {
    fn count(&self, color: [u8; 3]) -> usize {
        self.pixels.iter().filter(|pixel| **pixel == color).count()
    }

    fn save(&self, name: &str) {
        let Some(folder) = std::env::var_os("MALYX_SCREENS") else {
            return;
        };
        let height = self.pixels.len() / self.width;
        let mut image = format!("P6\n{} {height}\n255\n", self.width).into_bytes();
        image.extend(self.pixels.as_flattened());
        fs::write(Path::new(&folder).join(format!("{name}.ppm")), image).unwrap();
    }
}

struct Window {
    folder: tempfile::TempDir,
    process: Child,
    screen: Screen,
}

/// See `background.rs`.
fn eicar() -> String {
    let first = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-";
    format!("{first}STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
}

fn command(folder: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_malyx-app"));
    command
        .env("LOCALAPPDATA", folder)
        .env("XDG_DATA_HOME", folder);
    command
}

fn wait(what: &str, mut is_done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_done() {
        assert!(start.elapsed() < Duration::from_secs(60), "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl Window {
    fn open(folder: tempfile::TempDir, paths: &[&Path]) -> Self {
        let process = command(folder.path()).args(paths).spawn().unwrap();
        let screen = Screen::of(process.id());
        let window = Self {
            folder,
            process,
            screen,
        };
        window.wait("the window is empty", |picture| {
            picture.count(GREEN).max(picture.count(YELLOW)) > 10_000
        });
        window
    }

    fn wait(&self, what: &str, is_done: impl Fn(&Picture) -> bool) {
        wait(what, || {
            let picture = self.screen.look();
            let is_done = is_done(&picture);
            if is_done {
                picture.save(&what.replace(' ', "-"));
            } else {
                picture.save("last");
            }
            is_done
        });
    }

    /// Regression 21: it always closes, and at once.
    fn close(mut self) -> tempfile::TempDir {
        let start = Instant::now();
        self.screen.close();
        wait("the window does not close", || {
            self.process.try_wait().unwrap().is_some()
        });
        assert!(start.elapsed() < Duration::from_secs(10));
        assert!(self.process.wait().unwrap().success());
        self.folder
    }

    fn file(&self, name: &str, content: &str) -> PathBuf {
        let file = self.folder.path().join(name);
        fs::write(&file, content).unwrap();
        file
    }
}

#[test]
#[ignore = "needs a screen"]
fn an_installer_closes_the_window() {
    let mut window = Window::open(tempfile::tempdir().unwrap(), &[]);
    let pause = command(window.folder.path()).arg("pause").status().unwrap();
    assert!(pause.success());
    assert!(window.process.wait().unwrap().success());
    // Opening it again ends the pause.
    Window::open(window.folder, &[]).close();
}

/// The drawing of the verdict appears.
fn is_malicious(picture: &Picture) -> bool {
    picture.count(RED) > 50
}

#[test]
#[ignore = "needs a screen"]
fn the_window_scans_what_is_dropped_and_closes_after_an_alert() {
    let window = Window::open(tempfile::tempdir().unwrap(), &[]);
    assert!(!is_malicious(&window.screen.look()));
    // Regression 22.
    let file = window.file("dropped é.com", &eicar());
    window.screen.drop_file(&file);
    window.wait("the dropped file is not scanned", is_malicious);
    window.close();
}

#[test]
#[ignore = "needs a screen"]
fn the_window_closes_during_a_scan() {
    let programs = if cfg!(windows) {
        r"C:\Windows\System32"
    } else {
        "/usr"
    };
    let window = Window::open(tempfile::tempdir().unwrap(), &[Path::new(programs)]);
    std::thread::sleep(Duration::from_secs(2));
    window.close();
}

#[test]
#[ignore = "needs a screen"]
fn a_second_window_never_opens() {
    let window = Window::open(tempfile::tempdir().unwrap(), &[]);
    let file = window.file("asked.com", &eicar());
    let mut second = command(window.folder.path()).arg(&file).spawn().unwrap();
    wait("the second process does not stop", || {
        second.try_wait().unwrap().is_some()
    });
    window.wait("the asked file is not scanned", is_malicious);
    window.close();
}

#[test]
#[ignore = "needs a screen"]
fn what_is_found_without_a_window_opens_one() {
    let folder = tempfile::tempdir().unwrap();
    let watched = folder.path().join("watched");
    fs::create_dir(&watched).unwrap();
    let background = Background::new(folder.path().join("malyx"));
    let mut settings = Settings {
        watch: true,
        folders: vec![watched.clone()],
        ..Settings::default()
    };
    settings.save(&background.settings()).unwrap();
    // The window starts the watch, which survives it.
    let window = Window::open(folder, &[]);
    let is_watched = || {
        let status = background.status();
        status.is_some_and(|status| !status.folders.is_empty())
    };
    wait("nothing is watched", is_watched);
    let folder = window.close();
    assert!(!background.is_locked("window"));

    fs::write(watched.join("a.com"), eicar()).unwrap();
    wait("no window opens", || background.is_locked("window"));
    let quarantine = Quarantine::new(folder.path().join("malyx").join("quarantine"));
    assert_eq!(quarantine.list().unwrap().len(), 1);
    let screen = Screen::named("Malyx");
    wait("the alert is not shown", || is_malicious(&screen.look()));
    screen.look().save("alert");
    screen.close();
    wait("the alert does not close", || {
        !background.is_locked("window")
    });

    settings.watch = false;
    settings.save(&background.settings()).unwrap();
    wait("the watch does not stop", || {
        !background.is_locked("background")
    });
}
