//! The application: a window, and a process that watches folders in the
//! background. They are the same program, but never the same process.

#![forbid(unsafe_code)]
// Otherwise, a black window opens with the application.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod dialog;
mod letters;
mod pages;
mod paint;
mod style;
mod tasks;
#[cfg(test)]
mod tests;
mod text;
#[cfg(not(windows))]
mod theme;
mod widgets;
mod window;

use std::cell::Cell;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::Instant;

use anyhow::Context;
use malyx_service::{Background, End, Settings, data_folder, set_starts_at_login};

use app::Page;

/// Argument of the process that watches. `malyx-service` starts it.
const BACKGROUND: &str = "background";

/// Argument that opens the window on what was found.
const FOUND: &str = "--found";

/// Arguments that the installer uses: before it replaces this program, after,
/// and before it removes it.
const PAUSE: &str = "pause";
const RESUME: &str = "resume";
const UNINSTALL: &str = "uninstall";

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let first = arguments.first().and_then(|first| first.to_str());
    let result = match first {
        Some(tasks::WORKER) => malyx_worker::serve().context("the analysis process failed"),
        Some(BACKGROUND) => watch(),
        Some(FOUND) => window::open(Page::History, vec![]),
        Some(PAUSE) => background().and_then(|background| Ok(background.pause()?)),
        Some(RESUME) => resume(),
        Some(UNINSTALL) => uninstall(),
        _ => {
            // Files dropped on the icon of the application. The window may be in
            // another process, with another current folder.
            let paths = arguments.iter().map(PathBuf::from);
            let paths = paths.map(|path| std::path::absolute(&path).unwrap_or(path));
            window::open(Page::Scan, paths.collect())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tell(&format!("{error:#}"), first);
            ExitCode::FAILURE
        }
    }
}

fn background() -> anyhow::Result<Background> {
    let folder = data_folder().context("the folder of your applications was not found")?;
    Ok(Background::new(folder))
}

/// Starts again what the user had chosen.
fn resume() -> anyhow::Result<()> {
    let background = background()?;
    background.resume()?;
    if Settings::load(&background.settings())?.watch {
        let program = std::env::current_exe()?;
        // An older version may have been removed before.
        set_starts_at_login(&program, true)?;
        Background::start(&program)?;
    }
    Ok(())
}

/// Leaves nothing in the system. The quarantine and the choices of the user
/// stay: they cannot be found again.
fn uninstall() -> anyhow::Result<()> {
    let background = background()?;
    background.pause()?;
    set_starts_at_login(&std::env::current_exe()?, false)?;
    #[cfg(windows)]
    malyx_sys::forget_container()?;
    background.resume()?;
    Ok(())
}

/// Watches until the user chooses to stop.
fn watch() -> anyhow::Result<()> {
    let background = background()?;
    // Its file can be replaced later.
    let program = std::env::current_exe()?;
    let last = Cell::new(None::<Instant>);
    let end = background.run(tasks::start_scanner, || {
        // A window that is already open shows it by itself.
        let is_recent = last
            .get()
            .is_some_and(|time| time.elapsed() < window::PAUSE);
        if is_recent || background.is_locked("window") {
            return;
        }
        last.set(Some(Instant::now()));
        let child = Command::new(&program).arg(FOUND).spawn();
        // If it cannot open, what was found is still in the history.
        if let Ok(mut child) = child {
            std::thread::spawn(move || child.wait());
        }
    })?;
    if end == End::Replaced {
        Background::start(&program)?;
    }
    Ok(())
}

/// The last words of the program.
fn tell(problem: &str, process: Option<&str>) {
    eprintln!("malyx-app: {problem}");
    #[cfg(windows)]
    if !matches!(
        process,
        Some(tasks::WORKER | BACKGROUND | PAUSE | RESUME | UNINSTALL)
    ) {
        // Nobody sees the texts of a program that has no console.
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("Malyx")
            .set_description(problem)
            .show();
    }
    #[cfg(not(windows))]
    let _ = process;
}
