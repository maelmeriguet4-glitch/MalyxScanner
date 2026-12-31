//! Windows of the system: choosing files, showing a folder.

use std::path::{Path, PathBuf};

/// Why the user chooses files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    ScanFiles,
    ScanFolder,
    Watch,
    Update,
}

/// This computer has no program for this.
#[derive(Debug)]
pub(crate) struct Missing;

/// Waits for the choice. An empty list means that the user gave up.
#[cfg(windows)]
pub(crate) fn choose(purpose: Purpose) -> Result<Vec<PathBuf>, Missing> {
    let dialog = rfd::FileDialog::new();
    let chosen = match purpose {
        Purpose::ScanFiles => dialog.pick_files(),
        Purpose::Update => dialog.pick_file().map(|file| vec![file]),
        Purpose::ScanFolder | Purpose::Watch => dialog.pick_folder().map(|folder| vec![folder]),
    };
    Ok(chosen.unwrap_or_default())
}

/// Waits for the choice. An empty list means that the user gave up.
///
/// Each desktop has its own program for this.
#[cfg(not(windows))]
pub(crate) fn choose(purpose: Purpose) -> Result<Vec<PathBuf>, Missing> {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStrExt;
    use std::process::{Command, Stdio};

    let mut zenity: Vec<OsString> = vec!["--file-selection".into()];
    let mut kdialog: Vec<OsString> = vec![];
    match purpose {
        Purpose::ScanFiles => {
            zenity.extend(["--multiple", "--separator=\n"].map(Into::into));
            let files = ["--multiple", "--separate-output", "--getopenfilename"];
            kdialog.extend(files.map(Into::into));
        }
        Purpose::Update => kdialog.push("--getopenfilename".into()),
        Purpose::ScanFolder | Purpose::Watch => {
            zenity.push("--directory".into());
            kdialog.push("--getexistingdirectory".into());
        }
    }
    let is_kde = std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|name| name.contains("KDE"));
    let mut programs = [("zenity", zenity), ("kdialog", kdialog)];
    if is_kde {
        programs.reverse();
    }
    for (program, arguments) in programs {
        let output = Command::new(program)
            .args(arguments)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        let Ok(output) = output else {
            continue;
        };
        let paths = split(&output.stdout);
        let paths = paths
            .into_iter()
            .map(|path| OsStr::from_bytes(&path).into());
        return Ok(paths.collect());
    }
    Err(Missing)
}

/// One path per line. As each one starts with `/`, a name that holds a new line
/// is not cut.
#[cfg(not(windows))]
fn split(output: &[u8]) -> Vec<Vec<u8>> {
    let mut paths: Vec<Vec<u8>> = vec![];
    let output = output.strip_suffix(b"\n").unwrap_or(output);
    for line in output.split(|byte| *byte == b'\n') {
        match paths.last_mut() {
            Some(last) if !line.starts_with(b"/") => {
                last.push(b'\n');
                last.extend(line);
            }
            _ => paths.push(line.to_vec()),
        }
    }
    paths.retain(|path| path.starts_with(b"/"));
    paths
}

/// Opens the folder that holds this file. The file itself is never opened.
pub(crate) fn show_in_folder(path: &Path) {
    use std::process::Command;

    #[cfg(windows)]
    let command = {
        use std::os::windows::process::CommandExt;
        // This program does not read its arguments like the others. A name
        // cannot hold quotation marks.
        let mut select = std::ffi::OsString::from("/select,\"");
        select.push(path);
        select.push("\"");
        let mut command = Command::new("explorer.exe");
        command.raw_arg(select);
        command
    };
    #[cfg(not(windows))]
    let command = {
        let mut command = Command::new("xdg-open");
        command.arg(path.parent().unwrap_or(path));
        command
    };
    let mut command = command;
    // The user sees that nothing opens.
    if let Ok(mut child) = command.spawn() {
        let _ = child.wait();
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn answers_are_cut_in_the_right_places() {
        let cut = |text: &str| -> Vec<String> {
            let paths = split(text.as_bytes()).into_iter();
            paths.map(|p| String::from_utf8(p).unwrap()).collect()
        };
        assert_eq!(cut(""), Vec::<String>::new());
        assert_eq!(cut("/a\n"), ["/a"]);
        assert_eq!(cut("/a\n/b c\n/d\ne\n"), ["/a", "/b c", "/d\ne"]);
    }
}
