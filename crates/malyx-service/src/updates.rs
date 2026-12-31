//! The last rules and known malware of the project: downloads them, checks them
//! and installs them.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use malyx_rules::RuleSource;
use malyx_update::{Update, UpdateError, date};
use malyx_worker::{Detections, Scanner};

/// A release of the project that always holds the last update.
const URL: &str = "https://github.com/maelmeriguet4-glitch/MalyxScanner/releases/download/detections/malyx.update";

/// Name of the file, in the data folder of the user.
const NAME: &str = "malyx.update";

/// Largest update, in bytes.
const SIZE: u64 = 128 * 1024 * 1024;

const DAY: u64 = 24 * 60 * 60;

/// Days after which users are told that their detections are old.
const OLD: u64 = 30;

/// Why the update cannot be installed or used. What was installed before is
/// still there.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UpdateProblem {
    /// The user has no folder of their own.
    #[error("the folder of your applications was not found")]
    NoFolder,
    /// The file cannot be read.
    #[error("cannot read {}: {error}", .path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// The reason.
        error: io::Error,
    },
    /// This computer has no program to download it.
    #[error("the program `curl` is needed to download the update: {0}")]
    NoCurl(io::Error),
    /// The download failed.
    #[error("the update could not be downloaded from {URL} ({0})")]
    Download(String),
    /// It does not come from the project, or it is damaged.
    #[error("the update was refused: {0}")]
    Refused(#[from] UpdateError),
    /// Its date is in the future.
    #[error(
        "the update was refused: it was made on {}, which is in the future. Check the date of this \
         computer",
        date(*.0)
    )]
    Future(u64),
    /// An attacker could bring back an old update that does not know their malware.
    #[error(
        "the update was refused: it was made on {}, before the one that is installed",
        date(*.0)
    )]
    Older(u64),
    /// The process that must use it refused it.
    #[error("the update was refused. It may need a newer version of Malyx ({0})")]
    DoesNotWork(String),
    /// It cannot be saved.
    #[error("cannot write {}: {error}", .path.display())]
    Write {
        /// The file.
        path: PathBuf,
        /// The reason.
        error: io::Error,
    },
    /// The installed one is damaged. Going on with the rules of the program would
    /// silently reduce protection.
    #[error(
        "the update in {} cannot be used. Run `malyx update` again, or delete this file to scan \
         with the rules of the program ({reason})",
        .path.display()
    )]
    Damaged {
        /// The file.
        path: PathBuf,
        /// The problem.
        reason: String,
    },
}

/// The result of [`Updates::install`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installed {
    /// This one was already there.
    Already {
        /// When it was made, in seconds since 1970.
        created: u64,
    },
    /// It is used from now on.
    New {
        /// When it was made, in seconds since 1970.
        created: u64,
        /// Number of rules.
        rules: usize,
        /// Number of known malware.
        known: usize,
        /// The one that was there could not be read.
        was_damaged: bool,
    },
}

/// Where the last update is installed.
#[derive(Debug, Clone)]
pub struct Updates {
    file: PathBuf,
}

impl Updates {
    /// The updates of this user.
    pub fn of_user() -> Result<Self, UpdateProblem> {
        let folder = crate::data_folder().ok_or(UpdateProblem::NoFolder)?;
        Ok(Self::in_folder(&folder))
    }

    /// `folder` is where Malyx keeps what belongs to the user.
    pub fn in_folder(folder: &Path) -> Self {
        Self {
            file: folder.join(NAME),
        }
    }

    /// The file that is replaced by each update.
    pub fn file(&self) -> &Path {
        &self.file
    }

    /// The update installed on this computer. Its signature is checked each time.
    pub fn installed(&self) -> Result<Option<Update>, UpdateProblem> {
        let damaged = |reason: String| UpdateProblem::Damaged {
            path: self.file.clone(),
            reason,
        };
        let bytes = match File::open(&self.file).and_then(read) {
            Err(error) if is_missing(&error) => return Ok(None),
            bytes => bytes.map_err(|error| damaged(error.to_string()))?,
        };
        let update = Update::open(bytes).map_err(|error| damaged(error.to_string()))?;
        Ok(Some(update))
    }

    /// Installs an update. `start` uses it for real first, as a scan would.
    pub fn install(
        &self,
        bytes: &[u8],
        start: impl FnOnce(Detections) -> Result<Scanner, String>,
    ) -> Result<Installed, UpdateProblem> {
        let update = Update::open(bytes.to_vec())?;
        let created = update.created();
        if created > crate::now() + DAY {
            return Err(UpdateProblem::Future(created));
        }
        let was_damaged = match self.installed() {
            Ok(Some(old)) if old.created() == created => return Ok(Installed::Already { created }),
            Ok(Some(old)) if old.created() > created => return Err(UpdateProblem::Older(created)),
            installed => installed.is_err(),
        };
        let (rules, known) = update.into_detections()?;
        let known = vec![known];
        let scanner = start(Detections { rules, known }).map_err(UpdateProblem::DoesNotWork)?;
        self.write(bytes).map_err(|error| UpdateProblem::Write {
            path: self.file.clone(),
            error,
        })?;
        Ok(Installed::New {
            created,
            rules: scanner.rule_count(),
            known: scanner.known_count(),
            was_damaged,
        })
    }

    /// Replaces the file at once: a scan that starts now sees the old or the new.
    fn write(&self, bytes: &[u8]) -> io::Result<()> {
        if let Some(folder) = self.file.parent() {
            fs::create_dir_all(folder)?;
        }
        let new = self.file.with_extension(std::process::id().to_string());
        let write = || {
            let mut file = File::create(&new)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&new, &self.file)
        };
        write().inspect_err(|_| {
            // Nothing more can be done if this fails too.
            let _ = fs::remove_file(&new);
        })
    }

    /// Reads an update from a file.
    pub fn read(path: &Path) -> Result<Vec<u8>, UpdateProblem> {
        let bytes = File::open(path).and_then(read);
        bytes.map_err(|error| UpdateProblem::Read {
            path: path.to_owned(),
            error,
        })
    }

    /// Downloads the last update of the project. This is the only time when Malyx
    /// uses the network.
    pub fn download() -> Result<Vec<u8>, UpdateProblem> {
        download(URL, "=https")
    }

    /// What to compare the files with, and when the update was made. Without
    /// update, only the rules of the program are used.
    pub fn detections(&self) -> Result<(Detections, Option<u64>), UpdateProblem> {
        let Some(update) = self.installed()? else {
            return Ok((Self::builtin(), None));
        };
        let created = update.created();
        let (rules, known) = update.into_detections()?;
        let known = vec![known];
        Ok((Detections { rules, known }, Some(created)))
    }

    /// The rules of the program.
    pub fn builtin() -> Detections {
        Detections {
            rules: RuleSource::Builtin,
            known: vec![],
        }
    }

    /// Number of days since the update, if this is too long.
    pub fn is_old(created: u64) -> Option<u64> {
        let days = crate::now().saturating_sub(created) / DAY;
        (days > OLD).then_some(days)
    }
}

/// The file does not exist, nor maybe its folder.
fn is_missing(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

fn read(source: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = vec![];
    source.take(SIZE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > SIZE {
        return Err(io::Error::other("the file is too big"));
    }
    Ok(bytes)
}

/// Downloads with `curl`, which is part of Windows and of most Linux systems.
/// It knows the certificates and the proxy of the computer. The signature is
/// checked afterwards, so nothing depends on it.
fn download(url: &str, protocol: &str) -> Result<Vec<u8>, UpdateProblem> {
    let failed = |error: io::Error| UpdateProblem::Download(error.to_string());
    let mut command = Command::new(curl());
    command
        // Must come first: the settings of the user are not read.
        .arg("--disable")
        .args(["--fail", "--location", "--silent", "--show-error"])
        .args(["--proto", protocol, "--proto-redir", protocol])
        .args(["--connect-timeout", "30", "--max-time", "900"])
        .args(["--user-agent", "malyx", "--", url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Otherwise, a black window appears above the application.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
    let mut curl = command.spawn().map_err(UpdateProblem::NoCurl)?;
    // If reading fails, curl stops too, because nobody listens to it any more.
    let bytes = curl.stdout.take().map_or(Ok(vec![]), read);
    let output = curl.wait_with_output().map_err(failed)?;
    if output.status.success() || bytes.is_err() {
        return bytes.map_err(failed);
    }
    // One short line, such as `curl: (6) Could not resolve host`.
    let reason = String::from_utf8_lossy(&output.stderr);
    Err(UpdateProblem::Download(reason.trim().into()))
}

/// On Windows, the one of the system: another program could have the same name.
fn curl() -> OsString {
    match std::env::var_os("SystemRoot") {
        Some(system) if cfg!(windows) => Path::new(&system).join("System32\\curl.exe").into(),
        _ => "curl".into(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    /// Answers once to each of `answers`, and gives the address.
    fn server(answers: Vec<Vec<u8>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                while !lines.next().unwrap().unwrap().is_empty() {}
                stream.write_all(&answer).unwrap();
            }
        });
        format!("http://{address}/")
    }

    #[test]
    fn a_download_follows_redirections() {
        let bytes: Vec<u8> = (0..=255).cycle().take(3_000_000).collect();
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", bytes.len());
        let place = server(vec![[head.as_bytes(), &bytes].concat()]);
        let moved = format!("HTTP/1.1 302 Found\r\nLocation: {place}\r\nContent-Length: 0\r\n\r\n");
        let first = server(vec![moved.into()]);
        assert_eq!(download(&first, "=http").unwrap(), bytes);
    }

    #[test]
    fn a_failed_download_is_an_error() {
        let missing = b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nhello".to_vec();
        let cut = b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nhello".to_vec();
        for answer in [missing, cut] {
            let error = download(&server(vec![answer]), "=http").unwrap_err();
            assert!(error.to_string().contains("curl: ("), "{error}");
        }
        // The real address only uses HTTPS.
        assert!(download(&server(vec![]), "=https").is_err());
        assert!(URL.starts_with("https://"));
    }

    #[test]
    fn only_old_updates_are_old() {
        let now = crate::now();
        for created in [now, now + DAY, now - OLD * DAY] {
            assert_eq!(Updates::is_old(created), None);
        }
        assert_eq!(Updates::is_old(now - 45 * DAY), Some(45));
    }
}
