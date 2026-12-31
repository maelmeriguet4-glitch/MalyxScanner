//! `malyx update`: downloads the detections of the project, or takes them from
//! a file, checks them and installs them.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use anyhow::{Context, bail, ensure};
use malyx_update::{Update, date};
use malyx_worker::Detections;

/// A release of the project that always holds the last update.
const URL: &str = "https://github.com/maelmeriguet4-glitch/MalyxScanner/releases/download/detections/malyx.update";

/// Name of the file, in the data folder of the user.
const NAME: &str = "malyx.update";

/// Largest update, in bytes.
const SIZE: u64 = 128 * 1024 * 1024;

const DAY: u64 = 24 * 60 * 60;

/// Days after which users are told that their detections are old.
const OLD: u64 = 30;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Take the update from this file instead of downloading it.
    #[arg(long, value_name = "FILE")]
    from: Option<PathBuf>,
}

pub(crate) fn run(args: &Args) -> anyhow::Result<()> {
    let bytes = match &args.from {
        Some(path) => File::open(path)
            .map_err(Into::into)
            .and_then(read)
            .with_context(|| format!("cannot read {}", path.display()))?,
        None => {
            // Said first if there is nothing to do with it.
            Update::can_be_checked()?;
            download(URL, "=https")?
        }
    };
    let update = Update::open(bytes.clone()).context("the update was refused")?;
    let created = update.created();
    ensure!(
        created <= now() + DAY,
        "the update was refused: it was made on {}, which is in the future. Check the date of \
         this computer",
        date(created)
    );
    match installed() {
        Ok(Some(old)) if old.created() == created => {
            println!("Already up to date. Last update: {}.", date(created));
            return Ok(());
        }
        // Otherwise, an attacker could bring back an old update that does not
        // know their malware.
        Ok(Some(old)) if old.created() > created => bail!(
            "the update was refused: it was made on {}, before the one that is installed",
            date(created)
        ),
        Ok(_) => {}
        Err(_) => println!("The installed update was damaged. It is replaced."),
    }

    // Tried before it is installed, by the process that will use it.
    let (rules, known) = update.into_detections()?;
    let detections = Detections {
        rules,
        known: vec![known],
    };
    let scanner = crate::start(detections, Duration::from_secs(1))
        .context("the update was refused. It may need a newer version of Malyx")?;
    let path = path()?;
    install(&path, &bytes).with_context(|| format!("cannot write {}", path.display()))?;
    println!(
        "Updated. Made on: {}. Rules: {}. Known malware: {}.",
        date(created),
        scanner.rule_count(),
        scanner.known_count(),
    );
    Ok(())
}

/// The update installed on this computer. Its signature is checked each time.
pub(crate) fn installed() -> anyhow::Result<Option<Update>> {
    // Some automatic tasks run without any folder of their own.
    let Ok(path) = path() else { return Ok(None) };
    let open = || {
        let file = match File::open(&path) {
            Err(error) if is_missing(&error) => return Ok(None),
            file => file?,
        };
        Ok(Some(Update::open(read(file)?)?))
    };
    // Going on with the rules of the program would silently reduce protection.
    open().map_err(|error: anyhow::Error| {
        error.context(format!(
            "the update in {} cannot be used. Run `malyx update` again, or delete this file to \
             scan with the rules of the program",
            path.display()
        ))
    })
}

/// The file does not exist, nor maybe its folder.
fn is_missing(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

/// Advice to give when the last update is old.
pub(crate) fn age(created: u64) -> Option<String> {
    let days = now().saturating_sub(created) / DAY;
    (days > OLD).then(|| format!("It is {days} days old: run `malyx update`."))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

/// Where the update is installed.
fn path() -> anyhow::Result<PathBuf> {
    let folder = |name| {
        let path = PathBuf::from(std::env::var_os(name).unwrap_or_default());
        path.is_absolute().then_some(path)
    };
    let data = if cfg!(windows) {
        folder("LOCALAPPDATA")
    } else {
        folder("XDG_DATA_HOME").or_else(|| Some(folder("HOME")?.join(".local/share")))
    };
    let data = data.context("the folder of your applications was not found")?;
    Ok(data.join("malyx").join(NAME))
}

/// Replaces the file at once: a scan that starts now sees the old or the new.
fn install(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let folder = path.parent().context("no folder")?;
    fs::create_dir_all(folder)?;
    let new = folder.join(format!("{NAME}.{}", std::process::id()));
    let write = || {
        let mut file = File::create(&new)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&new, path)
    };
    write().inspect_err(|_| {
        // Nothing more can be done if this fails too.
        let _ = fs::remove_file(&new);
    })?;
    Ok(())
}

fn read(source: impl Read) -> anyhow::Result<Vec<u8>> {
    let mut bytes = vec![];
    source.take(SIZE + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= SIZE, "the file is too big");
    Ok(bytes)
}

/// Downloads with `curl`, which is part of Windows and of most Linux systems.
/// It knows the certificates and the proxy of the computer. The signature is
/// checked afterwards, so nothing depends on it.
fn download(url: &str, protocol: &str) -> anyhow::Result<Vec<u8>> {
    let mut curl = Command::new(curl())
        // Must come first: the settings of the user are not read.
        .arg("--disable")
        .args(["--fail", "--location", "--silent", "--show-error"])
        .args(["--proto", protocol, "--proto-redir", protocol])
        .args(["--connect-timeout", "30", "--max-time", "900"])
        .args(["--user-agent", "malyx", "--", url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .context("the program `curl` is needed to download the update")?;
    let output = curl.stdout.take().context("no output")?;
    // If this fails, curl stops too, because nobody listens to it any more.
    let bytes = read(output);
    let status = curl.wait()?;
    ensure!(
        status.success() || bytes.is_err(),
        "the update could not be downloaded from {url}"
    );
    bytes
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
            assert!(download(&server(vec![answer]), "=http").is_err());
        }
        // The real address only uses HTTPS.
        assert!(download(&server(vec![]), "=https").is_err());
        assert!(URL.starts_with("https://"));
    }

    #[test]
    fn only_old_updates_give_an_advice() {
        assert_eq!(age(now()), None);
        assert_eq!(age(now() + DAY), None);
        assert_eq!(age(now() - OLD * DAY), None);
        let advice = age(now() - 45 * DAY).unwrap();
        assert!(advice.contains("45 days"), "{advice}");
    }
}
