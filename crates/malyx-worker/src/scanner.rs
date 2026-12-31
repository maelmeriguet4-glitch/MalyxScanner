use std::fs::{self, File, Metadata};
use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use malyx_core::{Coverage, Evidence, Gap, Report, Signature, Strength};
use malyx_known::Known;
use malyx_rules::RuleSource;
use malyx_sys::{Isolation, WorkerProcess};

use crate::engine::{Analysis, unreadable};
use crate::protocol::{
    ANSWER_LIMIT, Answer, Attempts, Forbidden, Request, receive, send, send_bytes,
};
use crate::server::attempt;

/// Time given to the worker to start and to prepare its rules.
const START_LIMIT: Duration = Duration::from_secs(120);

/// Time given to the worker for everything but the rules, whatever the file.
const BASE_LIMIT: Duration = Duration::from_secs(30);

/// Slowest disk that is still waited for, in bytes per second.
const SLOWEST_DISK: u64 = 5_000_000;

/// The scan cannot start at all.
#[derive(Debug)]
pub struct StartError(String);

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StartError {}

/// What the files are compared with.
#[derive(Debug, Clone)]
pub struct Detections {
    /// Rules, applied to the content.
    pub rules: RuleSource,
    /// Lists of known malware. The first one that has a file decides.
    pub known: Vec<Known>,
}

/// Scans files one after another, in a separate process with no rights.
///
/// If a file makes that process fail, only its own result is lost: the next
/// file gets a new process.
pub struct Scanner {
    program: PathBuf,
    argument: &'static str,
    detections: Detections,
    limit: Duration,
    worker: Option<Worker>,
    rule_count: usize,
    isolation: Isolation,
}

impl Scanner {
    /// Starts the worker process: `program` followed by `argument`, which must
    /// call [`crate::serve`]. `limit` is the time allowed for the rules, per
    /// file.
    pub fn start(
        program: PathBuf,
        argument: &'static str,
        detections: Detections,
        limit: Duration,
    ) -> Result<Self, StartError> {
        let (worker, rule_count, isolation) =
            Worker::start(&program, argument, &detections, limit)?;
        Ok(Self {
            program,
            argument,
            detections,
            limit,
            worker: Some(worker),
            rule_count,
            isolation,
        })
    }

    /// Number of rules that are applied to each file.
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Number of known malware.
    pub fn known_count(&self) -> usize {
        self.detections.known.iter().map(Known::len).sum()
    }

    /// How the worker process is restricted.
    pub fn isolation(&self) -> &Isolation {
        &self.isolation
    }

    /// Scans one file. Never fails: a problem becomes a gap in the coverage,
    /// so it can never be mistaken for a file without threat.
    pub fn scan(&mut self, path: &Path) -> Report {
        // Checked before opening: opening some devices has effects.
        let file = match fs::metadata(path) {
            Ok(metadata) if !metadata.is_file() => Err(Gap::NotARegularFile),
            Ok(_) => malyx_sys::open(path).map_err(unreadable),
            Err(error) => Err(unreadable(error)),
        };
        match file {
            Ok(file) => self.scan_file(&file, path),
            Err(gap) => self.failed(path, fs::metadata(path), gap),
        }
    }

    /// The same as [`Scanner::scan`], for a file that is already open: what is
    /// there now can be another one.
    pub fn scan_file(&mut self, file: &File, path: &Path) -> Report {
        let result = self.try_scan(file, path);
        result.unwrap_or_else(|gap| self.failed(path, file.metadata(), gap))
    }

    fn failed(&self, path: &Path, metadata: io::Result<Metadata>, gap: Gap) -> Report {
        let size = metadata.map_or(0, |m| m.len());
        let coverage = Coverage::new(size, 0, self.rule_count, vec![gap]);
        Report::new(path.to_owned(), None, None, vec![], coverage)
    }

    /// Everything uses this one file, so replacing it under the same name cannot
    /// make two steps look at different contents.
    fn try_scan(&mut self, file: &File, path: &Path) -> Result<Report, Gap> {
        let before = file.metadata().map_err(unreadable)?;
        if !before.is_file() {
            return Err(Gap::NotARegularFile);
        }

        let Analysis {
            bytes_read,
            bytes_scanned,
            files_inside,
            sha256,
            file_type,
            evidence: found,
            mut gaps,
        } = self.analyse(file, before.len())?;

        let mut evidence = malyx_formats::suspicious_name(path, Some(&file_type));
        let signature = file_type
            .executable
            .then(|| malyx_sys::signature(file, path))
            .flatten();
        if signature == Some(Signature::Altered) {
            evidence.push(Evidence {
                id: "malyx/altered-signature".into(),
                strength: Strength::Hint,
                summary: "This program was modified after its publisher signed it.".into(),
                inside: None,
            });
        }
        evidence.extend(found);

        if !same_state(&before, &file.metadata().map_err(unreadable)?) {
            gaps.push(Gap::ChangedDuringScan);
        }
        let size = bytes_read.max(before.len());
        let coverage = Coverage::new(size, bytes_scanned, self.rule_count, gaps)
            .with_files_inside(files_inside);
        Ok(Report::new(
            path.to_owned(),
            Some(sha256),
            Some(file_type),
            evidence,
            coverage,
        )
        .with_signature(signature))
    }

    fn analyse(&mut self, file: &File, size: u64) -> Result<Analysis, Gap> {
        let limit = self.limit + BASE_LIMIT + Duration::from_secs(size / SLOWEST_DISK);
        let answer = self.exchange(&Request::Scan { size }, Some(file), limit);
        match answer.map_err(|reason| Gap::WorkerStopped { reason })? {
            Answer::Scanned(result) => *result,
            _ => Err(self.unexpected_answer()),
        }
    }

    /// Asks the worker to do what must be impossible, on this very computer.
    pub fn test_isolation(&mut self) -> io::Result<Attempts> {
        let folder = std::env::temp_dir().join(format!("malyx-self-test-{}", std::process::id()));
        fs::create_dir(&folder)?;
        let result = self.try_isolation(&folder);
        fs::remove_dir_all(&folder)?;
        result
    }

    fn try_isolation(&mut self, folder: &Path) -> io::Result<Attempts> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let read = folder.join("readable.txt");
        fs::write(&read, "any program of this user can read this")?;
        let forbidden = Forbidden {
            read,
            create: folder.join("created.txt"),
            port: listener.local_addr()?.port(),
            program: self.program.clone(),
        };
        // A refusal proves nothing unless the same thing works from here.
        let control = attempt(&forbidden);
        if control != Attempts::all(true) {
            return Err(io::Error::other(format!(
                "this computer refuses it even without isolation: {control:?}"
            )));
        }
        fs::remove_file(&forbidden.create)?;
        match self.exchange(&Request::Attempt(forbidden), None, BASE_LIMIT) {
            Ok(Answer::Attempted(attempts)) => Ok(attempts),
            Ok(_) => Err(io::Error::other("unexpected answer")),
            Err(reason) => Err(io::Error::other(reason)),
        }
    }

    /// Sends a request to the worker, started again if the last file stopped
    /// it. A worker that fails is never used again.
    fn exchange(
        &mut self,
        request: &Request,
        file: Option<&File>,
        limit: Duration,
    ) -> Result<Answer, String> {
        let worker = match self.worker.take() {
            Some(worker) => worker,
            None => {
                Worker::start(&self.program, self.argument, &self.detections, self.limit)
                    .map_err(|error| error.0)?
                    .0
            }
        };
        let (worker, answer) = worker.exchange(request, file, limit)?;
        self.worker = Some(worker);
        Ok(answer)
    }

    /// The worker does not follow the rules of the conversation, so nothing
    /// that it says can be believed any more.
    fn unexpected_answer(&mut self) -> Gap {
        if let Some(worker) = self.worker.take() {
            worker.process.end(true);
        }
        Gap::WorkerStopped {
            reason: "unexpected answer".into(),
        }
    }
}

/// A running worker process.
struct Worker {
    process: WorkerProcess,
    /// Filled by a thread, because reading cannot be given a time limit.
    answers: Receiver<io::Result<Answer>>,
}

impl Worker {
    fn start(
        program: &Path,
        argument: &str,
        detections: &Detections,
        limit: Duration,
    ) -> Result<(Self, usize, Isolation), StartError> {
        let cannot = |error: io::Error| {
            StartError(format!(
                "the analysis process could not be started: {error}"
            ))
        };
        let process = WorkerProcess::spawn(program, argument).map_err(cannot)?;
        let mut reader = process.reader().map_err(cannot)?;
        let (sender, answers) = mpsc::channel();
        thread::spawn(move || {
            loop {
                let answer = receive(&mut reader, ANSWER_LIMIT);
                let last = answer.is_err();
                if sender.send(answer).is_err() || last {
                    break;
                }
            }
        });

        let request = Request::Load {
            rules: detections.rules.clone(),
            known: detections.known.iter().map(Known::is_trusted).collect(),
            limit_ms: u64::try_from(limit.as_millis()).unwrap_or(u64::MAX),
        };
        let worker = Self { process, answers };
        let (worker, answer) = worker
            .exchange_with(&request, START_LIMIT, |process| {
                let mut known = detections.known.iter();
                known.try_for_each(|list| send_bytes(process.writer(), list.as_bytes()))
            })
            .map_err(StartError)?;
        match answer {
            Answer::Ready { rules, isolation } => Ok((worker, rules, isolation)),
            Answer::CannotStart { reason } => Err(StartError(reason)),
            _ => Err(StartError("unexpected answer".into())),
        }
    }

    /// Gives the worker back only if it is still usable. Otherwise, it is
    /// stopped, and the error tells why.
    fn exchange(
        self,
        request: &Request,
        file: Option<&File>,
        limit: Duration,
    ) -> Result<(Self, Answer), String> {
        self.exchange_with(request, limit, |process| {
            file.map_or(Ok(()), |file| process.send_file(file))
        })
    }

    /// `more` sends what follows the request.
    fn exchange_with(
        self,
        request: &Request,
        limit: Duration,
        more: impl FnOnce(&WorkerProcess) -> io::Result<()>,
    ) -> Result<(Self, Answer), String> {
        // A worker that has just stopped may already have said why, so a
        // failure to write is not the end: reading decides.
        let sent = send(self.process.writer(), request).and_then(|()| more(&self.process));
        match self.answers.recv_timeout(limit) {
            Ok(Ok(answer)) => Ok((self, answer)),
            Err(RecvTimeoutError::Timeout) => {
                self.process.end(true);
                Err(format!("no answer after {} s", limit.as_secs()))
            }
            Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidData => {
                self.process.end(true);
                Err(format!("invalid answer: {error}"))
            }
            Ok(Err(_)) | Err(RecvTimeoutError::Disconnected) => {
                let end = self.process.end(false);
                Err(match sent {
                    Ok(()) => end,
                    Err(error) => format!("{end}, {error}"),
                })
            }
        }
    }
}

fn same_state(before: &Metadata, after: &Metadata) -> bool {
    before.len() == after.len() && before.modified().ok() == after.modified().ok()
}
