//! What the service `malyx-guard` and the watch need to talk about the files that
//! someone wants to open.
//!
//! Linux can ask a program before it opens a file (`fanotify`), and the one who
//! opens it waits for the answer. Only the system may ask for this, so a small
//! service does it, and never reads these files: it hands them to the watch of
//! the user through a [`Line`].

use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType, accept_with, bind,
    connect, listen, recvmsg, sendmsg, socket_with, sockopt,
};

/// Where the service waits for the watches.
pub const PLACE: &str = "/run/malyx/guard";

/// What Linux says of each opening: size, version, what it is, file and process.
const EVENT: usize = 24;
const VERSION: u8 = 3;

/// Opens a folder, and nothing else.
pub fn folder(place: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.read(true).custom_flags(libc::O_DIRECTORY);
    options.open(place)
}

/// The openings of the files that are in some folders.
#[derive(Debug)]
pub struct Openings {
    group: Arc<File>,
}

/// Someone waits to open this file. Without an answer, they can.
#[derive(Debug)]
pub struct Opening {
    group: Arc<File>,
    file: File,
    process: u32,
    is_start: bool,
    is_answered: bool,
}

impl Openings {
    /// Needs the rights of the system.
    #[allow(unsafe_code)]
    pub fn new() -> io::Result<Self> {
        let flags = libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
        // Without `O_NONBLOCK`, a pipe with nobody at the other end stops everything.
        let files = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_LARGEFILE | libc::O_NONBLOCK;
        // SAFETY: takes plain numbers.
        let group = unsafe { libc::fanotify_init(flags, files.cast_unsigned()) };
        if group < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call above succeeded, so this is open and ours.
        let group = Arc::new(unsafe { File::from_raw_fd(group) });
        Ok(Self { group })
    }

    /// The files that are directly in this folder, from now on.
    pub fn add(&self, folder: &File) -> io::Result<()> {
        self.mark(folder, libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR)
    }

    /// Cancels [`Openings::add`].
    pub fn remove(&self, folder: &File) -> io::Result<()> {
        self.mark(folder, libc::FAN_MARK_REMOVE)
    }

    #[allow(unsafe_code)]
    fn mark(&self, folder: &File, flags: u32) -> io::Result<()> {
        let events = libc::FAN_OPEN_PERM | libc::FAN_OPEN_EXEC_PERM | libc::FAN_EVENT_ON_CHILD;
        // SAFETY: both files are open. Without a path, the folder is the one of the
        // open file.
        let result = unsafe {
            libc::fanotify_mark(
                self.group.as_raw_fd(),
                flags,
                events,
                folder.as_raw_fd(),
                std::ptr::null(),
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Those that wait now, which can be none. A failure is about only one of them,
    /// which gets a refusal.
    pub fn take(&self) -> io::Result<Vec<Opening>> {
        let mut buffer = [0; 64 * EVENT];
        let size = match (&*self.group).read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => 0,
            size => size?,
        };
        let mut openings = vec![];
        let (events, _) = buffer[..size].as_chunks::<EVENT>();
        for event in events {
            openings.extend(self.understand(event)?);
        }
        Ok(openings)
    }

    /// `None` if this is not about a file.
    #[allow(unsafe_code)]
    fn understand(&self, event: &[u8; EVENT]) -> io::Result<Option<Opening>> {
        let [s0, s1, s2, s3, version, _, _, _, rest @ ..] = *event;
        let [what @ .., f0, f1, f2, f3, p0, p1, p2, p3] = rest;
        // With what is asked in `new`, all have the same size.
        if version != VERSION || u32::from_ne_bytes([s0, s1, s2, s3]) != EVENT as u32 {
            return Err(io::Error::other("this version of Linux is not known"));
        }
        let file = i32::from_ne_bytes([f0, f1, f2, f3]);
        if file < 0 {
            return Ok(None);
        }
        Ok(Some(Opening {
            group: Arc::clone(&self.group),
            // SAFETY: Linux has just opened it for this process, and gives its
            // number only once.
            file: unsafe { File::from_raw_fd(file) },
            process: i32::from_ne_bytes([p0, p1, p2, p3]).cast_unsigned(),
            is_start: u64::from_ne_bytes(what) & libc::FAN_OPEN_EXEC_PERM != 0,
            is_answered: false,
        }))
    }
}

impl Opening {
    /// The file, open to be read. Reading it asks nothing to anyone.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// The number of the process that waits.
    pub fn process(&self) -> u32 {
        self.process
    }

    /// It is a program that is being started, and not a file that is read.
    pub fn is_start(&self) -> bool {
        self.is_start
    }

    /// The one who waits gets the file, or a refusal.
    pub fn answer(mut self, allow: bool) -> io::Result<()> {
        self.write(allow)
    }

    fn write(&mut self, allow: bool) -> io::Result<()> {
        self.is_answered = true;
        let answer = if allow {
            libc::FAN_ALLOW
        } else {
            libc::FAN_DENY
        };
        let mut message = [0; 8];
        message[..4].copy_from_slice(&self.file.as_raw_fd().to_ne_bytes());
        message[4..].copy_from_slice(&answer.to_ne_bytes());
        (&*self.group).write_all(&message)
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        if !self.is_answered {
            // If this fails, nobody waits any more.
            let _ = self.write(true);
        }
    }
}

/// A line between the service and a watch: whole messages of a few bytes, each
/// with a file or not.
#[derive(Debug)]
pub struct Line(OwnedFd);

/// Waits for the programs that want a [`Line`].
#[derive(Debug)]
pub struct Entrance(OwnedFd);

/// What is said on a [`Line`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Word {
    /// The watch gives a folder: ask before anything starts there.
    Watch,
    /// The watch gives a folder where nothing must be asked any more.
    Leave,
    /// The answer of the service to the two words above.
    Done,
    /// Same, if this is not possible.
    Failed,
    /// The service gives a file that someone starts.
    Ask,
    /// The answer of the watch.
    Allow,
    /// Same.
    Deny,
}

const WORDS: [Word; 7] = [
    Word::Watch,
    Word::Leave,
    Word::Done,
    Word::Failed,
    Word::Ask,
    Word::Allow,
    Word::Deny,
];

/// A word, and what it is about.
#[derive(Debug)]
pub struct Message {
    /// What is said.
    pub word: Word,
    /// The same in a question and in its answer.
    pub number: u64,
    /// An open file, which the other side can then use too.
    pub file: Option<File>,
}

/// One byte, then a number.
const MESSAGE: usize = 9;

impl Entrance {
    /// Creates this place. It must not exist.
    pub fn open(place: &Path) -> io::Result<Self> {
        let socket = socket()?;
        bind(&socket, &SocketAddrUnix::new(place)?)?;
        listen(&socket, 16)?;
        Ok(Self(socket))
    }

    /// The next program that connects, and the user it belongs to.
    pub fn accept(&self) -> io::Result<(Line, u32)> {
        let socket = accept_with(&self.0, SocketFlags::CLOEXEC)?;
        let who = sockopt::socket_peercred(&socket)?;
        Ok((Line(socket), who.uid.as_raw()))
    }
}

fn socket() -> io::Result<OwnedFd> {
    let flags = SocketFlags::CLOEXEC;
    let socket = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None)?;
    Ok(socket)
}

impl Line {
    /// Connects to an [`Entrance`].
    pub fn connect(place: &Path) -> io::Result<Self> {
        let socket = socket()?;
        connect(&socket, &SocketAddrUnix::new(place)?)?;
        Ok(Self(socket))
    }

    /// Fails at once if the other side does not listen.
    pub fn send(&self, word: Word, number: u64, file: Option<&File>) -> io::Result<()> {
        let mut bytes = [word as u8; MESSAGE];
        bytes[1..].copy_from_slice(&number.to_ne_bytes());
        let files = file.map(|file| [file.as_fd()]);
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut message = SendAncillaryBuffer::new(&mut space);
        if let Some(files) = &files {
            message.push(SendAncillaryMessage::ScmRights(files));
        }
        let flags = SendFlags::NOSIGNAL | SendFlags::DONTWAIT;
        sendmsg(&self.0, &[IoSlice::new(&bytes)], &mut message, flags)?;
        Ok(())
    }

    /// Waits for the next message, or gives `None` when the other side is gone.
    pub fn receive(&self) -> io::Result<Option<Message>> {
        let mut bytes = [0; MESSAGE];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut message = RecvAncillaryBuffer::new(&mut space);
        let mut parts = [IoSliceMut::new(&mut bytes)];
        let answer = recvmsg(&self.0, &mut parts, &mut message, RecvFlags::CMSG_CLOEXEC)?;
        let file = message.drain().find_map(|part| match part {
            RecvAncillaryMessage::ScmRights(mut files) => files.next(),
            _ => None,
        });
        let [word, number @ ..] = bytes;
        let mut words = WORDS.into_iter();
        match words.find(|one| *one as u8 == word) {
            _ if answer.bytes == 0 => Ok(None),
            Some(word) if answer.bytes == MESSAGE => Ok(Some(Message {
                word,
                number: u64::from_ne_bytes(number),
                file: file.map(File::from),
            })),
            _ => Err(io::Error::other("this message is not known")),
        }
    }

    /// Makes [`Line::receive`] end, on both sides.
    pub fn close(&self) {
        // Fails if the other side did it first.
        let _ = rustix::net::shutdown(&self.0, rustix::net::Shutdown::Both);
    }

    /// Waits for an opening, for a message, or until this time has passed. Tells
    /// which of the two first ones came.
    pub fn wait(&self, openings: &Openings, limit: Option<Duration>) -> io::Result<(bool, bool)> {
        let limit = limit.map(|limit| Timespec {
            tv_sec: limit.as_secs().try_into().unwrap_or(i64::MAX),
            tv_nsec: limit.subsec_nanos().into(),
        });
        let mut both = [
            PollFd::new(&openings.group, PollFlags::IN),
            PollFd::new(&self.0, PollFlags::IN),
        ];
        match poll(&mut both, limit.as_ref()) {
            Err(rustix::io::Errno::INTR) => return Ok((false, false)),
            result => result?,
        };
        // The end of the line, or an error, is read like a message.
        let has_news = |one: &PollFd<'_>| !one.revents().is_empty();
        Ok((has_news(&both[0]), has_news(&both[1])))
    }
}
