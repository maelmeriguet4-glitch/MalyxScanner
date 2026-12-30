use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::net::Shutdown;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

/// Time given to a worker to end by itself.
const END_LIMIT: Duration = Duration::from_secs(2);

/// The worker process, seen from the program that starts it.
#[derive(Debug)]
pub struct WorkerProcess {
    child: Child,
    socket: UnixStream,
}

impl WorkerProcess {
    /// Starts `program`, which must call [`super::restrict`] first of all.
    pub fn spawn(program: &Path, argument: &str) -> io::Result<Self> {
        let (socket, theirs) = UnixStream::pair()?;
        let child = Command::new(program)
            .arg(argument)
            .env_clear()
            .current_dir("/")
            .stdin(OwnedFd::from(theirs))
            .stdout(Stdio::null())
            .stderr(if cfg!(debug_assertions) {
                Stdio::inherit()
            } else {
                Stdio::null()
            })
            .spawn()?;
        Ok(Self { child, socket })
    }

    /// Where the answers of the worker arrive.
    pub fn reader(&self) -> io::Result<impl Read + Send + 'static> {
        self.socket.try_clone()
    }

    /// Where requests are written.
    pub fn writer(&self) -> impl Write {
        &self.socket
    }

    /// Lets the worker read an open file, and nothing else about it.
    pub fn send_file(&self, file: &File) -> io::Result<()> {
        let files = [file.as_fd()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut message = SendAncillaryBuffer::new(&mut space);
        message.push(SendAncillaryMessage::ScmRights(&files));
        // The file must travel with at least one ordinary byte.
        sendmsg(
            &self.socket,
            &[IoSlice::new(&[0])],
            &mut message,
            SendFlags::NOSIGNAL,
        )?;
        Ok(())
    }

    /// Stops the worker and tells how it ended.
    ///
    /// Without `kill`, it gets a short time to end by itself.
    pub fn end(mut self, kill: bool) -> String {
        match self.stop(kill) {
            Ok(status) => match (status.code(), status.signal()) {
                (Some(code), _) => format!("exit code {code}"),
                (None, Some(signal)) => format!("signal {signal}"),
                (None, None) => status.to_string(),
            },
            Err(error) => error.to_string(),
        }
    }

    fn stop(&mut self, kill: bool) -> io::Result<ExitStatus> {
        if !kill {
            // Tells the worker that there is nothing left to do. This fails if
            // it closed its side first, which is fine too.
            drop(self.socket.shutdown(Shutdown::Both));
            let deadline = Instant::now() + END_LIMIT;
            while Instant::now() < deadline {
                if let Some(status) = self.child.try_wait()? {
                    return Ok(status);
                }
                thread::sleep(Duration::from_millis(1));
            }
        }
        self.child.kill()?;
        self.child.wait()
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        // Does nothing if the worker was already stopped by `end`.
        drop(self.stop(false));
    }
}

/// The program that started this worker, seen from the worker.
#[derive(Debug)]
pub struct Channel(UnixStream);

impl Channel {
    /// Connects to the program that started this process.
    pub fn to_parent() -> io::Result<Self> {
        let socket = io::stdin().as_fd().try_clone_to_owned()?;
        Ok(Self(UnixStream::from(socket)))
    }

    /// Receives an open file.
    pub fn receive_file(&mut self) -> io::Result<File> {
        let mut byte = [0];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut message = RecvAncillaryBuffer::new(&mut space);
        recvmsg(
            &self.0,
            &mut [IoSliceMut::new(&mut byte)],
            &mut message,
            RecvFlags::CMSG_CLOEXEC,
        )?;
        message
            .drain()
            .find_map(|part| match part {
                RecvAncillaryMessage::ScmRights(mut files) => files.next(),
                _ => None,
            })
            .map(File::from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no file was sent"))
    }
}

impl Read for Channel {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for Channel {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
