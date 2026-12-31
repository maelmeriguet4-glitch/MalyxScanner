//! Everything Malyx asks directly to the operating system.
//!
//! `unsafe` code is refused in the rest of the project. It is only allowed
//! here, function by function, with a comment that explains why it is correct.
//!
//! - [`WorkerProcess`] starts the process that opens dangerous files, and
//!   [`Channel`] is the other end, inside that process;
//! - [`restrict`] takes away the rights of the current process;
//! - [`MappedFile`] reads a big file without keeping it in memory;
//! - [`signature`] asks Windows who signed a program;
//! - [`Removable`] removes a file, and never another one;
//! - [`Changes`] tells what happens in a folder;
//! - [`login`] starts a program when the user logs in to Windows;
//! - [`hold`] prevents the start of a file on Windows until it is scanned;
//! - [`guard`] asks before a file is opened on Linux.

#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("Malyx only supports Windows and Linux: elsewhere, scans would not be isolated.");

#[cfg(target_os = "linux")]
#[path = "linux/mod.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows/mod.rs"]
mod platform;

mod mapped;
#[cfg(any(windows, test))]
mod permissions;

use serde::{Deserialize, Serialize};

pub use mapped::MappedFile;
#[cfg(target_os = "linux")]
pub use platform::guard;
pub use platform::{
    Changes, Channel, Removable, WorkerProcess, downloads, is_being_written, language, open,
    restrict, signature,
};
#[cfg(windows)]
pub use platform::{forget_container, hold, login};

/// Memory the worker process may use. Beyond, it is stopped.
///
/// The usual need is far lower (docs/benchmarks.md). This only prevents a
/// hostile file from filling the memory of the computer.
pub const WORKER_MEMORY_LIMIT: usize = 512 * 1024 * 1024;

/// What [`Changes`] tells.
#[derive(Debug)]
pub enum Change {
    /// A file or a folder was created, modified or moved here. It may already be
    /// gone. A folder can hold files that are not told.
    At(std::path::PathBuf),
    /// Some changes were lost, because there were too many. All must be looked at.
    Lost,
    /// Nothing more will be told.
    Stopped(std::io::Error),
}

/// The answer of [`Removable::open`] for a link, a folder, a pipe...
fn not_a_file() -> std::io::Error {
    let reason = "this is a link or a special file, and not an ordinary file";
    std::io::Error::new(std::io::ErrorKind::InvalidInput, reason)
}

/// How the current process is restricted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Isolation {
    /// Protections in place.
    pub active: Vec<String>,
    /// Additional protections that this computer does not offer.
    pub missing: Vec<String>,
}
