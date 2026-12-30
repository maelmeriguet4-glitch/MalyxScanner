//! Everything Malyx asks directly to the operating system.
//!
//! `unsafe` code is refused in the rest of the project. It is only allowed
//! here, function by function, with a comment that explains why it is correct.
//!
//! - [`WorkerProcess`] starts the process that opens dangerous files, and
//!   [`Channel`] is the other end, inside that process;
//! - [`restrict`] takes away the rights of the current process;
//! - [`MappedFile`] reads a big file without keeping it in memory;
//! - [`signature`] asks Windows who signed a program.

#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("Malyx only supports Windows and Linux: elsewhere, scans would not be isolated.");

#[cfg(target_os = "linux")]
#[path = "linux/mod.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows/mod.rs"]
mod platform;

mod mapped;

use serde::{Deserialize, Serialize};

pub use mapped::MappedFile;
pub use platform::{Channel, WorkerProcess, open, restrict, signature};

/// Memory the worker process may use. Beyond, it is stopped.
///
/// The usual need is far lower (docs/benchmarks.md). This only prevents a
/// hostile file from filling the memory of the computer.
pub const WORKER_MEMORY_LIMIT: usize = 512 * 1024 * 1024;

/// How the current process is restricted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Isolation {
    /// Protections in place.
    pub active: Vec<String>,
    /// Additional protections that this computer does not offer.
    pub missing: Vec<String>,
}
