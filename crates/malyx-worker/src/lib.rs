//! The scan pipeline, split between two processes.
//!
//! - [`Scanner`] runs in the program of the user. It opens files, but never
//!   looks inside.
//! - [`serve`] runs in another process, which looks inside but has no right
//!   on the computer: no other file, no network, no other program.
//!
//! [`Engine`] is the analysis itself. It is public for the benchmarks, which
//! measure it alone.

#![forbid(unsafe_code)]

mod content;
mod engine;
mod protocol;
mod scanner;
mod server;

pub use engine::{Analysis, Engine};
pub use malyx_sys::Isolation;
pub use protocol::Attempts;
pub use scanner::{Detections, Scanner, StartError};
pub use server::serve;
