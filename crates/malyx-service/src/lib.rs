//! What the command and the application share.
//!
//! - [`Quarantine`] keeps dangerous files where they can do nothing, and gives
//!   them back after a false alarm;
//! - [`Watch`] scans the files that arrive in some folders;
//! - [`History`] keeps what the watch found;
//! - [`data_folder`] is where Malyx keeps what belongs to the user.

#![forbid(unsafe_code)]

mod folders;
mod history;
mod quarantine;
mod text;
mod watch;

pub use folders::{data_folder, downloads, is_part_of_the_system};
pub use history::{Entry, History};
pub use quarantine::{Added, Item, Quarantine, QuarantineError, Stored};
pub use watch::{Event, Options, Watch};

/// In seconds since 1970.
fn now() -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH);
    now.map_or(0, |now| now.as_secs())
}
