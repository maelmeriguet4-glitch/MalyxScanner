//! What the command and the application share.
//!
//! - [`Quarantine`] keeps dangerous files where they can do nothing, and gives
//!   them back after a false alarm;
//! - [`Watch`] scans the files that arrive in some folders;
//! - [`History`] keeps what the watch found;
//! - [`scan_all`] scans what the user chose;
//! - [`Background`] is the watch that goes on when the application is closed;
//! - [`Updates`] installs the last rules and known malware of the project;
//! - [`data_folder`] is where Malyx keeps what belongs to the user.

#![forbid(unsafe_code)]

mod background;
mod files;
mod folders;
mod history;
mod login;
mod quarantine;
mod settings;
mod text;
mod updates;
mod watch;

pub use background::{Background, End, FolderState, Lock, Status};
pub use files::{Step, scan_all};
pub use folders::{data_folder, downloads, is_part_of_the_system};
pub use history::{Entry, History};
pub use login::{set_starts_at_login, starts_at_login};
pub use quarantine::{Added, Item, Quarantine, QuarantineError, Stored};
pub use settings::Settings;
pub use updates::{Installed, UpdateProblem, Updates};
pub use watch::{Event, Holding, Options, Watch};

/// In seconds since 1970.
fn now() -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH);
    now.map_or(0, |now| now.as_secs())
}
