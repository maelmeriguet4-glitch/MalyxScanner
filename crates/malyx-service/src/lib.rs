//! What the command and the application share.
//!
//! - [`Quarantine`] keeps dangerous files where they can do nothing, and gives
//!   them back after a false alarm;
//! - [`data_folder`] is where Malyx keeps what belongs to the user.

#![forbid(unsafe_code)]

mod folders;
mod quarantine;

pub use folders::{data_folder, is_part_of_the_system};
pub use quarantine::{Added, Item, Quarantine, QuarantineError, Stored};
