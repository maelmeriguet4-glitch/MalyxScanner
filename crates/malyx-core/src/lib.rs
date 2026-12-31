//! Types shared by every part of Malyx.
//!
//! The central idea: a scan does not produce a score. It produces **evidence**
//! (what was found), **coverage** (what was actually looked at) and a
//! [`Verdict`] that is computed from those two and nothing else.
//!
//! This crate reads no file and opens no connection.

#![forbid(unsafe_code)]

mod report;
mod text;
mod verdict;

pub use report::{Coverage, FileType, Gap, Report, Signature};
pub use text::printable;
pub use verdict::{Evidence, Strength, Verdict};
