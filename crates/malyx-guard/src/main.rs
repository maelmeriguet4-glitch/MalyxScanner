//! `malyx-guard`: on Linux, only the system can make a program wait before it
//! starts. This small service does it for the watch of each user, who scans the
//! file and answers.
//!
//! It has the rights of the system, so it does as little as possible: it never
//! reads a file, it only asks about the folders of the user who asks for it, and
//! everything can start as before when it stops, or when nobody answers.

#[cfg(target_os = "linux")]
mod reader;
#[cfg(target_os = "linux")]
mod service;

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    let result = {
        // Only the tests choose another place, and less patience.
        let mut words = std::env::args().skip(1);
        let place = words.next();
        let place = place.unwrap_or_else(|| malyx_sys::guard::PLACE.into());
        let patience = words.next().and_then(|seconds| seconds.parse().ok());
        let patience = std::time::Duration::from_secs(patience.unwrap_or(30));
        service::run(std::path::Path::new(&place), patience)
    };
    #[cfg(not(target_os = "linux"))]
    let result = Err(std::io::Error::other("this is only for Linux"));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("malyx-guard: {error}");
            ExitCode::FAILURE
        }
    }
}
