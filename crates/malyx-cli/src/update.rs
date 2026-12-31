//! `malyx update`: downloads the detections of the project, or takes them from
//! a file, checks them and installs them.

use std::path::PathBuf;
use std::time::Duration;

use malyx_service::{Installed, Updates};
use malyx_update::date;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Take the update from this file instead of downloading it.
    #[arg(long, value_name = "FILE")]
    from: Option<PathBuf>,
}

pub(crate) fn run(args: &Args) -> anyhow::Result<()> {
    let updates = Updates::of_user()?;
    let bytes = match &args.from {
        Some(path) => Updates::read(path)?,
        None => Updates::download()?,
    };
    // Tried before it is installed, by the process that will use it.
    let start = |detections| {
        let scanner = crate::start(detections, Duration::from_secs(1));
        scanner.map_err(|error| format!("{error:#}"))
    };
    match updates.install(&bytes, start)? {
        Installed::Already { created } => {
            println!("Already up to date. Last update: {}.", date(created));
        }
        Installed::New {
            created,
            rules,
            known,
            was_damaged,
        } => {
            if was_damaged {
                println!("The installed update was damaged. It is replaced.");
            }
            println!(
                "Updated. Made on: {}. Rules: {rules}. Known malware: {known}.",
                date(created)
            );
        }
    }
    Ok(())
}

/// Advice to give when the last update is old.
pub(crate) fn age(created: u64) -> Option<String> {
    let days = Updates::is_old(created)?;
    Some(format!("It is {days} days old: run `malyx update`."))
}
