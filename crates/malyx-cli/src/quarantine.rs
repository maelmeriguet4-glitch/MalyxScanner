//! `malyx quarantine`: puts files where they can do nothing, lists them, gives
//! them back or destroys them.

use std::path::{Path, PathBuf};

use malyx_core::Evidence;
use malyx_service::{Added, Item, Quarantine, Stored};
use malyx_update::date;

use crate::output::printable;
use crate::{NOTHING_FOUND, USAGE_OR_SETUP_ERROR};

#[derive(clap::Subcommand)]
pub(crate) enum Command {
    /// Put files in quarantine. They are not scanned: this is your decision.
    Add {
        /// The files. Links and folders are refused.
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// List the files in quarantine.
    List,
    /// Give a file back, for instance after a false alarm.
    Restore {
        /// The identifier displayed by `malyx quarantine list`.
        id: String,
        /// Put the file in this folder instead of its first place.
        #[arg(long, value_name = "FOLDER")]
        to: Option<PathBuf>,
    },
    /// Destroy files in quarantine. Nobody can give them back afterwards.
    Delete {
        /// The identifiers displayed by `malyx quarantine list`.
        #[arg(required = true)]
        ids: Vec<String>,
    },
}

pub(crate) fn run(command: &Command) -> anyhow::Result<u8> {
    let quarantine = Quarantine::of_user()?;
    match command {
        Command::Add { files } => Ok(each(files, |file| {
            let added = quarantine.add(file, None, &[])?;
            Ok(format!("{}: {}", show(file), describe(&added)))
        })),
        Command::List => list(&quarantine).map(|()| NOTHING_FOUND),
        Command::Restore { id, to } => {
            let path = quarantine.restore(id, to.as_deref())?;
            println!("Restored: {}", show(&path));
            Ok(NOTHING_FOUND)
        }
        Command::Delete { ids } => Ok(each(ids, |id| {
            quarantine.delete(id)?;
            Ok(format!("Destroyed: {}", printable(id)))
        })),
    }
}

/// Does the same to all, even if one of them fails, and tells each result.
fn each<T: AsRef<std::ffi::OsStr>>(all: &[T], action: impl Fn(&T) -> anyhow::Result<String>) -> u8 {
    let mut code = NOTHING_FOUND;
    for one in all {
        match action(one) {
            Ok(message) => println!("{message}"),
            Err(error) => {
                eprintln!("malyx: {}: {error:#}", show(Path::new(one)));
                code = USAGE_OR_SETUP_ERROR;
            }
        }
    }
    code
}

/// The end of a sentence about a file that is now in quarantine.
pub(crate) fn describe(added: &Added) -> String {
    let mut text = format!("in quarantine, as {}.", added.item.id);
    if !added.name_is_free {
        text += " WARNING: a file with this name still exists. Another program uses the old one, \
                 or created a new one: scan it again.";
    }
    if added.other_names > 0 {
        text += &format!(
            " WARNING: the same file still exists under {} other name(s), in other places of this \
             disk.",
            added.other_names
        );
    }
    text
}

fn list(quarantine: &Quarantine) -> anyhow::Result<()> {
    let all = quarantine.list()?;
    if all.is_empty() {
        println!("Nothing is in quarantine.");
        return Ok(());
    }
    for stored in &all {
        match stored {
            Stored::Item(item) => show_item(item),
            Stored::Damaged { id, reason } => {
                println!("{}  DAMAGED: {}", printable(id), printable(reason));
            }
        }
    }
    println!(
        "\n{} in quarantine. To give one back: malyx quarantine restore ID",
        all.len()
    );
    Ok(())
}

fn show_item(item: &Item) {
    println!(
        "{}  {}  {} bytes  {}",
        printable(&item.id),
        date(item.date),
        item.size,
        show(item.path())
    );
    show_reasons(&item.reasons);
}

pub(crate) fn show_reasons(reasons: &[Evidence]) {
    for reason in reasons {
        let summary = printable(&reason.summary);
        println!("          {summary} [{}]", printable(&reason.id));
    }
}

pub(crate) fn show(path: &Path) -> String {
    printable(&path.to_string_lossy())
}
