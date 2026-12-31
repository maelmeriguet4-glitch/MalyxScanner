//! `malyx watch`: scans what arrives in folders. `malyx history`: what it found.

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, bail};
use malyx_core::{Verdict, printable};
use malyx_service::{Event, History, Options, Quarantine, Watch, data_folder, downloads};
use malyx_update::date;

use crate::output::{Format, Output};
use crate::quarantine::{show, show_reasons};
use crate::update;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// The folders, with all those inside. By default, your downloads.
    folders: Vec<PathBuf>,

    /// Put the malicious files in quarantine. Those that only need a review stay
    /// in place, and so do the files of the system.
    #[arg(long)]
    quarantine: bool,

    /// Time allowed for the rules on each file, in seconds.
    #[arg(long, value_name = "SECONDS", default_value_t = 120,
          value_parser = clap::value_parser!(u64).range(1..=86_400))]
    timeout: u64,
}

pub(crate) fn run(args: &Args) -> anyhow::Result<()> {
    let folders = if args.folders.is_empty() {
        vec![downloads().context("your downloads were not found: give a folder")?]
    } else {
        args.folders.clone()
    };
    let (detections, last_update) = crate::detections()?;
    let mut scanner = crate::start(detections, Duration::from_secs(args.timeout))?;
    println!(
        "Rules: {}. Known malware: {}. Stop with Ctrl+C.",
        scanner.rule_count(),
        scanner.known_count()
    );
    if let Some(advice) = last_update.and_then(update::age) {
        println!("The last update is old. {advice}");
    }

    let options = Options {
        quarantine: args.quarantine.then(Quarantine::of_user).transpose()?,
        memory: data_folder().map(|folder| folder.join("watched")),
        history: History::of_user(),
        // It would last after this command.
        hold: None,
    };
    let (sender, events) = mpsc::channel();
    let watch = Watch::start(
        move |path| scanner.scan(path),
        options,
        move |event| {
            // This only fails at the end of the program.
            let _ = sender.send(event);
        },
    )?;
    watch.set_folders(folders);
    let mut output = Output::new(io::stdout().lock(), Format::Text);
    for event in events {
        tell(&mut output, &event)?;
    }
    bail!("the watch stopped by itself, which should never happen")
}

fn tell<W: Write>(output: &mut Output<W>, event: &Event) -> io::Result<()> {
    match event {
        Event::Watched {
            folder,
            already_there,
            waiting,
            slow,
            not_held: _,
        } => {
            let mut text = format!("Watching {}.", show(folder));
            if *already_there > 0 {
                text += &format!(
                    " The files that were already there are not scanned ({already_there}): use \
                     `malyx scan`."
                );
            }
            if *waiting > 0 {
                text += &format!(" New since the last time: {waiting}.");
            }
            if let Some(reason) = slow {
                text += &format!(
                    " It is only looked at from time to time, because the system cannot tell \
                     what changes ({}).",
                    printable(reason)
                );
            }
            output.line(&text)
        }
        Event::Missing { folder, reason } => output.line(&format!(
            "NOT WATCHED: {} ({}). It will be as soon as it is there.",
            show(folder),
            printable(reason)
        )),
        Event::Scanned { report, quarantine } => {
            if report.verdict() == Verdict::NoThreatFound {
                return Ok(());
            }
            output.report(report)?;
            if let Some(result) = quarantine {
                output.quarantined(report.path(), result)?;
            }
            Ok(())
        }
        Event::Problem(problem) => output.line(&format!("PROBLEM: {}", printable(problem))),
    }
}

pub(crate) fn history() -> anyhow::Result<()> {
    let history = History::of_user().context("the folder of your applications was not found")?;
    let entries = history.list().context("the history cannot be read")?;
    if entries.is_empty() {
        println!("The watch has found nothing so far.");
    }
    for entry in entries {
        let verdict = match entry.verdict {
            Verdict::Malicious => "MALICIOUS",
            _ => "NEEDS REVIEW",
        };
        println!(
            "{}  {verdict:<12}  {}",
            date(entry.date),
            show(entry.path())
        );
        show_reasons(&entry.evidence);
        if let Some(id) = entry.quarantine {
            println!("          Put in quarantine as {}.", printable(&id));
        }
    }
    Ok(())
}
