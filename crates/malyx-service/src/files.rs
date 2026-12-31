use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use malyx_core::{Coverage, Gap, Report};
use malyx_worker::Scanner;
use walkdir::WalkDir;

/// What [`scan_all`] tells.
#[derive(Debug)]
pub enum Step {
    /// This file is going to be scanned.
    Next(PathBuf),
    /// The result for a file, or for a folder that cannot be listed.
    Scanned {
        /// The result.
        report: Box<Report>,
        /// The user named it, instead of the folder that holds it.
        given: bool,
    },
    /// The links that are inside folders are not followed: what they lead to is
    /// scanned where it really is.
    LinkNotFollowed,
}

/// Scans files, and everything that folders hold. Stops as soon as `tell`
/// answers [`ControlFlow::Break`].
pub fn scan_all(
    roots: &[PathBuf],
    scanner: &mut Scanner,
    mut tell: impl FnMut(Step) -> ControlFlow<()>,
) -> ControlFlow<()> {
    for root in roots {
        for entry in WalkDir::new(root).sort_by_file_name() {
            let (report, given) = match entry {
                Ok(entry) if entry.file_type().is_dir() => continue,
                Ok(entry) if entry.path_is_symlink() && entry.depth() > 0 => {
                    tell(Step::LinkNotFollowed)?;
                    continue;
                }
                Ok(entry) => {
                    tell(Step::Next(entry.path().to_owned()))?;
                    (scanner.scan(entry.path()), entry.depth() == 0)
                }
                Err(error) => (unreadable(root, &error, scanner.rule_count()), true),
            };
            let report = Box::new(report);
            tell(Step::Scanned { report, given })?;
        }
    }
    ControlFlow::Continue(())
}

/// A folder or file that could not even be listed still gets a report.
fn unreadable(root: &Path, error: &walkdir::Error, rules: usize) -> Report {
    let path = error.path().unwrap_or(root).to_owned();
    let reason = error
        .io_error()
        .map_or_else(|| error.to_string(), ToString::to_string);
    let coverage = Coverage::new(0, 0, rules, vec![Gap::Unreadable { reason }]);
    Report::new(path, None, None, vec![], coverage)
}
