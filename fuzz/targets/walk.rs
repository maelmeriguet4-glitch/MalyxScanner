//! Opens a content like the analysis process does, but without the rules.

use std::io::Cursor;
use std::path::Path;
use std::time::Duration;

use malyx_core::{Evidence, Gap};
use malyx_formats::{Budget, Container, Visitor};

/// Memory that all the contents share, as in `malyx-formats`.
const MEMORY: usize = 112 * 1024 * 1024;

/// Short, so that the fuzzer notices when it is not respected: it stops at
/// anything that takes several times longer.
const LIMIT: Duration = Duration::from_secs(2);

/// Levels of containers.
const DEPTH: usize = 4;

struct Walk<'b> {
    budget: &'b Budget,
    depth: usize,
}

impl Walk<'_> {
    fn open(&mut self, bytes: &[u8], containers: impl IntoIterator<Item = Container>) {
        self.depth += 1;
        for container in containers {
            if self.depth <= DEPTH {
                container.open(bytes, self.budget, self);
            }
        }
        self.depth -= 1;
    }
}

impl Visitor for Walk<'_> {
    fn file(&mut self, name: &str, bytes: &[u8]) {
        let kind = malyx_formats::detect(Cursor::new(bytes)).ok();
        malyx_formats::suspicious_name(Path::new(name), kind.as_ref());
        self.open(bytes, Container::all(bytes));
    }

    fn part(&mut self, _: &str, bytes: &[u8]) {
        self.open(bytes, Container::at_start(bytes));
    }

    fn decoded(&mut self, _: &str, _: &[u8]) {}

    fn evidence(&mut self, _: Evidence) {}

    fn gap(&mut self, _: Option<&str>, _: Gap) {}
}

/// Opens everything in `bytes`, at all levels.
pub fn walk(bytes: &[u8]) {
    let budget = Budget::new(LIMIT);
    Walk {
        budget: &budget,
        depth: 0,
    }
    .file("content", bytes);
    assert!(budget.hold(MEMORY).is_some(), "some memory is still booked");
}
