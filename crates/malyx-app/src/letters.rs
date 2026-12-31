//! Letters of the alphabets that Atkinson does not have, for the names of files.
//! They come from the computer, and only when a name needs them, because they
//! use memory.

use std::collections::HashSet;
use std::path::PathBuf;

/// More would use too much memory.
const LIMIT: usize = 5;

/// What was already added.
#[derive(Default)]
pub(crate) struct Letters {
    tried: HashSet<char>,
    paths: Vec<PathBuf>,
}

impl Letters {
    /// Adds what is needed to show `letter`. Gives all the additions if there is
    /// a new one.
    pub(crate) fn add(&mut self, letter: char) -> Option<Vec<Vec<u8>>> {
        if self.paths.len() >= LIMIT || !self.tried.insert(letter) {
            return None;
        }
        let path = find(letter)?;
        if self.paths.contains(&path) {
            return None;
        }
        self.paths.push(path);
        let read = self.paths.iter().map(std::fs::read);
        Some(read.flatten().collect())
    }

    /// `true` if [`Self::add`] would search.
    pub(crate) fn is_new(&self, letter: char) -> bool {
        self.paths.len() < LIMIT && !self.tried.contains(&letter)
    }
}

#[cfg(windows)]
fn find(letter: char) -> Option<PathBuf> {
    let name = match letter {
        '\u{1100}'..='\u{11FF}' | '\u{3130}'..='\u{318F}' | '\u{AC00}'..='\u{D7AF}' => "malgun.ttf",
        '\u{3040}'..='\u{30FF}' => "YuGothR.ttc",
        '\u{2E80}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}' | '\u{FF00}'..='\u{FFEF}' => "msyh.ttc",
        '\u{0900}'..='\u{0DFF}' => "Nirmala.ttc",
        '\u{0E00}'..='\u{0EFF}' => "LeelawUI.ttf",
        '\u{2190}'..='\u{2BFF}' | '\u{1F000}'..='\u{1FAFF}' => "seguiemj.ttf",
        _ => "segoeui.ttf",
    };
    let system = std::env::var_os("SystemRoot")?;
    let path = PathBuf::from(system).join("Fonts").join(name);
    path.is_file().then_some(path)
}

/// Asks the program that every desktop uses to choose letters.
#[cfg(not(windows))]
fn find(letter: char) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;

    let wanted = format!(":charset={:x}", u32::from(letter));
    let output = std::process::Command::new("fc-match")
        .args(["--format=%{file}", &wanted])
        .output()
        .ok()?;
    let path = PathBuf::from(std::ffi::OsString::from_vec(output.stdout));
    path.is_file().then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_letter_is_searched_once() {
        let mut letters = Letters::default();
        assert!(letters.is_new('中'));
        letters.add('中');
        assert!(!letters.is_new('中'));
        assert!(letters.add('中').is_none());
    }
}
