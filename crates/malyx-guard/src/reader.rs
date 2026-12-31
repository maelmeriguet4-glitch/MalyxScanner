//! Programs that read a file to run what is written in it, such as `bash x.sh`.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Without the version that some names have at the end.
const READERS: [&str; 24] = [
    "ash", "bash", "bun", "busybox", "dash", "deno", "fish", "gjs", "java", "ksh", "lua", "luajit",
    "mksh", "mono", "node", "nodejs", "perl", "php", "pwsh", "pypy", "python", "ruby", "sh", "zsh",
];

/// Commands can be very long, but the file to run is near the start.
const COMMAND_LIMIT: u64 = 64 * 1024;

/// This process runs what is written in the file with this name.
pub(crate) fn runs(process: u32, file: &Path) -> bool {
    let place = Path::new("/proc").join(process.to_string());
    // It ended, or it is a part of Linux itself.
    let Ok(program) = fs::read_link(place.join("exe")) else {
        return false;
    };
    let Some(name) = program.file_name() else {
        return false;
    };
    if !is_reader(name) {
        return false;
    }
    let mut command = vec![];
    let Ok(text) = File::open(place.join("cmdline")) else {
        return false;
    };
    let result = text.take(COMMAND_LIMIT).read_to_end(&mut command);
    result.is_ok() && names(&command, file)
}

fn is_reader(program: &OsStr) -> bool {
    let name = program.to_string_lossy();
    // After an update, Linux adds this to the name of a program that still runs.
    let name = name.strip_suffix(" (deleted)").unwrap_or(&name);
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    // The last one is the part of Linux that loads programs, and that can be
    // asked to start one.
    READERS.contains(&name) || name.starts_with("ld-")
}

/// One of the words of this command is the name of the file. Some programs add
/// the end of the name themselves.
fn names(command: &[u8], file: &Path) -> bool {
    let names = [file.file_name(), file.file_stem()];
    let mut words = command.split(|byte| *byte == 0);
    words.any(|word| {
        let word = Path::new(OsStr::from_bytes(word)).file_name();
        word.is_some() && names.contains(&word)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reader_is_known_with_any_version() {
        for name in [
            "bash",
            "python3.13",
            "perl5.40.1",
            "ksh93",
            "ld-linux-x86-64.so.2",
            "bash (deleted)",
        ] {
            assert!(is_reader(OsStr::new(name)), "{name}");
        }
        for name in ["", "3", "nautilus", "firefox", "cp", "bashful", "gold"] {
            assert!(!is_reader(OsStr::new(name)), "{name}");
        }
    }

    #[test]
    fn only_the_file_of_the_command_counts() {
        let file = Path::new("/home/alex/Downloads/install.sh");
        for command in [
            "bash\0install.sh\0",
            "/bin/sh\0-e\0/home/alex/Downloads/install.sh\0--yes\0",
            "sh\0./install\0",
        ] {
            assert!(names(command.as_bytes(), file), "{command}");
        }
        for command in [
            "",
            "bash\0",
            "bash\0other.sh\0",
            "bash\0-c\0cat install.sh\0",
        ] {
            assert!(!names(command.as_bytes(), file), "{command}");
        }
    }
}
