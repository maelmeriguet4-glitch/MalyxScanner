//! Speaks to the desktop of Windows, through PowerShell.

use std::path::Path;
use std::process::{Command, Output};

use crate::{Picture, wait};

pub(crate) struct Screen {
    process: u32,
}

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/window/windows.ps1");

fn script(arguments: &[&str]) -> Output {
    let output = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-STA", "-File"])
        .arg(SCRIPT)
        .args(arguments)
        .output()
        .unwrap();
    let problem = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{arguments:?}: {problem}");
    output
}

impl Screen {
    /// Waits for the window of this process.
    pub(crate) fn of(process: u32) -> Self {
        wait("there is no window", || {
            let output = script(&["is-open", &process.to_string()]);
            output.stdout.starts_with(b"yes")
        });
        Self { process }
    }

    pub(crate) fn named(name: &str) -> Self {
        let mut process = None;
        wait("there is no window", || {
            let output = script(&["find", name]);
            let output = String::from_utf8_lossy(&output.stdout);
            process = output.trim().parse().ok();
            process.is_some()
        });
        Self {
            process: process.unwrap(),
        }
    }

    pub(crate) fn look(&self) -> Picture {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("screen.bmp");
        script(&["look", &self.process.to_string(), file.to_str().unwrap()]);
        let image = std::fs::read(&file).unwrap();
        let number = |at: usize| u32::from_le_bytes(*image[at..].first_chunk().unwrap());
        let (start, width, height) = (number(10), number(18) as usize, number(22) as usize);
        assert_eq!(number(28), 32, "bits in each pixel");
        // From the last row to the first one.
        let rows = image[start as usize..].chunks_exact(4 * width).take(height);
        let pixels = rows.rev().flat_map(|row| row.as_chunks().0);
        Picture {
            width,
            pixels: pixels.map(|[b, g, r, _]| [*r, *g, *b]).collect(),
        }
    }

    /// What the cross of the window does.
    pub(crate) fn close(&self) {
        script(&["close", &self.process.to_string()]);
    }

    /// Takes the file from another window with the mouse.
    pub(crate) fn drop_file(&self, file: &Path) {
        let output = script(&["drop", &self.process.to_string(), file.to_str().unwrap()]);
        let effect = String::from_utf8_lossy(&output.stdout);
        assert_eq!(effect.trim(), "Copy");
    }
}
