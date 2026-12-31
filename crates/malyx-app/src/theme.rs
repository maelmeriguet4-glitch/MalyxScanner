//! Asks the desktops of Linux if the user prefers light or dark colours. On
//! Windows, the window already knows it.

use std::process::{Command, Stdio};

use egui::Theme;

/// `None` if the desktop does not know, which can take one second.
pub(crate) fn of_the_desktop() -> Option<Theme> {
    let output = Command::new("gdbus")
        .args(["call", "--session", "--timeout=1"])
        .args(["--dest", "org.freedesktop.portal.Desktop"])
        .args(["--object-path", "/org/freedesktop/portal/desktop"])
        .args(["--method", "org.freedesktop.portal.Settings.Read"])
        .args(["org.freedesktop.appearance", "color-scheme"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    read(&String::from_utf8_lossy(&output.stdout))
}

/// The answer looks like `(<<uint32 1>>,)`.
fn read(answer: &str) -> Option<Theme> {
    let (_, number) = answer.split_once("uint32 ")?;
    match number.chars().next()? {
        '1' => Some(Theme::Dark),
        // 0 is "no preference", which the desktops use for their light colours.
        '0' | '2' => Some(Theme::Light),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answers_of_the_desktops_are_understood() {
        assert_eq!(read("(<<uint32 1>>,)\n"), Some(Theme::Dark));
        assert_eq!(read("(<<uint32 2>>,)\n"), Some(Theme::Light));
        assert_eq!(read("(<uint32 0>,)\n"), Some(Theme::Light));
        assert_eq!(read(""), None);
        assert_eq!(read("(<<'dark'>>,)"), None);
    }
}
