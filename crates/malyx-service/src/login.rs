//! Starts the background watch when the user logs in.

use std::io;
use std::path::Path;

/// Argument that makes the application watch in the background.
pub(crate) const ARGUMENT: &str = "background";

/// Name under which the system starts it.
const NAME: &str = "Malyx";

/// `true` if this very program watches from each login.
pub fn starts_at_login(program: &Path) -> io::Result<bool> {
    let expected = command(program)?;
    #[cfg(windows)]
    let current = malyx_sys::login::get(NAME)?;
    #[cfg(not(windows))]
    let current = match std::fs::read_to_string(desktop::place()?) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        text => Some(text?),
    };
    Ok(current == Some(expected))
}

/// Changes the answer of [`starts_at_login`].
pub fn set_starts_at_login(program: &Path, starts: bool) -> io::Result<()> {
    #[cfg(windows)]
    {
        let command = starts.then(|| command(program)).transpose()?;
        malyx_sys::login::set(NAME, command.as_deref())
    }
    #[cfg(not(windows))]
    {
        let place = desktop::place()?;
        if starts {
            if let Some(folder) = place.parent() {
                std::fs::create_dir_all(folder)?;
            }
            std::fs::write(place, command(program)?)
        } else {
            match std::fs::remove_file(place) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                result => result,
            }
        }
    }
}

#[cfg(windows)]
fn command(program: &Path) -> io::Result<std::ffi::OsString> {
    let mut command = std::ffi::OsString::from("\"");
    command.push(program);
    command.push(format!("\" {ARGUMENT}"));
    Ok(command)
}

/// The text of the file that the desktops of Linux read.
#[cfg(not(windows))]
fn command(program: &Path) -> io::Result<String> {
    let program = program.to_str().filter(|path| !path.contains('\n'));
    let program =
        program.ok_or_else(|| io::Error::other("the path of the program is not a text"))?;
    // With `TryExec`, nothing starts once the program is removed.
    Ok(format!(
        "[Desktop Entry]\nType=Application\nName={NAME}\nComment=Scans the files that arrive in \
         your folders\nTryExec={}\nExec={} {ARGUMENT}\nX-GNOME-Autostart-enabled=true\n",
        program.replace('\\', r"\\"),
        desktop::quoted(program)
    ))
}

#[cfg(not(windows))]
mod desktop {
    use std::io;
    use std::path::PathBuf;

    pub(super) fn place() -> io::Result<PathBuf> {
        let folder = crate::folders::settings_folder();
        let folder = folder.ok_or_else(|| io::Error::other("the settings folder was not found"))?;
        Ok(folder.join("autostart").join("malyx.desktop"))
    }

    /// As the format asks: the text is read twice, first as a value, then as a
    /// command.
    pub(super) fn quoted(path: &str) -> String {
        let mut text = String::from("\"");
        for letter in path.chars() {
            match letter {
                '\\' => text += r"\\\\",
                '"' | '`' | '$' => {
                    text += r"\\";
                    text.push(letter);
                }
                '%' => text += "%%",
                other => text.push(other),
            }
        }
        text + "\""
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn strange_paths_are_written_as_the_desktops_read_them() {
        assert_eq!(
            desktop::quoted("/opt/My Malyx/app"),
            r#""/opt/My Malyx/app""#
        );
        assert_eq!(desktop::quoted(r#"/a"b$c%d\e"#), r#""/a\\"b\\$c%%d\\\\e""#);
        let text = command(Path::new("/opt/malyx-app")).unwrap();
        assert!(
            text.contains("\nExec=\"/opt/malyx-app\" background\n"),
            "{text}"
        );
        assert!(text.contains("\nTryExec=/opt/malyx-app\n"), "{text}");
        assert!(command(Path::new("/opt/a\nExec=other")).is_err());
    }
}
