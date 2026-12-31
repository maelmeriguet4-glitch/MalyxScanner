use std::path::{Path, PathBuf};

/// Where Malyx keeps what belongs to the user. `None` if the user has no folder,
/// as for some automatic tasks.
pub fn data_folder() -> Option<PathBuf> {
    let data = if cfg!(windows) {
        variable("LOCALAPPDATA")
    } else {
        variable("XDG_DATA_HOME").or_else(|| Some(variable("HOME")?.join(".local/share")))
    };
    Some(data?.join("malyx"))
}

fn variable(name: &str) -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var_os(name)?);
    path.is_absolute().then_some(path)
}

/// The folder where browsers put files.
pub fn downloads() -> Option<PathBuf> {
    if let Some(folder) = malyx_sys::downloads() {
        return Some(folder);
    }
    // On Linux, its name depends on the language of the desktop.
    let home = variable(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
    let settings = settings_folder()?.join("user-dirs.dirs");
    let settings = std::fs::read_to_string(settings);
    let chosen = settings
        .ok()
        .and_then(|text| chosen_downloads(&text, &home));
    Some(chosen.unwrap_or_else(|| home.join("Downloads")))
}

/// Where the desktops of Linux keep the choices of the user.
pub(crate) fn settings_folder() -> Option<PathBuf> {
    let home = || variable(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
    variable("XDG_CONFIG_HOME").or_else(|| Some(home()?.join(".config")))
}

/// Reads a line such as `XDG_DOWNLOAD_DIR="$HOME/Downloads"`.
fn chosen_downloads(settings: &str, home: &Path) -> Option<PathBuf> {
    let mut lines = settings.lines().map(str::trim);
    let value = lines.find_map(|line| line.strip_prefix("XDG_DOWNLOAD_DIR="))?;
    let value = value.trim_matches('"');
    match value.strip_prefix("$HOME") {
        Some(inside) => Some(home.join(inside.trim_start_matches('/'))),
        None => Some(PathBuf::from(value)).filter(|path| path.is_absolute()),
    }
}

/// Folders of Linux whose files are installed by the system.
const SYSTEM: &[&str] = &[
    "/bin", "/boot", "/etc", "/lib", "/lib32", "/lib64", "/sbin", "/usr",
];

/// Without this file, the computer could stop working. Nothing must be done to
/// it unless a person decides so.
pub fn is_part_of_the_system(path: &Path) -> bool {
    let folder = std::path::absolute(path).ok();
    let folder = folder.as_deref().and_then(Path::parent);
    // Without its links, so that they cannot hide the real place.
    let folder = folder.and_then(|folder| folder.canonicalize().ok());
    let Some(folder) = folder else { return false };
    if cfg!(windows) {
        let system = variable("SystemRoot").and_then(|system| system.canonicalize().ok());
        let lower = |path: &Path| PathBuf::from(path.to_string_lossy().to_lowercase());
        system.is_some_and(|system| lower(&folder).starts_with(lower(&system)))
    } else {
        SYSTEM.iter().any(|system| folder.starts_with(system)) && !folder.starts_with("/usr/local")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_downloads_folder_has_a_name_in_each_language() {
        let home = Path::new("/home/a");
        let read = |text| chosen_downloads(text, home);
        let french =
            "# text\nXDG_DESKTOP_DIR=\"$HOME/Bureau\"\nXDG_DOWNLOAD_DIR=\"$HOME/Téléchargements\"";
        assert_eq!(read(french), Some(home.join("Téléchargements")));
        let moved = "XDG_DOWNLOAD_DIR=\"/mnt/big disk\"\n";
        #[cfg(unix)]
        assert_eq!(read(moved), Some("/mnt/big disk".into()));
        #[cfg(windows)]
        assert_eq!(read(moved), None);
        assert_eq!(read("XDG_DOWNLOAD_DIR=\"somewhere\""), None);
        assert_eq!(read(""), None);
        assert!(downloads().unwrap().is_absolute());
    }

    #[test]
    fn files_of_the_system_are_recognised() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("file");
        assert!(!is_part_of_the_system(&file));
        assert!(!is_part_of_the_system(Path::new("file")));

        #[cfg(windows)]
        let system = variable("SystemRoot").unwrap().join("SYSTEM32");
        #[cfg(unix)]
        let system = PathBuf::from("/usr/bin");
        assert!(is_part_of_the_system(&system.join("file")));

        // The same place, under another name.
        #[cfg(unix)]
        {
            let link = folder.path().join("link");
            std::os::unix::fs::symlink(&system, &link).unwrap();
            assert!(is_part_of_the_system(&link.join("file")));
        }
    }
}
