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
