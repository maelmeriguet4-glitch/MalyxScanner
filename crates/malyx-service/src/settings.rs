use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The choices of the user, shared by the application and its background watch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Scan what arrives in the folders, even if the application is closed.
    pub watch: bool,
    /// The watched folders.
    #[serde(with = "crate::text::list")]
    pub folders: Vec<PathBuf>,
    /// The watch puts malicious files in quarantine.
    pub quarantine: bool,
    /// Nobody can start a file that arrives before the end of its scan.
    pub hold: bool,
    /// Language of the application, such as `fr`. `None` follows the computer.
    pub language: Option<String>,
    /// Colours of the application, `light` or `dark`. `None` follows the computer.
    pub theme: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            watch: false,
            folders: crate::downloads().into_iter().collect(),
            quarantine: true,
            hold: true,
            language: None,
            theme: None,
        }
    }
}

impl Settings {
    /// Reads the choices, or gives the first ones if nothing was chosen yet.
    pub fn load(file: &Path) -> io::Result<Self> {
        match fs::read(file) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Self::default()),
            bytes => Ok(serde_json::from_slice(&bytes?)?),
        }
    }

    /// Replaces the file at once.
    pub fn save(&self, file: &Path) -> io::Result<()> {
        write_at_once(file, &serde_json::to_vec_pretty(self)?)
    }
}

/// Nobody can see half of the file.
pub(crate) fn write_at_once(file: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(folder) = file.parent() {
        fs::create_dir_all(folder)?;
    }
    let new = file.with_extension(format!("{}.new", std::process::id()));
    fs::write(&new, content)?;
    fs::rename(&new, file).inspect_err(|_| {
        let _ = fs::remove_file(&new);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choices_are_kept() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("new").join("settings.json");
        let first = Settings::load(&file).unwrap();
        assert!(!first.watch && first.quarantine);
        let chosen = Settings {
            watch: true,
            folders: vec!["a".into(), "é b".into()],
            quarantine: false,
            hold: false,
            language: Some("fr".into()),
            theme: Some("dark".into()),
        };
        chosen.save(&file).unwrap();
        assert_eq!(Settings::load(&file).unwrap(), chosen);

        // Written by a newer version, then by an older one.
        fs::write(&file, r#"{"watch": true, "unknown": 1}"#).unwrap();
        assert!(Settings::load(&file).unwrap().watch);
        // Never taken for "no watch", which would be silent.
        fs::write(&file, r#"{"watch": tr"#).unwrap();
        assert!(Settings::load(&file).is_err());
    }
}
