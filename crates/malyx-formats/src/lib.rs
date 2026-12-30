//! Finds out what a file really is by reading its bytes.
//!
//! The file name is never used to decide the type. It is only compared with
//! the real type afterwards, to spot programs disguised as documents.

use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use file_format::{FileFormat, Kind};
use malyx_core::{Evidence, FileType, Strength};

/// Extensions a person expects to be harmless to open.
///
/// Only extensions that legitimate software never gives to a program belong
/// here. For instance `.fon` is absent: Windows bitmap fonts are executables.
const HARMLESS_EXTENSIONS: &[&str] = &[
    "7z", "avi", "bmp", "csv", "doc", "docx", "flac", "gif", "gz", "htm", "html", "jpeg", "jpg",
    "json", "log", "md", "mkv", "mov", "mp3", "mp4", "odp", "ods", "odt", "ogg", "pdf", "png",
    "ppt", "pptx", "rar", "rtf", "svg", "tar", "tif", "tiff", "txt", "wav", "webm", "webp", "wmv",
    "xls", "xlsx", "xml", "zip",
];

/// First bytes of formats that carry compressed or embedded content whatever
/// their final type is: ZIP (also Office and JAR), old Office and MSI, PDF, RTF.
const CONTAINER_MAGIC: &[&[u8]] = &[
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"\xD0\xCF\x11\xE0",
    b"%PDF",
    b"{\\rt",
];

/// Reads the beginning of a file, and more when the format needs it.
pub fn detect<R: Read + Seek>(mut reader: R) -> io::Result<FileType> {
    let mut magic = Vec::with_capacity(4);
    reader.seek(SeekFrom::Start(0))?;
    reader.by_ref().take(4).read_to_end(&mut magic)?;

    reader.seek(SeekFrom::Start(0))?;
    let format = FileFormat::from_reader(&mut reader)?;

    Ok(FileType {
        name: format.name().to_owned(),
        media_type: format.media_type().to_owned(),
        extension: format.extension().to_owned(),
        executable: is_native_program(format),
        container: is_container(format, &magic),
    })
}

/// Reports a program that carries the extension of a document, picture, etc.
pub fn disguise(path: &Path, real: &FileType) -> Option<Evidence> {
    if !real.executable {
        return None;
    }
    // Windows ignores trailing dots and spaces in a name.
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    let (_, extension) = name.trim_end_matches(['.', ' ']).rsplit_once('.')?;
    HARMLESS_EXTENSIONS.contains(&extension).then(|| Evidence {
        id: "malyx/disguised-program".into(),
        strength: Strength::Hint,
        summary: format!(
            "The name ends in .{extension}, but this is a program ({}).",
            real.name
        ),
    })
}

/// `MsDosExecutable` is left out on purpose: it only means that the file starts
/// with the letters "MZ", which happens in plain text too.
fn is_native_program(format: FileFormat) -> bool {
    matches!(
        format,
        FileFormat::PortableExecutable
            | FileFormat::DynamicLinkLibrary
            | FileFormat::NewExecutable
            | FileFormat::LinearExecutable
            | FileFormat::ExecutableAndLinkableFormat
            | FileFormat::MachO
    )
}

fn is_container(format: FileFormat, magic: &[u8]) -> bool {
    matches!(
        format.kind(),
        Kind::Archive | Kind::Compressed | Kind::Disk | Kind::Ebook | Kind::Package
    ) || CONTAINER_MAGIC.contains(&magic)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    /// Smallest header recognised as a Windows program.
    fn pe() -> Vec<u8> {
        let mut bytes = vec![0; 256];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60] = 128;
        bytes[128..132].copy_from_slice(b"PE\0\0");
        bytes
    }

    fn detect_bytes(bytes: &[u8]) -> FileType {
        detect(Cursor::new(bytes)).unwrap()
    }

    #[test]
    fn regression_03_program_renamed_as_picture() {
        let real = detect_bytes(&pe());
        assert!(real.executable);
        for name in ["photo.jpg", "PHOTO.JPG", "photo.jpg. .", "invoice.pdf"] {
            let evidence = disguise(Path::new(name), &real).expect(name);
            assert_eq!(evidence.strength, Strength::Hint);
        }
    }

    #[test]
    fn regression_03_also_covers_linux_programs() {
        let real = detect_bytes(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x03\0\x3e\0");
        assert!(disguise(Path::new("photo.jpg"), &real).is_some());
    }

    #[test]
    fn honest_names_are_not_reported() {
        let real = detect_bytes(&pe());
        for name in [
            "setup.exe",
            "lib.dll",
            "font.fon",
            "data.bin",
            "noextension",
        ] {
            assert_eq!(disguise(Path::new(name), &real), None, "{name}");
        }
    }

    #[test]
    fn regression_11_padding_does_not_hide_a_program() {
        let mut inflated = pe();
        inflated.resize(50_000_000, 0);
        assert_eq!(detect_bytes(&inflated).name, "Portable Executable");
    }

    #[test]
    fn text_that_starts_with_mz_is_not_a_program() {
        let real = detect_bytes(b"MZ is how DOS programs start.\n");
        assert!(!real.executable);
    }

    #[test]
    fn containers_are_recognised() {
        for bytes in [
            &b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"[..],
            b"PK\x03\x04 damaged archive",
            b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
            b"%PDF-1.7",
            b"{\\rtf1 }",
            b"\x1f\x8b\x08\0",
            b"7z\xBC\xAF\x27\x1C",
        ] {
            assert!(detect_bytes(bytes).container, "{bytes:?}");
        }
    }

    #[test]
    fn unknown_and_empty_files_get_a_type_too() {
        assert_eq!(
            detect_bytes(&[0, 1, 2, 3]).media_type,
            "application/octet-stream"
        );
        assert!(!detect_bytes(&[]).name.is_empty());
        assert!(!detect_bytes(b"hello\n").container);
    }
}
