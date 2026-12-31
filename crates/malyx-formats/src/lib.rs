//! Finds out what a file really is by reading its bytes.
//!
//! The file name is never used to decide the type. It is only compared with
//! the real type afterwards, to spot programs disguised as documents.

#![forbid(unsafe_code)]

mod container;

use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use file_format::{FileFormat, Kind};
use malyx_core::{Evidence, FileType, Strength};

pub use container::{Budget, Container, Held, Visitor};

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
    let mut magic = Vec::with_capacity(16);
    reader.seek(SeekFrom::Start(0))?;
    reader.by_ref().take(16).read_to_end(&mut magic)?;
    // The library does not know these formats.
    let unknown = match Container::at_start(&magic) {
        Some(Container::OneNote) => Some(("Microsoft OneNote", "application/onenote", "one")),
        Some(Container::Asar) => Some(("Electron Archive", "application/x-asar", "asar")),
        _ => None,
    };
    if let Some((name, media_type, extension)) = unknown {
        return Ok(FileType {
            name: name.to_owned(),
            media_type: media_type.to_owned(),
            extension: extension.to_owned(),
            executable: false,
            container: true,
        });
    }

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

/// Extensions that Windows runs when the file is opened.
const RUNNABLE_EXTENSIONS: &[&str] = &[
    "bat", "cmd", "com", "cpl", "exe", "hta", "js", "jse", "lnk", "msi", "pif", "ps1", "scr",
    "vbe", "vbs", "wsf",
];

/// Extensions of documents that attackers imitate, as in `invoice.pdf.exe`.
/// Shorter than [`HARMLESS_EXTENSIONS`], because real programs have names such
/// as `convert.json.js`.
const IMITATED_EXTENSIONS: &[&str] = &[
    "avi", "doc", "docx", "jpeg", "jpg", "mp3", "mp4", "pdf", "png", "ppt", "pptx", "rtf", "txt",
    "xls", "xlsx",
];

/// Looks for a name that lies about what the file is. `real` is `None` if the
/// content cannot be read.
pub fn suspicious_name(path: &Path, real: Option<&FileType>) -> Vec<Evidence> {
    let Some(name) = path.file_name() else {
        return vec![];
    };
    let name = name.to_string_lossy().to_lowercase();
    // Windows ignores trailing dots and spaces in a name.
    let visible = name.trim_end_matches(['.', ' ']);
    let mut parts = visible.rsplit('.');
    let last = parts.next().unwrap_or_default();
    // Spaces push the real extension out of the window.
    let before = parts.next().unwrap_or_default().trim_end();
    // `xlsx.js` only has one extension.
    let has_two = parts.next().is_some();
    let mut found = Vec::new();
    if let Some(real) = real
        && real.executable
        && HARMLESS_EXTENSIONS.contains(&last)
        && last != visible
        // Fedora has `/usr/bin/whois.md`, with the initials of its author.
        && !(last == "md" && real.extension == "elf")
    {
        found.push(hint(
            "malyx/disguised-program",
            format!(
                "The name ends in .{last}, but this is a program ({}).",
                real.name
            ),
        ));
    }
    if has_two && RUNNABLE_EXTENSIONS.contains(&last) && IMITATED_EXTENSIONS.contains(&before) {
        found.push(hint(
            "malyx/double-extension",
            format!("The name imitates a .{before} document, but opening it runs a .{last} file."),
        ));
    }
    // With U+202E, `invoice_fdp.exe` is displayed as if it ended in `.pdf`.
    if name.contains(['\u{202D}', '\u{202E}']) {
        found.push(hint(
            "malyx/reversed-name",
            "The name holds invisible characters that change the order of its letters.".into(),
        ));
    }
    found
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
    ) || CONTAINER_MAGIC.iter().any(|start| magic.starts_with(start))
}

/// Documents, which have no reason to hold a program.
pub fn is_document(file_type: &FileType) -> bool {
    const MEDIA_TYPES: &[&str] = &[
        "application/msword",
        "application/onenote",
        "application/pdf",
        "application/rtf",
        "application/vnd.ms-excel",
        "application/vnd.ms-powerpoint",
        "application/vnd.ms-publisher",
        "application/vnd.oasis.opendocument.",
        "application/vnd.openxmlformats-officedocument.",
    ];
    let starts = |start: &&str| file_type.media_type.starts_with(*start);
    MEDIA_TYPES.iter().any(starts)
}

/// Looks at a file found inside a document. Attackers ask to open it, because
/// mail services block programs but not documents.
pub fn program_in_document(name: &str, real: &FileType) -> Option<Evidence> {
    let name = name.trim_end_matches(['.', ' ']).to_lowercase();
    let extension = name.rsplit_once('.').map_or("", |(_, last)| last);
    let summary = if real.executable {
        format!("A document holds this program ({}).", real.name)
    } else if RUNNABLE_EXTENSIONS.contains(&extension) {
        format!("A document holds this .{extension} file, which runs when it is opened.")
    } else {
        return None;
    };
    Some(hint("malyx/program-in-document", summary))
}

fn hint(id: &str, summary: String) -> Evidence {
    Evidence {
        id: id.into(),
        strength: Strength::Hint,
        summary,
        inside: None,
    }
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

    fn names(name: &str, real: &FileType) -> Vec<String> {
        suspicious_name(Path::new(name), Some(real))
            .into_iter()
            .map(|evidence| evidence.id)
            .collect()
    }

    fn detect_bytes(bytes: &[u8]) -> FileType {
        detect(Cursor::new(bytes)).unwrap()
    }

    #[test]
    fn regression_03_program_renamed_as_picture() {
        let real = detect_bytes(&pe());
        assert!(real.executable);
        for name in ["photo.jpg", "PHOTO.JPG", "photo.jpg. .", "invoice.pdf"] {
            assert_eq!(names(name, &real), ["malyx/disguised-program"], "{name}");
        }
    }

    #[test]
    fn regression_03_also_covers_linux_programs() {
        let real = detect_bytes(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x03\0\x3e\0");
        assert_eq!(names("photo.jpg", &real), ["malyx/disguised-program"]);
    }

    #[test]
    fn electron_archives_have_a_name() {
        let start = b"\x04\0\0\0\x18\0\0\0\x14\0\0\0\x0e\0\0\0{\"files\":{}}  ";
        let real = detect_bytes(start);
        assert_eq!(
            (real.name.as_str(), real.container),
            ("Electron Archive", true)
        );
        // Only close to it.
        let mut other = start.to_vec();
        other[8] = 0x15;
        assert!(!detect_bytes(&other).container);
    }

    #[test]
    fn initials_of_an_author_are_not_a_disguise() {
        let elf = detect_bytes(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x03\0\x3e\0");
        assert!(names("whois.md", &elf).is_empty());
        let windows = detect_bytes(&pe());
        assert_eq!(names("readme.md", &windows), ["malyx/disguised-program"]);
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
            "pdf",
            "node.js",
            "report.pdf.bak.exe",
            "convert.json.js",
            "xlsx.js",
        ] {
            assert_eq!(names(name, &real), [""; 0], "{name}");
        }
    }

    #[test]
    fn a_name_that_imitates_a_document_is_reported() {
        let text = detect_bytes(b"WScript.Echo 1");
        for name in ["invoice.pdf.exe", "Photo.JPG.scr", "cv.docx        .js"] {
            assert_eq!(names(name, &text), ["malyx/double-extension"], "{name}");
        }
        assert_eq!(
            names("invoice_\u{202E}fdp.exe", &text),
            ["malyx/reversed-name"]
        );
    }

    #[test]
    fn programs_in_documents_are_reported() {
        let text = detect_bytes(b"hello");
        let id = |name, real| program_in_document(name, real).map(|evidence| evidence.id);
        let found = Some("malyx/program-in-document".to_owned());
        let program = detect_bytes(&pe());
        assert_eq!(id("object 1", &program), found);
        assert_eq!(id("Invoice.JS", &text), found);
        assert_eq!(id("word/document.xml", &text), None);
        assert_eq!(id("js", &text), None);

        assert!(is_document(&detect_bytes(b"%PDF-1.7")));
        assert!(is_document(&detect_bytes(b"{\\rtf1 }")));
        assert!(!is_document(&detect_bytes(b"PK\x05\x06")));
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
