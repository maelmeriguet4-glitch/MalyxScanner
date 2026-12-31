use std::io::{Cursor, Write};

use ::cfb::{CompoundFile, Version};

use super::office::decompress;
use super::pdf_filters::{Parameters, decode};
use super::tests::*;
use super::*;

const PASSWORD: (Option<String>, Gap) = (None, Gap::PasswordProtected);

/// Names of the files that were found, without their content.
fn names(files: &[(String, Vec<u8>)]) -> Vec<&str> {
    files.iter().map(|(name, _)| name.as_str()).collect()
}

fn content<'s>(seen: &'s Seen, name: &str) -> &'s [u8] {
    let found = seen.files.iter().find(|(other, _)| other == name);
    let Some((_, content)) = found else {
        panic!("{name} is not in {:?}", names(&seen.files));
    };
    content
}

fn compound_with(version: Version, streams: &[(&str, &[u8])]) -> Vec<u8> {
    let file = Cursor::new(vec![]);
    let mut file = CompoundFile::create_with_version(version, file).unwrap();
    for (path, content) in streams {
        if let Some((folder, _)) = path.rsplit_once('/') {
            file.create_storage_all(folder).unwrap();
        }
        file.create_stream(path)
            .unwrap()
            .write_all(content)
            .unwrap();
    }
    file.into_inner().into_inner()
}

fn compound(streams: &[(&str, &[u8])]) -> Vec<u8> {
    compound_with(Version::V3, streams)
}

/// The source of a macro, "compressed" without making it shorter.
fn module(source: &str) -> Vec<u8> {
    let mut bytes = b"compiled macro\x01".to_vec();
    for chunk in source.as_bytes().chunks(3000) {
        let mut content = vec![];
        for letters in chunk.chunks(8) {
            content.push(0);
            content.extend(letters);
        }
        bytes.extend((0xB000 | (content.len() as u16 - 1)).to_le_bytes());
        bytes.extend(content);
    }
    bytes
}

fn attached(name: &str, content: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0, 0, 2, 0];
    for text in [name, "C:\\folder\\original.txt"] {
        bytes.extend(text.as_bytes());
        bytes.push(0);
    }
    bytes.extend([0, 0, 3, 0]);
    let copy = b"C:\\copy.txt\0";
    bytes.extend((copy.len() as u32).to_le_bytes());
    bytes.extend(copy);
    bytes.extend((content.len() as u32).to_le_bytes());
    bytes.extend(content);
    bytes.extend(b"something else");
    bytes
}

fn zlib(content: &[u8]) -> Vec<u8> {
    let mut writer = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::fast());
    writer.write_all(content).unwrap();
    writer.finish().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn compound_files_are_opened() {
    // The table of the sectors is itself in several places above 7 MB.
    let big: Vec<u8> = (0..=250).cycle().take(8_000_001).collect();
    let streams: &[(&str, &[u8])] = &[
        ("one", b"1"),
        ("folder/small", &big[..200]),
        ("folder/inside/4095", &big[..4095]),
        ("folder/inside/4096", &big[..4096]),
        ("big", &big),
    ];
    for version in [Version::V3, Version::V4] {
        let mut found = files(&compound_with(version, streams));
        found.sort();
        let mut expected: Vec<_> = streams
            .iter()
            .map(|(name, content)| ((*name).to_owned(), content.to_vec()))
            .collect();
        expected.sort();
        assert!(found == expected, "{:?}", names(&found));
    }
}

#[test]
fn a_stream_that_office_cannot_see_is_found() {
    let mut bytes = compound(&[("folder/secret", b"hidden")]);
    let name: Vec<_> = "Root Entry"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let root = memchr::memmem::find(&bytes, &name).unwrap();
    // The root does not lead to its first child any more.
    bytes[root + 76..root + 80].fill(0xFF);
    let found = files(&bytes);
    assert_eq!(found, [("secret".to_owned(), b"hidden".to_vec())]);
}

#[test]
fn names_of_msi_packages_are_readable() {
    // Two letters in each character, then one alone, after the mark of a table.
    let packed = "\u{4840}\u{3F3F}\u{4577}\u{446C}\u{3E6A}\u{44B2}\u{482F}";
    let found = files(&compound(&[(packed, b"content")]));
    assert_eq!(names(&found), ["_StringPool"]);
}

#[test]
fn macros_are_decompressed() {
    // Example of the documentation, [MS-OVBA] 3.2.
    let compressed = b"\x00\x23\x61\x61\x61\x62\x63\x64\x65\x82\x66\x00\x70\x61\x67\x68\x69\
        \x6A\x01\x38\x08\x61\x6B\x6C\x00\x30\x6D\x6E\x6F\x70\x06\x71\x02\x70\x04\x10\x72\x73\
        \x74\x75\x76\x10\x77\x78\x79\x7A\x00\x3C";
    let mut chunk = vec![];
    decompress(compressed, &mut chunk);
    assert_eq!(
        String::from_utf8(chunk).unwrap(),
        "#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
    );
}

#[test]
fn macros_are_read_together() {
    let first = "Attribute VB_Name = \"First\"\r\n".repeat(200);
    let second = "Attribute VB_Name = \"Second\"\r\n";
    let bytes = compound(&[
        ("Macros/VBA/First", &module(&first)),
        ("Macros/VBA/Second", &module(second)),
        ("Macros/VBA/dir", b"list"),
        ("Macros/VBA/_VBA_PROJECT", b"compiled"),
    ]);
    let seen = open(&bytes);
    assert_eq!(seen.gaps, []);
    let source = String::from_utf8(content(&seen, "macros.bas").to_vec()).unwrap();
    assert!(source.contains(&first) && source.contains(second));
}

#[test]
fn a_macro_without_its_source_is_reported() {
    let seen = open(&compound(&[("VBA/Module1", b"only the compiled form")]));
    assert_eq!(seen.gaps.len(), 1);
    assert_eq!(seen.gaps[0].0.as_deref(), Some("VBA/Module1"));
}

#[test]
fn office_documents_with_a_password_are_reported() {
    let mut word = vec![0; 100];
    word[11] = 1;
    let mut workbook = b"\x09\x08\x04\x00abcd".to_vec();
    assert_eq!(open(&compound(&[("Workbook", &workbook)])).gaps, []);
    workbook.extend(b"\x2F\x00\x02\x00\0\0\x0A\x00\x00\x00");
    let mut presentation = vec![0; 20];
    presentation[12..16].copy_from_slice(b"\xDF\xC4\xD1\xF3");
    let streams: [(&str, &[u8]); 4] = [
        ("EncryptedPackage", b"unreadable"),
        ("WordDocument", &word),
        ("Workbook", &workbook),
        ("Current User", &presentation),
    ];
    for stream in streams {
        let seen = open(&compound(&[stream]));
        assert_eq!(seen.gaps, [PASSWORD], "{stream:?}");
    }
}

#[test]
fn old_excel_macros_are_reported() {
    let sheet = b"\x85\x00\x08\x00\0\0\0\0\x00\x01\0\0\x0A\x00\x00\x00";
    let seen = open(&compound(&[("Workbook", sheet)]));
    let place = Some("Excel 4.0 macros".to_owned());
    assert_eq!(seen.gaps, [(place, Gap::ContentNotExtracted)]);
}

#[test]
fn files_attached_to_office_documents_are_found() {
    let object = attached("C:\\a\\tool.txt", b"the file");
    let word = compound(&[("ObjectPool/_1/\u{1}Ole10Native", &object)]);
    let seen = open(&word);
    assert_eq!(seen.gaps, []);
    assert_eq!(content(&seen, "tool.txt"), b"the file");
}

#[test]
fn objects_of_presentations_are_found() {
    let inside = compound(&[("a", b"text")]);
    let mut object = (inside.len() as u32).to_le_bytes().to_vec();
    object.extend(zlib(&inside));
    // PowerPoint does not write the end.
    object.truncate(object.len() - 4);
    let mut records = vec![];
    // The kind 0x1011 with the version 1 is a compressed object.
    for (version, kind, content) in [(0, 0x0FF5, &b"other"[..]), (0x10, 0x1011, &object)] {
        records.extend([version, 0]);
        records.extend(u16::to_le_bytes(kind));
        records.extend((content.len() as u32).to_le_bytes());
        records.extend(content);
    }
    let seen = open(&compound(&[("PowerPoint Document", &records)]));
    assert_eq!(seen.gaps, []);
    assert!(content(&seen, "object 1") == inside);
}

#[test]
fn a_zip_inside_a_compound_file_is_not_read_twice() {
    // Enough streams to cut the second one in pieces.
    let archive = stored("a.txt", &[7; 9000]);
    let bytes = compound(&[("first", &[1; 5000]), ("Pictures", &archive)]);
    assert!(Container::all(&bytes).contains(&Container::ZipAtEnd));
    let mut seen = Seen::default();
    for container in Container::all(&bytes) {
        container.open(&bytes, &Budget::new(LIMIT), &mut seen);
    }
    assert_eq!(seen.gaps, []);

    // Windows accepts a signed package followed by a Java program.
    let glued = [compound(&[("a", b"b")]), stored("A.class", b"java")].concat();
    let mut seen = Seen::default();
    for container in Container::all(&glued) {
        container.open(&glued, &Budget::new(LIMIT), &mut seen);
    }
    assert_eq!(content(&seen, "A.class"), b"java");
}

fn rtf_object(program: &str, data: &[u8]) -> Vec<u8> {
    let mut bytes = b"\x01\x05\0\0\x02\0\0\0".to_vec();
    for text in [program.as_bytes(), b"", b""] {
        bytes.extend((text.len() as u32).to_le_bytes());
        bytes.extend(text);
    }
    bytes.extend((data.len() as u32).to_le_bytes());
    bytes.extend(data);
    bytes
}

#[test]
fn objects_of_rtf_documents_are_found() {
    let object = rtf_object("Package\0", &attached("a.txt", b"the file"));
    let word = compound(&[("WordDocument", b"text")]);
    let document = format!(
        "{{\\rtf1 hello {{\\object{{\\*\\objdata {}}}}}{{\\*\\objdata\r\n{}}}\
         {{\\*\\themedata 504b0506}} bye}}",
        hex(&object),
        hex(&rtf_object("Word.Document.8\0", &word)).to_uppercase(),
    );
    let seen = open(document.as_bytes());
    assert_eq!(seen.gaps, []);
    assert_eq!(
        names(&seen.files),
        [
            "object 1",
            "a.txt",
            "object 2",
            "object 2/data",
            "themedata 1"
        ]
    );
    assert_eq!(content(&seen, "a.txt"), b"the file");
    assert_eq!(content(&seen, "object 2/data"), word);
}

/// Tricks used by attackers, which Word ignores.
#[test]
fn hidden_objects_of_rtf_documents_are_found() {
    for hidden in [
        "61 62\t6\r\n3",
        "6162\\par 63",
        "6162{\\b}63",
        "6162{\\ignored123 63}",
        "61\\bin1 b63",
        "61\\bin-5 6263",
        "6162\\{63",
        // The digit before this symbol is lost, and what follows it too.
        "617\\'41626 3",
        "xyz61-62-63",
    ] {
        let document = format!("{{\\rt{{\\objdata {hidden}}}646566}}");
        let found = files(document.as_bytes());
        let expected = ("object 1".to_owned(), b"abc".to_vec());
        assert_eq!(found, [expected], "{hidden}");
    }
}

/// A PDF with these objects, and nothing else: no table and no end.
fn pdf(objects: &[&[u8]]) -> Vec<u8> {
    let mut bytes = b"%PDF-1.7\n".to_vec();
    for (object, number) in objects.iter().zip(1..) {
        bytes.extend(format!("{number} 0 obj\n").as_bytes());
        bytes.extend(*object);
        bytes.extend(b"\nendobj\n");
    }
    bytes
}

fn pdf_stream(dictionary: &str, data: &[u8]) -> Vec<u8> {
    [
        format!("<< {dictionary} >>\nstream\r\n").as_bytes(),
        data,
        b"\nendstream",
    ]
    .concat()
}

#[test]
fn streams_of_pdf_documents_are_found() {
    let long = b"some words. ".repeat(10_000);
    let bytes = pdf(&[
        b"<< /Type /Catalog >>",
        &pdf_stream("/Filter /FlateDecode /Length 6 0 R", &zlib(b"first")),
        // Letters of a name can be written in hexadecimal.
        &pdf_stream("/F#69lter [/Fl#61teDecode]", &zlib(b"second")),
        &pdf_stream("/Filter /FlateDecode", &zlib(&long)),
        &pdf_stream("/Filter /DCTDecode", b"a picture"),
        &pdf_stream("/Filter 7 0 R", &zlib(b"third")),
        b"[ /FlateDecode ]",
    ]);
    let seen = open(&bytes);
    assert_eq!(seen.gaps, []);
    assert_eq!(
        names(&seen.files),
        ["structure", "object 4", "objects 2 to 6"]
    );
    assert!(content(&seen, "object 4") == long);
    assert_eq!(content(&seen, "objects 2 to 6"), b"first\nsecond\nthird\n");
}

#[test]
fn files_attached_to_pdf_documents_keep_their_name() {
    let bytes = pdf(&[
        &pdf_stream("/Type /EmbeddedFile", b"without a name"),
        &pdf_stream("", b"with a name"),
        b"<< /Type /Filespec /F (old.txt) /UF <FEFF00E9002E007400780074> /EF << /F 2 0 R >> >>",
    ]);
    let seen = open(&bytes);
    assert_eq!(seen.gaps, []);
    assert_eq!(content(&seen, "object 1"), b"without a name\n");
    assert_eq!(content(&seen, "é.txt"), b"with a name\n");
}

#[test]
fn scripts_of_pdf_documents_are_readable() {
    let bytes = pdf(&[
        b"<< /S /JavaScript /JS (ev\\141l\\(\"a\\\nb\"\\)) >>",
        b"<< /S /J#61vaScript /J#53 <6 5 76 616C 2831 29> >>",
        b"<< /JS (\xFE\xFF\0o\0k) >>",
        b"<< /JS 5 0 R >>",
        &pdf_stream("/Filter /FlateDecode", &zlib(b"in a stream")),
    ]);
    let seen = open(&bytes);
    assert_eq!(seen.gaps, []);
    assert_eq!(content(&seen, "script 1"), b"eval(\"ab\")");
    assert_eq!(content(&seen, "script 2"), b"eval(1)");
    assert_eq!(content(&seen, "script 3"), b"ok");
    assert_eq!(content(&seen, "script 4"), b"in a stream");
    let structure = String::from_utf8_lossy(content(&seen, "structure"));
    assert!(structure.contains("/S /JavaScript /JS (eval(1))"));
}

#[test]
fn compressed_objects_of_pdf_documents_are_read() {
    // A text that is not closed hides nothing, because each object has its place.
    let objects = b"7 0 8 6 ((((((<< /JS (hidden) >>";
    let filters = "/Filter /FlateDecode /N 2 /First 8";
    let seen = open(&pdf(&[&pdf_stream(filters, &zlib(objects))]));
    assert_eq!(seen.gaps, []);
    assert_eq!(content(&seen, "script 1"), b"hidden");
}

#[test]
fn a_false_object_does_not_hide_the_next_ones() {
    let bytes = pdf(&[
        b"(((( never closed",
        b"<< /Length 200 >> stream\n",
        b"<< /JS (hidden) >>",
        &pdf_stream("", b"seen too"),
    ]);
    let seen = open(&bytes);
    assert_eq!(content(&seen, "script 1"), b"hidden");
    assert!(
        seen.files
            .iter()
            .any(|(_, content)| { memchr::memmem::find(content, b"seen too").is_some() })
    );
}

#[test]
fn a_pdf_without_its_content_is_reported() {
    let empty = open(b"%PDF-1.7 and nothing else");
    assert_eq!(damaged_gaps(&empty), 1);
    let cut = open(b"%PDF-1.7\n1 0 obj << /Length 1000 >> stream\nthe beginn");
    assert_eq!(damaged_gaps(&cut), 1);
    assert_eq!(content(&cut, "objects 1 to 1"), b"the beginn\n");
    // A text that only speaks about PDF is not one.
    assert_eq!(files(b"A PDF starts with %PDF-1.7"), []);
}

#[test]
fn every_filter_of_pdf_documents_is_known() {
    let text = b"abcabcabcabd";
    let decoded = |filters: &[&str], data: &[u8]| {
        let filters: Vec<_> = filters
            .iter()
            .map(|name| (name.as_bytes().to_vec(), Parameters::default()))
            .collect();
        let mut content = vec![];
        let mut reader = decode(Box::new(data), &filters).ok().unwrap();
        reader.read_to_end(&mut content).unwrap();
        content
    };
    // Example of the documentation of PDF.
    let lzw = b"\x80\x0B\x60\x50\x22\x0C\x0C\x85\x01";
    assert_eq!(decoded(&["LZWDecode"], lzw), b"-----A---B");
    let ascii = b"9jqo^BlbD-\r\nBleB1DJ+*+F(f,q~>";
    assert_eq!(decoded(&["ASCII85Decode"], ascii), b"Man is distinguished");
    assert_eq!(decoded(&["ASCII85Decode"], b"z!!~>abcde"), b"\0\0\0\0\0");
    assert_eq!(decoded(&["ASCIIHexDecode"], b"61 6 2\n637> 61"), b"abcp");
    assert_eq!(
        decoded(&["RunLengthDecode"], b"\x02abc\xFDd\x80xyz"),
        b"abcdddd"
    );
    let both = hex(&zlib(text));
    let filters = ["ASCIIHexDecode", "FlateDecode"];
    assert_eq!(decoded(&filters, both.as_bytes()), text);
    // Readers do not care about the header and the checksum.
    let mut wrong = zlib(text);
    wrong[0] = 0;
    wrong.truncate(wrong.len() - 4);
    assert_eq!(decoded(&["FlateDecode"], &wrong), text);
}

#[test]
fn differences_between_lines_are_undone() {
    // One line for each method of the PNG format, with three bytes per point.
    let lines = [
        [0, 1, 2, 3, 4, 5, 6],
        [1, 1, 2, 3, 3, 3, 3],
        [2, 0, 0, 0, 0, 0, 1],
        [3, 1, 1, 2, 0, 0, 0],
        [4, 0, 0, 0, 1, 1, 1],
    ];
    let dictionary = "/Filter /FlateDecode /DecodeParms << /Predictor 15 /Colors 3 /Columns 2 >>";
    let bytes = pdf(&[&pdf_stream(dictionary, &zlib(lines.as_flattened()))]);
    let expected = [
        [1, 2, 3, 4, 5, 6],
        [1, 2, 3, 4, 5, 6],
        [1, 2, 3, 4, 5, 7],
        [1, 2, 3, 2, 3, 5],
        [1, 2, 3, 3, 4, 6],
    ];
    let found = open(&bytes);
    let found = content(&found, "objects 1 to 1");
    assert_eq!(found[..30], *expected.as_flattened());
}

#[test]
fn big_streams_are_read_by_pieces() {
    let mut picture = vec![7; 100_000_000];
    picture.extend(b"the end");
    let mut seen = Counter::default();
    let bytes = pdf(&[&pdf_stream("/Filter /FlateDecode", &zlib(&picture))]);
    // More than what can be in memory at once.
    let budget = Budget::new(LIMIT);
    let _held = budget.hold(MEMORY - 80 * 1024 * 1024).unwrap();
    Container::Pdf.open(&bytes, &budget, &mut seen);
    assert_eq!(seen.gaps, 0);
    assert_eq!(seen.bytes, picture.len());
    assert_eq!(seen.last, b"the end");
}

/// Remembers only sizes.
#[derive(Default)]
struct Counter {
    bytes: usize,
    gaps: usize,
    /// The seven last bytes.
    last: Vec<u8>,
}

impl Visitor for Counter {
    fn file(&mut self, name: &str, _: &[u8]) {
        panic!("{name} is not a file");
    }

    fn part(&mut self, name: &str, bytes: &[u8]) {
        if name.starts_with("object ") {
            self.bytes += bytes.len();
            self.last = bytes[bytes.len() - 7..].to_vec();
        }
    }

    fn decoded(&mut self, name: &str, _: &[u8]) {
        panic!("{name} is not a script");
    }

    fn evidence(&mut self, _: Evidence) {
        panic!("nothing is suspicious");
    }

    fn gap(&mut self, _: Option<&str>, _: Gap) {
        self.gaps += 1;
    }
}

#[test]
fn files_added_to_onenote_pages_are_found() {
    let file = |content: &[u8], length: u64| {
        let mark = b"\xE7\x16\xE3\xBD\x65\x26\x11\x45\xA4\xC4\x8D\x4D\x0B\x7A\x9E\xAC";
        [mark, &length.to_le_bytes()[..], &[0; 12], content].concat()
    };
    let start = [
        b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3",
        &[0; 32][..],
        b"\x3F\xDD\x9A\x10\x1B\x91\xF5\x49\xA5\xD0\x17\x91\xED\xC8\xAE\xD8",
    ]
    .concat();
    let page = [&start[..], b"text", &file(b"first", 5), &file(b"second", 6)].concat();
    let seen = open(&page);
    assert_eq!(seen.gaps, []);
    assert_eq!(content(&seen, "attached file 1"), b"first");
    assert_eq!(content(&seen, "attached file 2"), b"second");

    let cut = [&start[..], &file(b"cut", 1000)].concat();
    let seen = open(&cut);
    assert_eq!(content(&seen, "attached file 1"), b"cut");
    assert_eq!(seen.gaps.len(), 1);

    // The format of the web version is not read.
    let other = [&start[..16], &[1; 100]].concat();
    assert_eq!(open(&other).gaps, [(None, Gap::ContentNotExtracted)]);
}

#[test]
fn objects_that_overlap_are_not_read_forever() {
    // Each text is never closed, so it goes until the end.
    let texts = [&b"%PDF-1.7\n"[..], &b"1 0 obj (".repeat(1_000_000)].concat();
    // All the objects are at the same place.
    let objects = b"1 0 ".repeat(1_000_000);
    let objects = pdf(&[&pdf_stream("/N 1000000 /First 0", &objects)]);
    let dictionaries = [&b"1 0 "[..], &b"<< /A ".repeat(100)].concat().repeat(5000);
    let dictionaries = pdf(&[&pdf_stream("/N 1000000 /First 4", &dictionaries)]);
    for bytes in [texts, objects, dictionaries] {
        let start = Instant::now();
        let seen = open(&bytes);
        assert!(start.elapsed() < Duration::from_secs(30));
        assert!(seen.gaps.iter().all(|(_, gap)| *gap == Gap::TooMuchContent));
    }
}

#[test]
fn unreadable_streams_are_reported() {
    let wrong = pdf(&[&pdf_stream(
        "/Filter /FlateDecode",
        b"x\x9C\xFF\xFF\xFF\xFF",
    )]);
    let seen = open(&wrong);
    assert_eq!(damaged_gaps(&seen), 1);
    assert_eq!(seen.gaps[0].0.as_deref(), Some("object 1"));
}

#[test]
fn unknown_filters_are_reported() {
    let seen = open(&pdf(&[&pdf_stream("/Filter /Unknown", b"data")]));
    let place = Some("object 1".to_owned());
    assert_eq!(seen.gaps, [(place, Gap::ContentNotExtracted)]);
}

/// Encrypted documents that open without asking anything.
#[test]
fn pdf_documents_without_password_are_decrypted() {
    let samples: [(&str, &[u8]); 4] = [
        ("rc4-40", include_bytes!("../../samples/rc4-40.pdf")),
        ("rc4-128", include_bytes!("../../samples/rc4-128.pdf")),
        ("aes-128", include_bytes!("../../samples/aes-128.pdf")),
        ("aes-256", include_bytes!("../../samples/aes-256.pdf")),
    ];
    for (name, bytes) in samples {
        let seen = open(bytes);
        assert_eq!(seen.gaps, [], "{name}");
        assert_eq!(content(&seen, "note.txt"), b"the attached file", "{name}");
        assert_eq!(
            content(&seen, "script 1"),
            b"app.alert(\"hello\")",
            "{name}"
        );
    }

    let seen = open(include_bytes!("../../samples/password.pdf"));
    assert_eq!(seen.gaps, [PASSWORD]);
    assert_eq!(names(&seen.files), ["structure"]);
}

#[test]
fn damaged_documents_never_stop_the_program() {
    let object = rtf_object("Package\0", &attached("a.txt", b"the file"));
    let samples = [
        compound(&[
            ("Macros/VBA/First", &module("Attribute VB_Name")),
            ("Workbook", b"\x85\x00\x08\x00\0\0\0\0\x00\x01\0\0"),
            ("\u{1}Ole10Native", &attached("a", b"b")),
            ("long", &[1; 9000]),
        ]),
        format!("{{\\rtf{{\\objdata {}}}}}", hex(&object)).into_bytes(),
        pdf(&[
            b"<< /JS (a) /Type /Filespec /F (b) /EF << /F 3 0 R >> >>",
            &pdf_stream("/N 1 /First 4", b"1 0 << /JS (c) >>"),
            &pdf_stream("/Filter [/LZW /AHx]", b"\x80\x0B\x60\x50\x22\x0C"),
            &pdf_stream("/Filter /A85", b"9jqo^BlbD-~>"),
        ]),
        include_bytes!("../../samples/rc4-40.pdf").to_vec(),
        include_bytes!("../../samples/aes-256.pdf").to_vec(),
    ];
    damage(&samples);
}
