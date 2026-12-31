use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{Cursor, Write};

use ::zip::write::SimpleFileOptions;
use ::zip::{CompressionMethod, ZipWriter};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use sevenz_rust2::{ArchiveEntry, ArchiveWriter};

use super::*;

const END: &[u8] = b"PK\x05\x06";

pub(super) const LIMIT: Duration = Duration::from_secs(60);

/// Everything that was found, in order.
#[derive(Default)]
pub(super) struct Seen {
    pub(super) files: Vec<(String, Vec<u8>)>,
    pub(super) gaps: Vec<(Option<String>, Gap)>,
    /// Hints about the way the container is made.
    pub(super) evidence: Vec<Evidence>,
}

impl Visitor for Seen {
    fn file(&mut self, name: &str, bytes: &[u8]) {
        self.files.push((name.to_owned(), bytes.to_vec()));
    }

    fn part(&mut self, name: &str, bytes: &[u8]) {
        self.file(name, bytes);
    }

    fn decoded(&mut self, name: &str, bytes: &[u8]) {
        self.file(name, bytes);
    }

    fn evidence(&mut self, evidence: Evidence) {
        self.evidence.push(evidence);
    }

    fn gap(&mut self, name: Option<&str>, gap: Gap) {
        self.gaps.push((name.map(str::to_owned), gap));
    }
}

/// The same numbers every time, so that a failure can be repeated.
struct Random(u64);

impl Random {
    fn new() -> Self {
        Self(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
}

fn open_within(bytes: &[u8], budget: &Budget) -> Seen {
    let mut seen = Seen::default();
    let containers = Container::all(bytes);
    assert_eq!(containers.len(), 1, "{containers:?}");
    containers[0].open(bytes, budget, &mut seen);
    seen
}

pub(super) fn open(bytes: &[u8]) -> Seen {
    give_to_fuzzer(bytes);
    open_within(bytes, &Budget::new(LIMIT))
}

/// The fuzzer starts from the contents of these tests: see `fuzz/README.md`.
fn give_to_fuzzer(bytes: &[u8]) {
    let folder = std::env::var_os("MALYX_SEEDS").filter(|_| bytes.len() < 64 * 1024);
    if let Some(folder) = folder {
        let mut hasher = DefaultHasher::new();
        bytes.hash(&mut hasher);
        let name = format!("{:016x}", hasher.finish());
        std::fs::write(std::path::Path::new(&folder).join(name), bytes).unwrap();
    }
}

/// Opens a container that must be read without any problem.
pub(super) fn files(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let seen = open(bytes);
    assert_eq!(seen.gaps, []);
    seen.files
}

fn sample() -> Vec<(String, Vec<u8>)> {
    let long = "folder/a name that does not fit in sixteen letters.bin";
    vec![
        ("a.txt".into(), b"first".to_vec()),
        (long.into(), (0..=255).cycle().take(200_001).collect()),
        ("odd".into(), b"123".to_vec()),
    ]
}

fn zip_with(method: CompressionMethod, files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(vec![]));
    let options = SimpleFileOptions::default().compression_method(method);
    writer.add_directory("folder", options).unwrap();
    for (name, content) in files {
        writer.start_file(name.as_str(), options).unwrap();
        writer.write_all(content).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

pub(super) fn stored(name: &str, content: &[u8]) -> Vec<u8> {
    zip_with(
        CompressionMethod::Stored,
        &[(name.to_owned(), content.to_vec())],
    )
}

fn tar_of(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(vec![]);
    for (name, content) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        builder
            .append_data(&mut header, name, content.as_slice())
            .unwrap();
    }
    builder.into_inner().unwrap()
}

pub(super) fn gz(content: &[u8]) -> Vec<u8> {
    let mut writer = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
    writer.write_all(content).unwrap();
    writer.finish().unwrap()
}

fn bz2(content: &[u8]) -> Vec<u8> {
    let mut writer = ::bzip2::write::BzEncoder::new(vec![], ::bzip2::Compression::fast());
    writer.write_all(content).unwrap();
    writer.finish().unwrap()
}

fn xz(content: &[u8]) -> Vec<u8> {
    let options = lzma_rust2::XzOptions::with_preset(0);
    let mut writer = lzma_rust2::XzWriter::new(vec![], options).unwrap();
    writer.write_all(content).unwrap();
    writer.finish().unwrap()
}

fn zst(content: &[u8]) -> Vec<u8> {
    compress_to_vec(content, CompressionLevel::Fastest)
}

fn seven_zip(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(vec![])).unwrap();
    for (name, content) in files {
        let entry = ArchiveEntry::new_file(name);
        writer
            .push_archive_entry(entry, Some(content.as_slice()))
            .unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn ar_header(name: &str, size: usize) -> Vec<u8> {
    format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 644).into_bytes()
}

/// Same as the official tool: a list, and contents one after the other.
fn asar(list: &str, contents: &[u8]) -> Vec<u8> {
    let padded = list.len().next_multiple_of(4);
    let numbers = [4, padded + 8, padded + 4, list.len()];
    let mut bytes: Vec<u8> = numbers
        .iter()
        .flat_map(|number| (*number as u32).to_le_bytes())
        .collect();
    bytes.extend(list.as_bytes());
    bytes.resize(16 + padded, 0);
    bytes.extend(contents);
    bytes
}

const ASAR: &str = r#"{"files":{
    "main.js":{"size":3,"integrity":{"algorithm":"SHA256","blocks":["00"]},"offset":"0"},
    "node_modules":{"files":{
        "a":{"files":{"caf\u00e9.js":{"offset":"3","size":4},"empty":{"size":0,"offset":"7"}}},
        "link":{"link":"node_modules/a"},
        "native.node":{"size":9000,"unpacked":true}}},
    "last":{"size":2,"offset":"7","executable":true}}}"#;

pub(super) fn damaged_gaps(seen: &Seen) -> usize {
    let gaps = seen.gaps.iter();
    gaps.filter(|(_, gap)| matches!(gap, Gap::Damaged { .. }))
        .count()
}

#[test]
fn zip_files_are_opened() {
    for method in [
        CompressionMethod::Stored,
        CompressionMethod::Deflated,
        CompressionMethod::Bzip2,
    ] {
        assert_eq!(files(&zip_with(method, &sample())), sample());
    }
    assert_eq!(files(&zip_with(CompressionMethod::Stored, &[])), []);
}

#[test]
fn seven_zip_files_are_opened() {
    let mut found = files(&seven_zip(&sample()));
    found.sort();
    let mut expected = sample();
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn tar_files_are_opened_even_compressed() {
    let tar = tar_of(&sample());
    assert_eq!(files(&tar), sample());
    for compress in [gz, bz2, xz, zst] {
        assert_eq!(files(&compress(&tar)), sample());
    }
}

#[test]
fn compressed_files_are_opened() {
    let content = sample().remove(1).1;
    for compress in [gz, bz2, xz, zst] {
        let expected = [("content".to_owned(), content.clone())];
        assert_eq!(files(&compress(&content)), expected);
    }
    let named = flate2::GzBuilder::new().filename("setup.exe");
    let mut writer = named.write(vec![], flate2::Compression::fast());
    writer.write_all(b"abc").unwrap();
    let expected = [("setup.exe".to_owned(), b"abc".to_vec())];
    assert_eq!(files(&writer.finish().unwrap()), expected);
}

#[test]
fn ar_files_are_opened() {
    let mut ar = b"!<arch>\n".to_vec();
    ar.extend(ar_header("/", 4));
    ar.extend(b"\0\0\0\0");
    ar.extend(ar_header("//", 24));
    ar.extend(b"a name that is long.o/\n\n");
    ar.extend(ar_header("/0", 3));
    ar.extend(b"odd\n");
    ar.extend(ar_header("short/", 4));
    ar.extend(b"even");
    ar.extend(ar_header("#1/8", 11));
    ar.extend(b"bsd.o\0\0\0xyz\n");
    let expected = [
        ("a name that is long.o".to_owned(), b"odd".to_vec()),
        ("short".to_owned(), b"even".to_vec()),
        ("bsd.o".to_owned(), b"xyz".to_vec()),
    ];
    assert_eq!(files(&ar), expected);

    ar.truncate(ar.len() - 8);
    let seen = open(&ar);
    assert_eq!((seen.files.len(), damaged_gaps(&seen)), (3, 1));
}

#[test]
fn electron_archives_are_opened() {
    let bytes = asar(ASAR, b"onefourxy");
    let name = |name: &str, content: &[u8]| (name.to_owned(), content.to_vec());
    let expected = [
        name("main.js", b"one"),
        name("node_modules/a/caf\u{e9}.js", b"four"),
        name("node_modules/a/empty", b""),
        name("last", b"xy"),
    ];
    assert_eq!(files(&bytes), expected);

    let seen = open(&bytes[..bytes.len() - 1]);
    let gap = seen.gaps[0].0.as_deref();
    assert_eq!((seen.files.len(), damaged_gaps(&seen)), (4, 1));
    assert_eq!(gap, Some("last"));

    // The files before the damage are given.
    let seen = open(&asar(&ASAR[..ASAR.len() - 30], b"onefourxy"));
    assert_eq!((seen.files.len(), damaged_gaps(&seen)), (3, 1));
}

#[test]
fn an_electron_archive_can_lie_about_its_files() {
    for list in [
        r#"{"files":{"a":{"size":1,"offset":"-1"}}}"#,
        r#"{"files":{"a":{"offset":"0"}}}"#,
        r#"{"files":{"a":{"size":1,"offset":"18446744073709551615"}}}"#,
        r#"{"files":{"a":{"size":18446744073709551615,"offset":"0"}}}"#,
        r#"{"files":{"a":{"size":-1,"offset":"0"}}}"#,
        r#"{"files":["a"]}"#,
        "nothing",
    ] {
        let seen = open(&asar(list, b"abc"));
        assert_eq!(damaged_gaps(&seen), 1, "{list}");
    }
    let folders = r#"{"files":{"a":"#.repeat(200_000);
    assert_eq!(damaged_gaps(&open(&asar(&folders, b""))), 1);

    let long = format!(r#"{{"files":{{"{}":{{}}}}}}"#, "a".repeat(20 << 20));
    assert_eq!(open(&asar(&long, b"")).gaps, [(None, Gap::TooMuchContent)]);

    // The same megabyte, as many times as the attacker wants.
    let entry = |number| format!(r#""{number}":{{"size":1048576,"offset":"0"}}"#);
    let entries: Vec<_> = (0..5000).map(entry).collect();
    let list = format!(r#"{{"files":{{{}}}}}"#, entries.join(","));
    let bytes = asar(&list, &vec![0; 1 << 20]);
    let budget = Budget::new(LIMIT);
    let mut count = Count(0);
    Container::Asar.open(&bytes, &budget, &mut count);
    assert_eq!(count.0, 4096);
    assert_eq!(budget.exhausted(), Some(Gap::TooMuchContent));
}

struct Count(usize);

impl Visitor for Count {
    fn file(&mut self, _: &str, _: &[u8]) {
        self.0 += 1;
    }

    fn part(&mut self, _: &str, _: &[u8]) {}

    fn decoded(&mut self, _: &str, _: &[u8]) {}

    fn evidence(&mut self, _: Evidence) {}

    fn gap(&mut self, _: Option<&str>, _: Gap) {}
}

/// Programs only show the last archive, or only the first one.
#[test]
fn glued_archives_are_all_opened() {
    let zip = [stored("hidden", b"1"), stored("visible", b"2")].concat();
    let names: Vec<_> = files(&zip).into_iter().map(|(name, _)| name).collect();
    assert_eq!(names, ["visible", "hidden"]);

    let empty = zip_with(CompressionMethod::Stored, &[]);
    let zip = [stored("hidden", b"1"), empty].concat();
    assert_eq!(files(&zip), [("hidden".to_owned(), b"1".to_vec())]);

    let one = |name: &str| tar_of(&[(name.to_owned(), b"x".to_vec())]);
    let names: Vec<_> = files(&[one("first"), one("second")].concat())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(names, ["first", "second"]);

    let skippable = b"\x50\x2A\x4D\x18\x03\0\0\0abc".to_vec();
    for parts in [
        [gz(b"ab"), gz(b"cd")].concat(),
        [bz2(b"ab"), bz2(b"cd")].concat(),
        [xz(b"ab"), xz(b"cd")].concat(),
        [zst(b"ab"), skippable, zst(b"cd")].concat(),
    ] {
        assert_eq!(files(&parts), [("content".to_owned(), b"abcd".to_vec())]);
    }
}

#[test]
fn an_archive_after_a_program_is_opened() {
    let list = [("setup.exe".to_owned(), b"payload".to_vec())];
    let program = vec![1; 5000];
    let installer = [program.clone(), stored("setup.exe", b"payload")].concat();
    assert_eq!(Container::all(&installer), [Container::ZipAtEnd]);
    assert_eq!(files(&installer), list);

    let mut installer = program;
    // The signature alone is in every program that reads 7z files.
    installer[1000..1006].copy_from_slice(b"7z\xBC\xAF\x27\x1C");
    installer.extend(seven_zip(&list));
    assert_eq!(Container::all(&installer), [Container::SevenZipAt(5000)]);
    assert_eq!(files(&installer), list);
}

/// 7-Zip ignores what follows a 7z archive.
#[test]
fn a_zip_after_another_archive_is_opened() {
    let list = [("visible".to_owned(), b"1".to_vec())];
    let both = [seven_zip(&list), stored("hidden", b"2")].concat();
    let mut seen = Seen::default();
    for container in Container::all(&both) {
        container.open(&both, &Budget::new(LIMIT), &mut seen);
    }
    let names: Vec<_> = seen.files.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!((names, seen.gaps), (vec!["visible", "hidden"], vec![]));
}

#[test]
fn a_program_that_reads_zip_files_is_not_one() {
    let mut program = vec![1; 5000];
    program[100..104].copy_from_slice(b"PK\x03\x04");
    program[4000..4004].copy_from_slice(b"PK\x05\x06");
    assert_eq!(files(&program), []);
}

#[test]
fn a_file_missing_from_the_list_of_a_zip_is_noticed() {
    let mut zip = stored("visible", b"1");
    let hidden = stored("hidden!", b"2");
    // The header and the content, without the list and the end.
    let header = memchr::memmem::rfind(&hidden, b"PK\x03\x04").unwrap();
    let list = memchr::memmem::find(&hidden, b"PK\x01\x02").unwrap();
    let place = memchr::memmem::find(&zip, b"PK\x01\x02").unwrap();
    zip.splice(place..place, hidden[header..list].iter().copied());
    // Where the list starts, in the end record.
    let position = zip.len() - 6;
    let start = (place + list - header) as u32;
    zip[position..position + 4].copy_from_slice(&start.to_le_bytes());

    let seen = open(&zip);
    assert_eq!(seen.files, [("visible".to_owned(), b"1".to_vec())]);
    assert_eq!(damaged_gaps(&seen), 1, "{:?}", seen.gaps);
}

#[test]
fn two_files_with_the_same_name_are_both_opened() {
    let mut zip = zip_with(
        CompressionMethod::Stored,
        &[
            ("same1".to_owned(), b"harmless".to_vec()),
            ("same2".to_owned(), b"harmful".to_vec()),
        ],
    );
    while let Some(place) = memchr::memmem::find(&zip, b"same2") {
        zip[place + 4] = b'1';
    }
    let contents: Vec<_> = files(&zip).into_iter().map(|(_, bytes)| bytes).collect();
    assert_eq!(contents, [b"harmless".to_vec(), b"harmful".to_vec()]);
}

#[test]
fn a_password_is_never_ignored() {
    let mut zip = stored("invoice.pdf.exe", b"secret");
    for (header, flags) in [(&b"PK\x03\x04"[..], 6), (b"PK\x01\x02", 8)] {
        let place = memchr::memmem::rfind(&zip, header).unwrap();
        zip[place + flags] |= 1;
    }
    let seen = open(&zip);
    assert_eq!(seen.files, []);
    let expected = [(Some("invoice.pdf.exe".into()), Gap::PasswordProtected)];
    assert_eq!(seen.gaps, expected);
}

#[test]
fn a_rare_compression_method_is_not_called_a_damage() {
    const PPMD: u8 = 98;
    let mut zip = stored("a.txt", b"content");
    for (header, method) in [(&b"PK\x03\x04"[..], 8), (b"PK\x01\x02", 10)] {
        let place = memchr::memmem::rfind(&zip, header).unwrap();
        zip[place + method] = PPMD;
    }
    let seen = open(&zip);
    assert_eq!(seen.files, []);
    let expected = [(Some("a.txt".into()), Gap::ContentNotExtracted)];
    assert_eq!(seen.gaps, expected);
}

#[test]
fn what_comes_before_a_damage_is_given() {
    let mut random = Random::new();
    let content: Vec<u8> = (0..1_000_000).map(|_| random.below(256) as u8).collect();
    for compress in [gz, bz2, xz, zst] {
        let mut bytes = compress(&content);
        bytes.truncate(bytes.len() * 2 / 3);
        let seen = open(&bytes);
        assert_eq!(damaged_gaps(&seen), 1);
        let (_, found) = &seen.files[0];
        assert!(found.len() > content.len() / 4 && content.starts_with(found));
    }
    let mut tar = tar_of(&sample());
    tar.truncate(100_000);
    let seen = open(&tar);
    assert_eq!((seen.files.len(), damaged_gaps(&seen)), (2, 1));
}

/// The decoder of XZ repeated the same step without end.
#[test]
fn a_damaged_xz_does_not_block_the_scan() {
    let mut bytes = xz(b"hello");
    // The end of the content becomes a compressed block that cannot be read.
    bytes[32..38].fill(0xF8);
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || sender.send(open(&bytes)));
    let seen = receiver.recv_timeout(LIMIT).unwrap();
    assert!(damaged_gaps(&seen) > 0, "{:?}", seen.gaps);
}

#[test]
fn a_file_bigger_than_the_memory_is_partly_read() {
    let budget = Budget::new(LIMIT);
    budget.memory.set(1_000_000);
    let zeros = vec![0; 3_000_000];
    let list = [("big".to_owned(), zeros), ("small".to_owned(), vec![1])];
    for bytes in [
        zip_with(CompressionMethod::Deflated, &list),
        gz(&tar_of(&list)),
    ] {
        let seen = open_within(&bytes, &budget);
        let sizes: Vec<_> = seen.files.iter().map(|(_, bytes)| bytes.len()).collect();
        assert_eq!(sizes, [1_000_000, 1]);
        assert_eq!(seen.gaps, [(Some("big".into()), Gap::PartlyScanned)]);
        assert_eq!(budget.memory.get(), 1_000_000, "everything is given back");
    }
}

/// The size written in an archive can be a lie, or missing.
#[test]
fn only_the_real_size_is_booked() {
    struct Check<'b>(&'b Budget, usize);
    impl Visitor for Check<'_> {
        fn file(&mut self, _: &str, bytes: &[u8]) {
            assert_eq!(self.0.memory.get() + bytes.len(), MEMORY);
            self.1 += 1;
        }
        fn part(&mut self, _: &str, _: &[u8]) {
            panic!("a file is expected");
        }
        fn decoded(&mut self, _: &str, _: &[u8]) {
            panic!("a file is expected");
        }
        fn evidence(&mut self, _: Evidence) {
            panic!("a file is expected");
        }
        fn gap(&mut self, _: Option<&str>, gap: Gap) {
            panic!("{gap:?}");
        }
    }
    let budget = Budget::new(LIMIT);
    let mut check = Check(&budget, 0);
    let content = vec![7; 20_000_000];
    for announced in [None, Some(0), Some(20_000_000), Some(u64::MAX)] {
        assert!(deliver(
            "a",
            &mut &content[..],
            announced,
            &budget,
            &mut check
        ));
    }
    assert_eq!(check.1, 4);
    assert_eq!(budget.memory.get(), MEMORY);
}

#[test]
fn a_huge_name_is_refused_before_it_fills_the_memory() {
    for kind in [tar::EntryType::GNULongName, tar::EntryType::XHeader] {
        let mut builder = tar::Builder::new(vec![]);
        let mut header = tar::Header::new_gnu();
        header.set_path("name").unwrap();
        header.set_entry_type(kind);
        header.set_size(50_000_000);
        header.set_cksum();
        builder
            .append(&header, &vec![b'a'; 50_000_000][..])
            .unwrap();
        let bytes = gz(&builder.into_inner().unwrap());

        let budget = Budget::new(LIMIT);
        let seen = open_within(&bytes, &budget);
        assert_eq!((seen.files.len(), damaged_gaps(&seen)), (0, 1));
        assert!(TOTAL - budget.total.get() < 3_000_000);
    }
}

#[test]
fn a_zip_with_an_endless_list_is_not_read_forever() {
    // The list is the same line many times, for one encrypted file.
    let mut zip = stored("a", b"1");
    let list = memchr::memmem::rfind(&zip, b"PK\x01\x02").unwrap();
    let end = memchr::memmem::find(&zip, END).unwrap();
    zip[list + 8] |= 1;
    let lines = FILES as usize + 10;
    let content = zip[..list].to_vec();
    let line = zip[list..end].to_vec();
    let bytes = [
        content,
        line.repeat(lines),
        zip64_end(list, line.len(), lines),
        END.to_vec(),
        [[0; 4], [0xFF; 4], [0xFF; 4], [0xFF; 4]].concat(),
        vec![0; 2],
    ]
    .concat();
    let mut seen = Seen::default();
    Container::Zip.open(&bytes, &Budget::new(LIMIT), &mut seen);
    let (last, others) = seen.gaps.split_last().unwrap();
    assert_eq!(last, &(None, Gap::TooMuchContent));
    assert_eq!(others.len(), FILES as usize);
}

/// The end of a ZIP that holds more than 65,535 files.
fn zip64_end(list: usize, line: usize, lines: usize) -> Vec<u8> {
    let long = |number: usize| (number as u64).to_le_bytes();
    let size = line * lines;
    [
        &b"PK\x06\x06"[..],
        &long(44),
        &[45, 0, 45, 0],
        &[0; 8],
        &long(lines),
        &long(lines),
        &long(size),
        &long(list),
        b"PK\x06\x07",
        &[0; 4],
        &long(list + size),
        &[1, 0, 0, 0],
    ]
    .concat()
}

#[test]
fn bombs_do_not_explode() {
    let zeros = vec![0; 2_000_000];
    let list = vec![("zeros".to_owned(), zeros); 5];
    let bytes = gz(&tar_of(&list));

    let budget = Budget::new(LIMIT);
    budget.total.set(5_000_000);
    assert!(open_within(&bytes, &budget).files.len() < 5);
    assert_eq!(budget.exhausted(), Some(Gap::TooMuchContent));

    let budget = Budget::new(LIMIT);
    budget.files.set(2);
    assert_eq!(open_within(&bytes, &budget).files.len(), 2);
    assert_eq!(budget.exhausted(), Some(Gap::TooMuchContent));

    let budget = Budget::new(Duration::ZERO);
    assert_eq!(open_within(&bytes, &budget).files.len(), 0);
    assert_eq!(budget.exhausted(), Some(Gap::TimedOut { limit_seconds: 0 }));
}

/// Quicker than the real fuzzer of the `fuzz` folder, and on both systems.
#[test]
fn damaged_containers_never_stop_the_program() {
    let list = &sample()[..];
    let ar = [b"!<arch>\n".to_vec(), ar_header("a/", 4), b"even".to_vec()].concat();
    let samples = [
        zip_with(CompressionMethod::Deflated, list),
        zip_with(CompressionMethod::Bzip2, list),
        seven_zip(list),
        tar_of(list),
        ar,
        asar(ASAR, b"onefourxy"),
        gz(b"some content"),
        bz2(b"some content"),
        xz(&tar_of(list)),
        zst(&tar_of(list)),
    ];
    damage(&samples);
}

/// Opens many damaged copies of each sample.
pub(super) fn damage(samples: &[Vec<u8>]) {
    let mut random = Random::new();
    let mut next = |limit| random.below(limit);
    for sample in samples {
        give_to_fuzzer(sample);
        for _ in 0..150 {
            let mut bytes = sample.clone();
            for _ in 0..=next(4) {
                // Headers are at both ends.
                let place = match next(3) {
                    0 => next(bytes.len().min(100)),
                    1 => bytes.len() - 1 - next(bytes.len().min(100)),
                    _ => next(bytes.len()),
                };
                bytes[place] = [0, 0xFF, next(256) as u8][next(3)];
            }
            if next(4) == 0 {
                bytes.truncate(next(bytes.len()));
            }
            for container in Container::all(&bytes) {
                container.open(&bytes, &Budget::new(LIMIT), &mut Seen::default());
            }
        }
    }
}
