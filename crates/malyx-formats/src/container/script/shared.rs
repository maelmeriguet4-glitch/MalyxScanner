//! What all the levels of a script share: a decoded script can hide another one.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::io::Read;
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use flate2::read::{DeflateDecoder, GzDecoder};

use super::lexer::{Kind, Language, Lexer};
use crate::container::{Budget, Held};

/// Bytes of a script read again, such as the body of a loop.
const AGAIN: usize = 64_000_000;

/// Tokens between two looks at the clock.
const TICK: usize = 0x10000;

/// Longest text taken out of a compressed one.
const INFLATED: u64 = 16 * 1024 * 1024;

/// Start of a content compressed with gzip.
const GZIP: &[u8] = b"\x1F\x8B\x08";

/// Longest value of an expression.
pub(super) const LONGEST: usize = 48 * 1024 * 1024;

/// Contents that are no text, for one script.
const KEPT: usize = 100;

/// A part of the script, and what it is worth. There can be a million of them.
pub(super) struct Replacement {
    pub(super) start: u32,
    pub(super) end: u32,
    pub(super) text: Box<[u8]>,
    /// This is a text, not a name.
    pub(super) quoted: bool,
}

/// Words that a script has no honest reason to hide, in lowercase.
const WORDS: &[&str] = &[
    // PowerShell
    "powershell",
    "invoke-expression",
    "invoke-webrequest",
    "invoke-command",
    "downloadstring",
    "downloadfile",
    "downloaddata",
    "net.webclient",
    "frombase64string",
    "reflection.assembly",
    "start-process",
    "start-bitstransfer",
    "set-mppreference",
    "add-mppreference",
    "amsiutils",
    "amsiinitfailed",
    "amsiscanbuffer",
    "virtualalloc",
    "virtualprotect",
    "createthread",
    "getdelegateforfunctionpointer",
    "executionpolicy",
    // Windows Script Host
    "wscript.shell",
    "shell.application",
    "scripting.filesystemobject",
    "msxml2.xmlhttp",
    "msxml2.serverxmlhttp",
    "microsoft.xmlhttp",
    "winhttp.winhttprequest",
    "adodb.stream",
    "savetofile",
    "winmgmts:",
    "win32_process",
    "activexobject",
    // Commands
    "cmd.exe",
    "cmd /c",
    "mshta",
    "regsvr32",
    "rundll32",
    "certutil",
    "bitsadmin",
    "schtasks",
    "vssadmin",
    "currentversion\\run",
    "child_process",
];

/// Values of variables such as `$PSHOME`, which hide nothing.
const PATHS: &[&str] = &[super::functions::COMSPEC, super::functions::POWERSHELL];

/// Names that only count when they are the whole text.
const NAMES: &[&str] = &[
    "iex",
    "iwr",
    "cmd",
    "execute",
    "executeglobal",
    "shellexecute",
];

static FINDER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(WORDS)
        .ok()
});

pub(super) struct Shared<'b> {
    budget: &'b Budget,
    held: RefCell<Held<'b>>,
    steps: Cell<usize>,
    again: Cell<usize>,
    over: Cell<bool>,
    /// Brackets that are open, all levels together. It limits the stack.
    pub(super) depth: Cell<usize>,
    /// Something was written in a code, and not only cut.
    decoded: Cell<bool>,
    /// Words found in a decoded text, and the language of this text.
    words: RefCell<BTreeSet<(&'static str, usize)>>,
    kept: RefCell<Vec<Vec<u8>>>,
}

const LANGUAGES: [Language; 3] = [
    Language::JavaScript,
    Language::PowerShell,
    Language::VisualBasic,
];

impl<'b> Shared<'b> {
    /// `None` if nothing more can be read.
    pub(super) fn new(budget: &'b Budget) -> Option<Self> {
        Some(Self {
            budget,
            held: RefCell::new(budget.hold(0)?),
            steps: Cell::new(0),
            again: Cell::new(0),
            over: Cell::new(false),
            depth: Cell::new(0),
            decoded: Cell::new(false),
            words: RefCell::default(),
            kept: RefCell::default(),
        })
    }

    /// Books memory for a new replacement, whose list can double its size.
    pub(super) fn grow_for(&self, text: usize) -> bool {
        const SYSTEM: usize = 32;
        self.grow(text + SYSTEM + 3 * size_of::<Replacement>())
    }

    /// Books memory. `false` if there is not enough, and then the script is not
    /// read any further. A value that is far too long is only unknown.
    pub(super) fn grow(&self, bytes: usize) -> bool {
        if bytes > LONGEST {
            return false;
        }
        let enough = self.held.borrow_mut().grow(bytes);
        if !enough {
            self.over.set(true);
        }
        enough
    }

    /// Same as `grow`, for something that must not be left out in silence.
    pub(super) fn grow_or_stop(&self, bytes: usize) -> bool {
        let enough = self.grow(bytes);
        if !enough {
            self.over.set(true);
        }
        enough
    }

    /// One more token.
    pub(super) fn step(&self) {
        self.work(1);
    }

    /// Goes through a text once more, which is far faster than reading it.
    pub(super) fn walk(&self, text: &str) {
        self.work(text.len() / 32);
    }

    /// As long as reading this number of tokens.
    pub(super) fn work(&self, count: usize) {
        let steps = self.steps.get().saturating_add(count);
        self.steps.set(steps);
        if steps >= TICK {
            self.steps.set(0);
            if self.budget.exhausted().is_some() {
                self.over.set(true);
            }
        }
    }

    /// Bytes that were already read are read another time.
    pub(super) fn again(&self, bytes: usize) {
        // Even an empty loop takes time.
        self.again.set(self.again.get().saturating_add(bytes + 16));
        if self.again.get() >= AGAIN {
            self.over.set(true);
        }
    }

    /// A limit is reached.
    pub(super) fn is_over(&self) -> bool {
        self.over.get()
    }

    pub(super) fn is_decoded(&self) -> bool {
        self.decoded.get()
    }

    /// Text in these bytes, which can be compressed. Other contents are kept.
    pub(super) fn readable(&self, bytes: &[u8]) -> Option<String> {
        let is_gzip = bytes.starts_with(GZIP);
        let mut inflated = vec![];
        let result = match is_gzip {
            true => GzDecoder::new(bytes)
                .take(INFLATED)
                .read_to_end(&mut inflated),
            false => DeflateDecoder::new(bytes)
                .take(INFLATED)
                .read_to_end(&mut inflated),
        };
        // What was read before an error counts, but any bytes can look like a
        // compressed content for a moment.
        let is_inflated = inflated.len() >= 16 && (result.is_ok() || is_gzip);
        let is_cut = inflated.len() as u64 >= INFLATED;
        // Once compressed, a text that repeats itself can look like a text.
        let text = to_text(bytes).filter(|_| !is_gzip);
        if is_inflated
            && (text.is_none() || inflated.len() > bytes.len())
            && let Some(text) = to_text(&inflated)
        {
            if is_cut {
                self.over.set(true);
            }
            return self.grow_or_stop(text.len()).then_some(text);
        }
        if let Some(text) = text {
            return self.grow_or_stop(text.len()).then_some(text);
        }
        if is_inflated && !is_gzip {
            if is_cut {
                self.over.set(true);
            }
            self.keep(inflated);
        } else {
            self.keep(bytes);
        }
        None
    }

    /// Keeps contents that are not a text, to look at them as files.
    pub(super) fn keep(&self, content: impl AsRef<[u8]> + Into<Vec<u8>>) {
        let bytes = content.as_ref();
        let mut kept = self.kept.borrow_mut();
        let is_new = !kept.iter().any(|known| known == bytes);
        let is_file = bytes.starts_with(GZIP) || to_text(bytes).is_none();
        if bytes.len() >= 16 && is_new && is_file {
            if kept.len() < KEPT && self.grow(bytes.len()) {
                kept.push(content.into());
            } else {
                self.over.set(true);
            }
        }
    }

    pub(super) fn take_kept(&self) -> Vec<Vec<u8>> {
        self.kept.take()
    }

    /// Remembers the dangerous words of a text that was put together.
    pub(super) fn look_for_words(&self, text: &[u8], language: Language, decoded: bool) {
        let letters = || text.iter().filter(|byte| byte.is_ascii_alphanumeric());
        if decoded && letters().nth(3).is_some() {
            self.decoded.set(true);
        }
        let mut words = self.words.borrow_mut();
        if let Some(finder) = &*FINDER {
            for found in finder.find_iter(text) {
                let before = &text[..found.end()];
                if !PATHS.iter().any(|path| before.ends_with(path.as_bytes())) {
                    words.insert((WORDS[found.pattern().as_usize()], language as usize));
                }
            }
        }
        let name = NAMES
            .iter()
            .find(|name| text.eq_ignore_ascii_case(name.as_bytes()));
        if let Some(name) = name {
            words.insert((name, language as usize));
        }
    }

    /// Dangerous words that the script never shows, outside its comments.
    pub(super) fn hidden_words(&self, script: &[u8]) -> Vec<&'static str> {
        let words = self.words.borrow();
        let mut hidden: Vec<&'static str> = vec![];
        for (index, language) in LANGUAGES.into_iter().enumerate() {
            let mut wanted: Vec<&'static str> = words
                .iter()
                .filter(|(word, found)| *found == index && !hidden.contains(word))
                .map(|(word, _)| *word)
                .collect();
            remove_visible(&mut wanted, script, language);
            hidden.append(&mut wanted);
        }
        hidden
    }
}

fn remove_visible(words: &mut Vec<&'static str>, script: &[u8], language: Language) {
    if words.is_empty() {
        return;
    }
    let finder = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(&*words);
    let Ok(finder) = finder else { return };
    let mut visible = BTreeSet::new();
    let mut lexer = Lexer::new(script, language);
    let mut token = lexer.next();
    for found in finder.find_iter(script) {
        while token.end as usize <= found.start() && token.kind != Kind::End {
            token = lexer.next();
        }
        // Otherwise, this is in a comment.
        if token.start as usize <= found.start() && token.kind != Kind::End {
            visible.insert(words[found.pattern().as_usize()]);
        }
    }
    words.retain(|word| !visible.contains(word));
}

/// Share of the bytes, out of 100, that have no place in a text.
const STRANGE: usize = 5;

/// Reads bytes as a text, if they look like one.
pub(super) fn to_text(bytes: &[u8]) -> Option<String> {
    if let Some(text) = wide_to_text(bytes) {
        return Some(text);
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    if bytes.is_empty() || strange(bytes) * 100 > bytes.len() * STRANGE {
        return None;
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => Some(text.to_owned()),
        // Older encodings have some letters above 127, but not many.
        Err(_) => {
            let plain = bytes.iter().filter(|byte| byte.is_ascii()).count();
            (plain * 10 >= bytes.len() * 9).then(|| super::text::latin(bytes))
        }
    }
}

/// Bytes that are found in no text.
pub(super) fn strange(bytes: &[u8]) -> usize {
    let is_strange = |byte: &&u8| matches!(byte, 0..=8 | 14..=26 | 28..=31 | 127);
    bytes.iter().filter(is_strange).count()
}

/// Reads bytes as UTF-16, if there is a mark for it or many letters on one byte.
pub(super) fn wide_to_text(bytes: &[u8]) -> Option<String> {
    let (big, bytes) = match bytes {
        [0xFF, 0xFE, rest @ ..] => (false, rest),
        [0xFE, 0xFF, rest @ ..] => (true, rest),
        _ => {
            let sample = &bytes[..bytes.len().min(4096)];
            let (pairs, _) = sample.as_chunks::<2>();
            let count = pairs.len();
            let narrow = pairs.iter().filter(|pair| pair[0] != 0 && pair[1] == 0);
            let narrow = narrow.count();
            if count == 0 || narrow * 10 < count * 7 {
                return None;
            }
            (false, bytes)
        }
    };
    let units = bytes.as_chunks::<2>().0.iter().map(|pair| match big {
        true => u16::from_be_bytes([pair[0], pair[1]]),
        false => u16::from_le_bytes([pair[0], pair[1]]),
    });
    let mut text = String::with_capacity(bytes.len() / 2);
    text.extend(
        char::decode_utf16(units).map(|letter| letter.unwrap_or(char::REPLACEMENT_CHARACTER)),
    );
    (strange(text.as_bytes()) * 100 <= text.len() * STRANGE).then_some(text)
}
