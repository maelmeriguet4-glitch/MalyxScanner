//! Reads what a script hides: texts that are cut, reversed or encoded, in
//! PowerShell, JavaScript, VBScript and the macros of Office.
//!
//! Nothing is ever run. The rules then see the script twice: as it is written,
//! and as it is understood.

mod encoded;
mod fold;
mod functions;
mod lexer;
mod shared;
mod text;
mod value;

use std::borrow::Cow;
use std::io::Cursor;
use std::sync::LazyLock;

use aho_corasick::{AhoCorasick, MatchKind};
use malyx_core::Gap;

use super::{Budget, Visitor};
use fold::Folder;
use lexer::Language;
use shared::{Replacement, Shared};

/// Scripts inside scripts that are still read.
const LEVELS: usize = 10;

/// Start of a file that tells if this is a text.
const SAMPLE: usize = 4096;

/// Longest text that is read. Attackers add useless letters to their scripts,
/// but not that many.
const SIZE: usize = 64 * 1024 * 1024;

/// Same as `SIZE`, for texts that have to be converted first.
const WIDE: usize = 32 * 1024 * 1024;

/// Above this size, the decoded script leaves out long parts that hide nothing.
const LONG: usize = 16 * 1024 * 1024;

/// What is kept before and after a decoded part of a long script.
const AROUND: usize = 16 * 1024;

/// Words found in the listing of what is hidden.
const LISTED: usize = 4;

/// The file is a text, so it can be a script. The name is unknown here.
pub(super) fn is_text(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(SAMPLE)];
    let is_plain = || shared::strange(sample) * 20 <= sample.len();
    bytes.len() > 8 && (is_plain() || shared::wide_to_text(sample).is_some())
}

/// Gives what the script hides to `visitor`.
pub(super) fn open(bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    let Some(shared) = Shared::new(budget) else {
        return;
    };
    let is_wide = shared::wide_to_text(&bytes[..bytes.len().min(SAMPLE)]).is_some();
    let limit = if is_wide { WIDE } else { SIZE };
    let start = &bytes[..bytes.len().min(limit)];
    let script = if is_wide {
        // At most half as long again.
        let text = match shared.grow(start.len() / 2 * 3) {
            true => shared::wide_to_text(start),
            false => return visitor.gap(None, Gap::TooMuchContent),
        };
        let Some(text) = text else { return };
        Cow::Owned(text.into_bytes())
    } else {
        Cow::Borrowed(start)
    };
    if bytes.len() > limit && !languages(&script).is_empty() {
        visitor.gap(None, Gap::TooMuchContent);
    }
    let decoded = unfold(&script, &shared, 0);
    find_programs(&script, &shared);
    if let Some(decoded) = &decoded {
        find_programs(decoded, &shared);
    }

    let hidden = shared.hidden_words(&script);
    if !hidden.is_empty() {
        let words: Vec<String> = hidden
            .iter()
            .take(LISTED)
            .map(|word| format!("\"{word}\""))
            .collect();
        visitor.evidence(crate::hint(
            "malyx/hidden-command",
            format!(
                "This script hides what it uses: {} can only be read once it is decoded.",
                words.join(", ")
            ),
        ));
    }
    if let Some(decoded) = decoded
        && (shared.is_decoded() || !hidden.is_empty())
    {
        visitor.decoded("decoded script", &decoded);
    }
    let kept = shared.take_kept();
    let program = kept.iter().find_map(|content| {
        let found = crate::detect(Cursor::new(content)).ok()?;
        found.executable.then_some(found.name)
    });
    if let Some(name) = program {
        visitor.evidence(crate::hint(
            "malyx/program-in-script",
            format!("This text holds a program ({name}), written with letters and digits."),
        ));
    }
    for (index, content) in kept.into_iter().enumerate() {
        visitor.file(&format!("decoded data {}", index + 1), &content);
    }
    if shared.is_over() {
        visitor.gap(None, budget.exhausted().unwrap_or(Gap::TooMuchContent));
    }
}

/// The script as it is understood, or `None` if nothing is hidden in it.
fn unfold(script: &[u8], shared: &Shared, level: usize) -> Option<Vec<u8>> {
    if level > LEVELS || script.len() < 8 {
        return None;
    }
    let mut result: Option<Vec<u8>> = None;
    if encoded::is_encoded(script) && shared.grow_or_stop(script.len()) {
        let decoded = encoded::decode(script);
        shared.look_for_words(&decoded, Language::VisualBasic, true);
        result = Some(decoded);
    }
    let found = commands(result.as_deref().unwrap_or(script), shared, level);
    result = replace(result.as_deref().unwrap_or(script), found, shared).or(result);
    for language in languages(result.as_deref().unwrap_or(script)) {
        let text = result.as_deref().unwrap_or(script);
        let found = Folder::new(text, language, shared, level).run();
        result = replace(text, found, shared).or(result);
    }
    result
}

/// The text with other values at some places.
fn replace(text: &[u8], mut found: Vec<Replacement>, shared: &Shared) -> Option<Vec<u8>> {
    found.sort_unstable_by_key(|part| (part.start, std::cmp::Reverse(part.end)));
    let added: usize = found.iter().map(|part| part.text.len() + 2).sum();
    let is_long = text.len() > LONG;
    let kept = match is_long {
        true => (found.len() + 1) * (2 * AROUND + 1),
        false => usize::MAX,
    };
    let size = text.len().min(kept) + added;
    if found.is_empty() || !shared.grow_or_stop(size) {
        return None;
    }
    let mut result = Vec::with_capacity(size);
    let keep = |result: &mut Vec<u8>, part: &[u8]| {
        if is_long && part.len() > 2 * AROUND {
            result.extend_from_slice(&part[..AROUND]);
            result.push(b'\n');
            result.extend_from_slice(&part[part.len() - AROUND..]);
        } else {
            result.extend_from_slice(part);
        }
    };
    let mut at = 0;
    for part in found {
        let (start, end) = (part.start as usize, part.end as usize);
        // A part can hold another one.
        if start < at {
            continue;
        }
        keep(&mut result, text.get(at..start).unwrap_or_default());
        let quote: &[u8] = if part.quoted { b"\"" } else { b"" };
        result.extend([quote, &part.text, quote].concat());
        at = end.max(start);
    }
    keep(&mut result, text.get(at..).unwrap_or_default());
    Some(result)
}

/// Languages that this text can be written in, from the words that a script
/// needs to run something hidden.
fn languages(text: &[u8]) -> Vec<Language> {
    use Language::{JavaScript, PowerShell, VisualBasic};
    const MARKS: &[(&str, Language)] = &[
        ("<script", JavaScript),
        ("function(", JavaScript),
        ("function (", JavaScript),
        ("var ", JavaScript),
        ("let ", JavaScript),
        ("const ", JavaScript),
        ("=>", JavaScript),
        ("eval(", JavaScript),
        ("activexobject", JavaScript),
        ("wscript", JavaScript),
        ("fromcharcode", JavaScript),
        ("unescape(", JavaScript),
        ("atob(", JavaScript),
        ("this[", JavaScript),
        ("\\x", JavaScript),
        ("chr(", VisualBasic),
        ("chrw(", VisualBasic),
        ("chr$(", VisualBasic),
        ("strreverse", VisualBasic),
        ("createobject", VisualBasic),
        ("getobject(", VisualBasic),
        ("wscript.", VisualBasic),
        ("executeglobal", VisualBasic),
        ("execute(", VisualBasic),
        ("execute \"", VisualBasic),
        ("end sub", VisualBasic),
        ("end function", VisualBasic),
        ("[char", PowerShell),
        ("-join", PowerShell),
        ("frombase64string", PowerShell),
        ("powershell", PowerShell),
        ("invoke-", PowerShell),
        ("iex", PowerShell),
        ("new-object", PowerShell),
        ("$env:", PowerShell),
        ("&(", PowerShell),
        ("& (", PowerShell),
        (".(", PowerShell),
        ("&'", PowerShell),
        ("&\"", PowerShell),
        ("'-f", PowerShell),
        ("\"-f", PowerShell),
        ("' -f", PowerShell),
        ("\" -f", PowerShell),
    ];
    static FINDER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(MARKS.iter().map(|(mark, _)| mark))
            .ok()
    });
    // Data in JSON cannot be a script, but a web page can start with anything.
    let mut start = text.iter().filter(|byte| !byte.is_ascii_whitespace());
    let is_json = match start.next() {
        Some(b'{') => start.next() == Some(&b'"'),
        Some(b'[') => start.next() == Some(&b'{') && start.next() == Some(&b'"'),
        _ => false,
    };
    let mut found = vec![];
    for place in FINDER
        .iter()
        .flat_map(|finder| finder.find_overlapping_iter(text))
    {
        let (mark, language) = MARKS[place.pattern().as_usize()];
        if found.contains(&language) || (is_json && language == JavaScript && mark != "<script") {
            continue;
        }
        // The mark is not a part of a longer word.
        let before = place
            .start()
            .checked_sub(1)
            .map_or(b' ', |index| text[index]);
        let after = text.get(place.end()).copied().unwrap_or(0);
        let first = mark.as_bytes()[0];
        let is_part = match first {
            // `a&(b)` and `a&&"b"` are found in every language, and only
            // PowerShell calls a name between quotes.
            b'&' => {
                let rest = text[place.start() + 1..].iter();
                let next = rest
                    .copied()
                    .find(|byte| !matches!(byte, b' ' | b'(' | b'\'' | b'"'));
                let has_name =
                    next.is_some_and(|next| lexer::is_word(next) || b"$[{`".contains(&next));
                let is_text = matches!(
                    after,
                    b'"' | b'\'' | b'$' | b'[' | b'(' | b' ' | b'g' | b'G'
                );
                !has_name
                    || !(before.is_ascii_whitespace() || b";{(|=".contains(&before))
                    || (mark.ends_with('(') && !is_text)
            }
            b'.' => matches!(before, b'.' | b'?' | b'\\') || lexer::is_word(before),
            b'e' if language == VisualBasic && before == b'.' => true,
            _ => {
                let is_name = first.is_ascii_alphabetic() || first == b'-';
                let is_word = is_name && lexer::is_word(before);
                let ends = mark.ends_with(|last: char| last.is_ascii_alphabetic());
                let longer = ends && lexer::is_word(after) && language != JavaScript;
                is_word || (longer && mark != "powershell")
            }
        };
        if !is_part {
            found.push(language);
            if found.len() == 3 {
                break;
            }
        }
    }
    if !found.contains(&PowerShell) && has_cut_name(text) {
        found.push(PowerShell);
    }
    found
}

/// A known name is cut by "`", which only PowerShell ignores: I`nvoke-Ex`pression.
fn has_cut_name(text: &[u8]) -> bool {
    /// Bytes read before and after the mark.
    const AROUND: usize = 40;
    const NAMES: &[&str] = &[
        "powershell",
        "invoke-",
        "new-object",
        "iex",
        "downloadstring",
    ];
    let is_inside = |byte: &&u8| lexer::is_word(**byte) || matches!(byte, b'-' | b'`');
    let mut done = 0;
    for mark in memchr::memchr_iter(b'`', text) {
        let (before, after) = (&text[done.min(mark)..mark], &text[mark + 1..]);
        let is_cut = before.last().copied().is_some_and(lexer::is_word)
            && after.first().copied().is_some_and(lexer::is_word);
        if mark < done || !is_cut {
            continue;
        }
        let first = before
            .iter()
            .rev()
            .take(AROUND)
            .take_while(is_inside)
            .count();
        let last = after.iter().take(AROUND).take_while(is_inside).count();
        done = mark + 1 + last;
        let name = text[mark - first..done]
            .iter()
            .filter(|byte| **byte != b'`');
        let name: Vec<u8> = name.map(u8::to_ascii_lowercase).collect();
        let is_known = |known: &&str| memchr::memmem::find(&name, known.as_bytes()).is_some();
        if NAMES.iter().any(is_known) {
            return true;
        }
    }
    false
}

/// Finds `powershell -EncodedCommand ...`, whatever the language around it.
fn commands(text: &[u8], shared: &Shared, level: usize) -> Vec<Replacement> {
    const OPTION: &[u8] = b"encodedcommand";
    let mut found = vec![];
    let mut done = 0;
    for dash in memchr::memchr2_iter(b'-', b'/', text) {
        if dash < done {
            continue;
        }
        let rest = &text[dash + 1..];
        let letters = rest.iter().take_while(|b| b.is_ascii_alphabetic()).count();
        let name = &rest[..letters];
        let is_option = (1..=OPTION.len()).contains(&letters)
            && (OPTION[..letters].eq_ignore_ascii_case(name) || name.eq_ignore_ascii_case(b"ec"));
        if !is_option {
            continue;
        }
        let is_blank = |byte: &&u8| matches!(byte, b' ' | b'\t' | b'"' | b'\'' | b'^' | b'`');
        let blanks = rest[letters..].iter().take_while(is_blank).count();
        // Inside base64, "/" is a letter like the others.
        if blanks == 0 {
            continue;
        }
        let start = letters + blanks;
        let is_base64 = |byte: &&u8| text::base64_digit(**byte).is_some();
        let count = rest[start..].iter().take_while(is_base64).count();
        if count < 16 {
            continue;
        }
        let end = start + count;
        let decoded = text::base64(&rest[start..end]);
        let end = end + rest[end..].iter().take_while(|b| **b == b'=').count();
        let Some(command) = decoded.and_then(|bytes| shared::wide_to_text(&bytes)) else {
            continue;
        };
        if !shared.grow_for(command.len()) {
            break;
        }
        let command =
            unfold(command.as_bytes(), shared, level + 1).unwrap_or_else(|| command.into_bytes());
        shared.look_for_words(&command, Language::PowerShell, true);
        done = dash + 1 + end;
        found.push(Replacement {
            start: (dash + 1 + start) as u32,
            end: done as u32,
            text: command.into_boxed_slice(),
            quoted: true,
        });
    }
    found
}

/// Finds programs and archives written in base64, whatever is around them.
fn find_programs(text: &[u8], shared: &Shared) {
    // The first bytes of Windows and Linux programs, ZIP, gzip, Office and 7z
    // files.
    const STARTS: &[&str] = &[
        "TVqQAA",
        "TVpQAA",
        "TVoAAA",
        "TVpBUl",
        "TVpSRQ",
        "TVpAAA",
        "TVroAA",
        "UEsDB",
        "H4sIAA",
        "0M8R4KGxGuE",
        "N3q8ryc",
        "f0VMRgIB",
        "f0VMRgEB",
    ];
    /// Shorter ones are only examples.
    const SHORTEST: usize = 256;
    static FINDER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
        // The other kinds of search are slower.
        let kind = MatchKind::LeftmostFirst;
        AhoCorasick::builder().match_kind(kind).build(STARTS).ok()
    });
    let mut done = 0;
    for start in FINDER.iter().flat_map(|finder| finder.find_iter(text)) {
        let start = start.start();
        let before = start.checked_sub(1).and_then(|index| text.get(index));
        if start < done || before.is_some_and(|byte| text::base64_digit(*byte).is_some()) {
            continue;
        }
        let is_inside =
            |byte: &&u8| text::base64_digit(**byte).is_some() || byte.is_ascii_whitespace();
        let count = text[start..].iter().take_while(is_inside).count();
        done = start + count;
        if count >= SHORTEST
            && shared.grow(count)
            && let Some(bytes) = text::base64(&text[start..done])
        {
            shared.keep(&bytes);
        }
    }
}

#[cfg(test)]
mod tests;
