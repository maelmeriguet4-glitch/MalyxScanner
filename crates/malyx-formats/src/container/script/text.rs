//! Ways to write a text differently.

/// Undoes the escapes of JavaScript. The result is `true` if several letters
/// were written with a number, which has no use for ordinary letters.
pub(super) fn unescape_javascript(raw: &str) -> (String, bool) {
    if !raw.contains('\\') {
        return (raw.to_owned(), false);
    }
    let mut units: Vec<u16> = Vec::with_capacity(raw.len());
    let mut hidden = 0;
    let mut letters = raw.chars();
    let mut buffer = [0; 2];
    while let Some(letter) = letters.next() {
        if letter != '\\' {
            units.extend_from_slice(letter.encode_utf16(&mut buffer));
            continue;
        }
        let Some(kind) = letters.next() else { break };
        let rest = letters.as_str();
        let (code, used) = match kind {
            'x' => (hexadecimal_code(rest, 2), 2),
            'u' => match rest.strip_prefix('{').and_then(|rest| rest.split_once('}')) {
                Some((digits, _)) => (u32::from_str_radix(digits, 16).ok(), digits.len() + 2),
                None => (hexadecimal_code(rest, 4), 4),
            },
            '0'..='7' => {
                let digits = rest
                    .bytes()
                    .take(2)
                    .take_while(|b| (b'0'..=b'7').contains(b));
                let used = digits.count();
                let octal = u32::from_str_radix(&rest[..used], 8).unwrap_or(0);
                let first = kind.to_digit(8).unwrap_or(0);
                (Some((first << (3 * used)) + octal), used)
            }
            _ => (None, 0),
        };
        if let Some(code) = code {
            let letter = char::from_u32(code);
            hidden += usize::from(letter.is_some_and(|letter| letter.is_ascii_alphanumeric()));
            match letter {
                Some(letter) => units.extend_from_slice(letter.encode_utf16(&mut buffer)),
                // Half of a letter: the other one follows.
                None => units.push(code as u16),
            }
            letters = rest[used..].chars();
            continue;
        }
        let letter = match kind {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'b' => '\u{8}',
            'f' => '\u{C}',
            'v' => '\u{B}',
            // The text continues on the next line.
            '\n' => continue,
            '\r' => {
                if let Some(rest) = rest.strip_prefix('\n') {
                    letters = rest.chars();
                }
                continue;
            }
            other => other,
        };
        units.extend_from_slice(letter.encode_utf16(&mut buffer));
    }
    (String::from_utf16_lossy(&units), hidden > 1)
}

fn hexadecimal_code(rest: &str, digits: usize) -> Option<u32> {
    let digits = rest.get(..digits)?;
    let valid = digits.bytes().all(|byte| byte.is_ascii_hexdigit());
    valid
        .then(|| u32::from_str_radix(digits, 16).ok())
        .flatten()
}

/// Undoes `%41` and, if `old`, `%u0041`. `None` if nothing is written this way.
pub(super) fn percent(text: &str, old: bool) -> Option<String> {
    if !text.contains('%') {
        return None;
    }
    let mut result = String::with_capacity(text.len());
    let mut bytes = vec![];
    let mut rest = text;
    while let Some(letter) = rest.chars().next() {
        let after = &rest[letter.len_utf8()..];
        if letter == '%' {
            if let Some(code) = hexadecimal_code(after, 2) {
                match old {
                    true => result.extend(char::from_u32(code)),
                    false => bytes.push(code as u8),
                }
                rest = &after[2..];
                continue;
            }
            if old
                && let Some(digits) = after.strip_prefix('u')
                && let Some(code) = hexadecimal_code(digits, 4)
            {
                result.extend(char::from_u32(code));
                rest = &digits[4..];
                continue;
            }
        }
        if !bytes.is_empty() {
            result += &String::from_utf8_lossy(&std::mem::take(&mut bytes));
        }
        result.push(letter);
        rest = after;
    }
    result += &String::from_utf8_lossy(&bytes);
    Some(result)
}

/// Value of a letter in base64. Both usual alphabets are accepted.
pub(super) fn base64_digit(byte: u8) -> Option<u8> {
    Some(match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    })
}

/// Decodes base64. Spaces are ignored, and the end can be missing.
pub(super) fn base64(text: &[u8]) -> Option<Vec<u8>> {
    let mut result = Vec::with_capacity(text.len() / 4 * 3 + 3);
    let mut bits = 0_u32;
    let mut count = 0;
    for byte in text {
        if byte.is_ascii_whitespace() || *byte == 0 {
            continue;
        } else if *byte == b'=' {
            break;
        }
        bits = (bits << 6) | u32::from(base64_digit(*byte)?);
        count += 1;
        if count == 4 {
            result.extend_from_slice(&bits.to_be_bytes()[1..]);
            (bits, count) = (0, 0);
        }
    }
    match count {
        2 => result.push((bits >> 4) as u8),
        3 => result.extend_from_slice(&((bits >> 2) as u16).to_be_bytes()),
        _ => {}
    }
    Some(result)
}

pub(super) fn hexadecimal(text: &[u8]) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> = text
        .iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .map(|byte| char::from(*byte).to_digit(16).map(|digit| digit as u8))
        .collect();
    let digits = digits?;
    Some(
        digits
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| pair[0] << 4 | pair[1])
            .collect(),
    )
}

/// One letter for each byte.
pub(super) fn latin(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(latin_size(bytes));
    text.extend(bytes.iter().map(|byte| char::from(*byte)));
    text
}

/// Bytes that the result of [`latin`] needs: two for each letter above 127.
pub(super) fn latin_size(bytes: &[u8]) -> usize {
    bytes.len() + bytes.iter().filter(|byte| !byte.is_ascii()).count()
}

/// Letter with this number. The letters from 128 to 159 have no picture and are
/// kept as they are.
pub(super) fn letter(code: i64) -> Option<char> {
    char::from_u32(u32::try_from(code).ok()?)
}

/// Reads `65`, `0x41` or `&H41`.
pub(super) fn parse_number(text: &str) -> Option<i64> {
    let text = text.trim();
    let digits = |start: usize| text.get(start..);
    let lower = text.get(..2).map(str::to_ascii_lowercase);
    match lower.as_deref() {
        Some("0x") => i64::from_str_radix(digits(2)?, 16).ok(),
        Some("&h") => i64::from_str_radix(digits(2)?.trim_end_matches('&'), 16).ok(),
        Some("&o") => i64::from_str_radix(digits(2)?.trim_end_matches('&'), 8).ok(),
        _ => text.parse().ok(),
    }
}

pub(super) fn from_radix(text: &str, radix: i64) -> Option<i64> {
    let radix = u32::try_from(radix).ok().filter(|r| (2..=36).contains(r))?;
    let text = text.trim();
    let text = match radix {
        16 => text
            .strip_prefix("0x")
            .or(text.strip_prefix("0X"))
            .unwrap_or(text),
        _ => text,
    };
    // `parseInt("41,", 16)` stops at the first letter that is no digit.
    let end = text
        .find(|c: char| !c.is_digit(radix))
        .unwrap_or(text.len());
    i64::from_str_radix(&text[..end], radix).ok()
}

pub(super) fn in_radix(number: i64, radix: i64) -> Option<String> {
    let radix = radix.checked_abs().filter(|r| (2..=36).contains(r))?;
    let mut rest = u64::try_from(number).ok()?;
    let radix = u64::try_from(radix).ok()?;
    let mut digits = vec![];
    loop {
        digits.push(char::from_digit((rest % radix) as u32, radix as u32)?);
        rest /= radix;
        if rest == 0 {
            return Some(digits.iter().rev().collect());
        }
    }
}

/// Length of `(...)` at the start of `text`, without the last bracket.
pub(super) fn closing_bracket(text: &str) -> Option<usize> {
    let mut open = 0_usize;
    let mut quote = None;
    for (index, letter) in text.char_indices() {
        match (letter, quote) {
            (_, Some(end)) if end == letter => quote = None,
            (_, Some(_)) => {}
            ('"' | '\'', None) => quote = Some(letter),
            ('(', None) => open += 1,
            (')', None) => {
                open -= 1;
                if open == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

/// The regular expressions used to add letters to a text and to remove them:
/// a few letters or lists of letters, and several choices.
#[derive(Debug)]
pub(super) struct Pattern {
    choices: Vec<Vec<Set>>,
    ignore_case: bool,
    /// The last item can be repeated.
    repeats: bool,
}

/// Letters accepted at one place.
#[derive(Debug, Default)]
struct Set {
    ranges: Vec<(char, char)>,
    except: bool,
}

impl Set {
    fn has(&self, letter: char, ignore_case: bool) -> bool {
        let is_in = |letter: char| {
            self.ranges
                .iter()
                .any(|(first, last)| (*first..=*last).contains(&letter))
        };
        let found = is_in(letter)
            || (ignore_case
                && (is_in(letter.to_ascii_lowercase()) || is_in(letter.to_ascii_uppercase())));
        found != self.except
    }

    /// `\d`, `\s`, `\w` or a letter without its special meaning.
    fn escaped(letter: char) -> Option<Self> {
        let ranges = match letter.to_ascii_lowercase() {
            'd' => vec![('0', '9')],
            's' => vec![(' ', ' '), ('\t', '\r'), ('\u{A0}', '\u{A0}')],
            'w' => vec![('0', '9'), ('A', 'Z'), ('a', 'z'), ('_', '_')],
            'n' => vec![('\n', '\n')],
            'r' => vec![('\r', '\r')],
            't' => vec![('\t', '\t')],
            _ if letter.is_alphanumeric() => return None,
            _ => vec![(letter, letter)],
        };
        Some(Self {
            ranges,
            except: matches!(letter, 'D' | 'S' | 'W'),
        })
    }
}

/// Longest pattern.
const PATTERN: usize = 256;

/// Comparisons between a text and a pattern.
const COMPARISONS: usize = 100_000_000;

impl Pattern {
    /// `None` if the pattern is more complex.
    pub(super) fn new(text: &str, ignore_case: bool) -> Option<Self> {
        if text.len() > PATTERN {
            return None;
        }
        let mut choices = vec![vec![]];
        let mut repeats = false;
        let mut letters = text.chars().peekable();
        while let Some(letter) = letters.next() {
            if repeats {
                return None;
            }
            let set = match letter {
                '|' => {
                    choices.push(vec![]);
                    continue;
                }
                '+' => {
                    let single = choices.len() == 1 && choices[0].len() == 1;
                    if !single {
                        return None;
                    }
                    repeats = true;
                    continue;
                }
                '.' => Set {
                    ranges: vec![('\n', '\n')],
                    except: true,
                },
                '\\' => Set::escaped(letters.next()?)?,
                '[' => {
                    let mut set = Set {
                        except: letters.next_if_eq(&'^').is_some(),
                        ..Set::default()
                    };
                    loop {
                        let first = match letters.next()? {
                            ']' if !set.ranges.is_empty() => break,
                            '\\' => {
                                let mut inner = Set::escaped(letters.next()?)?;
                                if inner.except {
                                    return None;
                                }
                                set.ranges.append(&mut inner.ranges);
                                continue;
                            }
                            letter => letter,
                        };
                        let mut last = first;
                        if letters.next_if_eq(&'-').is_some() {
                            match letters.next()? {
                                ']' => {
                                    set.ranges.extend([(first, first), ('-', '-')]);
                                    break;
                                }
                                letter => last = letter,
                            }
                        }
                        set.ranges.push((first, last));
                    }
                    set
                }
                '*' | '?' | '(' | ')' | '{' | '}' | '^' | '$' => return None,
                letter => Set {
                    ranges: vec![(letter, letter)],
                    except: false,
                },
            };
            choices.last_mut()?.push(set);
        }
        if choices.iter().any(Vec::is_empty) {
            return None;
        }
        Some(Self {
            choices,
            ignore_case,
            repeats,
        })
    }

    /// Bytes at the start of `text` that match.
    fn length(&self, text: &str) -> Option<usize> {
        self.choices.iter().find_map(|sets| {
            let mut letters = text.char_indices();
            let mut end = 0;
            for set in sets {
                let (index, letter) = letters.next()?;
                if !set.has(letter, self.ignore_case) {
                    return None;
                }
                end = index + letter.len_utf8();
            }
            if self.repeats {
                for (index, letter) in letters {
                    if !sets.last()?.has(letter, self.ignore_case) {
                        break;
                    }
                    end = index + letter.len_utf8();
                }
            }
            Some(end)
        })
    }

    /// Every letter of a text can be compared with the whole pattern.
    fn can_read(&self, text: &str) -> bool {
        let sets: usize = self.choices.iter().map(Vec::len).sum();
        text.len().saturating_mul(sets) <= COMPARISONS
    }

    /// `None` if this would take too long.
    pub(super) fn split(&self, text: &str) -> Option<Vec<String>> {
        if !self.can_read(text) {
            return None;
        }
        let mut parts = vec![String::new()];
        let mut rest = text;
        while let Some(letter) = rest.chars().next() {
            match self.length(rest) {
                Some(length) => {
                    parts.push(String::new());
                    rest = &rest[length..];
                }
                None => {
                    if let Some(last) = parts.last_mut() {
                        last.push(letter);
                    }
                    rest = &rest[letter.len_utf8()..];
                }
            }
        }
        Some(parts)
    }

    /// `None` if this would take too long.
    pub(super) fn replace(&self, text: &str, with: &str, all: bool) -> Option<String> {
        if !self.can_read(text) {
            return None;
        }
        let mut result = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(letter) = rest.chars().next() {
            match self.length(rest) {
                Some(length) => {
                    if result.len() + with.len() > super::shared::LONGEST {
                        return None;
                    }
                    result.push_str(with);
                    rest = &rest[length..];
                    if !all {
                        break;
                    }
                }
                None => {
                    result.push(letter);
                    rest = &rest[letter.len_utf8()..];
                }
            }
        }
        Some(result + rest)
    }
}
