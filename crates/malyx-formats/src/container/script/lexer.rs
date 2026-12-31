//! Cuts a script into words, texts and signs.

/// Languages that attackers use to scramble their scripts. The macros of Office
/// are close enough to VBScript to be read with the same rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Language {
    JavaScript,
    PowerShell,
    VisualBasic,
}

/// How a text is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Quote {
    Single,
    Double,
    /// "`" in JavaScript.
    Back,
    /// `@'...'@` in PowerShell: nothing has a special meaning.
    Block,
    /// `@"..."@` in PowerShell.
    DoubleBlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    End,
    /// Text. The positions leave the quotes out.
    Literal {
        quote: Quote,
        start: u32,
        end: u32,
    },
    Number(i64),
    /// Name, path (`a.b.c`), keyword, PowerShell variable (`$x`), operator or
    /// option (`-join`).
    /// `escaped` if some letters are written in a special way.
    Word {
        escaped: bool,
    },
    /// Regular expression of JavaScript.
    Pattern,
    /// `[char]` in PowerShell.
    Type,
    Sign(char),
    /// `+=`
    Append,
    /// `::`
    Static,
    /// `..`
    Range,
    ShiftLeft,
    ShiftRight,
    /// Longer sign, or quote without a partner.
    Unused,
    /// Number with a fraction, text that contains code...
    Other,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Token {
    pub(super) kind: Kind,
    pub(super) start: u32,
    pub(super) end: u32,
    /// Follows a space, a comment or the end of a line.
    pub(super) spaced: bool,
    /// First of its line.
    pub(super) first: bool,
}

#[derive(Debug, Clone)]
pub(super) struct Lexer<'a> {
    source: &'a [u8],
    language: Language,
    at: usize,
    end: usize,
    /// The last token was a value, so that `/` divides and `[` looks inside.
    after_value: bool,
    /// Up to there, a quote of this kind is known to be alone. Without this,
    /// many lone quotes would make the text be read many times.
    alone: [usize; 6],
}

/// Place of [`Kind::Pattern`] in the list of lone marks, after the quotes.
const PATTERN: usize = 5;

/// Longest type name, as in `[System.Text.Encoding]`, and longest name between
/// brackets, as in `${name}`.
const TYPE: usize = 120;

impl<'a> Lexer<'a> {
    pub(super) fn new(source: &'a [u8], language: Language) -> Self {
        Self::part(source, language, 0, source.len())
    }

    /// Reads only what is between two positions.
    pub(super) fn part(source: &'a [u8], language: Language, at: usize, end: usize) -> Self {
        Self {
            source,
            language,
            at,
            end,
            after_value: false,
            alone: [0; 6],
        }
    }

    fn rest(&self) -> &'a [u8] {
        self.source.get(self.at..self.end).unwrap_or_default()
    }

    fn byte(&self, position: usize) -> u8 {
        match self.source.get(position) {
            Some(byte) if position < self.end => *byte,
            _ => 0,
        }
    }

    pub(super) fn next(&mut self) -> Token {
        let before = self.at;
        let first = self.skip_blanks() || before == 0;
        let start = self.at;
        let kind = self.kind();
        self.after_value = match kind {
            Kind::Literal { .. } | Kind::Number(_) | Kind::Pattern | Kind::Other => true,
            Kind::Word { .. } => self.is_value(&self.source[start..self.at]),
            Kind::Sign(sign) => matches!(sign, ')' | ']' | '}'),
            _ => false,
        };
        Token {
            kind,
            start: start as u32,
            end: self.at as u32,
            spaced: start > before,
            first,
        }
    }

    /// Skips spaces and comments. Returns `true` if a line ended.
    fn skip_blanks(&mut self) -> bool {
        let mut line = false;
        loop {
            loop {
                match self.byte(self.at) {
                    b' ' | b'\t' => {}
                    b'\n' | b'\r' => line = true,
                    _ => break,
                }
                self.at += 1;
            }
            let rest = self.rest();
            // Nearly all tokens start here.
            let first = rest.first().copied().unwrap_or(0);
            if matches!(first, b'a'..=b'q' | b's'..=b'z' | b'A'..=b'Q' | b'S'..=b'Z' | b'('..=b'.')
            {
                return line;
            }
            let skipped = match (self.language, rest) {
                (_, [0x0B | 0x0C | 0, ..]) => 1,
                // Space that cannot be cut, and mark at the start of a file.
                (_, [0xC2, 0xA0, ..]) => 2,
                (_, [0xEF, 0xBB, 0xBF, ..]) => 3,
                (Language::JavaScript, [b'/', b'/', ..])
                | (Language::VisualBasic, [b'\'', ..])
                | (Language::PowerShell, [b'#', ..]) => line_length(rest),
                (Language::JavaScript, [b'/', b'*', ..]) => comment(rest, b"*/"),
                (Language::PowerShell, [b'<', b'#', ..]) => comment(rest, b"#>"),
                // The line continues on the next one.
                (Language::VisualBasic, [b'_', ..]) => continued(rest),
                (Language::PowerShell, [b'`', b'\r' | b'\n', ..]) => continued(rest),
                (Language::VisualBasic, [b'r' | b'R', b'e' | b'E', b'm' | b'M', b' ', ..])
                    if self.at == 0 || !is_word(self.byte(self.at - 1)) =>
                {
                    line_length(rest)
                }
                _ => 0,
            };
            if skipped == 0 {
                return line;
            }
            self.at += skipped;
        }
    }

    fn kind(&mut self) -> Kind {
        let rest = self.rest();
        let powershell = self.language == Language::PowerShell;
        let javascript = self.language == Language::JavaScript;
        if rest.first().is_some_and(u8::is_ascii_alphabetic) {
            return self.word();
        }
        match *rest {
            [] => Kind::End,
            [b'"', ..] => self.literal(Quote::Double, 1),
            [b'\'', ..] => self.literal(Quote::Single, 1),
            [b'`', ..] if javascript => self.literal(Quote::Back, 1),
            // PowerShell also accepts the quotes of word processors.
            [0xE2, 0x80, 0x98..=0x9B, ..] if powershell => self.literal(Quote::Single, 3),
            [0xE2, 0x80, 0x9C..=0x9E, ..] if powershell => self.literal(Quote::Double, 3),
            [b'@', quote @ (b'\'' | b'"'), b'\r' | b'\n', ..] if powershell => self.block(quote),
            [b'@' | b'$', b'(', ..] if powershell => self.jump(2, Kind::Sign('(')),
            [b'@', b'{', ..] if powershell => self.jump(2, Kind::Sign('{')),
            [b'0'..=b'9', ..] => self.number(),
            [b'&', b'h' | b'H' | b'o' | b'O', digit, ..]
                if self.language == Language::VisualBasic && digit.is_ascii_hexdigit() =>
            {
                self.number()
            }
            [b'/', ..] if javascript && !self.after_value => self.pattern(),
            [b'[', ..] if powershell => self.type_name(),
            [b'$', b'{', ..] if powershell => {
                let name = &rest[..rest.len().min(TYPE)];
                let length = memchr::memchr2(b'}', b'\n', name).unwrap_or(1);
                self.at += length + 1;
                Kind::Word { escaped: false }
            }
            [b'$', b'$' | b'?' | b'^', ..] if powershell => {
                self.at += 2;
                Kind::Word { escaped: false }
            }
            [b'$', next, ..] if powershell && is_word(next) => self.variable(),
            [b'-', next, ..] if powershell && next.is_ascii_alphabetic() => {
                self.at += 1;
                self.word()
            }
            [b'`', next, ..] if powershell && is_word(next) => self.word(),
            [b'\\', b'u', ..] if javascript => self.word(),
            [first, ..] if is_word(first) || (first == b'$' && javascript) => self.word(),
            _ => {
                let (kind, length) = sign(rest);
                self.jump(length, kind)
            }
        }
    }

    fn jump(&mut self, length: usize, kind: Kind) -> Kind {
        self.at += length;
        kind
    }

    /// Reads a text whose opening quote has `width` bytes. A quote without a
    /// partner is only a sign.
    fn literal(&mut self, quote: Quote, width: usize) -> Kind {
        let start = self.at + width;
        let alone = &mut self.alone[quote as usize];
        if self.at < *alone {
            return self.jump(width, Kind::Unused);
        }
        match closing_quote(&self.source[..self.end], start, self.language, quote) {
            Ok((end, width)) => {
                self.at = end + width;
                let has_code = quote == Quote::Back
                    && memchr::memmem::find(&self.source[start..end], b"${").is_some();
                if has_code {
                    Kind::Other
                } else {
                    Kind::Literal {
                        quote,
                        start: start as u32,
                        end: end as u32,
                    }
                }
            }
            Err(searched) => {
                *alone = searched;
                self.jump(width, Kind::Unused)
            }
        }
    }

    /// Reads `@'...'@`, whose end is at the start of a line.
    fn block(&mut self, quote: u8) -> Kind {
        let rest = self.rest();
        let start = self.at + line_length(rest);
        let start = start + usize::from(self.byte(start) == b'\r');
        let start = start + usize::from(self.byte(start) == b'\n');
        let close = [b'\n', quote, b'@'];
        // The text can be empty.
        let from = start.saturating_sub(1);
        let text = self.source.get(from..self.end).unwrap_or_default();
        let index = match quote {
            b'"' => Quote::DoubleBlock,
            _ => Quote::Block,
        };
        if self.at < self.alone[index as usize] {
            return self.jump(2, Kind::Unused);
        }
        let Some(length) = memchr::memmem::find(text, &close) else {
            self.alone[index as usize] = self.end;
            return self.jump(2, Kind::Unused);
        };
        self.at = from + length + close.len();
        let mut end = (from + length).max(start);
        if end > start && self.byte(end - 1) == b'\r' {
            end -= 1;
        }
        Kind::Literal {
            quote: index,
            start: start as u32,
            end: end as u32,
        }
    }

    fn number(&mut self) -> Kind {
        let rest = self.rest();
        let (radix, prefix) = match *rest {
            [b'0', b'x' | b'X', ..] | [b'&', b'h' | b'H', ..] => (16, 2),
            [b'0', b'o' | b'O', ..] | [b'&', b'o' | b'O', ..] => (8, 2),
            [b'0', b'b' | b'B', ..] => (2, 2),
            _ => (10, 0),
        };
        let digits = &rest[prefix..];
        let count = digits
            .iter()
            .take_while(|byte| char::from(**byte).is_digit(radix))
            .count();
        let value = digits[..count].iter().try_fold(0_i64, |value, byte| {
            let digit = char::from(*byte).to_digit(radix)?;
            value.checked_mul(radix.into())?.checked_add(digit.into())
        });
        self.at += prefix + count;
        let fraction = self.byte(self.at) == b'.' && self.byte(self.at + 1).is_ascii_digit();
        if fraction {
            self.at += 1;
        }
        // `65L` in PowerShell, `65n` in JavaScript, `&H41&` in Visual Basic.
        let suffix = self.at;
        while is_word(self.byte(self.at)) || (fraction && self.byte(self.at) == b'.') {
            self.at += 1;
        }
        let end = self.byte(self.at + 1);
        if self.at == suffix
            && prefix > 0
            && self.byte(self.at) == b'&'
            && b"),+-*\r\n:".contains(&end)
        {
            self.at += 1;
        }
        let suffix = &self.source[suffix..self.at];
        let known = matches!(suffix, [] | [b'l' | b'L' | b'n' | b'&']);
        match value {
            Some(value) if known && !fraction && count > 0 => Kind::Number(value),
            _ => Kind::Other,
        }
    }

    /// Reads a regular expression, or the sign of a division.
    fn pattern(&mut self) -> Kind {
        let rest = self.rest();
        let mut class = false;
        let mut at = 1;
        if self.at < self.alone[PATTERN] {
            return self.jump(1, Kind::Sign('/'));
        }
        while let Some(byte) = rest.get(at) {
            match byte {
                b'\r' | b'\n' => break,
                b'\\' if !matches!(rest.get(at + 1), Some(b'\r' | b'\n')) => at += 1,
                b'[' => class = true,
                b']' => class = false,
                b'/' if !class => {
                    at += 1;
                    while rest.get(at).is_some_and(u8::is_ascii_alphabetic) {
                        at += 1;
                    }
                    self.at += at;
                    return Kind::Pattern;
                }
                _ => {}
            }
            at += 1;
        }
        self.alone[PATTERN] = self.at + at;
        self.jump(1, Kind::Sign('/'))
    }

    /// Reads `[char]`, or the sign that looks inside a value.
    fn type_name(&mut self) -> Kind {
        let rest = self.rest();
        let spaced = self.at == 0 || self.byte(self.at - 1).is_ascii_whitespace();
        if self.after_value && !spaced {
            return self.jump(1, Kind::Sign('['));
        }
        let mut open = 0_i32;
        for (index, byte) in rest.iter().take(TYPE).enumerate() {
            match byte {
                b'[' => open += 1,
                b']' => open -= 1,
                b'.' | b',' | b'`' | b' ' | b'+' if index > 1 => {}
                b' ' => {}
                _ if is_word(*byte) && !(index == 1 && byte.is_ascii_digit()) => {}
                _ => break,
            }
            if open == 0 {
                self.at += index + 1;
                return if index > 1 { Kind::Type } else { Kind::Other };
            }
        }
        self.jump(1, Kind::Sign('['))
    }

    /// Reads `$name` and `$env:name`.
    fn variable(&mut self) -> Kind {
        self.at += 1;
        loop {
            let byte = self.byte(self.at);
            let scope = byte == b':' && is_word(self.byte(self.at + 1));
            if !is_word(byte) && !scope {
                return Kind::Word { escaped: false };
            }
            self.at += 1;
        }
    }

    fn word(&mut self) -> Kind {
        let mut escaped = false;
        loop {
            let rest = self.rest().iter();
            self.at += rest.take_while(|byte| is_word(**byte)).count();
            let byte = self.byte(self.at);
            let next = self.byte(self.at + 1);
            // A whole path is one word, except in PowerShell where it can hold
            // brackets and quotes.
            let is_path = self.language != Language::PowerShell
                && byte == b'.'
                && is_word(next)
                && !next.is_ascii_digit();
            match self.language {
                _ if is_path => self.at += 1,
                Language::JavaScript if byte == b'$' => self.at += 1,
                Language::JavaScript if byte == b'\\' && next == b'u' => {
                    escaped = true;
                    self.at += 2;
                }
                Language::PowerShell if byte == b'-' && is_word(next) => self.at += 1,
                Language::PowerShell if byte == b'`' && is_word(next) => {
                    escaped = true;
                    self.at += 2;
                }
                Language::VisualBasic if byte == b'$' => {
                    self.at += 1;
                    return Kind::Word { escaped };
                }
                _ => return Kind::Word { escaped },
            }
        }
    }

    /// Tells a name, which has a value, from a keyword or an operator.
    fn is_value(&self, word: &[u8]) -> bool {
        match self.language {
            Language::JavaScript => !matches!(
                word,
                b"return"
                    | b"typeof"
                    | b"case"
                    | b"in"
                    | b"of"
                    | b"delete"
                    | b"void"
                    | b"throw"
                    | b"new"
                    | b"else"
                    | b"do"
                    | b"instanceof"
                    | b"yield"
                    | b"await"
            ),
            Language::PowerShell => word.starts_with(b"$"),
            Language::VisualBasic => true,
        }
    }
}

/// Position and width of the quote that closes the text starting at `start`, or
/// where the search stopped.
fn closing_quote(
    source: &[u8],
    start: usize,
    language: Language,
    quote: Quote,
) -> Result<(usize, usize), usize> {
    let mut at = start;
    // Code between brackets, as in "$(...)".
    let mut brackets = 0_usize;
    let many_lines = language == Language::PowerShell || quote == Quote::Back;
    // The first letter with a special meaning is often the quote.
    if !many_lines {
        let mark = if quote == Quote::Single { b'\'' } else { b'"' };
        let rest = source.get(start..).unwrap_or_default();
        at += memchr::memchr3(mark, b'\\', b'\n', rest).unwrap_or(rest.len());
        if memchr::memchr(b'\r', &source[start..at]).is_some() {
            at = start;
        }
    }
    while let Some(byte) = source.get(at) {
        let curved = match (byte, source.get(at + 1), source.get(at + 2)) {
            (0xE2, Some(0x80), Some(last)) if language == Language::PowerShell => *last,
            _ => 0,
        };
        let width = match quote {
            Quote::Back => usize::from(*byte == b'`'),
            Quote::Single if matches!(curved, 0x98..=0x9B) => 3,
            Quote::Single => usize::from(*byte == b'\''),
            _ if matches!(curved, 0x9C..=0x9E) => 3,
            _ => usize::from(*byte == b'"'),
        };
        let doubled = language != Language::JavaScript
            && width > 0
            && source.get(at + width).is_some_and(|next| next == byte);
        match byte {
            _ if width > 0 && brackets > 0 => {
                // A text inside this code.
                let inside = &source[at + width..];
                at += width + memchr::memchr(*byte, inside).unwrap_or(inside.len());
            }
            _ if doubled => at += width,
            _ if width > 0 => return Ok((at, width)),
            b'\\' if language == Language::JavaScript => {
                // The line can end after it.
                at += usize::from(
                    source.get(at + 1) == Some(&b'\r') && source.get(at + 2) == Some(&b'\n'),
                );
                at += 1;
            }
            b'`' if language == Language::PowerShell && quote == Quote::Double => at += 1,
            b'$' if language == Language::PowerShell
                && quote == Quote::Double
                && source.get(at + 1) == Some(&b'(') =>
            {
                brackets += 1;
                at += 1;
            }
            b'(' if brackets > 0 => brackets += 1,
            b')' if brackets > 0 => brackets -= 1,
            b'\n' | b'\r' if !many_lines => return Err(at),
            _ => {}
        }
        at += 1;
    }
    Err(source.len())
}

fn line_length(rest: &[u8]) -> usize {
    memchr::memchr2(b'\r', b'\n', rest).unwrap_or(rest.len())
}

/// Length of a comment that ends with `end`, or with the file.
fn comment(rest: &[u8], end: &[u8]) -> usize {
    match memchr::memmem::find(&rest[2..], end) {
        Some(length) => length + 4,
        None => rest.len(),
    }
}

/// Length of the mark that continues a line, or nothing.
fn continued(rest: &[u8]) -> usize {
    let blanks = rest[1..]
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count();
    match rest.get(1 + blanks..) {
        Some([b'\r', b'\n', ..]) => blanks + 3,
        Some([b'\r' | b'\n', ..]) => blanks + 2,
        _ => 0,
    }
}

pub(super) fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

/// The sign at the start of `rest`, and its length.
fn sign(rest: &[u8]) -> (Kind, usize) {
    match *rest {
        [b'=' | b'!', b'=', b'=', ..] | [b'.', b'.', b'.', ..] => (Kind::Unused, 3),
        [b'>', b'>', b'>', ..] => (Kind::ShiftRight, 3),
        [b'>', b'>', ..] => (Kind::ShiftRight, 2),
        [b'<', b'<', ..] => (Kind::ShiftLeft, 2),
        [b'+', b'=', ..] => (Kind::Append, 2),
        [b':', b':', ..] => (Kind::Static, 2),
        [b'.', b'.', ..] => (Kind::Range, 2),
        [b'=' | b'!' | b'<' | b'>' | b'-', b'=', ..]
        | [b'=' | b'<', b'>', ..]
        | [b'&', b'&', ..]
        | [b'|', b'|', ..]
        | [b'+', b'+', ..]
        | [b'-', b'-', ..] => (Kind::Unused, 2),
        [first, ..] => (Kind::Sign(char::from(first)), 1),
        [] => (Kind::End, 0),
    }
}
