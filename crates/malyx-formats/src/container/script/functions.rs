//! Operators and functions that attackers use to hide a text.

use std::rc::Rc;

use super::fold::{Folder, Items, Operator, plain};
use super::lexer::{Language, Quote};
use super::shared::LONGEST;
use super::text;
use super::value::{Node, Value};

/// Longest list made by `1..n`.
const RANGE: i64 = 1_000_000;

/// Values of `$env:ComSpec` and, with the version, of `$PSHOME`.
pub(super) const COMSPEC: &str = "C:\\WINDOWS\\system32\\cmd.exe";
pub(super) const POWERSHELL: &str = "C:\\Windows\\System32\\WindowsPowerShell";

/// Longest name of a known function.
const FUNCTION: usize = 20;

/// What a function gives, and `true` if this was more than cutting and joining.
type Found = Option<(Value, bool)>;

impl Folder<'_, '_, '_> {
    fn speaks(&self, language: Language) -> bool {
        self.language == language
    }

    /// The value is a text, even a short one.
    pub(super) fn is_text(&self, node: &Node) -> bool {
        matches!(
            node.value,
            Value::Text(_) | Value::Letter(_) | Value::Literal(..)
        )
    }

    /// The value as a text.
    pub(super) fn text(&mut self, node: &Node) -> Option<Rc<String>> {
        match &node.value {
            Value::Text(text) => {
                self.shared.walk(text);
                Some(Rc::clone(text))
            }
            Value::Letter(letter) => Some(Rc::new(letter.to_string())),
            Value::Number(number) => Some(Rc::new(number.to_string())),
            Value::Literal(quote, start, end) => {
                let (text, hidden) = self.literal(*quote, *start, *end)?;
                self.escaped |= hidden && self.speaks(Language::JavaScript);
                self.shared.grow(text.len()).then(|| Rc::new(text))
            }
            Value::Letters(letters) if self.speaks(Language::PowerShell) => self
                .join(node, " ")
                .filter(|_| !letters.is_empty())
                .map(Rc::new),
            _ => None,
        }
    }

    /// Text between quotes, and `true` if letters were hidden in it, or if it
    /// uses variables.
    fn literal(&mut self, quote: Quote, start: u32, end: u32) -> Option<(String, bool)> {
        let raw = String::from_utf8_lossy(self.slice(start, end));
        Some(match (self.language, quote) {
            (Language::JavaScript, _) => text::unescape_javascript(&raw),
            (Language::VisualBasic, _) => (raw.replace("\"\"", "\""), false),
            (Language::PowerShell, Quote::Block) => (raw.into_owned(), false),
            (Language::PowerShell, Quote::Single) => (raw.replace("''", "'"), false),
            (Language::PowerShell, _) => return self.expand(&raw, start),
        })
    }

    /// The text, if some of its letters are written in a way that hides them.
    pub(super) fn hidden_literal(&mut self, quote: Quote, start: u32, end: u32) -> Option<String> {
        let (mark, other) = match self.language {
            Language::JavaScript => (b'\\', b'\\'),
            Language::PowerShell if matches!(quote, Quote::Double | Quote::DoubleBlock) => {
                (b'`', b'$')
            }
            _ => return None,
        };
        memchr::memchr2(mark, other, self.slice(start, end))?;
        self.literal(quote, start, end)
            .and_then(|(text, hidden)| hidden.then_some(text))
    }

    /// Text between double quotes in PowerShell, where `$name` is replaced by
    /// the value of the variable. `position` is its place in the script.
    fn expand(&mut self, raw: &str, position: u32) -> Option<(String, bool)> {
        let mut result = String::with_capacity(raw.len());
        let mut hidden = 0;
        let mut expanded = false;
        let mut rest = raw;
        while let Some(at) = rest.find(['`', '$', '"', '\u{201C}', '\u{201D}', '\u{201E}']) {
            result.push_str(&rest[..at]);
            let from = &rest[at..];
            let mut letters = from.chars();
            let mark = letters.next()?;
            let next = letters.next();
            let mut used = mark.len_utf8();
            match (mark, next) {
                ('`', Some(next)) => {
                    used += next.len_utf8();
                    result.push(match next {
                        '0' => '\0',
                        'a' => '\u{7}',
                        'b' => '\u{8}',
                        'e' => '\u{1B}',
                        'f' => '\u{C}',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'v' => '\u{B}',
                        other => {
                            hidden += usize::from(other.is_alphanumeric());
                            other
                        }
                    });
                }
                ('$', Some('(')) => {
                    let length = text::closing_bracket(&from[1..])?;
                    // The lossy conversion may have moved the positions.
                    let start = position + (raw.len() - rest.len() + at) as u32 + 2;
                    let end = start + length as u32 - 1;
                    if self.slice(start, end) != &from.as_bytes()[2..1 + length] {
                        return None;
                    }
                    let node = self.read_again((start, end));
                    result.push_str(&self.text(&node)?);
                    expanded = true;
                    used = length + 2;
                }
                ('$', Some(next)) if next.is_alphanumeric() || "_{".contains(next) => {
                    let length = match next {
                        '{' => from.find('}')? + 1,
                        _ => {
                            let is_name = |c: char| c.is_alphanumeric() || c == '_' || c == ':';
                            let rest = &from[1..];
                            1 + rest.find(|c| !is_name(c)).unwrap_or(rest.len())
                        }
                    };
                    let name = from[..length].replace(['{', '}'], "").to_lowercase();
                    let node = match self.variable(&name) {
                        Some(node) => node,
                        None => plain(self.constant(&name)?),
                    };
                    result.push_str(&self.text(&node)?);
                    expanded = true;
                    used = length;
                }
                // A doubled quote is a quote.
                (quote, Some(next)) if quote != '$' && quote == next => {
                    result.push(quote);
                    used *= 2;
                }
                (other, _) => result.push(other),
            }
            rest = &from[used..];
        }
        result.push_str(rest);
        Some((result, expanded || hidden > 1))
    }

    /// The value as a whole number.
    pub(super) fn number(&mut self, node: &Node) -> Option<i64> {
        match &node.value {
            Value::Number(number) => Some(*number),
            Value::Letter(letter) if self.speaks(Language::PowerShell) => {
                Some(u32::from(*letter).into())
            }
            Value::Text(_) | Value::Literal(..) => text::parse_number(&self.text(node)?),
            _ => None,
        }
    }

    fn numbers(&mut self, node: &Node) -> Option<Vec<i64>> {
        match &node.value {
            Value::Numbers(numbers) => Some(numbers.to_vec()),
            Value::Bytes(bytes) => Some(bytes.iter().map(|byte| i64::from(*byte)).collect()),
            Value::Letters(letters) => Some(letters.chars().map(|c| u32::from(c).into()).collect()),
            Value::List(nodes) => nodes.iter().map(|node| self.number(node)).collect(),
            _ => Some(vec![self.number(node)?]),
        }
    }

    /// Bytes, from bytes or from numbers.
    fn bytes(&mut self, node: &Node) -> Option<Vec<u8>> {
        if let Value::Bytes(bytes) = &node.value {
            return Some(bytes.to_vec());
        }
        let numbers = self.numbers(node)?;
        numbers
            .into_iter()
            .map(|number| u8::try_from(number).ok())
            .collect()
    }

    /// Items in the list. `None` if this is no list.
    pub(super) fn count(&self, node: &Node) -> Option<usize> {
        if let Value::Letters(letters) = &node.value {
            self.shared.walk(letters);
        }
        node.count()
    }

    /// Item of a list.
    pub(super) fn item(&self, node: &Node, index: usize) -> Option<Value> {
        match &node.value {
            Value::Numbers(numbers) => Some(Value::Number(*numbers.get(index)?)),
            Value::Bytes(bytes) => Some(Value::Number((*bytes.get(index)?).into())),
            Value::List(nodes) => Some(nodes.get(index)?.value.clone()),
            Value::Letters(letters) => self.letter(letters, index),
            Value::Text(text) => self.letter(text, index),
            _ => None,
        }
    }

    fn letter(&self, text: &str, index: usize) -> Option<Value> {
        let letter = match text.is_ascii() && text.len() < 64 {
            true => text.as_bytes().get(index).copied().map(char::from),
            false => {
                self.shared.work(index);
                text.chars().nth(index)
            }
        }?;
        Some(match self.language {
            Language::PowerShell => Value::Letter(letter),
            _ => Value::text(letter),
        })
    }

    /// `value[index]`, or several items at once in PowerShell.
    pub(super) fn element(&mut self, node: &Node, indexes: &Items) -> Option<Value> {
        let node = &match node.value {
            Value::Literal(..) => plain(Value::Text(self.text(node)?)),
            _ => node.clone(),
        };
        let count = match &node.value {
            Value::Text(text) => {
                self.shared.walk(text);
                text.chars().count()
            }
            _ => self.count(node)?,
        };
        let place = |index: i64| match index {
            0.. => usize::try_from(index).ok(),
            _ => count.checked_sub(usize::try_from(index.unsigned_abs()).ok()?),
        };
        if indexes.len() == 1
            && let Some(index) = indexes.get(0)
            && !index.is_list()
        {
            let index = self.number(&index)?;
            return self.item(node, place(index)?);
        }
        let mut places = vec![];
        for index in 0..indexes.len() {
            places.extend(self.numbers(&indexes.get(index)?)?);
        }
        if !self.shared.grow(places.len() * 4) {
            return None;
        }
        if let Value::Text(text) | Value::Letters(text) = &node.value {
            let letters: Vec<char> = text.chars().collect();
            let chosen = places
                .iter()
                .filter_map(|index| letters.get(place(*index)?));
            return Some(Value::Letters(Rc::new(chosen.collect())));
        }
        let items: Vec<Value> = places
            .iter()
            .filter_map(|index| self.item(node, place(*index)?))
            .collect();
        Some(self.collect(items))
    }

    /// The most compact list of these values.
    fn collect(&self, values: Vec<Value>) -> Value {
        let mut items = Items::default();
        for value in values {
            items.push(plain(value));
        }
        items.into_value()
    }

    /// The items of a list, one after another, with `separator` in between.
    pub(super) fn join(&mut self, node: &Node, separator: &str) -> Option<String> {
        let mut result = String::new();
        match &node.value {
            Value::Letters(letters) if separator.is_empty() => result.push_str(letters),
            Value::Letters(letters) => {
                for (index, letter) in letters.chars().enumerate() {
                    if index > 0 {
                        result.push_str(separator);
                    }
                    result.push(letter);
                }
            }
            _ => {
                let Some(count) = self.count(node) else {
                    return self.text(node).map(Rc::unwrap_or_clone);
                };
                for index in 0..count {
                    if index > 0 {
                        result.push_str(separator);
                    }
                    let item = plain(self.item(node, index)?);
                    result.push_str(&self.text(&item)?);
                    if self.shared.is_over() || result.len() > LONGEST {
                        return None;
                    }
                }
            }
        }
        self.shared.grow(result.len()).then_some(result)
    }

    /// Applies an operator, or gives `left` back.
    pub(super) fn calculate(
        &mut self,
        operator: Operator,
        mut left: Node,
        right: &Node,
    ) -> (Option<Node>, Found) {
        use Operator as O;
        let adds = matches!(operator, O::Add | O::Concatenate);
        if adds && let Some(value) = self.concatenate(operator, &mut left, right) {
            return (None, Some((value, false)));
        }
        let found = match operator {
            O::Join => {
                let separator = self.text(right);
                let text = separator.and_then(|separator| self.join(&left, &separator));
                text.map(|text| (Value::text(text), false))
            }
            O::Split => self.split(&left, right),
            O::Replace | O::ReplaceExactly => self.replace(&left, right, operator == O::Replace),
            O::Format => self.format(&left, right),
            _ => self
                .arithmetic(operator, &left, right)
                .map(|value| (value, false)),
        };
        match found {
            None => (Some(left), None),
            found => (None, found),
        }
    }

    fn concatenate(&mut self, operator: Operator, left: &mut Node, right: &Node) -> Option<Value> {
        let is_number = |node: &Node| matches!(node.value, Value::Number(_));
        let adds_lists = self.speaks(Language::PowerShell);
        let texts = match (self.is_text(left), self.is_text(right)) {
            (true, true) => true,
            (true, false) => is_number(right),
            (false, true) => is_number(left) && (operator == Operator::Concatenate || !adds_lists),
            (false, false) => {
                operator == Operator::Concatenate && is_number(left) && is_number(right)
            }
        };
        // "5" + 5 is a number in Visual Basic.
        let texts = texts
            && !(self.speaks(Language::VisualBasic)
                && operator == Operator::Add
                && (is_number(left) || is_number(right)));
        if texts {
            let right = self.text(right)?;
            if !self.shared.grow(right.len()) {
                return None;
            }
            let mut text = match std::mem::replace(&mut left.value, Value::Unknown) {
                Value::Text(text) => text,
                other => {
                    left.value = other;
                    let text = self.text(left)?;
                    left.value = Value::Unknown;
                    text
                }
            };
            if Rc::strong_count(&text) > 1 && !self.shared.grow(text.len()) {
                left.value = Value::Text(text);
                return None;
            }
            Rc::make_mut(&mut text).push_str(&right);
            return Some(Value::Text(text));
        }
        if !adds_lists || !left.is_list() {
            return None;
        }
        // A list grows.
        let old = std::mem::replace(&mut left.value, Value::Unknown);
        match (old, &right.value) {
            (Value::Numbers(mut list), Value::Number(number)) => {
                self.shared.grow(8 + size_of_shared(&list, 8));
                Rc::make_mut(&mut list).push(*number);
                Some(Value::Numbers(list))
            }
            (Value::Letters(mut list), Value::Letter(letter)) => {
                self.shared
                    .grow(4 + usize::from(Rc::strong_count(&list) > 1) * list.len());
                Rc::make_mut(&mut list).push(*letter);
                Some(Value::Letters(list))
            }
            (Value::Numbers(list), Value::Letter(letter)) if list.is_empty() => {
                Some(Value::Letters(Rc::new(letter.to_string())))
            }
            (old, _) => {
                left.value = old;
                let count = right.count().unwrap_or(1);
                let total = left.count()? + count;
                if !self.shared.grow(total * size_of::<Value>()) {
                    return None;
                }
                let mut values = vec![];
                for index in 0..left.count()? {
                    values.push(self.item(left, index)?);
                }
                match right.count() {
                    Some(count) => {
                        for index in 0..count {
                            values.push(self.item(right, index)?);
                        }
                    }
                    None if matches!(right.value, Value::Unknown) => return None,
                    None => values.push(right.value.clone()),
                }
                Some(self.collect(values))
            }
        }
    }

    fn arithmetic(&mut self, operator: Operator, left: &Node, right: &Node) -> Option<Value> {
        use Operator as O;
        // `"a" * 3`
        if operator == O::Multiply && self.speaks(Language::PowerShell) && self.is_text(left) {
            let count = usize::try_from(self.number(right)?).ok()?;
            let text = self.text(left)?;
            let size = text.len().checked_mul(count)?;
            return self
                .shared
                .grow(size)
                .then(|| Value::text(text.repeat(count)));
        }
        let (left, right) = (self.number(left)?, self.number(right)?);
        let number = match operator {
            O::Add => left.checked_add(right)?,
            O::Subtract => left.checked_sub(right)?,
            O::Multiply => left.checked_mul(right)?,
            // Other results have a fraction.
            O::Divide if left.checked_rem(right)? == 0 => left.checked_div(right)?,
            O::Modulo => left.checked_rem(right)?,
            O::Power => left.checked_pow(u32::try_from(right).ok()?)?,
            O::Xor => left ^ right,
            O::And => left & right,
            O::Or => left | right,
            O::ShiftLeft => left.checked_shl(u32::try_from(right).ok()?)?,
            O::ShiftRight => left.checked_shr(u32::try_from(right).ok()?)?,
            O::Range => {
                let count = left.checked_sub(right)?.checked_abs()?;
                if count >= RANGE || !self.shared.grow(usize::try_from(count).ok()? * 8) {
                    return None;
                }
                let numbers = match left <= right {
                    true => (left..=right).collect(),
                    false => (right..=left).rev().collect(),
                };
                return Some(Value::Numbers(Rc::new(numbers)));
            }
            _ => return None,
        };
        Some(Value::Number(number))
    }

    /// `"{1}{0}" -f "b", "a"`
    fn format(&mut self, left: &Node, right: &Node) -> Found {
        let model = self.text(left)?;
        let mut result = String::new();
        let mut rest = model.as_str();
        while let Some(at) = rest.find(['{', '}']) {
            result.push_str(&rest[..at]);
            let from = &rest[at..];
            if from.starts_with("{{") || from.starts_with("}}") {
                result.push_str(&from[..1]);
                rest = &from[2..];
                continue;
            }
            let end = from.find('}')?;
            let index: usize = from.get(1..end)?.trim().parse().ok()?;
            let item = match right.is_list() {
                true => plain(self.item(right, index)?),
                false if index == 0 => right.clone(),
                false => return None,
            };
            result.push_str(&self.text(&item)?);
            if !self.shared.grow(item_size(&item)) {
                return None;
            }
            rest = &from[end + 1..];
        }
        result.push_str(rest);
        Some((Value::text(result), false))
    }

    /// `text -replace "a", "b"`
    fn replace(&mut self, left: &Node, right: &Node, ignore_case: bool) -> Found {
        let text = self.text(left)?;
        let (pattern, with) = match right.count() {
            Some(count) => {
                let pattern = plain(self.item(right, 0)?);
                let with = match count {
                    1 => Rc::default(),
                    _ => {
                        let with = plain(self.item(right, 1)?);
                        self.text(&with)?
                    }
                };
                (self.text(&pattern)?, with)
            }
            None => (self.text(right)?, Rc::default()),
        };
        let result = text::Pattern::new(&pattern, ignore_case)?.replace(&text, &with, true)?;
        self.shared
            .grow(result.len())
            .then(|| (Value::text(result), false))
    }

    /// `text -split "a"`
    fn split(&mut self, left: &Node, right: &Node) -> Found {
        let text = self.text(left)?;
        let pattern = self.text(right)?;
        let parts = text::Pattern::new(&pattern, true)?.split(&text)?;
        self.texts(parts)
    }

    /// `text` where `pattern` is replaced, at most `count` times. The memory is
    /// booked before, because a short script can ask for a very long text.
    fn replaced(&self, text: &str, pattern: &str, with: &str, count: usize) -> Option<String> {
        let places = || text.match_indices(pattern).take(count);
        let more = places().count().checked_mul(with.len())?;
        let size = text.len().checked_add(more)?;
        self.shared.grow(size).then_some(())?;
        let mut result = String::with_capacity(size);
        let mut done = 0;
        for (start, found) in places() {
            result.push_str(&text[done..start]);
            result.push_str(with);
            done = start + found.len();
        }
        result.push_str(&text[done..]);
        Some(result)
    }

    fn texts(&mut self, parts: Vec<String>) -> Found {
        let size = parts
            .iter()
            .map(|part| part.len() + size_of::<Node>())
            .sum();
        if !self.shared.grow(size) {
            return None;
        }
        let nodes = parts.into_iter().map(|part| plain(Value::text(part)));
        Some((Value::List(Rc::new(nodes.collect())), false))
    }

    /// Values that are the same on nearly all computers. Attackers take letters
    /// from them.
    pub(super) fn constant(&self, name: &str) -> Option<Value> {
        let text = match self.language {
            Language::JavaScript => return None,
            Language::VisualBasic => match name {
                "vbcrlf" | "vbnewline" => "\r\n",
                "vblf" => "\n",
                "vbcr" => "\r",
                "vbtab" => "\t",
                "vbnullstring" | "empty" => "",
                _ => return None,
            },
            Language::PowerShell => match name {
                "$env:comspec" => COMSPEC,
                "$env:windir" | "$env:systemroot" => "C:\\WINDOWS",
                "$env:systemdrive" => "C:",
                "$env:public" => "C:\\Users\\Public",
                "$env:programdata" | "$env:allusersprofile" => "C:\\ProgramData",
                "$pshome" => return Some(Value::text(format!("{POWERSHELL}\\v1.0"))),
                "$shellid" => "Microsoft.PowerShell",
                "$verbosepreference" | "$warningpreference" | "$debugpreference" => {
                    "SilentlyContinue"
                }
                "$ofs" => " ",
                "$null" => "",
                _ => return None,
            },
        };
        Some(Value::text(text))
    }

    /// `value.name`
    pub(super) fn property(&mut self, node: &Node, name: &str) -> Option<Value> {
        if !name.eq_ignore_ascii_case("length") && !name.eq_ignore_ascii_case("count") {
            return None;
        }
        let count = match self.count(node) {
            Some(count) => count,
            None if self.is_text(node) => self.text(node)?.chars().count(),
            None => return None,
        };
        Some(Value::Number(i64::try_from(count).ok()?))
    }

    /// Functions that are often given another name first.
    pub(super) fn is_function(&self, name: &str) -> bool {
        const NAMES: [&str; 9] = [
            "frombase64string",
            "getstring",
            "getbytes",
            "replace",
            "split",
            "reverse",
            "join",
            "substring",
            "tochararray",
        ];
        match self.language {
            Language::JavaScript => is_javascript(name.as_bytes()),
            Language::PowerShell => NAMES.iter().any(|known| known.eq_ignore_ascii_case(name)),
            Language::VisualBasic => false,
        }
    }

    /// `[name]value` in PowerShell.
    pub(super) fn converted(&mut self, name: &str, node: &Node) -> Option<Value> {
        match name {
            "char" => match &node.value {
                Value::Letter(letter) => Some(Value::Letter(*letter)),
                Value::Text(_) | Value::Literal(..) => {
                    let text = self.text(node)?;
                    let mut letters = text.chars();
                    let first = letters.next()?;
                    letters.next().is_none().then_some(Value::Letter(first))
                }
                _ => {
                    let number = self.number(node)?;
                    Some(Value::Letter(text::letter(number)?))
                }
            },
            "char[]" => {
                let letters: String = match &node.value {
                    Value::Text(_) | Value::Literal(..) => Rc::unwrap_or_clone(self.text(node)?),
                    _ => {
                        let numbers = self.numbers(node)?.into_iter();
                        numbers.map(text::letter).collect::<Option<_>>()?
                    }
                };
                self.shared
                    .grow(letters.len())
                    .then(|| Value::Letters(Rc::new(letters)))
            }
            "string" => match node.is_list() {
                true => self.join(node, " ").map(Value::text),
                false => self.text(node).map(Value::Text),
            },
            "int" | "int32" | "int16" | "int64" | "long" | "byte" | "uint32" | "uint16"
            | "uint64" | "uint" | "short" => self.number(node).map(Value::Number),
            "byte[]" | "int[]" | "int32[]" => {
                let numbers = self.numbers(node)?;
                if !self.shared.grow(numbers.len()) {
                    return None;
                }
                if name != "byte[]" {
                    return Some(Value::Numbers(Rc::new(numbers)));
                }
                let bytes = numbers.into_iter().map(|number| u8::try_from(number).ok());
                Some(Value::Bytes(Rc::new(bytes.collect::<Option<_>>()?)))
            }
            "array" | "object[]" | "string[]" => node.is_list().then(|| node.value.clone()),
            _ => None,
        }
    }

    /// Calls a function, if it is a known one. `object` is what comes before
    /// the point.
    pub(super) fn apply(&mut self, object: &Node, name: &str, arguments: &Items) -> Found {
        let first = arguments.get(0);
        let second = arguments.get(1);
        let third = arguments.get(2);
        let is_method = !matches!(object.value, Value::Unknown);
        let javascript = self.speaks(Language::JavaScript);
        let powershell = self.speaks(Language::PowerShell);
        // Most calls are of unknown functions on unknown values.
        if name.len() > FUNCTION || (javascript && !is_javascript(name.as_bytes())) {
            return None;
        }
        let lower = name.to_ascii_lowercase();
        if self.speaks(Language::VisualBasic) {
            return self.apply_basic(&lower, arguments);
        }
        let encoded = |value| Some((value, true));
        let simple = |value| Some((value, false));
        match lower.as_str() {
            "fromcharcode" | "fromcodepoint" => {
                let mut units = vec![];
                for index in 0..arguments.len() {
                    units.push(self.number(&arguments.get(index)?)? as u16);
                }
                encoded(Value::text(String::from_utf16_lossy(&units)))
            }
            "unescape" | "decodeuri" | "decodeuricomponent" | "unescapedatastring"
            | "urldecode" => {
                let text = self.text(&first?)?;
                let decoded = text::percent(&text, lower == "unescape")?;
                self.shared.grow(decoded.len()).then_some(())?;
                encoded(Value::text(decoded))
            }
            "atob" => {
                let bytes = text::base64(self.text(&first?)?.as_bytes())?;
                self.shared.grow(text::latin_size(&bytes)).then_some(())?;
                let text = text::latin(&bytes);
                self.shared.keep(bytes);
                encoded(Value::text(text))
            }
            "frombase64string" | "fromhexstring" => {
                let text = self.text(&first?)?;
                let bytes = match lower.as_str() {
                    "fromhexstring" => text::hexadecimal(text.as_bytes())?,
                    _ => text::base64(text.as_bytes())?,
                };
                self.shared.grow(bytes.len()).then_some(())?;
                encoded(Value::Bytes(Rc::new(bytes)))
            }
            // `Buffer.from(text, "base64")`
            "from" if javascript && !is_method => {
                let text = self.text(&first?)?;
                let bytes = match self.text(&second?)?.as_str() {
                    "base64" | "base64url" => text::base64(text.as_bytes())?,
                    "hex" => text::hexadecimal(text.as_bytes())?,
                    _ => return None,
                };
                self.shared.grow(bytes.len()).then_some(())?;
                encoded(Value::Bytes(Rc::new(bytes)))
            }
            "getstring" if !is_method => {
                let bytes = self.bytes(&first?)?;
                encoded(Value::text(self.shared.readable(&bytes)?))
            }
            "getbytes" if !is_method => {
                let text = self.text(&first?)?;
                simple(Value::Bytes(Rc::new(text.as_bytes().to_vec())))
            }
            "tostring" => match &object.value {
                Value::Bytes(bytes) => encoded(Value::text(self.shared.readable(bytes)?)),
                Value::Number(number) if javascript && arguments.len() == 1 => {
                    let radix = self.number(&first?)?;
                    simple(Value::text(text::in_radix(*number, radix)?))
                }
                Value::Unknown => None,
                _ if arguments.len() == 0 => simple(Value::Text(self.text(object)?)),
                _ => None,
            },
            "string" if !is_method => simple(Value::Text(self.text(&first?)?)),
            "parseint" | "number" | "toint16" | "toint32" | "toint64" | "tobyte" | "touint32"
                if !is_method =>
            {
                let first = first?;
                let radix = match second {
                    Some(radix) => self.number(&radix)?,
                    None => return simple(Value::Number(self.number(&first)?)),
                };
                let text = self.text(&first)?;
                simple(Value::Number(text::from_radix(&text, radix)?))
            }
            "tochar" if !is_method => {
                let number = self.number(&first?)?;
                encoded(Value::Letter(text::letter(number)?))
            }
            "join" if powershell && !is_method => {
                let separator = self.text(&first?)?;
                let list = match arguments.len() {
                    2 => second?,
                    _ => {
                        let values = (1..arguments.len()).map(|i| arguments.get(i));
                        let values: Option<Vec<Value>> =
                            values.map(|node| node.map(|node| node.value)).collect();
                        plain(self.collect(values?))
                    }
                };
                simple(Value::text(self.join(&list, &separator)?))
            }
            "concat" if !is_method && powershell => {
                let mut text = String::new();
                for index in 0..arguments.len() {
                    text += &self.join(&arguments.get(index)?, "")?;
                }
                simple(Value::text(text))
            }
            "format" if powershell && !is_method => {
                let values = (1..arguments.len()).map(|i| arguments.get(i));
                let values: Option<Vec<Value>> =
                    values.map(|node| node.map(|node| node.value)).collect();
                let list = plain(self.collect(values?));
                self.format(&first?, &list)
            }
            "reverse" if powershell && !is_method => {
                // The list is changed where it is.
                let list = first?;
                let name = self.name(list.start, list.end).into_owned();
                let (value, _) = self.reverse(&list)?;
                self.set_variable(&name, value);
                None
            }
            _ if is_method => self.apply_method(object, &lower, arguments, [first, second, third]),
            _ => None,
        }
    }

    fn reverse(&mut self, list: &Node) -> Found {
        let value = match &list.value {
            Value::Letters(letters) => Value::Letters(Rc::new(letters.chars().rev().collect())),
            Value::Numbers(numbers) => {
                Value::Numbers(Rc::new(numbers.iter().rev().copied().collect()))
            }
            Value::Bytes(bytes) => Value::Bytes(Rc::new(bytes.iter().rev().copied().collect())),
            Value::List(nodes) => Value::List(Rc::new(nodes.iter().rev().cloned().collect())),
            _ => return None,
        };
        let size = list.count()? * size_of::<i64>();
        self.shared.grow(size).then_some((value, true))
    }

    fn apply_method(
        &mut self,
        object: &Node,
        name: &str,
        arguments: &Items,
        [first, second, _]: [Option<Node>; 3],
    ) -> Found {
        let javascript = self.speaks(Language::JavaScript);
        let simple = |value| Some((value, false));
        // Functions of a list.
        match name {
            "reverse" => return self.reverse(object),
            "join" => {
                let separator = match first {
                    Some(first) => self.text(&first)?,
                    None => Rc::new(",".to_owned()),
                };
                object.is_list().then_some(())?;
                return simple(Value::text(self.join(object, &separator)?));
            }
            "getvalue" | "get" | "item" if object.is_list() => {
                return simple(self.element(object, arguments)?);
            }
            _ => {}
        }
        let text = match object.value {
            Value::Letters(_) => return None,
            _ => self.text(object)?,
        };
        let length = i64::try_from(text.chars().count()).ok()?;
        let mut number = |index: usize| match arguments.get(index) {
            Some(node) => self.number(&node).map(Some),
            None => Some(None),
        };
        let part = |start: i64, end: i64| {
            let start = usize::try_from(start.clamp(0, length)).unwrap_or_default();
            let end = usize::try_from(end.clamp(0, length)).unwrap_or_default();
            let count = end.saturating_sub(start);
            text.chars().skip(start).take(count).collect::<String>()
        };
        let result = match name {
            "charat" | "chars" => {
                let index = number(0)?.unwrap_or(0);
                part(index, index.checked_add(1)?)
            }
            "charcodeat" | "codepointat" => {
                let index = usize::try_from(number(0)?.unwrap_or(0)).ok()?;
                self.shared.work(index);
                let letter = text.chars().nth(index)?;
                return simple(Value::Number(u32::from(letter).into()));
            }
            "substr" => {
                let start = number(0)?.unwrap_or(0);
                let start = if start < 0 { length + start } else { start }.max(0);
                let count = number(1)?.unwrap_or(length);
                part(start, start.checked_add(count)?)
            }
            "substring" if javascript => {
                let (start, end) = (number(0)?.unwrap_or(0), number(1)?.unwrap_or(length));
                let (start, end) = (start.max(0), end.max(0));
                part(start.min(end), start.max(end))
            }
            "substring" => {
                let start = number(0)?.unwrap_or(0);
                let count = number(1)?.unwrap_or(length);
                part(start, start.checked_add(count)?)
            }
            "slice" => {
                let place = |index: i64| if index < 0 { length + index } else { index };
                let (start, end) = (number(0)?.unwrap_or(0), number(1)?.unwrap_or(length));
                part(place(start), place(end))
            }
            "remove" => {
                let start = number(0)?.unwrap_or(0);
                let count = number(1)?.unwrap_or(length);
                part(0, start) + &part(start.checked_add(count)?, length)
            }
            "insert" => {
                let start = number(0)??;
                part(0, start) + &self.text(&second?)? + &part(start, length)
            }
            "tolowercase" | "tolower" | "tolowerinvariant" => text.to_lowercase(),
            "touppercase" | "toupper" | "toupperinvariant" => text.to_uppercase(),
            "trim" if arguments.len() == 0 => text.trim().to_owned(),
            "tochararray" => return simple(Value::Letters(Rc::clone(&text))),
            "concat" => {
                let mut text = text.to_string();
                for index in 0..arguments.len() {
                    text += &self.text(&arguments.get(index)?)?;
                }
                text
            }
            "replace" | "replaceall" => {
                let with = {
                    let second = second?;
                    self.text(&second)?
                };
                let first = first?;
                match first.value {
                    Value::Pattern(start, end) => {
                        let pattern = String::from_utf8_lossy(self.slice(start, end));
                        let (_, flags) = pattern.rsplit_once('/')?;
                        let body = pattern.get(1..pattern.len() - flags.len() - 1)?;
                        text::Pattern::new(body, flags.contains('i'))?.replace(
                            &text,
                            &with,
                            flags.contains('g'),
                        )?
                    }
                    _ => {
                        let pattern = self.text(&first)?;
                        let once = javascript && name == "replace";
                        if pattern.is_empty() && !once {
                            return None;
                        }
                        let count = if once { 1 } else { usize::MAX };
                        return simple(Value::text(self.replaced(&text, &pattern, &with, count)?));
                    }
                }
            }
            "split" => {
                let first = first?;
                if let Value::Pattern(start, end) = first.value {
                    let pattern = String::from_utf8_lossy(self.slice(start, end));
                    let (body, _) = pattern.rsplit_once('/')?;
                    let parts = text::Pattern::new(body.get(1..)?, false)?.split(&text)?;
                    return self.texts(parts);
                }
                let separator = self.text(&first)?;
                if separator.is_empty() && javascript {
                    return simple(Value::Letters(text));
                } else if separator.is_empty() || arguments.len() > 1 {
                    return None;
                }
                let parts = match javascript {
                    true => text.split(separator.as_str()).map(str::to_owned).collect(),
                    // Any of these letters separates.
                    false => text
                        .split(|letter| separator.contains(letter))
                        .map(str::to_owned)
                        .collect(),
                };
                return self.texts(parts);
            }
            _ => return None,
        };
        self.shared
            .grow(result.len())
            .then(|| (Value::text(result), false))
    }

    /// Functions of Visual Basic.
    fn apply_basic(&mut self, name: &str, arguments: &Items) -> Found {
        let first = arguments.get(0)?;
        let second = arguments.get(1);
        let encoded = |value| Some((value, true));
        let simple = |value| Some((value, false));
        match name {
            "chr" | "chrw" | "chrb" => {
                let letter = text::letter(self.number(&first)?)?;
                return encoded(Value::text(letter));
            }
            "asc" | "ascw" | "ascb" => {
                let letter = self.text(&first)?.chars().next()?;
                return simple(Value::Number(u32::from(letter).into()));
            }
            "cint" | "clng" | "cbyte" | "cdbl" | "val" | "int" | "fix" => {
                return simple(Value::Number(self.number(&first)?));
            }
            "abs" => return simple(Value::Number(self.number(&first)?.checked_abs()?)),
            "hex" => {
                let number = self.number(&first)?;
                return simple(Value::text(format!("{number:X}")));
            }
            "array" => {
                let values = (0..arguments.len()).map(|index| arguments.get(index));
                let values: Option<Vec<Value>> =
                    values.map(|node| node.map(|node| node.value)).collect();
                return simple(self.collect(values?));
            }
            "join" => {
                let separator = match second {
                    Some(second) => self.text(&second)?,
                    None => Rc::new(" ".to_owned()),
                };
                first.is_list().then_some(())?;
                return simple(Value::text(self.join(&first, &separator)?));
            }
            "ubound" => {
                let count = i64::try_from(self.count(&first)?).ok()?;
                return simple(Value::Number(count - 1));
            }
            "lbound" => {
                first.is_list().then_some(())?;
                return simple(Value::Number(0));
            }
            _ => {}
        }
        // The other functions start with a text.
        if !matches!(
            name,
            "strreverse"
                | "replace"
                | "mid"
                | "midb"
                | "left"
                | "right"
                | "lcase"
                | "ucase"
                | "trim"
                | "ltrim"
                | "rtrim"
                | "cstr"
                | "len"
                | "split"
                | "space"
                | "string"
                | "unescape"
        ) {
            return None;
        }
        if name == "space" || name == "string" {
            let count = usize::try_from(self.number(&first)?).ok()?;
            let letter = match second {
                Some(second) if self.is_text(&second) => self.text(&second)?.chars().next()?,
                Some(second) => text::letter(self.number(&second)?)?,
                None => ' ',
            };
            self.shared.grow(count).then_some(())?;
            return simple(Value::text(letter.to_string().repeat(count)));
        }
        let text = self.text(&first)?;
        let length = text.chars().count();
        let mut place = |index: usize| match arguments.get(index) {
            Some(node) => self.number(&node).map(|n| usize::try_from(n).ok()),
            None => Some(None),
        };
        let result = match name {
            "strreverse" => {
                self.shared.grow(text.len()).then_some(())?;
                return encoded(Value::text(text.chars().rev().collect::<String>()));
            }
            "mid" | "midb" => {
                let start = place(1)??.checked_sub(1)?;
                let count = place(2)?.unwrap_or(length);
                self.shared.work(start.min(length));
                text.chars().skip(start).take(count).collect()
            }
            "left" => text.chars().take(place(1)??).collect(),
            "right" => {
                let count = place(1)??;
                self.shared.work(length);
                text.chars().skip(length.saturating_sub(count)).collect()
            }
            "lcase" => text.to_lowercase(),
            "ucase" => text.to_uppercase(),
            "trim" => text.trim_matches(' ').to_owned(),
            "ltrim" => text.trim_start_matches(' ').to_owned(),
            "rtrim" => text.trim_end_matches(' ').to_owned(),
            "cstr" => return simple(Value::Text(text)),
            "len" => return simple(Value::Number(i64::try_from(length).ok()?)),
            "unescape" => text::percent(&text, true)?,
            "split" => {
                let separator = match second {
                    Some(second) => self.text(&second)?,
                    None => Rc::new(" ".to_owned()),
                };
                if separator.is_empty() {
                    return None;
                }
                let parts = text.split(separator.as_str()).map(str::to_owned);
                return self.texts(parts.collect());
            }
            "replace" => {
                let pattern = self.text(&second?)?;
                let with = self.text(&arguments.get(2)?)?;
                if pattern.is_empty() {
                    text.to_string()
                } else {
                    text.replace(pattern.as_str(), &with)
                }
            }
            _ => return None,
        };
        self.shared
            .grow(result.len())
            .then(|| (Value::text(result), false))
    }
}

/// Functions of JavaScript that [`Folder::apply`] knows. This is asked for each
/// call of each script.
pub(super) fn is_javascript(name: &[u8]) -> bool {
    matches!(
        name,
        b"fromCharCode"
            | b"fromCodePoint"
            | b"unescape"
            | b"decodeURI"
            | b"decodeURIComponent"
            | b"atob"
            | b"from"
            | b"String"
            | b"parseInt"
            | b"Number"
            | b"toString"
            | b"reverse"
            | b"join"
            | b"charAt"
            | b"charCodeAt"
            | b"codePointAt"
            | b"substr"
            | b"substring"
            | b"slice"
            | b"toLowerCase"
            | b"toUpperCase"
            | b"trim"
            | b"concat"
            | b"replace"
            | b"replaceAll"
            | b"split"
    )
}

/// Bytes copied when a list that is used twice changes.
fn size_of_shared<T>(list: &Rc<Vec<T>>, size: usize) -> usize {
    match Rc::strong_count(list) {
        1 => 0,
        _ => list.len() * size,
    }
}

fn item_size(node: &Node) -> usize {
    match &node.value {
        Value::Text(text) => text.len(),
        _ => 8,
    }
}
