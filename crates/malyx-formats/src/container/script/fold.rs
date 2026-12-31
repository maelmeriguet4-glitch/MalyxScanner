//! Works out the expressions of a script that do not depend on anything else,
//! such as `"WScr" & Chr(105) & "pt.Shell"`.
//!
//! Attackers cut and encode the names of dangerous functions so that they are
//! not found by a search. The script itself is never run: only a short list of
//! operations on texts and numbers is known, and all the rest has an unknown
//! value. The script does not need to be correct, and is read only once.

use std::borrow::Cow;
use std::collections::HashMap;
use std::rc::Rc;

use super::lexer::{Kind, Language, Lexer, Quote, Token};
use super::shared::{Replacement, Shared};
use super::value::{Node, Value};

/// Brackets inside brackets, and signs before a value, for a script and all
/// those that it hides.
const DEPTH: usize = 64;

/// A loop over numbers is given up if it does nothing useful this many times.
const IDLE: usize = 3;

/// Lists inside lists.
const NESTED: usize = 4;

/// Items of a list that are not counted in the budget, and letters of a text
/// that is still read when it only repeats another one.
const SMALL: usize = 4096;

/// What an operator does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operator {
    Assign,
    Append,
    /// Gives each item to a block, as in `1,2 | % { [char]$_ }`.
    Each,
    Add,
    Concatenate,
    Subtract,
    Multiply,
    Divide,
    Modulo,
    Power,
    Xor,
    And,
    Or,
    ShiftLeft,
    ShiftRight,
    Join,
    Split,
    Replace,
    ReplaceExactly,
    Format,
    Range,
    List,
    As,
}

/// How strongly operators hold their values. The numbers only matter inside a
/// language.
const ASSIGN: u8 = 1;
const EACH: u8 = 2;
const LIST: u8 = 20;

/// Values between brackets.
#[derive(Debug, Default)]
pub(super) struct Items {
    /// The usual case for long lists. Otherwise, everything is in `nodes`.
    numbers: Vec<i64>,
    nodes: Vec<Node>,
    /// There is something else than values.
    unclear: bool,
}

impl Items {
    pub(super) fn len(&self) -> usize {
        self.numbers.len().max(self.nodes.len())
    }

    pub(super) fn get(&self, index: usize) -> Option<Node> {
        match self.numbers.get(index) {
            Some(number) => Some(plain(Value::Number(*number))),
            None => self.nodes.get(index).cloned(),
        }
    }

    pub(super) fn push(&mut self, node: Node) {
        match node.value {
            Value::Number(number) if self.nodes.is_empty() => self.numbers.push(number),
            _ => {
                let numbers = std::mem::take(&mut self.numbers);
                let numbers = numbers.into_iter().map(|n| plain(Value::Number(n)));
                self.nodes.extend(numbers);
                self.nodes.push(node);
            }
        }
    }

    /// Bytes used.
    fn size(&self) -> usize {
        self.numbers.capacity() * size_of::<i64>() + self.nodes.capacity() * size_of::<Node>()
    }

    pub(super) fn into_value(self) -> Value {
        if self.unclear {
            Value::Unknown
        } else if self.nodes.is_empty() {
            Value::Numbers(Rc::new(self.numbers))
        } else {
            Value::List(Rc::new(self.nodes))
        }
    }
}

/// A value without a place.
pub(super) fn plain(value: Value) -> Node {
    Node {
        value,
        start: 0,
        end: 0,
        mark: 0,
        folded: false,
        decoded: false,
        stored: true,
    }
}

pub(super) struct Folder<'a, 's, 'b> {
    pub(super) source: &'a [u8],
    pub(super) language: Language,
    lexer: Lexer<'a>,
    token: Token,
    /// The token before.
    before: Token,
    variables: HashMap<String, Node>,
    /// One bit for each kind of name that has a variable. Most names have none,
    /// and this is faster than looking for them.
    kinds: [u64; 64],
    /// Variable that is being set. Its old value can be reused without a copy.
    target: Option<String>,
    found: Vec<Replacement>,
    /// Counts the texts that were worked out and the variables that were set.
    activity: usize,
    pub(super) shared: &'s Shared<'b>,
    level: usize,
    /// A comma makes a list (PowerShell), and does not separate arguments.
    commas: bool,
    /// A text with hidden letters was read since the last operation.
    pub(super) escaped: bool,
}

impl<'a, 's, 'b> Folder<'a, 's, 'b> {
    pub(super) fn new(
        source: &'a [u8],
        language: Language,
        shared: &'s Shared<'b>,
        level: usize,
    ) -> Self {
        let mut lexer = Lexer::new(source, language);
        let token = lexer.next();
        Self {
            source,
            language,
            lexer,
            token,
            before: Token {
                kind: Kind::End,
                ..token
            },
            variables: HashMap::new(),
            kinds: [0; 64],
            target: None,
            found: vec![],
            activity: 0,
            shared,
            level,
            commas: true,
            escaped: false,
        }
    }

    /// Reads the script and tells what can be replaced in it.
    pub(super) fn run(mut self) -> Vec<Replacement> {
        self.statements();
        for (_, node) in std::mem::take(&mut self.variables) {
            self.release(node);
        }
        self.found
    }

    fn statements(&mut self) {
        while self.token.kind != Kind::End && !self.shared.is_over() {
            let node = self.expression(0);
            self.release(node);
        }
    }

    fn advance(&mut self) {
        self.shared.step();
        self.before = self.token;
        self.token = self.lexer.next();
    }

    fn is(&self, sign: char) -> bool {
        self.token.kind == Kind::Sign(sign)
    }

    pub(super) fn slice(&self, start: u32, end: u32) -> &'a [u8] {
        self.source
            .get(start as usize..end as usize)
            .unwrap_or_default()
    }

    /// The current token, when it is a word.
    fn word(&self, token: Token) -> Cow<'a, str> {
        match token.kind {
            Kind::Word { .. } => self.name(token.start, token.end),
            _ => Cow::Borrowed(""),
        }
    }

    /// Reads a name. Only JavaScript makes a difference between `a` and `A`.
    pub(super) fn name(&self, start: u32, end: u32) -> Cow<'a, str> {
        let name = match std::str::from_utf8(self.slice(start, end)) {
            Ok(name) => Cow::Borrowed(name),
            Err(_) => String::from_utf8_lossy(self.slice(start, end)),
        };
        match self.language {
            Language::JavaScript if name.contains('\\') => {
                Cow::Owned(super::text::unescape_javascript(&name).0)
            }
            Language::JavaScript => name,
            Language::VisualBasic => {
                let name = match name {
                    Cow::Borrowed(name) => Cow::Borrowed(name.trim_end_matches('$')),
                    owned => owned,
                };
                lowercase(name)
            }
            Language::PowerShell => {
                let name = match name.contains(['`', '{', '}', ' ']) {
                    true => Cow::Owned(name.replace(['`', '{', '}', ' '], "")),
                    false => name,
                };
                let name = lowercase(name);
                for scope in ["$script:", "$global:", "$local:", "$variable:", "$private:"] {
                    if let Some(rest) = name.strip_prefix(scope) {
                        return Cow::Owned(format!("${rest}"));
                    }
                }
                name
            }
        }
    }

    /// An expression whose operators hold at least as strongly as `floor`.
    fn expression(&mut self, floor: u8) -> Node {
        let starts = self.language == Language::VisualBasic && self.starts_statement();
        let mut left = match self.token.kind {
            Kind::Word { escaped: false } if self.language == Language::JavaScript => {
                let token = self.token;
                let mark = self.mark();
                self.advance();
                if self.ends_value() {
                    // Most words of a script.
                    return self.node(Value::Name(token.start, token.end), token.start, mark);
                }
                let node = self.named(token, mark);
                self.look_inside(node)
            }
            _ => self.operand(),
        };
        // The end of `unknown + "a" + "b"`, which is known.
        let mut tail: Option<Node> = None;
        while let Some((operator, strength)) = self.operator(&left, starts) {
            if strength < floor || self.shared.is_over() {
                break;
            }
            self.advance();
            match operator {
                Operator::Assign | Operator::Append => return self.assign(operator, left),
                Operator::Each => {
                    left = self.each(left);
                    continue;
                }
                Operator::List => {
                    left = self.list(left);
                    continue;
                }
                Operator::As => {
                    if self.token.kind == Kind::Type {
                        let name = self.type_name();
                        self.advance();
                        left = self.convert(&name, left);
                    }
                    continue;
                }
                _ => {}
            }
            let old = self.resolve(left);
            let right = self.expression(strength + 1);
            let right = self.resolve(right);
            let joins = matches!(operator, Operator::Add | Operator::Concatenate);
            left = if joins && matches!(old.value, Value::Unknown) && self.is_text(&right) {
                tail = Some(match tail.take() {
                    Some(tail) => self.combine(operator, tail, right),
                    None => right,
                });
                old
            } else {
                if let Some(tail) = tail.take() {
                    self.release(tail);
                }
                self.combine(operator, old, right)
            };
            left.end = self.before.end;
        }
        if let Some(tail) = tail {
            self.release(tail);
        }
        left
    }

    /// Nothing can be done with the value before the current token.
    fn ends_value(&self) -> bool {
        match self.token.kind {
            Kind::Sign(sign) => matches!(
                sign,
                ';' | ')' | ',' | '}' | '{' | ':' | '?' | '<' | '>' | ']' | '!'
            ),
            Kind::Word { .. } | Kind::Unused | Kind::End | Kind::Literal { .. } => true,
            _ => false,
        }
    }

    /// In Visual Basic, `=` also compares.
    fn starts_statement(&self) -> bool {
        const WORDS: [&str; 6] = ["then", "else", "const", "set", "let", "do"];
        self.token.first
            || matches!(self.before.kind, Kind::Sign(':'))
            || WORDS.contains(&&*self.word(self.before))
    }

    fn operator(&self, left: &Node, starts: bool) -> Option<(Operator, u8)> {
        use Operator as O;
        /// Stands for an operator that is a word.
        const WORD: char = 'w';
        let is_name = matches!(left.value, Value::Name(..));
        let sign = match self.token.kind {
            Kind::Sign(sign) => sign,
            Kind::Word { .. } if self.language == Language::JavaScript => return None,
            Kind::Word { .. } => WORD,
            Kind::Append if is_name => return Some((O::Append, ASSIGN)),
            Kind::ShiftLeft => return Some((O::ShiftLeft, 8)),
            Kind::ShiftRight => return Some((O::ShiftRight, 8)),
            Kind::Range => return Some((O::Range, 10)),
            _ => return None,
        };
        let found = match self.language {
            Language::JavaScript => match sign {
                '=' if is_name => (O::Assign, ASSIGN),
                '|' => (O::Or, 5),
                '^' => (O::Xor, 6),
                '&' => (O::And, 7),
                '+' => (O::Add, 9),
                '-' => (O::Subtract, 9),
                '*' => (O::Multiply, 10),
                '/' => (O::Divide, 10),
                '%' => (O::Modulo, 10),
                _ => return None,
            },
            _ if self.token.first => return None,
            Language::VisualBasic => match sign {
                '=' if is_name && starts => (O::Assign, ASSIGN),
                WORD => match &*self.word(self.token) {
                    "xor" => (O::Xor, 5),
                    "or" => (O::Or, 5),
                    "and" => (O::And, 5),
                    "mod" => (O::Modulo, 9),
                    _ => return None,
                },
                '&' => (O::Concatenate, 7),
                '+' => (O::Add, 8),
                '-' => (O::Subtract, 8),
                '\\' => (O::Divide, 10),
                '*' => (O::Multiply, 11),
                '/' => (O::Divide, 11),
                '^' => (O::Power, 13),
                _ => return None,
            },
            Language::PowerShell => match sign {
                '=' if is_name => (O::Assign, ASSIGN),
                '|' if left.is_list() || is_name => (O::Each, EACH),
                WORD => match &*self.word(self.token) {
                    "-bxor" => (O::Xor, 4),
                    "-band" => (O::And, 4),
                    "-bor" => (O::Or, 4),
                    "-shl" => (O::ShiftLeft, 4),
                    "-shr" => (O::ShiftRight, 4),
                    "-join" => (O::Join, 5),
                    "-split" | "-csplit" | "-isplit" => (O::Split, 5),
                    "-replace" | "-ireplace" => (O::Replace, 5),
                    "-creplace" => (O::ReplaceExactly, 5),
                    "-as" => (O::As, 5),
                    "-f" => (O::Format, 9),
                    _ => return None,
                },
                '+' => (O::Add, 6),
                '-' => (O::Subtract, 6),
                '*' => (O::Multiply, 7),
                '/' => (O::Divide, 7),
                '%' => (O::Modulo, 7),
                ',' if self.commas => (O::List, LIST),
                _ => return None,
            },
        };
        Some(found)
    }

    /// Goes one level deeper, or returns `false` if this is too deep.
    fn enter(&self) -> bool {
        let depth = self.shared.depth.get();
        let is_allowed = depth < DEPTH;
        self.shared.depth.set(depth + usize::from(is_allowed));
        is_allowed
    }

    fn leave(&self) {
        self.shared
            .depth
            .set(self.shared.depth.get().saturating_sub(1));
    }

    /// Reads something that is not understood.
    fn skip(&mut self) -> Node {
        let node = self.node(Value::Unknown, self.token.start, self.mark());
        self.advance();
        Node {
            end: self.before.end,
            ..node
        }
    }

    /// Number of replacements found so far.
    fn mark(&self) -> u32 {
        self.found.len() as u32
    }

    fn node(&self, value: Value, start: u32, mark: u32) -> Node {
        Node {
            value,
            start,
            end: self.before.end.max(start),
            mark,
            folded: false,
            decoded: false,
            stored: false,
        }
    }

    /// A value, with what comes just before and after it.
    fn operand(&mut self) -> Node {
        if !self.enter() {
            return self.skip();
        }
        let node = self.primary();
        let node = self.look_deeper(node);
        self.leave();
        node
    }

    fn primary(&mut self) -> Node {
        let token = self.token;
        let mark = self.mark();
        let powershell = self.language == Language::PowerShell;
        let value = match token.kind {
            Kind::Literal { quote, start, end } => Value::Literal(quote, start, end),
            Kind::Number(number) => Value::Number(number),
            Kind::Pattern => Value::Pattern(token.start, token.end),
            Kind::Word { escaped } => return self.read_word(token, escaped),
            Kind::Type => return self.cast(),
            Kind::Sign('(') => return self.group(),
            Kind::Sign('[') if self.language == Language::JavaScript => {
                self.advance();
                let items = self.items(']');
                let value = self.close(items);
                return self.node(value, token.start, mark);
            }
            Kind::Sign(sign @ ('-' | '+' | '~')) => {
                self.advance();
                let node = self.operand();
                let node = self.resolve(node);
                let number = match (&node.value, sign) {
                    (Value::Number(number), '-') => number.checked_neg(),
                    (Value::Number(number), '~') => Some(!number),
                    (_, '+') if !powershell => self.number(&node),
                    _ => None,
                };
                return match number {
                    Some(number) => self.node(Value::Number(number), token.start, mark),
                    None => self.unknown(vec![node], token.start, mark),
                };
            }
            Kind::Sign('&' | '.') if powershell => {
                self.advance();
                let node = self.operand();
                return self.unknown(vec![node], token.start, mark);
            }
            _ => return self.skip(),
        };
        self.advance();
        self.node(value, token.start, mark)
    }

    /// Gives up on an expression, and reports what was found in its parts.
    fn unknown(&mut self, parts: Vec<Node>, start: u32, mark: u32) -> Node {
        for part in parts {
            self.release(part);
        }
        self.node(Value::Unknown, start, mark)
    }

    fn read_word(&mut self, token: Token, escaped: bool) -> Node {
        let mark = self.mark();
        let name = match self.language {
            // Operators that come before their value.
            Language::PowerShell => match self.slice(token.start, token.end) {
                [b'-', ..] => self.word(token),
                word if word.eq_ignore_ascii_case(b"foreach") => Cow::Borrowed("foreach"),
                _ => Cow::Borrowed(""),
            },
            _ => Cow::Borrowed(""),
        };
        self.advance();
        if escaped {
            let clean = self.clean_word(token);
            self.report(token.start, token.end, Rc::new(clean), true, false);
        }
        match &*name {
            "-join" => {
                let list = self.expression(LIST);
                let list = self.resolve(list);
                match self.join(&list, "") {
                    Some(text) => {
                        let node = self.node(Value::text(text), token.start, mark);
                        return self.known(node, list.decoded);
                    }
                    None => return self.unknown(vec![list], token.start, mark),
                }
            }
            "foreach" if self.is('(') => return self.for_each(token.start, mark),
            _ => {}
        }
        self.named(token, mark)
    }

    /// A name, or a keyword which has no value.
    fn named(&self, token: Token, mark: u32) -> Node {
        let keyword = match self.language {
            Language::JavaScript => matches!(
                self.slice(token.start, token.end),
                b"new"
                    | b"return"
                    | b"typeof"
                    | b"throw"
                    | b"case"
                    | b"var"
                    | b"let"
                    | b"const"
                    | b"void"
                    | b"delete"
                    | b"else"
                    | b"in"
                    | b"function"
            ),
            Language::VisualBasic => matches!(
                &*self.word(token),
                "not" | "call" | "function" | "sub" | "if"
            ),
            Language::PowerShell => self.slice(token.start, token.end).starts_with(b"-"),
        };
        let value = match keyword {
            true => Value::Unknown,
            false => Value::Name(token.start, token.end),
        };
        self.node(value, token.start, mark)
    }

    /// The word as it is understood, without the marks that cut it.
    fn clean_word(&self, token: Token) -> String {
        let word = String::from_utf8_lossy(self.slice(token.start, token.end));
        match self.language {
            Language::JavaScript => super::text::unescape_javascript(&word).0,
            _ => word.replace('`', ""),
        }
    }

    /// `(...)`
    fn group(&mut self) -> Node {
        let start = self.token.start;
        let mark = self.mark();
        self.advance();
        let commas = std::mem::replace(&mut self.commas, true);
        let mut items = self.items(')');
        self.commas = commas;
        let single = items.len() == 1 && !items.unclear;
        // In JavaScript, only the last value counts.
        let last = match self.language {
            _ if single => items.get(0),
            Language::JavaScript if !items.unclear => items.nodes.pop(),
            _ => None,
        };
        if let Some(last) = last {
            if !single {
                self.release_all(items);
            }
            return Node {
                start,
                end: self.before.end,
                mark: if single { mark } else { last.mark },
                ..last
            };
        }
        let value = self.close(items);
        self.node(value, start, mark)
    }

    /// Turns the items into one value.
    fn close(&mut self, items: Items) -> Value {
        if items.unclear {
            self.release_all(items);
            return Value::Unknown;
        }
        items.into_value()
    }

    fn release_all(&mut self, items: Items) {
        for node in items.nodes {
            self.release(node);
        }
    }

    /// Reads values until the sign `close`, which is read too.
    fn items(&mut self, close: char) -> Items {
        self.read_items(Items::default(), close)
    }

    /// Same as `items`, for values that nothing is done with.
    fn skip_items(&mut self, close: char) {
        let commas = std::mem::replace(&mut self.commas, false);
        let items = Items {
            unclear: true,
            ..Items::default()
        };
        self.read_items(items, close);
        self.commas = commas;
    }

    fn read_items(&mut self, mut items: Items, close: char) -> Items {
        let mut booked = 0;
        loop {
            if self.token.kind == Kind::End || self.shared.is_over() {
                items.unclear = true;
                return items;
            }
            if self.is(close) {
                self.advance();
                return items;
            }
            let node = self.expression(0);
            let ends = self.is(',') || self.is(close);
            if items.unclear {
                self.release(node);
            } else if ends {
                let node = self.resolve(node);
                items.push(node);
                let size = items.size();
                if items.len() > SMALL && size > booked {
                    if !self.shared.grow(size - booked) {
                        items.unclear = true;
                    }
                    booked = size;
                }
            } else {
                items.unclear = true;
                self.release(node);
                self.release_all(std::mem::take(&mut items));
                items.unclear = true;
            }
            if self.is(',') {
                self.advance();
            }
        }
    }

    /// `a, b, c` without brackets.
    fn list(&mut self, first: Node) -> Node {
        let (start, mark) = (first.start, first.mark);
        let mut items = Items::default();
        let first = self.resolve(first);
        items.push(first);
        let mut booked = 0;
        loop {
            let node = self.expression(LIST + 1);
            let node = self.resolve(node);
            items.push(node);
            let size = items.size();
            if items.len() > SMALL && size > booked {
                if !self.shared.grow(size - booked) {
                    break;
                }
                booked = size;
            }
            if !self.is(',') || self.shared.is_over() {
                break;
            }
            self.advance();
        }
        let value = items.into_value();
        self.node(value, start, mark)
    }

    /// `[char]65`, or `[Convert]::...`
    fn cast(&mut self) -> Node {
        let token = self.token;
        let mark = self.mark();
        let name = self.type_name();
        self.advance();
        let starts_value = match self.token.kind {
            Kind::Literal { .. } | Kind::Number(_) | Kind::Word { .. } | Kind::Type => true,
            Kind::Sign(sign) => matches!(sign, '(' | '-' | '+'),
            _ => false,
        };
        if !starts_value || self.token.first {
            return self.node(Value::Unknown, token.start, mark);
        }
        let node = self.operand();
        let node = self.resolve(node);
        let node = self.convert(&name, node);
        Node {
            start: token.start,
            mark,
            ..node
        }
    }

    /// Name between `[` and `]`, without what does not matter.
    fn type_name(&self) -> String {
        let name = self.slice(self.token.start + 1, self.token.end.saturating_sub(1));
        let name = String::from_utf8_lossy(name).to_lowercase();
        let name = name.replace(['`', ' '], "");
        name.strip_prefix("system.").unwrap_or(&name).to_owned()
    }

    fn convert(&mut self, name: &str, node: Node) -> Node {
        match self.converted(name, &node) {
            Some(value) => {
                let decoded = node.decoded || matches!(value, Value::Letter(_) | Value::Letters(_));
                self.known(Node { value, ..node }, decoded)
            }
            None => {
                let (start, mark) = (node.start, node.mark);
                self.unknown(vec![node], start, mark)
            }
        }
    }

    /// `node` has a value that is not written in the script.
    fn known(&self, node: Node, decoded: bool) -> Node {
        Node {
            end: self.before.end,
            folded: true,
            decoded,
            stored: false,
            ..node
        }
    }

    /// Reads what follows a value: `.name`, `(arguments)`, `[index]`.
    fn look_inside(&mut self, node: Node) -> Node {
        if !self.enter() {
            return node;
        }
        let node = self.look_deeper(node);
        self.leave();
        node
    }

    fn look_deeper(&mut self, mut node: Node) -> Node {
        loop {
            let token = self.token;
            let javascript = self.language == Language::JavaScript;
            let close = javascript || !token.spaced;
            node = match token.kind {
                Kind::Sign('.') | Kind::Static if close => {
                    self.advance();
                    self.member(node, token)
                }
                Kind::Sign('(') if close || self.language == Language::VisualBasic => {
                    match node.value {
                        Value::Function(_) => {}
                        Value::Name(start, end) if self.can_call(start, end) => {}
                        Value::Name(..) => {
                            // Most calls of a script.
                            self.advance();
                            self.skip_items(')');
                            node.value = Value::Unknown;
                            node.end = self.before.end;
                            continue;
                        }
                        _ => return node,
                    }
                    let arguments = self.arguments();
                    self.call(node, arguments)
                }
                Kind::Sign('[') if close && self.language != Language::VisualBasic => {
                    self.advance();
                    let commas = std::mem::replace(&mut self.commas, true);
                    let items = self.items(']');
                    self.commas = commas;
                    let node = self.resolve(node);
                    self.index(node, items)
                }
                _ => return node,
            };
            node.end = self.before.end;
        }
    }

    fn arguments(&mut self) -> Items {
        self.advance();
        let commas = std::mem::replace(&mut self.commas, false);
        let items = self.items(')');
        self.commas = commas;
        items
    }

    /// Reads the name after a point.
    fn member(&mut self, node: Node, point: Token) -> Node {
        let token = self.token;
        let name = match token.kind {
            Kind::Word { escaped } if !token.first || self.language == Language::JavaScript => {
                let name = self.word(token);
                self.advance();
                if escaped {
                    let clean = self.clean_word(token);
                    self.report(token.start, token.end, Rc::new(clean), true, false);
                }
                if let Value::Name(start, end) = node.value
                    && end == point.start
                    && !token.spaced
                {
                    return Node {
                        value: Value::Name(start, token.end),
                        ..node
                    };
                }
                name.into_owned()
            }
            // `"text".("Repl" + "ace")`
            Kind::Literal { .. } | Kind::Sign('(') if self.language == Language::PowerShell => {
                let name = self.primary();
                let text = self.text(&name);
                self.release(name);
                match text {
                    Some(text) => text.to_string(),
                    None => {
                        let (start, mark) = (node.start, node.mark);
                        return self.unknown(vec![node], start, mark);
                    }
                }
            }
            _ => {
                let (start, mark) = (node.start, node.mark);
                return self.unknown(vec![node], start, mark);
            }
        };
        let mut node = self.resolve(node);
        let (before, last) = match self.language {
            Language::PowerShell => (None, name.as_str()),
            _ => name
                .rsplit_once('.')
                .map_or((None, name.as_str()), |(before, last)| (Some(before), last)),
        };
        for name in before.into_iter().flat_map(|names| names.split('.')) {
            let (start, mark) = (node.start, node.mark);
            node = match self.property(&node, name) {
                Some(value) => self.node(value, start, mark),
                None => self.unknown(vec![node], start, mark),
            };
        }
        self.use_member(node, last)
    }

    fn use_member(&mut self, node: Node, name: &str) -> Node {
        if self.is('(') && !self.token.spaced {
            let arguments = self.arguments();
            return self.invoke(node, name, arguments);
        }
        let (start, mark) = (node.start, node.mark);
        match self.property(&node, name) {
            Some(value) => {
                let node = self.node(value, start, mark);
                self.known(node, false)
            }
            None if matches!(node.value, Value::Function(_)) => {
                self.unknown(vec![node], start, mark)
            }
            // In PowerShell, `"text".Trim` can be followed by `.Invoke()`.
            None if self.is_function(name)
                || (self.language == Language::PowerShell
                    && self.is('.')
                    && !matches!(node.value, Value::Unknown)) =>
            {
                let function = Value::Function(Rc::new((node, name.to_owned())));
                self.node(function, start, mark)
            }
            None => self.unknown(vec![node], start, mark),
        }
    }

    /// The name between these positions can be a function that is known here.
    fn can_call(&self, start: u32, end: u32) -> bool {
        let path = self.slice(start, end);
        let name = last_point(path).map_or(path, |point| &path[point as usize + 1..]);
        self.language != Language::JavaScript
            || super::functions::is_javascript(name)
            || self.can_be_known(path)
            || path.contains(&b'\\')
    }

    /// `name(arguments)`, where the name can be a path.
    fn call(&mut self, node: Node, arguments: Items) -> Node {
        let (start, end) = match node.value {
            Value::Name(start, end) => (start, end),
            Value::Function(function) => {
                let (object, name) = Rc::unwrap_or_clone(function);
                let object = Node {
                    start: node.start,
                    mark: node.mark,
                    ..object
                };
                return self.invoke(object, &name, arguments);
            }
            _ => return node,
        };
        let path = self.slice(start, end);
        let object = |value| Node {
            value,
            stored: true,
            ..node.clone()
        };
        if let Some(point) = last_point(path) {
            let name = self.name(start + point + 1, end);
            let before = match path.get((point as usize).wrapping_sub(1)) {
                Some(b':') => point - 1,
                _ => point,
            };
            let object = object(Value::Name(start, start + before));
            let object = self.resolve(object);
            return self.invoke(object, &name, arguments);
        }
        let name = self.name(start, end);
        match self.variables.get(&*name).cloned() {
            Some(variable) if variable.is_list() => {
                let node = object(variable.value);
                self.index(node, arguments)
            }
            Some(Node {
                value: Value::Function(function),
                ..
            }) => {
                let object = Node {
                    value: function.0.value.clone(),
                    stored: true,
                    ..node
                };
                self.invoke(object, &function.1, arguments)
            }
            _ => self.invoke(object(Value::Unknown), &name, arguments),
        }
    }

    fn invoke(&mut self, object: Node, name: &str, arguments: Items) -> Node {
        let (start, mark) = (object.start, object.mark);
        if name.eq_ignore_ascii_case("invoke")
            && let Value::Function(function) = &object.value
        {
            let (inner, name) = &**function;
            return self.invoke(inner.clone(), name, arguments);
        }
        self.escaped = false;
        let result = if arguments.unclear {
            None
        } else {
            self.apply(&object, name, &arguments)
        };
        match result {
            Some((value, decoded)) => {
                let node = self.node(value, start, mark);
                let nodes = arguments.nodes.iter().chain([&object]);
                let decoded = decoded || self.escaped || nodes.into_iter().any(|node| node.decoded);
                self.found.truncate(mark as usize);
                self.known(node, decoded)
            }
            None => {
                self.release(object);
                self.release_all(arguments);
                self.node(Value::Unknown, start, mark)
            }
        }
    }

    fn index(&mut self, node: Node, items: Items) -> Node {
        let (start, mark) = (node.start, node.mark);
        // `text["split"]`
        if self.language == Language::JavaScript
            && let Some(name) = items.get(0).filter(|_| items.len() == 1)
            && !matches!(name.value, Value::Number(_))
            && let Some(text) = self.text(&name)
        {
            self.release_all(items);
            return self.use_member(node, &text);
        }
        let value = match items.unclear {
            true => None,
            false => self.element(&node, &items),
        };
        match value {
            Some(value) => {
                self.found.truncate(mark as usize);
                let result = self.node(value, start, mark);
                self.known(result, node.decoded)
            }
            None => {
                self.release(node);
                self.release_all(items);
                self.node(Value::Unknown, start, mark)
            }
        }
    }

    /// Replaces the name of a variable by its value.
    fn resolve(&mut self, node: Node) -> Node {
        let (start, end) = match node.value {
            Value::Name(start, end) => (start, end),
            // The variables inside have to be read now, before they change.
            Value::Literal(Quote::Double | Quote::DoubleBlock, start, end)
                if self.language == Language::PowerShell
                    && memchr::memchr(b'$', self.slice(start, end)).is_some() =>
            {
                let value = self.text(&node).map_or(Value::Unknown, Value::Text);
                return Node {
                    value,
                    folded: true,
                    ..node
                };
            }
            _ => return node,
        };
        let path = self.slice(start, end);
        let point = last_point(path);
        if self.language == Language::JavaScript
            && !self.can_be_known(path)
            && !point.is_some_and(|point| self.can_be_known(&path[..point as usize]))
            && !super::functions::is_javascript(
                &path[point.map_or(0, |point| point as usize + 1)..],
            )
        {
            return Node {
                value: Value::Unknown,
                ..node
            };
        }
        let name = self.name(start, end);
        if self.target.as_deref() == Some(&*name) {
            // The variable is about to change.
            self.target = None;
            if let Some(old) = self.variables.remove(&*name) {
                return Node {
                    value: old.value,
                    folded: old.folded,
                    decoded: old.decoded,
                    ..node
                };
            }
            if self.language != Language::JavaScript {
                // A variable is empty at first.
                return Node {
                    value: Value::text(""),
                    folded: true,
                    ..node
                };
            }
        }
        if let Some(variable) = self.variables.get(&*name) {
            return Node {
                value: variable.value.clone(),
                folded: true,
                decoded: variable.decoded,
                stored: true,
                ..node
            };
        }
        if let Some(value) = self.constant(&name) {
            return Node {
                value,
                folded: true,
                ..node
            };
        }
        let Some(point) = point else {
            return Node {
                value: Value::Unknown,
                ..node
            };
        };
        // `text.length`, or a function kept for later.
        let member = self.name(start + point + 1, end).into_owned();
        let object = self.name(start, start + point);
        let object = object.trim_end_matches(':');
        let object = match self.variables.get(object) {
            Some(variable) if !matches!(variable.value, Value::Function(_)) => Node {
                value: variable.value.clone(),
                stored: true,
                ..node
            },
            _ => Node {
                value: Value::Unknown,
                ..node
            },
        };
        let value = match self.property(&object, &member) {
            Some(value) => value,
            None if self.is_function(&member) => Value::Function(Rc::new((object, member))),
            None => Value::Unknown,
        };
        Node { value, ..node }
    }

    /// `false` if no variable has this name.
    fn can_be_known(&self, name: &[u8]) -> bool {
        let (index, bit) = kind(name);
        self.kinds[index] & bit != 0 || name.contains(&b'\\')
    }

    /// Sets a variable. The operator was read.
    fn assign(&mut self, operator: Operator, left: Node) -> Node {
        let Value::Name(start, end) = left.value else {
            return left;
        };
        self.activity += 1;
        let name = self.name(start, end).into_owned();
        let (index, bit) = kind(name.as_bytes());
        self.kinds[index] |= bit;
        let target = self.target.replace(name.clone());
        let mark = self.mark();
        let old = match operator {
            Operator::Append => Some(self.resolve(Node {
                mark,
                ..left.clone()
            })),
            _ => None,
        };
        let from = self.token.start;
        // `a = b = c = ...` goes deeper each time.
        let node = if self.enter() {
            let node = self.expression(ASSIGN);
            self.leave();
            node
        } else {
            self.skip()
        };
        let mut node = self.resolve(node);
        self.target = target;
        if let Some(old) = old {
            node = self.combine(Operator::Add, Node { start: from, ..old }, node);
        }
        let result = Node {
            value: Value::Unknown,
            ..left
        };
        if let Some(before) = self.variables.remove(&name) {
            self.release(before);
        }
        // `$a = $a, 1` in a loop would make a list that is endlessly deep.
        if !self.is_flat(&node, NESTED) {
            node = self.unknown(vec![node], from, mark);
        }
        let known = !matches!(node.value, Value::Unknown | Value::Name(..));
        // Only JavaScript forbids to use a variable that has no value yet.
        if known || self.language != Language::JavaScript {
            if self.shared.grow(size_of::<Node>() + name.len()) {
                self.variables.insert(name, node);
            }
        } else {
            self.release(node);
        }
        result
    }

    /// This is no list with more than `levels` lists inside.
    fn is_flat(&self, node: &Node, levels: usize) -> bool {
        match &node.value {
            Value::List(nodes) => {
                self.shared.work(nodes.len() / 8);
                levels > 0 && nodes.iter().all(|node| self.is_flat(node, levels - 1))
            }
            Value::Function(function) => levels > 0 && self.is_flat(&function.0, levels - 1),
            _ => true,
        }
    }

    pub(super) fn set_variable(&mut self, name: &str, value: Value) {
        self.variables.insert(name.to_owned(), plain(value));
    }

    pub(super) fn variable(&self, name: &str) -> Option<Node> {
        self.variables.get(name).cloned()
    }

    /// `list | % { ... }`
    fn each(&mut self, left: Node) -> Node {
        let (start, mark) = (left.start, left.mark);
        let left = self.resolve(left);
        let is_loop =
            self.is('%') || matches!(&*self.word(self.token), "foreach-object" | "foreach");
        if !is_loop {
            return self.unknown(vec![left], start, mark);
        }
        self.advance();
        if !self.is('{') {
            return self.unknown(vec![left], start, mark);
        }
        // Without a list, the block is read like the rest of the script.
        if self.count(&left).is_none() {
            return self.unknown(vec![left], start, mark);
        }
        let Some(body) = self.block() else {
            return self.unknown(vec![left], start, mark);
        };
        let result = self.repeat(&left, "$_", body);
        match result {
            Some(value) => {
                self.found.truncate(mark as usize);
                let node = self.node(value, start, mark);
                self.known(node, true)
            }
            None => self.unknown(vec![left], start, mark),
        }
    }

    /// `foreach ($x in list) { ... }`
    fn for_each(&mut self, start: u32, mark: u32) -> Node {
        self.advance();
        let variable = self.word(self.token).into_owned();
        self.advance();
        if !variable.starts_with('$') || !self.word(self.token).eq_ignore_ascii_case("in") {
            return self.node(Value::Unknown, start, mark);
        }
        self.advance();
        let commas = std::mem::replace(&mut self.commas, true);
        let list = self.expression(0);
        self.commas = commas;
        let list = self.resolve(list);
        if !self.is(')') {
            return self.unknown(vec![list], start, mark);
        }
        self.advance();
        if self.is('{')
            && list.is_list()
            && let Some(body) = self.block()
        {
            self.repeat(&list, &variable, body);
        }
        self.unknown(vec![list], start, mark)
    }

    /// Reads `{...}` and returns the positions between the brackets. Nothing is
    /// read if there is no end, as in an ordinary text with a piece of script.
    fn block(&mut self) -> Option<(u32, u32)> {
        let back = (self.lexer.clone(), self.token, self.before);
        let start = self.token.end;
        let mut open = 0_usize;
        loop {
            match self.token.kind {
                Kind::Sign('{') => open += 1,
                Kind::Sign('}') => open -= 1,
                Kind::End => {
                    self.shared.again((self.token.start - start) as usize);
                    (self.lexer, self.token, self.before) = back;
                    return None;
                }
                _ => {}
            }
            let end = self.token.start;
            self.advance();
            if open == 0 {
                return Some((start, end));
            }
        }
    }

    /// Reads the same block for each item of a list, and returns the list of
    /// the results.
    fn repeat(&mut self, list: &Node, variable: &str, body: (u32, u32)) -> Option<Value> {
        let count = self.count(list)?;
        let mut numbers = vec![];
        let mut letters = String::new();
        let mut texts = vec![];
        let old = self.variables.remove(variable);
        let has_numbers = matches!(list.value, Value::Numbers(_));
        let mut idle = 0;
        for index in 0..count {
            let item = self.item(list, index)?;
            let activity = self.activity;
            self.set_variable(variable, item);
            let result = self.read_again(body);
            if self.shared.is_over() || !self.shared.grow(8) {
                break;
            }
            match result.value {
                Value::Number(number) => numbers.push(number),
                Value::Letter(letter) => letters.push(letter),
                _ => {
                    if let Some(text) = self.text(&result) {
                        if result.folded {
                            let decoded = result.decoded;
                            let shared = self.shared;
                            shared.look_for_words(text.as_bytes(), self.language, decoded);
                        }
                        texts.push(plain(Value::Text(text)))
                    } else if has_numbers && self.activity == activity {
                        idle += 1;
                    }
                }
            }
            // An ordinary loop has nothing to decode. Another number changes
            // nothing about it.
            if idle == IDLE && index + 1 == IDLE {
                break;
            }
        }
        self.variables.remove(variable);
        if let Some(old) = old {
            self.variables.insert(variable.to_owned(), old);
        }
        if numbers.len() == count {
            Some(Value::Numbers(Rc::new(numbers)))
        } else if texts.len() == count {
            Some(Value::List(Rc::new(texts)))
        } else if !letters.is_empty() && numbers.is_empty() && texts.is_empty() {
            Some(Value::Letters(Rc::new(letters)))
        } else {
            None
        }
    }

    /// Reads a part of the script another time, and returns its last value.
    pub(super) fn read_again(&mut self, (start, end): (u32, u32)) -> Node {
        let mark = self.mark();
        let part = Lexer::part(self.source, self.language, start as usize, end as usize);
        let lexer = std::mem::replace(&mut self.lexer, part);
        let (token, before) = (self.token, self.before);
        let commas = std::mem::replace(&mut self.commas, true);
        self.token = self.lexer.next();
        self.token.first = true;
        let mut last = plain(Value::Unknown);
        self.shared.again(end.saturating_sub(start) as usize);
        if self.enter() {
            while self.token.kind != Kind::End && !self.shared.is_over() {
                let separator = self.is(';') || self.is('}');
                let node = self.expression(0);
                if !separator {
                    let node = self.resolve(node);
                    self.release(std::mem::replace(&mut last, node));
                }
            }
            self.leave();
        }
        self.commas = commas;
        (self.lexer, self.token, self.before) = (lexer, token, before);
        self.found.truncate(mark as usize);
        last
    }

    fn combine(&mut self, operator: Operator, left: Node, right: Node) -> Node {
        let (start, mark) = (left.start, left.mark);
        self.escaped = false;
        let decoded = left.decoded || right.decoded;
        let (left, value) = self.calculate(operator, left, &right);
        let decoded = decoded || self.escaped;
        match value {
            Some((value, more)) => {
                self.found.truncate(mark as usize);
                let node = self.node(value, start, mark);
                let node = self.known(node, decoded || more);
                // A long text made of the same one hides nothing.
                let is_repeated = operator == Operator::Multiply
                    && matches!(&node.value, Value::Text(text) if text.len() > SMALL);
                Node {
                    stored: is_repeated,
                    ..node
                }
            }
            None => self.unknown(Vec::from_iter(left.into_iter().chain([right])), start, mark),
        }
    }

    /// Reports the value of an expression that nothing more is done with.
    pub(super) fn release(&mut self, node: Node) {
        if node.stored {
            return;
        }
        match &node.value {
            Value::Literal(quote, start, end) => {
                if node.folded {
                    // Item of a list: the place only shows the list.
                    if let Some(text) = self.text(&node) {
                        self.report(node.start, node.end, text, node.decoded, true);
                    }
                } else if let Some(text) = self.hidden_literal(*quote, *start, *end) {
                    self.report(node.start, node.end, Rc::new(text), true, true);
                }
            }
            Value::Text(text) if node.folded => {
                self.report(node.start, node.end, Rc::clone(text), node.decoded, true);
            }
            Value::Letters(text) if node.folded && node.decoded => {
                self.report(node.start, node.end, Rc::clone(text), true, true);
            }
            Value::Bytes(bytes) => {
                if let Some(text) = self.shared.readable(bytes) {
                    self.report(node.start, node.end, Rc::new(text), true, true);
                }
            }
            Value::List(_) => {
                if let Value::List(nodes) = node.value {
                    match Rc::try_unwrap(nodes) {
                        Ok(nodes) => nodes.into_iter().for_each(|node| self.release(node)),
                        Err(nodes) => nodes.iter().for_each(|node| self.release(node.clone())),
                    }
                }
            }
            Value::Function(function) => self.release(function.0.clone()),
            _ => {}
        }
    }

    fn report(&mut self, start: u32, end: u32, text: Rc<String>, decoded: bool, quoted: bool) {
        if text.is_empty() || !self.shared.grow_for(text.len()) {
            return;
        }
        let inner = super::unfold(text.as_bytes(), self.shared, self.level + 1);
        let text = match inner {
            Some(inner) => inner,
            None => Rc::unwrap_or_clone(text).into_bytes(),
        };
        self.shared.look_for_words(&text, self.language, decoded);
        self.activity += 1;
        self.found.push(Replacement {
            start,
            end,
            text: text.into_boxed_slice(),
            quoted,
        });
    }
}

/// Place of a name in [`Folder::kinds`], from its length and some letters.
fn kind(name: &[u8]) -> (usize, u64) {
    let letter = |index: usize| usize::from(name.get(index).copied().unwrap_or(0));
    let middle = letter(name.len() / 2);
    let last = letter(name.len().saturating_sub(1));
    let hash = (name.len() * 67 + letter(0) * 31 + middle * 7) ^ (last * 131);
    (hash / 64 % 64, 1 << (hash % 64))
}

/// Position of the last name in a path.
fn last_point(path: &[u8]) -> Option<u32> {
    memchr::memrchr2(b'.', b':', path).map(|point| point as u32)
}

fn lowercase(name: Cow<'_, str>) -> Cow<'_, str> {
    match name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        true => Cow::Owned(name.to_ascii_lowercase()),
        false => name,
    }
}
