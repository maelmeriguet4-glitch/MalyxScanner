//! What an expression is worth, when it does not depend on anything outside the
//! script.

use std::rc::Rc;

use super::lexer::Quote;

#[derive(Debug, Clone)]
pub(super) enum Value {
    Unknown,
    /// Name or path (`String.fromCharCode`), by its position in the script.
    Name(u32, u32),
    /// Text as it is written in the script, between these positions.
    Literal(Quote, u32, u32),
    /// Regular expression of JavaScript, by its position.
    Pattern(u32, u32),
    /// Text that was put together or decoded.
    Text(Rc<String>),
    /// One letter, which PowerShell can turn into a number.
    Letter(char),
    /// List of letters.
    Letters(Rc<String>),
    Number(i64),
    Numbers(Rc<Vec<i64>>),
    Bytes(Rc<Vec<u8>>),
    List(Rc<Vec<Node>>),
    /// Function that is not called yet, and what it is a function of.
    Function(Rc<(Node, String)>),
}

/// An expression, and its place in the script. There can be millions of them, so
/// positions are short: a script has at most [`super::SIZE`] bytes.
#[derive(Debug, Clone)]
pub(super) struct Node {
    pub(super) value: Value,
    pub(super) start: u32,
    pub(super) end: u32,
    /// Number of replacements found before this expression.
    pub(super) mark: u32,
    /// The value differs from what is written.
    pub(super) folded: bool,
    /// More than texts put end to end.
    pub(super) decoded: bool,
    /// Comes from a variable, so its value was already reported there.
    pub(super) stored: bool,
}

impl Node {
    pub(super) fn is_list(&self) -> bool {
        matches!(
            self.value,
            Value::Numbers(_) | Value::Bytes(_) | Value::List(_) | Value::Letters(_)
        )
    }

    /// Items in the list. `None` if this is no list.
    pub(super) fn count(&self) -> Option<usize> {
        match &self.value {
            Value::Numbers(numbers) => Some(numbers.len()),
            Value::Bytes(bytes) => Some(bytes.len()),
            Value::List(nodes) => Some(nodes.len()),
            Value::Letters(letters) => Some(letters.chars().count()),
            _ => None,
        }
    }
}

impl Value {
    pub(super) fn text(text: impl Into<String>) -> Self {
        Self::Text(Rc::new(text.into()))
    }
}
