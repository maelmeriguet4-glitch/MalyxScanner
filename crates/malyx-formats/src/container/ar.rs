use malyx_core::Gap;

use super::{Budget, Visitor, deliver};

pub(super) const START: &[u8] = b"!<arch>\n";
const HEADER: usize = 60;

pub(super) fn open(bytes: &[u8], budget: &Budget, visitor: &mut dyn Visitor) {
    let mut rest = bytes.get(START.len()..).unwrap_or_default();
    // Names of more than 15 letters are stored apart by GNU tools.
    let mut long_names: &[u8] = &[];
    while !rest.is_empty() {
        let Some((header, after)) = rest.split_at_checked(HEADER) else {
            // Some tools end with an extra line.
            if rest.iter().any(|byte| !byte.is_ascii_whitespace()) {
                visitor.gap(None, broken("it stops in the middle of a header"));
            }
            return;
        };
        let size = number(&header[48..58]).filter(|_| header.ends_with(b"`\n"));
        let Some(size) = size else {
            visitor.gap(None, broken("a header is not valid"));
            return;
        };
        let (mut content, next) = after.split_at_checked(size).unwrap_or((after, &[]));
        let field = header[..16].trim_ascii_end();
        let name = if let Some(length) = field.strip_prefix(b"#1/").and_then(number) {
            // BSD tools put the name before the content.
            let (name, after) = content.split_at_checked(length).unwrap_or((content, &[]));
            content = after;
            name.split(|byte| *byte == 0).next().unwrap_or_default()
        } else if let Some(position) = field.strip_prefix(b"/").and_then(number) {
            let name = long_names.get(position..).unwrap_or_default();
            name.split(|byte| *byte == b'\n').next().unwrap_or_default()
        } else {
            field
        };
        match field {
            b"//" => long_names = content,
            // Index of symbols.
            b"/" | b"/SYM64/" => {}
            _ => {
                let name = String::from_utf8_lossy(name.strip_suffix(b"/").unwrap_or(name));
                let announced = Some(content.len() as u64);
                if !deliver(&name, &mut &*content, announced, budget, visitor) {
                    return;
                }
            }
        }
        if after.len() < size {
            visitor.gap(None, broken("it stops in the middle of a file"));
            return;
        }
        // Contents start at an even position.
        rest = next.get(size % 2..).unwrap_or_default();
    }
}

fn number(field: &[u8]) -> Option<usize> {
    str::from_utf8(field.trim_ascii()).ok()?.parse().ok()
}

fn broken(reason: &str) -> Gap {
    Gap::Damaged {
        reason: reason.to_owned(),
    }
}
