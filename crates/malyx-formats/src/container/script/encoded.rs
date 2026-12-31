//! Scripts encoded by the tool of Microsoft (`.vbe`, `.jse`), which only
//! replaces each letter by another one.

/// Starts an encoded part. The length follows, in base64, then `==`.
const START: &[u8] = b"#@~^";

/// Bytes from the start to the text.
const HEADER: usize = 12;

/// Which of the three columns of [`LETTERS`] each letter uses.
const COLUMNS: &[u8; 64] = b"1201202002021020102011200210200211020201011201021020112001120102";

/// What each letter becomes, from the space to the code 127, in each column.
/// Zero when the encoder never writes this letter. Made from the table of the
/// `scrdec` project (see `NOTICE`).
const LETTERS: [&[u8; 96]; 3] = [
    b"20!)[83=X:5e9\\VsfNEkbYx^}Jmq\0`\0S\0B'Hru17MR\"TjGd- \0.L]~loytC&v%$+(#A4\t*D?w;UiacPgQIOFh|6pnz/_KZ,W",
    b".GzVBj/&IA42[vrC89pEhqO\tbD#u\0~\0^\0wJa]\"KoN;LPg*}tT+-,0nkf5%!dMRc?{x)(sY3\0mUS|:_eFX1ilZH'\\=$y7`Q 6",
    b"-uR`q^I\\b})6 |z\0kc3+hQfv1dTC\0:\0~\0E,*t'7DyY/o&rj9{?8wgSG4x]0#Z[lHUpi.L!$NP\tVs5aKX;W\"mM%(FJ2A=_OBe",
];

/// What a tab becomes in each column.
const TAB: [u8; 3] = [123, 87, 110];

/// The text has an encoded part.
pub(super) fn is_encoded(text: &[u8]) -> bool {
    memchr::memmem::find_iter(text, START)
        .any(|start| length(&text[start + START.len()..]).is_some())
}

/// Decodes every encoded part, and keeps the rest. The result is not longer.
pub(super) fn decode(text: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = memchr::memmem::find(rest, START) {
        let body = &rest[start + START.len()..];
        let Some(length) = length(body) else {
            result.extend_from_slice(&rest[..start + START.len()]);
            rest = body;
            continue;
        };
        let body = &body[HEADER - START.len()..];
        let encoded = &body[..length.min(body.len())];
        result.extend_from_slice(&rest[..start]);
        decode_part(encoded, &mut result);
        rest = &body[encoded.len()..];
        // The sum of the letters and the end mark follow.
        rest = match rest.get(8..12) {
            Some(b"^#~@") => &rest[12..],
            _ => rest,
        };
    }
    result.extend_from_slice(rest);
    result
}

/// Reads the length at the start of `body`: eight letters of base64.
fn length(body: &[u8]) -> Option<usize> {
    let (digits, end) = body.get(..8)?.split_at(6);
    if end != b"==" {
        return None;
    }
    let bytes = super::text::base64(digits)?;
    let length = u32::from_le_bytes(bytes.try_into().ok()?);
    usize::try_from(length).ok()
}

fn decode_part(encoded: &[u8], result: &mut Vec<u8>) {
    let mut index = 0;
    let mut bytes = encoded.iter();
    while let Some(byte) = bytes.next() {
        let column = usize::from(COLUMNS[index % COLUMNS.len()] - b'0');
        let letter = match byte {
            // Letters that would end a line or a tag.
            b'@' => match bytes.next() {
                Some(b'#') => b'\r',
                Some(b'&') => b'\n',
                Some(b'!') => b'<',
                Some(b'*') => b'>',
                Some(b'$') => b'@',
                Some(other) => *other,
                None => return,
            },
            b'\t' => TAB[column],
            32..=127 => LETTERS[column][usize::from(byte - 32)],
            // The encoder leaves the other letters as they are.
            _ => {
                result.push(*byte);
                index += usize::from(*byte < 128);
                continue;
            }
        };
        result.push(letter);
        index += 1;
    }
}
