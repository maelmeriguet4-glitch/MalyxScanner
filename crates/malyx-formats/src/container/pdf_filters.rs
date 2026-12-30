//! The ways to compress or to write the streams of a PDF. Several of them can
//! be used one after the other.

use std::io::{self, BufRead, BufReader, Read};

use flate2::bufread::DeflateDecoder;
use malyx_core::Gap;
use weezl::{BitOrder, LzwStatus, decode::Decoder};

use super::pdf::digit;
use super::{Chunks, Source};

/// No honest document uses more.
pub(super) const FILTERS: usize = 16;

/// Longest line of a picture, in bytes.
const LINE: usize = 1024 * 1024;

pub(super) type Reader<'a> = Box<dyn Read + 'a>;

/// Settings of a filter, which PDF took from picture formats.
#[derive(Debug, Clone, Copy)]
pub(super) struct Parameters {
    predictor: usize,
    colors: usize,
    bits: usize,
    columns: usize,
    early_change: usize,
}

impl Default for Parameters {
    fn default() -> Self {
        Self {
            predictor: 1,
            colors: 1,
            bits: 8,
            columns: 1,
            early_change: 1,
        }
    }
}

impl Parameters {
    pub(super) fn set(&mut self, key: &[u8], value: usize) {
        let place = match key {
            b"Predictor" => &mut self.predictor,
            b"Colors" => &mut self.colors,
            b"BitsPerComponent" => &mut self.bits,
            b"Columns" => &mut self.columns,
            b"EarlyChange" => &mut self.early_change,
            _ => return,
        };
        *place = value;
    }
}

/// Decodes the content of a stream. The error is empty for a picture: its format
/// is not one of PDF, and it is already visible in the file.
pub(super) fn decode<'a>(
    data: Reader<'a>,
    filters: &[(Vec<u8>, Parameters)],
) -> Result<Reader<'a>, Option<Gap>> {
    if filters.len() > FILTERS {
        return Err(Some(Gap::TooMuchContent));
    }
    let mut reader = data;
    for (index, (name, parameters)) in filters.iter().enumerate() {
        reader = match &**name {
            b"FlateDecode" | b"Fl" => predict(Box::new(Flate::new(reader)), *parameters)?,
            b"LZWDecode" | b"LZW" => predict(Box::new(Lzw::new(reader, *parameters)), *parameters)?,
            b"ASCIIHexDecode" | b"AHx" => chunks(Hexadecimal(Letters::new(reader, b'>'))),
            b"ASCII85Decode" | b"A85" => chunks(Ascii85(Letters::new(reader, b'~'))),
            b"RunLengthDecode" | b"RL" => chunks(RunLength(BufReader::new(reader))),
            // Says that this stream is encrypted in another way, or not at all.
            b"Crypt" => reader,
            b"DCTDecode" | b"DCT" | b"JPXDecode" | b"CCITTFaxDecode" | b"CCF" | b"JBIG2Decode" => {
                if index == 0 {
                    return Err(None);
                }
                break;
            }
            _ => return Err(Some(Gap::ContentNotExtracted)),
        };
    }
    Ok(reader)
}

fn chunks<'a>(source: impl Source + 'a) -> Reader<'a> {
    Box::new(Chunks::new(source))
}

/// Compressed data. Like PDF readers, it accepts a wrong header, a wrong
/// checksum and a missing end.
struct Flate<'a> {
    reader: DeflateDecoder<BufReader<Reader<'a>>>,
    has_header: bool,
    has_content: bool,
}

impl<'a> Flate<'a> {
    fn new(reader: Reader<'a>) -> Self {
        Self {
            reader: DeflateDecoder::new(BufReader::new(reader)),
            has_header: true,
            has_content: false,
        }
    }
}

impl Read for Flate<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.has_header {
            self.has_header = false;
            let mut header = [0; 2];
            if read_all(self.reader.get_mut(), &mut header)? < 2 {
                return Ok(0);
            }
        }
        match self.reader.read(buffer) {
            Ok(count) => {
                self.has_content |= count > 0;
                Ok(count)
            }
            Err(_) if self.has_content => Ok(0),
            Err(error) => Err(error),
        }
    }
}

struct Lzw<'a> {
    reader: BufReader<Reader<'a>>,
    decoder: Decoder,
}

impl<'a> Lzw<'a> {
    fn new(reader: Reader<'a>, parameters: Parameters) -> Self {
        let decoder = if parameters.early_change == 0 {
            Decoder::new(BitOrder::Msb, 8)
        } else {
            Decoder::with_tiff_size_switch(BitOrder::Msb, 8)
        };
        Self {
            reader: BufReader::new(reader),
            decoder,
        }
    }
}

impl Read for Lzw<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let input = self.reader.fill_buf()?;
            let result = self.decoder.decode_bytes(input, buffer);
            self.reader.consume(result.consumed_in);
            let stopped = !matches!(result.status, Ok(LzwStatus::Ok));
            if result.consumed_out > 0 || stopped || buffer.is_empty() {
                return Ok(result.consumed_out);
            }
        }
    }
}

/// Data written with letters, until a mark.
struct Letters<'a> {
    reader: BufReader<Reader<'a>>,
    end: u8,
    is_ended: bool,
}

impl<'a> Letters<'a> {
    fn new(reader: Reader<'a>, end: u8) -> Self {
        Self {
            reader: BufReader::new(reader),
            end,
            is_ended: false,
        }
    }

    fn next(&mut self) -> io::Result<Option<u8>> {
        if self.is_ended {
            return Ok(None);
        }
        let letter = next(&mut self.reader)?.filter(|letter| *letter != self.end);
        self.is_ended = letter.is_none();
        Ok(letter)
    }
}

/// Each byte is two digits.
struct Hexadecimal<'a>(Letters<'a>);

impl Source for Hexadecimal<'_> {
    fn more(&mut self, chunk: &mut Vec<u8>) -> io::Result<()> {
        let mut half = None;
        while let Some(letter) = self.0.next()? {
            match (half, digit(letter)) {
                (Some(high), Some(low)) => {
                    chunk.push(high << 4 | low);
                    return Ok(());
                }
                (None, digit) => half = digit,
                _ => {}
            }
        }
        chunk.extend(half.map(|high| high << 4));
        Ok(())
    }
}

/// Four bytes are written with five letters.
struct Ascii85<'a>(Letters<'a>);

impl Source for Ascii85<'_> {
    fn more(&mut self, chunk: &mut Vec<u8>) -> io::Result<()> {
        let mut number = 0_u32;
        let mut count = 0;
        while count < 5 {
            match self.0.next()? {
                None => break,
                Some(b'z') if count == 0 => {
                    chunk.extend([0; 4]);
                    return Ok(());
                }
                Some(letter @ b'!'..=b'u') => {
                    number = number
                        .wrapping_mul(85)
                        .wrapping_add(u32::from(letter - b'!'));
                    count += 1;
                }
                Some(_) => {}
            }
        }
        if count == 0 {
            return Ok(());
        }
        // The last group can be shorter.
        for _ in count..5 {
            number = number.wrapping_mul(85).wrapping_add(84);
        }
        chunk.extend(&number.to_be_bytes()[..count - 1]);
        Ok(())
    }
}

/// Bytes that repeat are written once, with their number.
struct RunLength<R>(R);

impl<R: BufRead> Source for RunLength<R> {
    fn more(&mut self, chunk: &mut Vec<u8>) -> io::Result<()> {
        match next(&mut self.0)? {
            None | Some(128) => {}
            Some(length @ 0..128) => {
                let mut bytes = [0; 128];
                let bytes = &mut bytes[..usize::from(length) + 1];
                let count = read_all(&mut self.0, bytes)?;
                chunk.extend(&bytes[..count]);
            }
            Some(length) => {
                if let Some(byte) = next(&mut self.0)? {
                    chunk.resize(257 - usize::from(length), byte);
                }
            }
        }
        Ok(())
    }
}

fn next(reader: &mut impl BufRead) -> io::Result<Option<u8>> {
    let first = reader.fill_buf()?.first().copied();
    reader.consume(usize::from(first.is_some()));
    Ok(first)
}

/// Fills `buffer`, unless the end comes before.
fn read_all(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut count = 0;
    while count < buffer.len() {
        match reader.read(&mut buffer[count..])? {
            0 => break,
            more => count += more,
        }
    }
    Ok(count)
}

/// To compress better, each byte can be replaced by its difference with the
/// ones around it, in a picture that has `columns` columns.
fn predict(reader: Reader<'_>, parameters: Parameters) -> Result<Reader<'_>, Option<Gap>> {
    if parameters.predictor < 2 {
        return Ok(reader);
    }
    let bits = parameters.colors.saturating_mul(parameters.bits);
    let line = bits.saturating_mul(parameters.columns).div_ceil(8);
    if line == 0 || line > LINE {
        return Err(Some(Gap::ContentNotExtracted));
    }
    Ok(chunks(Differences {
        reader,
        is_png: parameters.predictor >= 10,
        whole_bytes: parameters.bits == 8,
        distance: bits.div_ceil(8),
        above: vec![0; line],
    }))
}

struct Differences<'a> {
    reader: Reader<'a>,
    /// Otherwise, the method of the TIFF format.
    is_png: bool,
    whole_bytes: bool,
    /// Bytes from one point of the picture to the next.
    distance: usize,
    /// The line above.
    above: Vec<u8>,
}

impl Source for Differences<'_> {
    fn more(&mut self, line: &mut Vec<u8>) -> io::Result<()> {
        // In the PNG format, each line starts with its method.
        let mut method = [u8::from(!self.is_png)];
        if self.is_png && read_all(&mut self.reader, &mut method)? == 0 {
            return Ok(());
        }
        line.resize(self.above.len(), 0);
        let count = read_all(&mut self.reader, line)?;
        line.truncate(count);
        if self.is_png || self.whole_bytes {
            for i in 0..count {
                let before = i.checked_sub(self.distance);
                let left = before.map_or(0, |before| line[before]);
                let above = self.above[i];
                let corner = before.map_or(0, |before| self.above[before]);
                let expected = match method[0] {
                    1 => left,
                    2 => above,
                    3 => left.midpoint(above),
                    4 => closest(left, above, corner),
                    _ => 0,
                };
                line[i] = line[i].wrapping_add(expected);
            }
        }
        self.above[..count].copy_from_slice(line);
        Ok(())
    }
}

/// The one that is the closest to `left + above - corner`.
fn closest(left: u8, above: u8, corner: u8) -> u8 {
    let [a, b, c] = [left, above, corner].map(i16::from);
    let estimate = a + b - c;
    let [a, b, c] = [a, b, c].map(|value| (estimate - value).abs());
    if a <= b && a <= c {
        left
    } else if b <= c {
        above
    } else {
        corner
    }
}
