//! PDF documents that are encrypted, but open without asking for a password.
//! They only forbid printing or copying. Attackers also use them, because many
//! tools do not look inside.

use std::collections::BTreeMap;
use std::io::{self, Read};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use md5::{Digest, Md5};
use sha2::{Sha256, Sha384, Sha512};

use super::pdf::{Lexer, Token};
use super::{Chunks, Source};

/// Completes a password that is too short. Here, it is empty.
const PADDING: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

const BLOCK: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Nothing,
    Rc4,
    Aes128,
    Aes256,
}

/// How to decrypt a document.
pub(super) struct Protection {
    key: Vec<u8>,
    for_streams: Method,
    for_texts: Method,
    pub(super) metadata: bool,
}

impl Protection {
    /// Finds the key of a document that needs no password. `position` is the
    /// place of its encryption settings, and `id` its identifier.
    pub(super) fn new(bytes: &[u8], position: usize, id: &[u8]) -> Option<Self> {
        let settings = Settings::read(bytes, position);
        if settings.name("Filter") != Some(b"Standard") {
            return None;
        }
        let version = settings.number("V").unwrap_or(0);
        let method = |usage: &str| {
            if version < 4 {
                return Some(Method::Rc4);
            }
            let Some(filter) = settings.name(usage).filter(|name| *name != b"Identity") else {
                return Some(Method::Nothing);
            };
            let filter = String::from_utf8_lossy(filter);
            match settings.name(&format!("CF/{filter}/CFM"))? {
                b"None" => Some(Method::Nothing),
                b"V2" => Some(Method::Rc4),
                b"AESV2" => Some(Method::Aes128),
                b"AESV3" => Some(Method::Aes256),
                _ => None,
            }
        };
        let metadata = settings.word("EncryptMetadata") != Some(b"false");
        Some(Self {
            for_streams: method("StmF")?,
            for_texts: method("StrF")?,
            key: if version >= 5 {
                new_key(&settings)?
            } else {
                old_key(&settings, id, metadata)?
            },
            metadata,
        })
    }

    pub(super) fn stream<'a>(&self, object: (u32, u32), data: &'a [u8]) -> Box<dyn Read + 'a> {
        self.decrypt(self.for_streams, object, data)
    }

    pub(super) fn text(&self, object: (u32, u32), text: &[u8]) -> Vec<u8> {
        let mut decrypted = Vec::with_capacity(text.len());
        // Reading from memory cannot fail.
        let _ = self
            .decrypt(self.for_texts, object, text)
            .read_to_end(&mut decrypted);
        decrypted
    }

    fn decrypt<'a>(
        &self,
        method: Method,
        (number, generation): (u32, u32),
        data: &'a [u8],
    ) -> Box<dyn Read + 'a> {
        if method == Method::Nothing {
            return Box::new(data);
        }
        if method == Method::Aes256 {
            let key = self.key.first_chunk::<32>().copied().unwrap_or_default();
            return aes(Aes256::new(&key.into()), data);
        }
        // Each object has its own key.
        let mut hash = Md5::new();
        hash.update(&self.key);
        hash.update(&number.to_le_bytes()[..3]);
        hash.update(&generation.to_le_bytes()[..2]);
        if method == Method::Aes128 {
            hash.update(b"sAlT");
        }
        let key: [u8; 16] = hash.finalize().into();
        if method == Method::Aes128 {
            return aes(Aes128::new(&key.into()), data);
        }
        let key = &key[..(self.key.len() + 5).min(16)];
        let cipher = Rc4::new(key);
        Box::new(Rc4Reader { cipher, data })
    }
}

/// Key of a document, until PDF 1.7.
fn old_key(settings: &Settings, id: &[u8], metadata: bool) -> Option<Vec<u8>> {
    let revision = settings.number("R")?;
    let size = match settings.number("V") {
        Some(1) => 5,
        Some(4) => 16,
        // It is given in bits.
        _ => usize::try_from(settings.number("Length").unwrap_or(40)).ok()? / 8,
    };
    let size = size.clamp(5, 16);
    let owner = *settings.text("O")?.first_chunk::<32>()?;
    let user = settings.text("U")?;

    // With the owner's password, which can be empty too, one finds the other.
    let mut from_owner = owner;
    let owner_key = repeated_hash(Md5::new_with_prefix(PADDING), revision, size);
    for round in (0..if revision < 3 { 1 } else { 20 }).rev() {
        Rc4::new(&combined(&owner_key, round)).apply(&mut from_owner);
    }

    [PADDING, from_owner].into_iter().find_map(|password| {
        let mut hash = Md5::new_with_prefix(password);
        hash.update(owner);
        // Rights of the user: 32 bits, with or without a sign.
        hash.update(&settings.number("P")?.to_le_bytes()[..4]);
        hash.update(id);
        if revision >= 4 && !metadata {
            hash.update([0xFF; 4]);
        }
        let key = repeated_hash(hash, revision, size);

        // The document tells how to check that the password is right.
        if revision < 3 {
            let mut check = PADDING;
            Rc4::new(&key).apply(&mut check);
            return (user == check).then_some(key);
        }
        let mut check: [u8; 16] = Md5::new_with_prefix(PADDING)
            .chain_update(id)
            .finalize()
            .into();
        for round in 0..20 {
            Rc4::new(&combined(&key, round)).apply(&mut check);
        }
        user.starts_with(&check).then_some(key)
    })
}

fn repeated_hash(hash: Md5, revision: i64, size: usize) -> Vec<u8> {
    let mut key = hash.finalize().to_vec();
    if revision >= 3 {
        for _ in 0..50 {
            key = Md5::digest(&key[..size]).to_vec();
        }
    }
    key.truncate(size);
    key
}

fn combined(key: &[u8], round: u8) -> Vec<u8> {
    key.iter().map(|byte| byte ^ round).collect()
}

/// Key of a document, since PDF 2.0.
fn new_key(settings: &Settings) -> Option<Vec<u8>> {
    let is_last = settings.number("R")? >= 6;
    let user = settings.text("U")?.get(..48)?;
    // The password of the owner can be empty too.
    [("U", "UE", &[][..]), ("O", "OE", user)]
        .into_iter()
        .find_map(|(check, key, more)| {
            let hash = |salt: &[u8]| {
                if is_last {
                    slow_hash(salt, more)
                } else {
                    Sha256::new_with_prefix(salt)
                        .chain_update(more)
                        .finalize()
                        .into()
                }
            };
            let (check, salts) = settings.text(check)?.get(..48)?.split_at(32);
            if hash(&salts[..8]) != check {
                return None;
            }
            let cipher = Aes256::new(&hash(&salts[8..]).into());
            let mut key = *settings.text(key)?.first_chunk::<32>()?;
            let mut previous = [0; BLOCK];
            for block in key.as_chunks_mut::<BLOCK>().0 {
                let encrypted = *block;
                cipher.decrypt_block(block.into());
                combine(block, &previous);
                previous = encrypted;
            }
            Some(key.to_vec())
        })
}

/// Hash of an empty password, made slow on purpose: ISO 32000-2, 2.B.
fn slow_hash(salt: &[u8], more: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new_with_prefix(salt)
        .chain_update(more)
        .finalize()
        .to_vec();
    let mut last = 0;
    let mut round = 0;
    while round < 64 || i32::from(last) > round - 32 {
        let mut key = [0; BLOCK];
        let mut previous = [0; BLOCK];
        key.copy_from_slice(&hash[..BLOCK]);
        previous.copy_from_slice(&hash[BLOCK..2 * BLOCK]);
        let cipher = Aes128::new(&key.into());
        let mut content = [&hash, more].concat().repeat(64);
        for block in content.as_chunks_mut::<BLOCK>().0 {
            combine(block, &previous);
            cipher.encrypt_block(block.into());
            previous = *block;
        }
        let sum: u32 = content[..BLOCK].iter().copied().map(u32::from).sum();
        hash = match sum % 3 {
            0 => Sha256::digest(&content).to_vec(),
            1 => Sha384::digest(&content).to_vec(),
            _ => Sha512::digest(&content).to_vec(),
        };
        last = previous[BLOCK - 1];
        round += 1;
    }
    let mut short = [0; 32];
    short.copy_from_slice(&hash[..32]);
    short
}

fn combine(block: &mut [u8; BLOCK], other: &[u8; BLOCK]) {
    for (byte, other) in block.iter_mut().zip(other) {
        *byte ^= other;
    }
}

/// The first block is random, and each block is combined with the one before.
fn aes<'a>(cipher: impl BlockCipherDecrypt + AesBlocks + 'a, data: &'a [u8]) -> Box<dyn Read + 'a> {
    let (first, rest) = data.split_first_chunk().unwrap_or((&[0; BLOCK], &[]));
    Box::new(Chunks::new(Aes {
        cipher,
        previous: *first,
        rest,
    }))
}

/// Both sizes of AES use the same blocks.
trait AesBlocks {
    fn decrypt(&self, block: &mut [u8; BLOCK]);
}

impl AesBlocks for Aes128 {
    fn decrypt(&self, block: &mut [u8; BLOCK]) {
        self.decrypt_block(block.into());
    }
}

impl AesBlocks for Aes256 {
    fn decrypt(&self, block: &mut [u8; BLOCK]) {
        self.decrypt_block(block.into());
    }
}

struct Aes<'a, C> {
    cipher: C,
    previous: [u8; BLOCK],
    rest: &'a [u8],
}

impl<C: AesBlocks> Source for Aes<'_, C> {
    fn more(&mut self, chunk: &mut Vec<u8>) -> io::Result<()> {
        // Several blocks at once, which is faster.
        while chunk.len() < 256 * BLOCK
            && let Some((encrypted, rest)) = self.rest.split_first_chunk::<BLOCK>()
        {
            let mut block = *encrypted;
            self.cipher.decrypt(&mut block);
            combine(&mut block, &self.previous);
            self.previous = *encrypted;
            self.rest = rest;
            chunk.extend(block);
        }
        if self.rest.len() < BLOCK {
            // The last block is completed with the number of bytes added.
            let added = usize::from(chunk.last().copied().unwrap_or_default());
            if (1..=BLOCK).contains(&added) {
                chunk.truncate(chunk.len() - added);
            }
            self.rest = &[];
        }
        Ok(())
    }
}

struct Rc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Self {
        let mut state = [0; 256];
        for (value, place) in (0..=255).zip(&mut state) {
            *place = value;
        }
        let mut j = 0_u8;
        for (i, key) in (0..256).zip(key.iter().cycle()) {
            j = j.wrapping_add(state[i]).wrapping_add(*key);
            state.swap(i, usize::from(j));
        }
        Self { state, i: 0, j: 0 }
    }

    fn apply(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            self.i = self.i.wrapping_add(1);
            let first = self.state[usize::from(self.i)];
            self.j = self.j.wrapping_add(first);
            let second = self.state[usize::from(self.j)];
            self.state.swap(usize::from(self.i), usize::from(self.j));
            *byte ^= self.state[usize::from(first.wrapping_add(second))];
        }
    }
}

struct Rc4Reader<'a> {
    cipher: Rc4,
    data: &'a [u8],
}

impl Read for Rc4Reader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.data.read(buffer)?;
        self.cipher.apply(&mut buffer[..count]);
        Ok(count)
    }
}

/// The encryption settings of a document. The key of a value inside another
/// dictionary is written as a path, such as `CF/StdCF/CFM`.
struct Settings(BTreeMap<String, Setting>);

enum Setting {
    Name(Vec<u8>),
    Text(Vec<u8>),
    Number(i64),
    Word(Vec<u8>),
}

impl Settings {
    fn read(bytes: &[u8], position: usize) -> Self {
        /// Real settings have about twenty values.
        const VALUES: usize = 200;
        let mut settings = BTreeMap::new();
        let mut lexer = Lexer::new(bytes, position);
        let mut path: Vec<String> = vec![];
        let mut key: Option<String> = None;
        for _ in 0..VALUES {
            let setting = match lexer.next() {
                Some(Token::OpenDictionary) => {
                    path.push(key.take().unwrap_or_default());
                    continue;
                }
                Some(Token::CloseDictionary) => {
                    path.pop();
                    if path.is_empty() {
                        break;
                    }
                    continue;
                }
                Some(Token::Name(name)) if key.is_none() => {
                    key = Some(String::from_utf8_lossy(&name).into_owned());
                    continue;
                }
                Some(Token::Name(name)) => Setting::Name(name.into_owned()),
                Some(Token::Text(text)) => Setting::Text(text.bytes().take(200).collect()),
                Some(Token::Number(number)) => Setting::Number(number),
                Some(Token::Word(word)) => Setting::Word(word.to_vec()),
                Some(Token::OpenArray | Token::CloseArray) => continue,
                None => break,
            };
            if let Some(key) = key.take() {
                let outside = path.get(1..).unwrap_or_default();
                let path = outside.iter().map(String::as_str).chain([key.as_str()]);
                settings.insert(path.collect::<Vec<_>>().join("/"), setting);
            }
        }
        Self(settings)
    }

    fn name(&self, key: &str) -> Option<&[u8]> {
        match self.0.get(key)? {
            Setting::Name(name) => Some(name),
            _ => None,
        }
    }

    fn text(&self, key: &str) -> Option<&[u8]> {
        match self.0.get(key)? {
            Setting::Text(text) => Some(text),
            _ => None,
        }
    }

    fn word(&self, key: &str) -> Option<&[u8]> {
        match self.0.get(key)? {
            Setting::Word(word) => Some(word),
            _ => None,
        }
    }

    fn number(&self, key: &str) -> Option<i64> {
        match self.0.get(key)? {
            Setting::Number(number) => Some(*number),
            _ => None,
        }
    }
}
