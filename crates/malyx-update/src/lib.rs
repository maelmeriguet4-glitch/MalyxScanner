//! Updates of the detections: rules, and fingerprints of known malware.
//!
//! An update is one file, signed by the Malyx project. Nothing is read from it
//! before the signature is checked, so it does not matter who transmits it.
//!
//! | Bytes | Content |
//! |---|---|
//! | 8 | `MALYXUP1` |
//! | 4 | Size of the description |
//! | that size | Description: compressed JSON, with the date and the rules |
//! | ... | Known malware, in the format of `malyx-known` |
//! | ... | Signature of all of the above, in the format of `minisign` |
//! | 2 | Size of the signature |
//!
//! Numbers start with their smallest byte.

#![forbid(unsafe_code)]

mod date;
#[cfg(feature = "trial-key")]
pub mod trial;

use malyx_known::{Known, KnownError};
use malyx_rules::{RuleFile, RuleSource};
use minisign_verify::{PublicKey, Signature};
use semver::Version;
use serde::{Deserialize, Serialize};

pub use date::date;

/// Public keys of the project: an update must be signed by one of them.
///
/// Two are useful: if the first secret key is lost or stolen, a new version of
/// Malyx can remove it while updates continue with the second.
const KEYS: &[&str] = &[
    #[cfg(feature = "trial-key")]
    trial::PUBLIC,
];

const MAGIC: &[u8; 8] = b"MALYXUP1";

/// Longest description, once decompressed. It is signed, so this is only a
/// protection against our own mistakes.
const DESCRIPTION: usize = 64 * 1024 * 1024;

/// A reason to refuse an update.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UpdateError {
    /// This version of Malyx was built without any key.
    #[error("this version of Malyx has no key to check updates yet")]
    NoKey,
    /// The start or the end of the file is not the expected one.
    #[error("this is not an update, or it needs a newer version of Malyx")]
    Format,
    /// The signature does not match the content and the keys.
    #[error("it was modified, or it does not come from the Malyx project")]
    Signature,
    /// Signed by the project, but impossible to read.
    #[error("its description cannot be read: {0}")]
    Description(String),
    /// Signed by the project, but with a wrong list.
    #[error(transparent)]
    Known(#[from] KnownError),
}

#[derive(Serialize, Deserialize)]
struct Description {
    /// Seconds since 1970.
    created: u64,
    /// Version of Malyx that made the update.
    program: Version,
    rules: Vec<RuleFile>,
}

/// Rules and known malware that come from the project.
pub struct Update {
    description: Description,
    known: Known,
}

impl Update {
    /// Prepares an update, made by this version of Malyx.
    pub fn new(created: u64, rules: Vec<RuleFile>, known: Known) -> Result<Self, UpdateError> {
        Ok(Self {
            description: Description {
                created,
                program: this_version()?,
                rules,
            },
            known,
        })
    }

    /// The content to sign.
    pub fn pack(&self) -> Result<Vec<u8>, UpdateError> {
        let json = serde_json::to_vec(&self.description).map_err(unreadable)?;
        // Compressed because the rules quote malware: other antivirus software
        // could take the update for one.
        let json = miniz_oxide::deflate::compress_to_vec(&json, 9);
        let size = u32::try_from(json.len()).map_err(unreadable)?;
        let size = size.to_le_bytes();
        Ok([&MAGIC[..], &size, &json, self.known.as_bytes()].concat())
    }

    /// Adds its signature to the content.
    pub fn seal(mut content: Vec<u8>, signature: &str) -> Result<Vec<u8>, UpdateError> {
        let size = u16::try_from(signature.len()).map_err(unreadable)?;
        content.extend(signature.as_bytes());
        content.extend(size.to_le_bytes());
        Ok(content)
    }

    /// Tells if this version of Malyx has a key to check updates.
    pub fn can_be_checked() -> Result<(), UpdateError> {
        match KEYS {
            [] => Err(UpdateError::NoKey),
            _ => Ok(()),
        }
    }

    /// Checks who signed an update, then reads it.
    pub fn open(bytes: Vec<u8>) -> Result<Self, UpdateError> {
        Self::open_with(bytes, KEYS)
    }

    fn open_with(mut bytes: Vec<u8>, keys: &[&str]) -> Result<Self, UpdateError> {
        if keys.is_empty() {
            return Err(UpdateError::NoKey);
        }
        let end = signed_size(&bytes).ok_or(UpdateError::Format)?;
        let (content, rest) = bytes.split_at(end);
        let signature = std::str::from_utf8(&rest[..rest.len() - 2]);
        let signature = signature.map_err(|_| UpdateError::Signature)?;
        let signature = Signature::decode(signature).map_err(|_| UpdateError::Signature)?;
        let is_ours = |key: &&str| {
            PublicKey::from_base64(key)
                .and_then(|key| key.verify(content, &signature, false))
                .is_ok()
        };
        if !keys.iter().any(is_ours) {
            return Err(UpdateError::Signature);
        }

        bytes.truncate(end);
        let mut rest = &bytes[MAGIC.len()..];
        let json = rest
            .split_off(..4)
            .and_then(|size| Some(u32::from_le_bytes(size.try_into().ok()?)))
            .and_then(|size| rest.split_off(..size as usize))
            .ok_or_else(|| UpdateError::Description("the end is missing".into()))?;
        let json = miniz_oxide::inflate::decompress_to_vec_with_limit(json, DESCRIPTION)
            .map_err(unreadable)?;
        let description = serde_json::from_slice(&json).map_err(unreadable)?;
        // The list is moved, because a second copy could need a lot of memory.
        bytes.drain(..bytes.len() - rest.len());
        Ok(Self {
            description,
            known: Known::from_bytes(bytes)?.trust(true),
        })
    }

    /// When it was made, in seconds since 1970.
    pub fn created(&self) -> u64 {
        self.description.created
    }

    /// What to scan with. If this program is newer than the update, its own
    /// rules are newer too.
    pub fn into_detections(self) -> Result<(RuleSource, Known), UpdateError> {
        let rules = match self.description.program >= this_version()? {
            true => RuleSource::Signed(self.description.rules),
            false => RuleSource::Builtin,
        };
        Ok((rules, self.known))
    }
}

/// Size of what comes before the signature.
fn signed_size(bytes: &[u8]) -> Option<usize> {
    let (rest, size) = bytes.split_last_chunk()?;
    let end = rest.len().checked_sub(u16::from_le_bytes(*size).into())?;
    rest[..end].starts_with(MAGIC).then_some(end)
}

fn this_version() -> Result<Version, UpdateError> {
    Version::parse(env!("CARGO_PKG_VERSION")).map_err(unreadable)
}

fn unreadable(error: impl ToString) -> UpdateError {
    UpdateError::Description(error.to_string())
}

#[cfg(test)]
mod tests {
    use minisign::{KeyAlgorithm, KeyPair};

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn keys() -> KeyPair {
        KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap()
    }

    fn known() -> Known {
        Known::from_text(format!("{} Example", "ab".repeat(32)).as_bytes()).unwrap()
    }

    fn update() -> Update {
        Update::new(NOW, malyx_rules::builtin().unwrap(), known()).unwrap()
    }

    fn signed(content: Vec<u8>, keys: &KeyPair) -> Vec<u8> {
        let signature = minisign::sign(None, &keys.sk, content.as_slice(), None, None).unwrap();
        Update::seal(content, &signature.into_string()).unwrap()
    }

    #[test]
    fn a_signed_update_gives_trusted_detections() {
        let (first, second) = (keys(), keys());
        let bytes = signed(update().pack().unwrap(), &second);
        let keys = [first.pk.to_base64(), second.pk.to_base64()];
        let update = Update::open_with(bytes, &[&keys[0], &keys[1]]).unwrap();
        assert_eq!(update.created(), NOW);
        let (rules, known) = update.into_detections().unwrap();
        let RuleSource::Signed(files) = rules else {
            panic!("the rules of the update are not used");
        };
        assert_eq!(files.len(), malyx_rules::builtin().unwrap().len());
        assert_eq!(known.find(&[0xAB; 32]), Some("Example"));
        assert!(known.is_trusted());
    }

    #[test]
    fn what_the_project_did_not_sign_is_refused() {
        let (ours, stranger) = (keys(), keys());
        let ours = ours.pk.to_base64();
        let content = update().pack().unwrap();
        let bytes = signed(content.clone(), &stranger);
        let error = Update::open_with(bytes, &[&ours]).err().unwrap();
        assert!(matches!(error, UpdateError::Signature), "{error}");
        for signature in [
            "",
            "untrusted comment: hello\nAAAA\ntrusted comment: a\nAAAA",
        ] {
            let bytes = Update::seal(content.clone(), signature).unwrap();
            let error = Update::open_with(bytes, &[&ours]).err().unwrap();
            assert!(matches!(error, UpdateError::Signature), "{error}");
        }
    }

    /// Every byte is covered by the signature, or changes how it is found.
    #[test]
    fn a_modified_update_is_refused() {
        let keys = keys();
        let key = keys.pk.to_base64();
        let content = Update::new(NOW, vec![], known()).unwrap().pack().unwrap();
        let bytes = signed(content.clone(), &keys);
        assert!(Update::open_with(bytes.clone(), &[&key]).is_ok());
        for place in 0..content.len() {
            let mut bytes = bytes.clone();
            bytes[place] ^= 1;
            assert!(Update::open_with(bytes, &[&key]).is_err(), "{place}");
        }
        for size in 0..bytes.len() {
            let bytes = bytes[..size].to_vec();
            assert!(Update::open_with(bytes, &[&key]).is_err(), "{size}");
        }
        assert!(Update::open_with([&bytes[..], b"x"].concat(), &[&key]).is_err());
    }

    #[test]
    fn nothing_is_accepted_without_a_key() {
        let keys = keys();
        let bytes = signed(update().pack().unwrap(), &keys);
        let error = Update::open_with(bytes, &[]).err().unwrap();
        assert!(matches!(error, UpdateError::NoKey), "{error}");
    }

    #[test]
    fn a_newer_program_keeps_its_own_rules() {
        let mut update = update();
        update.description.program = Version::new(3, 9, 9);
        let (rules, known) = update.into_detections().unwrap();
        assert!(matches!(rules, RuleSource::Builtin));
        assert_eq!(known.len(), 1);
    }

    #[test]
    fn rules_are_not_written_in_clear() {
        let content = update().pack().unwrap();
        let clear = b"condition:";
        assert!(!content.windows(clear.len()).any(|bytes| bytes == clear));
    }

    #[test]
    fn keys_can_be_read() {
        for key in KEYS {
            assert!(PublicKey::from_base64(key).is_ok(), "{key}");
        }
    }
}
