//! Writes paths as texts, which people can read. The few paths that are not
//! texts are written as numbers, so that they stay exact.

use std::ffi::{OsStr, OsString};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Deserialize)]
#[serde(untagged)]
enum Path {
    Text(String),
    Exact(OsString),
}

pub(crate) fn serialize<S: Serializer>(path: &OsStr, to: S) -> Result<S::Ok, S::Error> {
    match path.to_str() {
        Some(text) => text.serialize(to),
        None => path.serialize(to),
    }
}

pub(crate) fn deserialize<'a, D: Deserializer<'a>>(from: D) -> Result<OsString, D::Error> {
    Ok(match Path::deserialize(from)? {
        Path::Text(text) => text.into(),
        Path::Exact(path) => path,
    })
}
