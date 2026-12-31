//! Creates and signs updates. How to publish them is explained in
//! `docs/updates.md`.

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, bail, ensure};
use malyx_known::Known;
use malyx_update::{Update, UpdateError, date};
use minisign::{KeyAlgorithm, KeyPair, PublicKey, SecretKey};

#[derive(clap::Args)]
pub(crate) struct KeyArgs {
    /// Where to write the secret key. Never in this folder, which is public.
    path: PathBuf,
}

#[derive(clap::Args)]
pub(crate) struct UpdateArgs {
    /// The secret key made by `new-key`.
    #[arg(long, value_name = "FILE")]
    key: PathBuf,

    /// Known malware: one SHA-256 per line, that a name can follow.
    #[arg(long, value_name = "FILE")]
    known: Option<PathBuf>,

    /// The update to write.
    #[arg(long, value_name = "FILE", default_value = "malyx.update")]
    out: PathBuf,
}

pub(crate) fn new_key(args: &KeyArgs) -> anyhow::Result<()> {
    let path = std::path::absolute(&args.path)?;
    check_place(&path)?;
    println!("Choose a long password and keep it: nobody can recover it.");
    let keys = KeyPair::generate_encrypted_keypair(KeyAlgorithm::Ed25519, None)?;
    write_key(&path, &keys)?;
    println!(
        "\nThe SECRET key is in {}.\nNever send it to anybody. Copy it to a USB stick: without it, \
         no update can be made.\n\nThe PUBLIC key is not a secret. It goes in \
         crates/malyx-update/src/lib.rs, in the list KEYS:\n\n    \"{}\",\n",
        path.display(),
        keys.pk.to_base64()
    );
    Ok(())
}

fn check_place(path: &Path) -> anyhow::Result<()> {
    ensure!(!path.exists(), "{} already exists", path.display());
    let folder = path.parent().context("this is not a file")?;
    ensure!(folder.is_dir(), "{} does not exist", folder.display());
    let folder = folder.canonicalize()?;
    ensure!(
        !folder
            .ancestors()
            .any(|folder| folder.join(".git").exists()),
        "this folder belongs to a project: the key could be published with it"
    );
    Ok(())
}

fn write_key(path: &Path, keys: &KeyPair) -> anyhow::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let key = keys.sk.to_box(Some("secret key of the Malyx updates"))?;
    options
        .open(path)
        .and_then(|mut file| file.write_all(key.into_string().as_bytes()))
        .with_context(|| format!("cannot write {}", path.display()))
}

pub(crate) fn make_update(args: &UpdateArgs) -> anyhow::Result<()> {
    let known = match &args.known {
        Some(path) => File::open(path)
            .map_err(Into::into)
            .and_then(|file| Known::from_text(BufReader::new(file)))
            .with_context(|| format!("the list {} could not be loaded", path.display()))?,
        None => Known::default(),
    };
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
    let count = known.len();
    let update = Update::new(now.as_secs(), malyx_rules::builtin()?, known)?;
    let key = SecretKey::from_file(&args.key, None)
        .with_context(|| format!("cannot use the key {}", args.key.display()))?;
    let bytes = sign(&update, &key)?;
    let size = bytes.len();
    fs::write(&args.out, &bytes).with_context(|| format!("cannot write {}", args.out.display()))?;
    println!(
        "{} is ready: {size} bytes, {count} known malware, {}.",
        args.out.display(),
        date(update.created())
    );
    // The last mistake that is possible: a key that no Malyx knows.
    match Update::open(bytes) {
        Ok(_) => Ok(()),
        Err(UpdateError::NoKey | UpdateError::Signature) => bail!(
            "Malyx will refuse it, because this key is not in its list KEYS:\n\"{}\"",
            PublicKey::from_secret_key(&key)?.to_base64()
        ),
        Err(error) => Err(error.into()),
    }
}

fn sign(update: &Update, key: &SecretKey) -> anyhow::Result<Vec<u8>> {
    let content = update.pack()?;
    let comment = format!("Malyx update of {}", date(update.created()));
    let signature = minisign::sign(None, key, content.as_slice(), Some(&comment), None)?;
    Ok(Update::seal(content, &signature.into_string())?)
}

#[cfg(test)]
mod tests {
    use malyx_update::trial;
    use minisign::SecretKeyBox;

    use super::*;

    #[test]
    fn the_program_accepts_what_is_signed_here() {
        let update = Update::new(12, malyx_rules::builtin().unwrap(), Known::default()).unwrap();
        let key = SecretKeyBox::from_string(trial::SECRET).unwrap();
        let bytes = sign(&update, &key.into_unencrypted_secret_key().unwrap()).unwrap();
        assert_eq!(Update::open(bytes).unwrap().created(), 12);
    }

    #[test]
    fn a_key_is_never_replaced_nor_written_in_a_project() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("a.key");
        check_place(&path).unwrap();
        let keys = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
        write_key(&path, &keys).unwrap();
        let key = SecretKeyBox::from_string(&fs::read_to_string(&path).unwrap()).unwrap();
        let key = key.into_unencrypted_secret_key().unwrap();
        assert_eq!(PublicKey::from_secret_key(&key).unwrap(), keys.pk);
        assert!(check_place(&path).is_err());
        assert!(write_key(&path, &keys).is_err());
        let project = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert!(check_place(&project.join("a.key")).is_err());
    }
}
