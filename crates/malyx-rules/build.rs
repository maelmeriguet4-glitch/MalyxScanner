//! Gathers the files of the `rules` folder into the program.
//!
//! They are compressed because they quote malware. In clear text, other
//! antivirus software could take Malyx itself for malware.

use std::path::Path;
use std::{env, error, fs};

fn main() -> Result<(), Box<dyn error::Error>> {
    let folder = Path::new(&env::var("CARGO_MANIFEST_DIR")?).join("../../rules");
    println!("cargo:rerun-if-changed={}", folder.display());

    let mut files = Vec::new();
    for entry in fs::read_dir(&folder)? {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "yar") {
            let name = path.file_name().ok_or("no name")?.to_string_lossy();
            files.push((name.into_owned(), fs::read_to_string(&path)?));
        }
    }
    if files.is_empty() {
        return Err(format!("no rule in {}", folder.display()).into());
    }
    files.sort();

    let packed = miniz_oxide::deflate::compress_to_vec(&serde_json::to_vec(&files)?, 9);
    fs::write(Path::new(&env::var("OUT_DIR")?).join("rules.bin"), packed)?;
    Ok(())
}
