//! Lists the licences of everything that the published programs contain: most
//! of them ask for it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use anyhow::{Context, bail, ensure};
use serde::Deserialize;

/// What is published.
const PROGRAMS: [&str; 2] = ["malyx-cli", "malyx-app"];

#[derive(clap::Args)]
pub(crate) struct Args {
    /// File to write.
    #[arg(long)]
    output: PathBuf,
    /// System on which the programs run. This one by default.
    #[arg(long)]
    target: Option<String>,
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
    resolve: Resolve,
}

#[derive(Deserialize)]
struct Package {
    id: String,
    name: String,
    version: String,
    license: Option<String>,
    authors: Vec<String>,
    repository: Option<String>,
    /// `None` for our own crates.
    source: Option<String>,
    manifest_path: PathBuf,
}

#[derive(Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    id: String,
    deps: Vec<Dependency>,
}

#[derive(Deserialize)]
struct Dependency {
    pkg: String,
    dep_kinds: Vec<Kind>,
}

#[derive(Deserialize)]
struct Kind {
    /// `None` if the program contains it: tools and tests have a name.
    kind: Option<String>,
}

pub(crate) fn run(args: &Args) -> anyhow::Result<()> {
    let metadata = metadata(args.target.as_deref())?;
    let packages = contained(&metadata)?;
    ensure!(packages.len() > 100, "only {} crates", packages.len());

    // Many crates have the same text.
    let mut texts: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut list = String::new();
    for package in &packages {
        let name = format!("{} {}", package.name, package.version);
        let licence = package.license.as_deref().unwrap_or("see below");
        let place = package.repository.as_deref().unwrap_or("");
        writeln!(list, "{name} | {licence} | {place}")?;
        for text in licences(package)? {
            texts.entry(text).or_default().insert(name.clone());
        }
    }
    let font = fs::read_to_string("crates/malyx-app/fonts/OFL.txt")?;
    texts
        .entry(font)
        .or_default()
        .insert("Atkinson Hyperlegible Next (font)".into());

    let mut notices = String::from(
        "Malyx is under the Apache 2.0 licence. It contains the work of many other people, \
         listed here with their licences.\n\nIt also contains the standard library of Rust, \
         under the MIT or Apache 2.0 licence: https://github.com/rust-lang/rust\n\n",
    );
    notices += &list;
    for (text, names) in &texts {
        let names: Vec<_> = names.iter().map(String::as_str).collect();
        let line = "=".repeat(80);
        write!(
            notices,
            "\n{line}\n{}\n{line}\n\n{text}\n",
            names.join(", ")
        )?;
    }
    fs::write(&args.output, &notices)?;
    println!("{} crates, {} different texts", packages.len(), texts.len());
    Ok(())
}

fn metadata(target: Option<&str>) -> anyhow::Result<Metadata> {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let target = match target {
        Some(target) => target,
        None if cfg!(windows) => "x86_64-pc-windows-msvc",
        None => "x86_64-unknown-linux-gnu",
    };
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked"])
        .args(["--filter-platform", target])
        .output()?;
    if !output.status.success() {
        bail!("cargo: {}", String::from_utf8_lossy(&output.stderr));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// The crates of others that are inside the programs, in the order of names.
fn contained(metadata: &Metadata) -> anyhow::Result<Vec<&Package>> {
    let packages: HashMap<_, _> = metadata.packages.iter().map(|p| (&p.id, p)).collect();
    let nodes: HashMap<_, _> = metadata.resolve.nodes.iter().map(|n| (&n.id, n)).collect();
    let programs = metadata.packages.iter();
    let programs = programs.filter(|p| p.source.is_none() && PROGRAMS.contains(&p.name.as_str()));
    let mut waiting: Vec<&String> = programs.map(|p| &p.id).collect();
    ensure!(waiting.len() == PROGRAMS.len(), "a program is missing");
    let mut seen = BTreeSet::new();
    while let Some(id) = waiting.pop() {
        if !seen.insert(id) {
            continue;
        }
        let node = nodes.get(id).with_context(|| format!("{id} is unknown"))?;
        let dependencies = node.deps.iter();
        let inside = dependencies.filter(|d| d.dep_kinds.iter().any(|kind| kind.kind.is_none()));
        waiting.extend(inside.map(|dependency| &dependency.pkg));
    }
    let mut contained: Vec<&Package> = seen
        .into_iter()
        .filter_map(|id| packages.get(id).copied())
        .filter(|package| package.source.is_some())
        .collect();
    contained.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    Ok(contained)
}

/// The texts that come with this crate.
fn licences(package: &Package) -> anyhow::Result<Vec<String>> {
    let folder = package.manifest_path.parent().unwrap_or(Path::new("."));
    let mut texts = vec![];
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_lowercase();
        let names = ["licen", "copying", "copyright", "notice", "unlicen"];
        if names.iter().any(|start| name.starts_with(start)) && entry.file_type()?.is_file() {
            let text = fs::read(entry.path())?;
            let text = String::from_utf8_lossy(&text).replace("\r\n", "\n");
            texts.push(text.trim().to_owned());
        }
    }
    if texts.is_empty() {
        // Its authors only wrote the name of the licence.
        let licence = package.license.as_deref().unwrap_or_default();
        let authors = package.authors.join(", ");
        let authors = if authors.is_empty() {
            format!("the authors of {}", package.name)
        } else {
            authors
        };
        let known = [
            ("MIT", include_str!("licences/mit.txt")),
            ("BSD-3-Clause", include_str!("licences/bsd-3-clause.txt")),
            ("BSL-1.0", include_str!("licences/bsl-1.0.txt")),
            ("Apache-2.0", include_str!("../../LICENSE")),
        ];
        let text = known.iter().find(|(name, _)| licence.contains(name));
        let Some((_, text)) = text else {
            bail!("{} has no text for its licence, {licence}", package.name);
        };
        let text = format!("Copyright (c) {authors}\n\n{text}");
        texts.push(text.trim().to_owned());
    }
    texts.sort();
    Ok(texts)
}
