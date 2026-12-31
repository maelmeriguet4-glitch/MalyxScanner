//! Gives the program its icon and its name in Windows.

use std::io;

fn main() -> io::Result<()> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=../../packaging/malyx.ico");
    // Only the tools of Microsoft are sure to be there.
    let target = |name: &str| std::env::var(name).unwrap_or_default();
    if target("CARGO_CFG_TARGET_ENV") != "msvc" {
        return Ok(());
    }
    winresource::WindowsResource::new()
        .set_icon("../../packaging/malyx.ico")
        .set("ProductName", "Malyx")
        // What the Task Manager shows.
        .set("FileDescription", "Malyx")
        .set("LegalCopyright", "Apache-2.0")
        .compile()
}
