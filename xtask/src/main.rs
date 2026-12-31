//! Development tasks. Run them with `cargo xtask <task>`.

mod bench;
mod corpus;
mod memory;
mod publish;

use clap::Parser;

#[derive(Parser)]
#[command(name = "cargo xtask")]
enum Task {
    /// Measure memory and time for several rule counts and file sizes.
    BenchMemory(bench::Args),
    /// Count the false alarms of the built-in rules on harmless software. Run
    /// `cargo build --release` first.
    CheckCorpus(corpus::Args),
    /// Create the key that signs updates. The project needs it only once.
    NewKey(publish::KeyArgs),
    /// Make an update with the rules of this folder, and sign it.
    MakeUpdate(publish::UpdateArgs),
    /// One measure, run in its own process by `bench-memory`.
    #[command(hide = true)]
    BenchOne(bench::OneArgs),
}

fn main() -> anyhow::Result<()> {
    match Task::parse() {
        Task::BenchMemory(args) => bench::run(&args),
        Task::CheckCorpus(args) => corpus::run(&args),
        Task::NewKey(args) => publish::new_key(&args),
        Task::MakeUpdate(args) => publish::make_update(&args),
        Task::BenchOne(args) => bench::run_one(&args),
    }
}
