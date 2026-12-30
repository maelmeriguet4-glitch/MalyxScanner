//! Development tasks. Run them with `cargo xtask <task>`.

mod bench;
mod memory;

use clap::Parser;

#[derive(Parser)]
#[command(name = "cargo xtask")]
enum Task {
    /// Measure memory and time for several rule counts and file sizes.
    BenchMemory(bench::Args),
    /// One measure, run in its own process by `bench-memory`.
    #[command(hide = true)]
    BenchOne(bench::OneArgs),
}

fn main() -> anyhow::Result<()> {
    match Task::parse() {
        Task::BenchMemory(args) => bench::run(&args),
        Task::BenchOne(args) => bench::run_one(&args),
    }
}
