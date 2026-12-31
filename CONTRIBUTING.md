# Contributing

Issues and pull requests are welcome in English or French.

## Build and test

Install [Rust](https://rustup.rs). The right version is selected automatically.

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
```

## Add a detection rule

1. Add the rule to a file of the `rules` folder, or create one. Every `.yar` file
   there is included in the program.
2. Give it a `description` written for a person who knows nothing about malware,
   and a `strength`: `"hint"`, or `"proof"` if it can call a file malicious on its
   own.
3. Add two examples to `crates/malyx-rules/tests/builtin.rs`: something the rule
   must find, and something similar but harmless. A test fails if you forget the
   first one.
4. Look for false alarms on your own computer:

```bash
cargo build --release
```

```bash
cargo xtask check-corpus FOLDER
```

A proof that can match legitimate software will not be accepted, however useful it
seems.

## Open a new format

Add samples to the tests of `malyx-formats`, then let the [fuzzer](fuzz/README.md) look for
contents that break it.

## Rules that never change

- **No real malware in this repository**, even zipped or encrypted. Tests use
  the EICAR test file or bytes built by the test itself.
- **Never say "clean" or "safe".** What was not analysed must appear in the
  report as a gap.
- **A fixed bug gets a test** and a line in [docs/regressions.md](docs/regressions.md).
- `unsafe` is refused by the compiler, except in `malyx-sys`, where each block
  needs a comment that explains why it is correct.
- New dependencies must have a licence accepted by `deny.toml`.

By contributing, you agree that your work is published under the Apache License 2.0.
