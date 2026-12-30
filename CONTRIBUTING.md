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

1. Create `rules/<name>.yar`, with a `description` written for a person who
   knows nothing about malware.
2. Add the file to the `BUILTIN` list in `crates/malyx-rules/src/lib.rs`. A test
   fails if you forget.
3. Add two tests in the same file: something the rule must find, and something
   similar but harmless that it must not find.

A built-in rule calls a file malicious on its own. One that can match legitimate
software will not be accepted, however useful it seems.

## Rules that never change

- **No real malware in this repository**, even zipped or encrypted. Tests use
  the EICAR test file or bytes built by the test itself.
- **Never say "clean" or "safe".** What was not analysed must appear in the
  report as a gap.
- **A fixed bug gets a test** and a line in [docs/regressions.md](docs/regressions.md).
- `unsafe` is refused by the compiler. An exception needs a comment that explains
  why it is correct.
- New dependencies must have a licence accepted by `deny.toml`.

By contributing, you agree that your work is published under the Apache License 2.0.
