# Fuzzing

A machine changes contents again and again, keeps the changes that reach new parts of the
code, and stops when something goes wrong. It finds what nobody thinks of testing.

| Target | What is tried |
|---|---|
| `files` | Archives, documents and scripts, also inside each other |
| `scripts` | Only scripts, which need many tries of their own |
| `lists` | Lists of known malware, as text and as bytes |

It stops when a content makes the program crash or an addition overflow, when it takes 15 s
although the limit is 2 s, when a single text or list needs 300 MB, or when memory is still
booked at the end.

CI does it for 90 seconds per target with every change, and for 20 minutes once a week. The
rule engine is not tried here: the authors of YARA-X do it.

## On your computer

On Linux, with 2 GB of free disk space:

```bash
rustup toolchain install nightly --profile minimal
```

```bash
cargo install cargo-fuzz --version 0.13.2 --locked
```

The contents of the tests are a good start:

```bash
mkdir -p fuzz/corpus/files && MALYX_SEEDS="$PWD/fuzz/corpus/files" cargo test -p malyx-formats
```

```bash
SECONDS_FOR_EACH=600 ./fuzz/run.sh files
```

A content that fails is kept in `fuzz/artifacts`. To try it again:

```bash
cargo +nightly fuzz run files fuzz/artifacts/files/NAME
```

Then the bug gets a test in `malyx-formats`, like any other one, and the content can be
deleted: `run.sh` fails as long as it is there.
