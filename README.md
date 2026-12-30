<p align="center"><img src="assets/logo.png" width="140" alt="Malyx logo"></p>

<h1 align="center">Malyx</h1>

<p align="center"><b>A light, open source file scanner that explains its verdicts.</b><br>
<a href="README.fr.md">Français</a></p>

> [!WARNING]
> **Do not use version 3.0.0 or older.** The published 3.0.0 contains no detection
> rule, reports files it could not read as clean, and can say that a file is in
> quarantine while it is still in place. The project is being rewritten in Rust,
> and the Python versions will not be fixed ([full list](docs/regressions.md)).

> [!IMPORTANT]
> **This is an early preview. It does not protect your computer.** Its 15 rules
> recognise three malware families and some suspicious behaviours, far from the
> millions that an antivirus knows. Keep Microsoft Defender or your usual antivirus.

## What makes it different

Most scanners answer "clean" or give a score. Malyx tells you what it found **and
what it could not look at**:

```text
$ malyx scan Downloads
MALICIOUS       Downloads/eicar.com
                EICAR antivirus test file (harmless) [malyx_eicar_test_file]
                Plain Text, SHA-256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
NEEDS REVIEW    Downloads/photo.jpg
                The name ends in .jpg, but this is a program (Portable Executable). [malyx/disguised-program]
                Portable Executable, SHA-256 f162b54de2adfc72d78adb1dbada2dedda111ae0a5e2f6e9500f4f909664c5d2
INCOMPLETE      Downloads/rg.zip
                Not analysed: the compressed or embedded content is not opened yet by this version.
                ZIP, SHA-256 d0f534024c42afd6cb4d38907c25cd2b249b79bbe6cc1dbee8e3e37c2b6e25a1

1 malicious, 1 to review, 1 incomplete, 1 without threat found.
```

- **No proof, no accusation.** "Malicious" needs a tested proof. Clues alone, however
  many, only ask you to look. No false alarm in 242,925 files of Windows, Linux and
  common tools.
- **Never "clean".** If anything was skipped, the answer is "incomplete", and it says
  why.
- **Isolated.** A trapped file could attack the scanner itself. Files are therefore
  opened by a separate process that can read none of your other files, use no network
  and start no program. `malyx self-test` checks it on your computer.
- **Light.** Never more than 90 MB of memory in our tests with 5,000 rules, on Windows
  and Linux ([measures and method](docs/benchmarks.md)).
- **Private.** Everything happens on your computer, and nothing is ever sent.

## Try it

There is no download yet. With [Rust](https://rustup.rs) installed:

```bash
git clone https://github.com/maelmeriguet4-glitch/MalyxScanner
```

```bash
cd MalyxScanner
```

```bash
cargo run --release --bin malyx -- scan PATH
```

On Windows, the answer also says who signed a program, and whether it was modified
since.

| Option | Effect |
|---|---|
| `--rules FOLDER` | Use your own YARA rules. Their matches are hints, never proofs |
| `--json` | One JSON object per line |
| `--sarif` | One SARIF document, for GitHub and code editors |
| `--all` | Also list the files of folders in which nothing was found |
| `--timeout SECONDS` | Time allowed per file for the rules (120 by default) |

| Exit code | Meaning |
|---:|---|
| 0 | No threat found |
| 1 | Malicious |
| 2 | Wrong command, rules that cannot be loaded, or isolation that does not work |
| 3 | Needs review |
| 4 | Incomplete analysis |

## Roadmap

| Milestone | Content | State |
|---|---|---|
| 0 | New foundation, honest verdicts, memory measured | Done |
| 1 | 4.0 alpha: first rules, isolated scan process, Windows signatures | Done |
| 2 | 4.0 beta: archives, Office, PDF, scripts, signed rule updates | Next |
| 3 | 4.0: application, watched folders, quarantine | |
| 4 | 5.0: blocking before execution, without a kernel driver | |
| 5 | 6.0: full antivirus, if the project gathers enough maintainers | |

Until milestone 5, Malyx is a complement to your antivirus, not a replacement.

## Take part

- [Contributing](CONTRIBUTING.md): a rule is one file and two tests
- [Architecture](docs/architecture.md)
- [Reporting a vulnerability](SECURITY.md)

Licensed under [Apache 2.0](LICENSE). Versions up to 3.0.0 remain under the MIT licence.
