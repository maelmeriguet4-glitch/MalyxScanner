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
> **This is an early preview. It does not protect your computer.** Its 28 rules
> recognise three malware families and some suspicious behaviours. Its first list holds
> 846,017 malicious files, all from before 2025. This is far from what an antivirus knows:
> keep Microsoft Defender or your usual one.

## What makes it different

Most scanners answer "clean" or give a score. Malyx tells you what it found **and
what it could not look at**:

```text
$ malyx scan Downloads
MALICIOUS       Downloads/backup.zip
                EICAR antivirus test file (harmless) [malyx_eicar_test_file]
                  in old/eicar.com
                ZIP, 2 files inside, SHA-256 d6c85342a8814dfd014da6643e590e32b1931aa152d8077f2ae1a5dade737d73
INCOMPLETE      Downloads/contract.zip
                Not analysed: contract.pdf: a password is needed to open it.
                ZIP, SHA-256 33d85420929d2f6d9c2b8134bbd0bab8b9e6f9b9858ff33699dbc7ba0b482554
NEEDS REVIEW    Downloads/photo.jpg
                The name ends in .jpg, but this is a program (Portable Executable). [malyx/disguised-program]
                Portable Executable, SHA-256 094c1f5557d9c863f24dc9b6266df623a5decf64681932d7dfb41a5deb0fa045

1 malicious, 1 to review, 1 incomplete, 1 without threat found.
```

- **No proof, no accusation.** "Malicious" needs a tested proof. Clues alone, however
  many, only ask you to look. No false alarm in 391,308 files of Windows, Linux and
  common tools, nor in the million files inside them.
- **Never "clean".** If anything was skipped, the answer is "incomplete", and it says
  why.
- **Looks inside archives.** ZIP, 7z, TAR, gzip, bzip2, XZ, Zstandard and what is based
  on them, also inside each other, and without writing anything to disk. The
  `app.asar` of Electron programs, such as Discord, is opened too.
- **Looks inside documents.** The macros and attached files of Word, Excel and
  PowerPoint, the scripts of PDF files, the objects hidden in RTF, and the files added
  to OneNote pages.
- **Reads scrambled scripts.** In PowerShell, JavaScript and VBScript, texts that are cut,
  reversed or encoded are made readable again, without running anything. Malyx tells which
  dangerous words were hidden.
- **Isolated.** A trapped file could attack the scanner itself. Files are therefore
  opened by a separate process that can read none of your other files, use no network
  and start no program. `malyx self-test` checks it on your computer.
- **Light.** Under 200 MB of memory with 5,000 rules, even for a 2 GB file or a big
  archive ([measures and method](docs/benchmarks.md)).
- **Private.** Everything happens on your computer, and nothing about you or your files is
  ever sent. Only `malyx update` uses the network, to download one file.
- **Signed updates.** New rules and known malware can only come from the project. A modified
  or older update is refused ([how](docs/updates.md)).

## The application

<p align="center"><img src="docs/window.png" width="780" alt="The window of Malyx, after a scan"></p>

Drop files in the window to scan them. Turn the protection on, and what arrives in your
downloads is scanned in the background, even when the window is closed. Malicious files go to
quarantine by themselves, and the window opens to tell you.

**In the watched folders, no new program starts before the end of its scan.** On Windows, you
may have to open it again a few seconds later. On Linux, it just starts a moment later: this
needs the package for Fedora or Debian. It uses no driver, and
[it has limits](docs/architecture.md#preventing-the-start-of-a-file).

## Install

Take the last version on the [releases page](https://github.com/maelmeriguet4-glitch/MalyxScanner/releases):

| System | File |
|---|---|
| Windows 10 and 11 | `malyx-…-windows-setup.exe` |
| Fedora, openSUSE | `malyx-…-linux-x86_64.rpm` |
| Debian 12, Ubuntu 22.04, Mint 21 and later | `malyx-…-linux-x86_64.deb` |
| Other Linux | `malyx-…-linux-x86_64.tar.gz`, to extract anywhere. Without the blocking |

Then open **Malyx** from the menu of your computer. The packages also bring the `malyx`
command. On Windows, it is in `%LOCALAPPDATA%\Programs\Malyx`.

Windows warns that the publisher is unknown: signing programs costs money, and the project has
none. "More info", then "Run anyway" opens it. The file `SHA256SUMS` lets you check a
download.

## Build it yourself

With [Rust](https://rustup.rs) installed:

```bash
git clone https://github.com/maelmeriguet4-glitch/MalyxScanner
```

```bash
cd MalyxScanner
```

Download the known malware:

```bash
cargo run --release --bin malyx -- update
```

Open the application:

```bash
cargo run --release --bin malyx-app
```

On Linux, it needs the package `libxkbcommon-x11`, called `libxkbcommon-x11-0` on Debian and
Ubuntu.

Or scan a file or a folder in the terminal:

```bash
cargo run --release --bin malyx -- scan PATH
```

On Windows, the answer also says who signed a program, and whether it was modified
since.

| Option | Effect |
|---|---|
| `--rules FOLDER` | Use your own YARA rules. Their matches are hints, never proofs |
| `--known FILE` | Report the files whose SHA-256 is in this text, one per line. A name can follow each of them |
| `--json` | One JSON object per line |
| `--sarif` | One SARIF document, for GitHub and code editors |
| `--quarantine` | Put the malicious files in quarantine |
| `--all` | Also list the files of folders in which nothing was found |
| `--timeout SECONDS` | Time allowed per file for the rules (120 by default) |

| Exit code | Meaning |
|---:|---|
| 0 | No threat found |
| 1 | Malicious |
| 2 | Wrong command, rules, list or update that cannot be loaded, isolation that does not work, or action that failed |
| 3 | Needs review |
| 4 | Incomplete analysis |

### Watch your downloads

Scan each file that arrives, until you stop it with Ctrl+C:

```bash
cargo run --release --bin malyx -- watch --quarantine
```

Give folders to watch others than your downloads. `malyx history` lists what was found. It
uses 60 MB of memory, and no processor time while nothing arrives. Nothing is blocked yet: a
file can be opened before the end of its scan.

### Quarantine

The quarantine keeps a dangerous file where it can do nothing, and can give it back. Add
`--quarantine` to a scan to put there what is malicious. What only needs a review is never
moved without you, and neither are the files of the system.

| After `malyx quarantine` | Effect |
|---|---|
| `add FILE` | Put a file in quarantine yourself |
| `list` | See what is in quarantine |
| `restore ID` | Give a file back. It never replaces another one: `--to FOLDER` chooses another place |
| `delete ID` | Destroy a file for good |

## Roadmap

| Milestone | Content | State |
|---|---|---|
| 0 | New foundation, honest verdicts, memory measured | Done |
| 1 | 4.0 alpha: first rules, isolated scan process, Windows signatures | Done |
| 2 | 4.0 beta: archives, Office, PDF, scripts, signed updates, first list of known malware | Done |
| 3 | 4.0: application, watched folders, quarantine | Done |
| 4 | 5.0: blocking before execution, without a kernel driver | Done |
| 5 | 6.0: full antivirus, if the project gathers enough maintainers | |

Until milestone 5, Malyx is a complement to your antivirus, not a replacement.

## Take part

- [Contributing](CONTRIBUTING.md): a rule is one file and two tests
- [Architecture](docs/architecture.md)
- [Updates](docs/updates.md)
- [Publishing a version](docs/releases.md)
- [Reporting a vulnerability](SECURITY.md)

Licensed under [Apache 2.0](LICENSE). Versions up to 3.0.0 remain under the MIT licence.
