# Measures

## Memory

**Question:** can the YARA-X engine stay under 200 MB with thousands of rules,
whatever the size of the file?

**Answer: yes, with a wide margin.** With 5,000 rules, the worst case is 78 MB on
Windows and 90 MB on Linux. A 2 GB file needs 63 MB on Linux; that size has not been
measured on Windows.

The CI job named `measures` repeats this on both systems for every change, up to
100 MB, and fails if private or displayed memory goes above 200 MB.

### Results

Measured on 30 December 2026 with YARA-X 1.25.0 and the "core" package of YARA
Forge, version 20261227.

#### Windows (GitHub Actions, `windows-latest`)

| Rules | File (MB) | Load (ms) | Scan (ms) | Private (MB) | Displayed (MB) |
|---:|---:|---:|---:|---:|---:|
| 497 | 1 | 53 | 7 | 9 | 20 |
| 497 | 33 | 53 | 213 | 44 | 52 |
| 497 | 100 | 52 | 618 | 11 | 44 |
| 1994 | 1 | 202 | 11 | 22 | 32 |
| 1994 | 33 | 206 | 308 | 53 | 60 |
| 1994 | 100 | 211 | 907 | 22 | 57 |
| 5000 | 1 | 548 | 15 | 55 | 61 |
| 5000 | 33 | 552 | 394 | 74 | 77 |
| 5000 | 100 | 550 | 1182 | 55 | 78 |

#### Linux (Intel Xeon at 2.80 GHz)

| Rules | File (MB) | Load (ms) | Scan (ms) | Private (MB) | Displayed (MB) |
|---:|---:|---:|---:|---:|---:|
| 497 | 1 | 84 | 12 | 7 | 27 |
| 497 | 33 | 87 | 418 | 39 | 57 |
| 497 | 100 | 133 | 1944 | 7 | 28 |
| 497 | 2000 | 121 | 27323 | 7 | 29 |
| 1994 | 1 | 612 | 16 | 20 | 35 |
| 1994 | 33 | 454 | 638 | 49 | 67 |
| 1994 | 100 | 406 | 1956 | 20 | 38 |
| 1994 | 2000 | 397 | 38568 | 19 | 38 |
| 5000 | 1 | 1093 | 20 | 47 | 63 |
| 5000 | 33 | 998 | 756 | 71 | 90 |
| 5000 | 100 | 1113 | 2622 | 47 | 63 |
| 5000 | 2000 | 1024 | 61217 | 47 | 63 |

How to read the tables:

- **Private** is the real cost: memory that the system cannot take back.
- **Displayed** is what a task manager can show. It includes the parts of the
  scanned file that are in memory. They are given back 50 times per second, so a
  2 GB file does not show more than a 1 MB one. Before that, it showed 2,057 MB.
- **Scan** includes the SHA-256 of the file.
- 33 MB is the worst case: files up to 32 MiB are copied into memory, bigger ones
  are mapped.
- These figures are those of the process that opens files. The main program adds
  7 MB on Linux.
- The scanned files are made of machine code. Each line is a single run, so read
  the times as orders of magnitude.

### What else was learned

These were measured with a prototype that is not in this repository.

| Question | Result | Decision |
|---|---|---|
| Can rules load faster? | Yes. With native code in the package, 5,091 rules load in 32 ms instead of 617 ms. | Only once packages are signed (milestone 2): such a package can run code. |
| What does compiling cost? | 4.6 s and 165 MB for 5,091 rules. | Ship the default rules already compiled. |
| Does a hostile file change anything? | A 101 MB file made of the text of the rules matches 304 of them, with 40 MB of private memory and in 1.1 s. | Nothing to do. |

### Run it yourself

Download `yara-forge-rules-core.zip` from the
[YARA Forge releases](https://github.com/YARAHQ/yara-forge/releases/tag/20261227),
unzip it, then:

```bash
cargo xtask bench-memory --rules yara-rules-core.yar
```

It needs about 2.2 GB of free disk space. These rules have their own licences,
some of which are not compatible with ours, so they are not included here.

## False alarms

**Question:** does Malyx accuse harmless software?

**Answer: not once in 242,925 files.** CI repeats this for every change. It fails if a
single file is called malicious, or if more than 0.5 % need a review.

| 30 December 2026 | Files | Malicious | To review | Incomplete |
|---|---:|---:|---:|---:|
| Windows: System32, Git, PowerShell, Windows Kits | 43,296 | 0 | 0 | 1,535 |
| Linux: `/usr/bin`, `/usr/lib`, `/usr/share`, `/etc` | 199,629 | 0 | 0 | 16,606 |

"Incomplete" files are mostly archives, which are not opened yet. On Windows, 11,440
programs have a valid signature, 1,020 have none, and 6 have one that Windows does not
trust.

This says nothing about how much malware is found. With 15 rules, that is very little.

To look for false alarms on your own computer:

```bash
cargo build --release
```

```bash
cargo xtask check-corpus FOLDER
```
