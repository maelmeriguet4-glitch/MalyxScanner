# Memory benchmark

**Question:** can the YARA-X engine stay under 200 MB with thousands of rules,
whatever the size of the file?

**Answer: yes, with a wide margin.** With 5,000 rules, the worst case is 77 MB of
private memory on Windows and 71 MB on Linux. A 2 GB file needs 47 MB on Linux;
that size has not been measured on Windows.

The CI job named `memory` repeats the measure on both systems for every change,
up to 100 MB, and fails above 200 MB.

## Results

Measured on 30 December 2026 with YARA-X 1.25.0 and the "core" package of YARA
Forge, version 20261227.

### Windows (GitHub Actions, `windows-latest`)

| Rules | File (MB) | Load (ms) | Scan (ms) | Private (MB) | Displayed (MB) |
|---:|---:|---:|---:|---:|---:|
| 497 | 1 | 49 | 7 | 9 | 20 |
| 497 | 33 | 43 | 217 | 48 | 52 |
| 497 | 100 | 45 | 674 | 15 | 119 |
| 1994 | 1 | 162 | 11 | 23 | 33 |
| 1994 | 33 | 186 | 269 | 57 | 60 |
| 1994 | 100 | 179 | 708 | 24 | 127 |
| 5000 | 1 | 431 | 14 | 55 | 61 |
| 5000 | 33 | 435 | 325 | 77 | 77 |
| 5000 | 100 | 445 | 915 | 55 | 144 |

### Linux (Intel Xeon at 2.10 GHz)

| Rules | File (MB) | Load (ms) | Scan (ms) | Private (MB) | Displayed (MB) |
|---:|---:|---:|---:|---:|---:|
| 497 | 1 | 60 | 6 | 7 | 26 |
| 497 | 33 | 60 | 238 | 39 | 58 |
| 497 | 100 | 60 | 699 | 7 | 125 |
| 497 | 2000 | 57 | 14023 | 7 | 2025 |
| 1994 | 1 | 336 | 10 | 20 | 35 |
| 1994 | 33 | 217 | 320 | 49 | 68 |
| 1994 | 100 | 217 | 981 | 20 | 135 |
| 1994 | 2000 | 229 | 19992 | 20 | 2035 |
| 5000 | 1 | 605 | 10 | 47 | 62 |
| 5000 | 33 | 640 | 405 | 71 | 89 |
| 5000 | 100 | 602 | 1272 | 47 | 157 |
| 5000 | 2000 | 613 | 25387 | 47 | 2057 |

How to read the tables:

- **Private** is the real cost: memory that the system cannot take back.
- **Displayed** is what a task manager shows. It includes the pages of the
  scanned file, which the system drops as soon as another program needs room.
- **Scan** includes the SHA-256 of the file.
- 33 MB is the worst case: files up to 32 MiB are copied into memory, bigger ones
  are mapped.
- The scanned files are made of machine code. Each line is a single run, so read
  the times as orders of magnitude.

## What else was learned

These were measured with a prototype that is not in this repository.

| Question | Result | Decision |
|---|---|---|
| Can the displayed memory be limited too? | Yes. Releasing the mapped pages every 100 ms brings a 2 GB scan with 5,091 rules from 1969 MB down to 85 MB, in the same time. | Do it in the worker process, milestone 1. |
| Can rules load faster? | Yes. With native code in the package, 5,091 rules load in 32 ms instead of 617 ms. | Only once packages are signed (milestone 2): such a package can run code. |
| What does compiling cost? | 4.6 s and 165 MB for 5,091 rules. | Ship the default rules already compiled. |
| Does a hostile file change anything? | A 101 MB file made of the text of the rules matches 304 of them, with 40 MB of private memory and in 1.1 s. | Nothing to do. |

## Run it yourself

Download `yara-forge-rules-core.zip` from the
[YARA Forge releases](https://github.com/YARAHQ/yara-forge/releases/tag/20261227),
unzip it, then:

```bash
cargo xtask bench-memory --rules yara-rules-core.yar
```

It needs about 2.2 GB of free disk space. These rules have their own licences,
some of which are not compatible with ours, so they are not included here.
