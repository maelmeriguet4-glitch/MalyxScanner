# Measures

## Memory

**Question:** can the YARA-X engine stay under 200 MB with thousands of rules,
whatever the size of the file?

**Answer: yes.** With 5,000 rules, the worst case is an archive that fills the memory
reserved for it: 168 MB on Windows and 178 MB on Linux. Ordinary files need at most 78 MB on Windows and 98 MB on Linux. A 2 GB file needs 67 MB on Linux; that size has not
been measured on Windows.

The CI job named `measures` repeats this on both systems for every change, up to
100 MB and with the archive, and fails if private or displayed memory goes above 200 MB.

### Results

Measured on 30 December 2026 with YARA-X 1.25.0 and the "core" package of YARA
Forge, version 20261227.

#### Windows (GitHub Actions, `windows-latest`)

| Rules | File (MB) | Load (ms) | Scan (ms) | Private (MB) | Displayed (MB) |
|---:|---:|---:|---:|---:|---:|
| 497 | 1 | 66 | 9 | 9 | 20 |
| 497 | 33 | 67 | 253 | 44 | 52 |
| 497 | 100 | 66 | 734 | 12 | 40 |
| 497 | 200 in a ZIP | 66 | 1361 | 129 | 140 |
| 1994 | 1 | 255 | 13 | 22 | 32 |
| 1994 | 33 | 253 | 360 | 53 | 60 |
| 1994 | 100 | 268 | 1059 | 22 | 54 |
| 1994 | 200 in a ZIP | 255 | 1894 | 138 | 147 |
| 5000 | 1 | 694 | 18 | 55 | 61 |
| 5000 | 33 | 689 | 461 | 74 | 78 |
| 5000 | 100 | 694 | 1414 | 55 | 72 |
| 5000 | 200 in a ZIP | 710 | 2476 | 159 | 168 |

#### Linux (Intel Xeon at 2.80 GHz)

The GitHub servers give the same figures, up to 31 MB more for the 100 MB file.

| Rules | File (MB) | Load (ms) | Scan (ms) | Private (MB) | Displayed (MB) |
|---:|---:|---:|---:|---:|---:|
| 497 | 1 | 84 | 14 | 8 | 26 |
| 497 | 33 | 81 | 406 | 40 | 59 |
| 497 | 100 | 74 | 1199 | 7 | 36 |
| 497 | 2000 | 77 | 25728 | 7 | 35 |
| 497 | 200 in a ZIP | 92 | 2166 | 124 | 145 |
| 1994 | 1 | 321 | 14 | 20 | 36 |
| 1994 | 33 | 333 | 532 | 49 | 68 |
| 1994 | 100 | 363 | 1708 | 19 | 45 |
| 1994 | 2000 | 329 | 32935 | 20 | 45 |
| 1994 | 200 in a ZIP | 313 | 2590 | 134 | 154 |
| 5000 | 1 | 835 | 18 | 47 | 63 |
| 5000 | 33 | 844 | 651 | 71 | 90 |
| 5000 | 100 | 978 | 1934 | 47 | 67 |
| 5000 | 2000 | 803 | 38820 | 47 | 67 |
| 5000 | 200 in a ZIP | 851 | 3453 | 156 | 178 |

How to read the tables:

- **Private** is the real cost: memory that the system cannot take back.
- **Displayed** is what a task manager can show. It includes the parts of the
  scanned file that are in memory. They are given back 50 times per second, so a
  2 GB file does not show more than a 1 MB one. Before that, it showed 2,057 MB.
- **Scan** includes the SHA-256 of the file.
- **200 in a ZIP** is the worst case: one file bigger than the 112 MiB reserved for the
  content of archives. It fills them, and the end of the file is not scanned.
- Without archives, 33 MB is the worst case: files up to 32 MiB are copied into memory,
  bigger ones are mapped.
- These figures are those of the process that opens files. The main program adds
  7 MB on Linux.
- The scanned files are made of machine code. Each line is a single run, so read
  the times as orders of magnitude.

### Documents

With 5,000 rules on Linux, documents need less than the worst archive. The first four are
made to fill the memory reserved for contents.

| Document | Size (MB) | Private (MB) | Displayed (MB) |
|---|---:|---:|---:|
| PDF with an attached file of 200 MB | 31 | 142 | 161 |
| PDF with 200 MB of compressed objects | 31 | 141 | 161 |
| PDF with 1 GB of compressed objects | 8 | 144 | 164 |
| Old Office file whose stream never ends | 30 | 138 | 158 |
| PDF of 1.8 GB | 1,800 | 65 | 179 |
| Old Office file of 1.8 GB | 1,814 | 82 | 140 |
| RTF of 1.8 GB | 1,827 | 47 | 79 |

### Scripts

With 5,000 rules on Linux. These scripts are made to need as much memory or time as
possible when they are decoded.

| Script | Size (MB) | Scan (ms) | Private (MB) | Displayed (MB) |
|---|---:|---:|---:|---:|
| JavaScript with one long text in base64 | 29 | 1,502 | 123 | 143 |
| PowerShell that makes a text 10 times longer, 1,000 times | 0.03 | 79 | 62 | 82 |
| JavaScript with 2 million texts to decode | 67 | 2,051 | 97 | 152 |
| JavaScript with 7 million texts to decode | 238 | 4,234 | 97 | 153 |
| PowerShell with 40 compressed texts of 105 MB | 11 | 482 | 100 | 121 |
| PowerShell in UTF-16 with 1.2 million texts to decode | 62 | 1,574 | 71 | 90 |
| PowerShell with a loop inside a loop | 0.001 | 4,378 | 56 | 74 |

### Known malware

A list of a million fingerprints takes 14 MB. This place is taken from the 112 MiB
reserved for the content of archives, so the worst case does not change. With 5,000 rules
on Linux:

| File | Without a list: displayed (MB) | With a million: displayed (MB) |
|---|---:|---:|
| 1 MB | 63 | 72 |
| 33 MB | 91 | 104 |
| 200 MB in a ZIP | 177 | 178 |
| JavaScript with one long text in base64 | 143 | 157 |

With an update of a million fingerprints, checking the signature and loading the list add
0.1 s when the program starts, and the main program needs 22 MB instead of 8 MB. Reading
them from a text, with `--known`, adds about 0.5 s. Then the
time of a scan does not change in a way that can be measured: 8,274 files take 12 to 15 s
with or without the list.

### Files built to do harm

Measured on Linux with the built-in rules, on 30 December 2026. None of them stops the
scan. All are reported as incomplete, except the million empty ZIP files.

| File | Size | Time (s) | Memory (MB) |
|---|---:|---:|---:|
| ZIP with three files of 3 GB of zeros | 39 MB | 1.6 | 144 |
| bzip2 inside bzip2, 500 MB of zeros | 564 bytes | 1.8 | 145 |
| TAR with a name of 1.5 GB | 7 MB | 0.2 | 35 |
| ZIP that announces 3 million files | 141 MB | 1.5 | 38 |
| A million empty ZIP files, one after another | 22 MB | 0.6 | 50 |
| PDF with seven contents of 1 GB of zeros | 7 MB | 17.7 | 71 |
| PDF with 1.5 million scripts | 74 MB | 10.4 | 89 |
| PDF with 8 million objects that overlap | 72 MB | 1.6 | 99 |
| Word file with 45,000 streams that share the same 20 MB | 26 MB | 20.3 | 81 |
| Word file with macros that repeat one letter | 16 MB | 20.7 | 64 |
| RTF with 2 million objects | 76 MB | 10.0 | 39 |

Besides, 111,000 archives and 32,000 documents of all formats were damaged at random
places. Not one of them stopped the analysis process.

The reader of scripts was tried with 60,000 damaged scripts, and with 20,667 texts that
repeat two symbols thousands of times. The second trial found a crash, now fixed and
tested. None of these texts of 200 KB needs more than 0.3 s.

A [fuzzer](../fuzz/README.md) then looked for contents that break Malyx, on 4 processors:

| What was tried | Contents | Found |
|---|---|---|
| Archives, documents and scripts, also inside each other | 240,000 | An XZ file of 248 bytes that was read without end |
| Scripts alone | 160,000 | Nothing |
| Lists of known malware | 889,000 | Nothing |

The analysis of that XZ file was only stopped 30 s after the time limit, and what comes
before the damage was not scanned. It is now, in 0.2 s, and CI goes on looking with every
change.

### What else was learned

These were measured with a prototype that is not in this repository.

| Question | Result | Decision |
|---|---|---|
| Can rules load faster? | Yes. With native code in the package, 5,091 rules load in 32 ms instead of 617 ms. | Not needed yet: with 28 rules, a whole scan of a small file takes 0.2 s. Such a package can run code, so it would have to be signed. |
| What does compiling cost? | 4.6 s and 165 MB for 5,091 rules. | Ship the default rules already compiled. |
| Does a hostile file change anything? | A 101 MB file made of the text of the rules matches 304 of them, with 40 MB of private memory and in 1.1 s. | Nothing to do. |

The figures above are for rules already compiled, like those of the program. With
`--rules`, they are compiled first, by the same process: 5,000 rules then need up to
300 MB.

### Run it yourself

Download `yara-forge-rules-core.zip` from the
[YARA Forge releases](https://github.com/YARAHQ/yara-forge/releases/tag/20261227),
unzip it, then:

```bash
cargo xtask bench-memory --rules yara-rules-core.yar
```

It needs about 2.2 GB of free disk space. These rules have their own licences,
some of which are not compatible with ours, so they are not included here.

## Start of a program

How long a program of a watched folder waits before it starts, on Linux with the service
`malyx-guard`. Measured on 31 December 2026, on a computer with 4 processors, with the rules of
Malyx and without the list of known malware.

| | Without Malyx | With Malyx |
|---|---:|---:|
| Program already scanned | 1.8 ms | 2.5 ms |
| New program of 27 KB | 1.8 ms | 3.5 ms |
| New program of 123 MB | | 1.0 s |
| First start after five quiet minutes: the scanner starts too | | 0.3 s |
| Opening a file without starting it | 0.003 ms | 0.06 ms |

On Windows, a program is refused until the end of its scan, but a script cannot be. This is how
long a malicious file stays in the folder. Measured on Linux with 125 files on the same computer,
and on the Windows of GitHub with 20 files and the installed program:

| | Linux | Windows |
|---|---:|---:|
| Any file before version 5.0.0-beta.2, and those that are not scripts since | 502 ms | 509 to 521 ms |
| Script, shortcut or installer (`.js`, `.vbs`, `.msi`) since this version | 2 ms | 7 to 36 ms |

The service takes 2.5 MB of memory. The watch takes 29 MB while nothing starts, and 38 MB just
after a start.

## False alarms

**Question:** does Malyx accuse harmless software?

**Answer: not once in 391,308 files, nor in the 1,207,041 files found inside them.** CI repeats
this for every change, with a smaller set of documents and without the packages. It fails
if a single file is called malicious, or if more than 0.5 % need a review.

| 31 December 2026 | Files | Files inside | Malicious | To review | Incomplete |
|---|---:|---:|---:|---:|---:|
| Windows: System32, Git, PowerShell, Windows Kits | 43,287 | 517,885 | 0 | 0 | 79 |
| Linux: `/usr/bin`, `/usr/lib`, `/usr/share`, `/etc` | 199,629 | 536,673 | 0 | 0 | 31 |
| Documents: test files of Apache POI, PDFBox and Tika, and of 29 Python libraries | 16,620 | 70,607 | 0 | 3 | 154 |
| Packages with many scripts, from npm, NuGet and PyPI | 131,772 | 81,876 | 0 | 4 | 12 |

The three documents to review do hold a program or a shortcut: the answer is right. The
four files to review in the packages are two Python scripts, each counted alone and in its
archive. One does turn off the antivirus of a test computer. The other downloads a program
and starts it, to install a tool.

"Incomplete" files are in formats that are not opened yet, or cannot be read. Before
archives were opened, there were 1,535 of them on Windows and 16,606 on Linux. Many of the
154 documents were damaged or locked on purpose by the authors of these tests.

On Windows, 11,439 programs have a valid signature, 1,020 have none, and 6 have one that
Windows does not trust.

This says nothing about how much malware is found. With 28 rules, that is very little.

The macros of 29 real documents were also compared with those that the `oletools` project
reads: all 332 are identical. The 23,046 contents that `qpdf` reads in 522 PDF files were
all found as well.

Scripts are decoded without being run, so the results were compared with those of the real
programs. Not one is wrong.

| Compared with | Expressions | Same result | Not decoded | Wrong |
|---|---:|---:|---:|---:|
| Node.js 22 | 20,000 | 18,848 | 1,152 | 0 |
| PowerShell 7 | 11,895 | 11,785 | 110 | 0 |

There was no such comparison for VBScript, which only runs on Windows. In 124,000 harmless
scripts and texts (1.6 GB), not one hides a dangerous word.

To look for false alarms on your own computer:

```bash
cargo build --release
```

```bash
cargo xtask check-corpus FOLDER
```
