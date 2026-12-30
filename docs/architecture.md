# Architecture

## The idea

A scan does not give a score. It gives:

- **evidence**: what was found, each item being a *proof* or a *hint*;
- **coverage**: what was read, and every reason why something was not;
- a **verdict**, computed from those two and nothing else.

| Verdict | When |
|---|---|
| Malicious | At least one proof |
| Needs review | Only hints. A thousand hints are still not a proof |
| Incomplete | Nothing found, but something was not analysed |
| No threat found | Nothing found, and everything was analysed |

`Report::new` in `malyx-core` is the only way to get a verdict. A scan without
rules, or one that read only part of the file, is turned into "incomplete" there,
so no other code can forget it.

## The parts

| Crate | Role |
|---|---|
| `malyx-core` | Verdict, evidence, coverage, report. Reads no file. |
| `malyx-formats` | Real type of a file, from its bytes. Later: opening containers. |
| `malyx-rules` | Loads rules and runs YARA-X. Later: signed updates. |
| `malyx-sys` | Everything asked directly to the system: isolation, file mapping, signatures. The only place where `unsafe` is allowed. |
| `malyx-worker` | Both sides of a scan: the program that opens files, and the isolated process that looks inside. |
| `malyx-cli` | The `malyx` command. |
| `xtask` | Development tasks, such as the memory benchmark. |

Later: `malyx-service` (watched folders, quarantine) and `malyx-gui`.

## Two processes

A scanner reads files made by attackers, with code that is complex and can have
flaws. So the program that you run never looks inside a file. It starts a second
process, which looks but can do nothing else:

| | Windows | Linux |
|---|---|---|
| No other file of the user | AppContainer without any permission | seccomp, then Landlock |
| No network | AppContainer without any permission | seccomp, then Landlock |
| No other program | Job limited to one process | seccomp |
| 512 MB of memory at most | Job | `RLIMIT_DATA` |

- The worker gets an open file, never a path. It gives up its rights before
  reading anything. If the isolation cannot be put in place, nothing is scanned.
  Only Landlock is optional, because old kernels lack it, and its absence is
  displayed.
- If a file stops the worker or keeps it busy too long, that file is
  "incomplete" and the next one gets a new worker.
- The answers of the worker are not trusted blindly: their size is limited, and
  the verdict is computed by the other side.
- `malyx self-test` makes the worker try everything in this table, after checking
  that the same actions work without isolation. CI runs it on both systems.

On Windows, the container needs an entry named `Malyx.Worker` in the account of
the user. Windows keeps it, with an empty folder, after the scan.

## How a file is scanned

1. Pipes, devices and sockets are refused before opening: reading them could
   last forever.
2. The file is opened once. Type, SHA-256, rules and signature all use that same
   handle, so swapping the file under the same name cannot fool one step.
3. Up to 32 MiB, the content is copied into memory. Above, it is mapped, and the
   parts already read are given back 50 times per second
   ([measures](benchmarks.md)).
4. The rules are applied to the whole content, with a time limit.
5. The main program looks at the name, and asks Windows about the signature.
6. Size and date are compared with the start. If they changed, the analysis is
   incomplete.

## Where trust comes from

- **Built-in rules** are part of the program and say whether they are a proof or a
  hint. A proof needs several texts that exist nowhere else. Each rule has two
  tests, and CI looks for false alarms in the files of Windows and Linux.
- **Rules given with `--rules`** are only hints, whatever they claim.
- **A valid signature** is displayed but never cancels evidence: signed malware
  exists. A program modified after being signed is a hint.
- An invalid rule stops the program before the first scan. Skipping it would
  silently reduce protection.
- File names are chosen by attackers. The text output escapes control characters
  and those that reverse the reading order.

## Known limits of this preview

- **Very few rules.** Most malware is not recognised. Known fingerprints and rule
  updates come with milestone 2.
- A file that takes control of the worker cannot reach the computer, but it can
  lie about itself and about the files scanned after it by the same worker.
- Signatures are read by Windows itself, outside the isolated process. Malyx stays
  offline, so a certificate cancelled recently may still be accepted.
- Archives, Office documents, PDF and other containers are reported as
  "incomplete", because their content is not opened yet. Milestone 2 does it.
- An archive appended to a program, as installers do, is not detected as such.
