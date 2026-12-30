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
| `malyx-worker` | Opens one file and produces its report. |
| `malyx-cli` | The `malyx` command. |
| `xtask` | Development tasks, such as the memory benchmark. |

Later: `malyx-service` (watched folders, quarantine) and `malyx-gui`.

## How a file is scanned

1. Pipes, devices and sockets are refused before opening: reading them could
   last forever.
2. The file is opened once. Type, SHA-256 and rules all use that same handle, so
   swapping the file under the same name cannot fool one step.
3. Up to 32 MiB, the content is copied into memory. Above, it is mapped, so its
   size does not count as used memory ([measures](benchmarks.md)).
4. The rules are applied to the whole content, with a time limit.
5. Size and date are compared with the start. If they changed, the analysis is
   incomplete.

## Where trust comes from

- **Built-in rules** are embedded in the program and tested. A match is a proof.
- **Rules given with `--rules`** are only hints, whatever they claim.
- An invalid rule stops the program before the first scan. Skipping it would
  silently reduce protection.
- File names are chosen by attackers. The text output escapes control characters
  and those that reverse the reading order.

## Known limits of this preview

- **The scan runs inside the command line program**, without isolation. A flaw in
  a parser would give an attacker the rights of the user. Milestone 1 moves it to
  a separate process with a memory limit, reduced rights and no network.
- For the same reason, a file above 32 MiB that another program truncates during
  the scan can stop the whole program.
- Archives, Office documents, PDF and other containers are reported as
  "incomplete", because their content is not opened yet. Milestone 2 does it.
- An archive appended to a program, as installers do, is not detected as such.
- The only built-in rule is the EICAR test file.
