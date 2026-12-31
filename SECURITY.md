# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use the
[private form](https://github.com/maelmeriguet4-glitch/MalyxScanner/security/advisories/new)
or write to [maelmeriguet4@proton.me](mailto:maelmeriguet4@proton.me). Give the
version, what an attacker can do, and a way to reproduce it.

Never attach real malware to an issue or a pull request. If a sample is needed,
send its SHA-256 first.

Malyx is maintained by one person in their spare time. You can expect a first
answer within a week, not within an hour.

## What counts as a vulnerability

A scanner opens files chosen by attackers. These are security problems:

- a file that crashes, freezes or takes control of Malyx;
- a file reported as "no threat found" although it was not fully analysed;
- a file name or content that tampers with the terminal or a report;
- an update that is accepted although the project did not sign it.

A missed threat or a false alert is a detection problem: open a normal issue.

## Supported versions

| Version | Supported |
|---|---|
| 4.x (Rust, in development) | Yes |
| 3.0.0 and older (Python) | **No. Please stop using them.** |

The Python versions have known problems that will not be fixed, listed in
[docs/regressions.md](docs/regressions.md). In particular, version 3.0.0 was
published without its detection rules.
