# Kept from the Python version

`en.json` and `fr.json` are the interface texts of MalyxScanner 3.0.0. They will
be reused by the graphical interface (milestone 3). Nothing reads them today.

Everything else can be read in the
[last Python commit](https://github.com/maelmeriguet4-glitch/MalyxScanner/tree/fcbdf327279fce0442ff40411116bddd232f6d16).
Useful starting points for new rules and formats:

- `CATEGORIES` and `DOUBLE_EXT_RE` in `src/core/filetype.py`;
- the text patterns in `src/core/strings_extractor.py`. Several gave false
  alerts, so each one needs tests before it becomes a rule.
