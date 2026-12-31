# Updates

An update brings new rules and a list of known malware, without a new version of the
program. It is one file, signed by the project.

- `malyx update` downloads the last one from GitHub and installs it.
- `malyx update --from FILE` installs one that was downloaded elsewhere, for a computer
  without Internet.

## What is checked

| Check | Why |
|---|---|
| The signature, before anything else is read, when installing and at each scan | Nobody but the project can make an update, not even somebody who controls the download |
| The date is not before the one of the installed update | An old update that does not know a malware cannot come back |
| The date is not in the future | A wrong date would block all the next updates |
| The rules and the list load in the isolated process | An update that does not work never replaces one that does |

An installed update that is damaged stops the scan and says what to do. Going on with fewer
rules without a word would be worse.

If the program is newer than the update, it uses its own rules, which are newer too, and
the list of the update.

The signature uses Ed25519, in the format of [minisign](https://jedisct1.github.io/minisign/).
The download is made by `curl`, which is part of Windows and of most Linux systems. It sends
nothing about the computer, the user or the files.

## For the maintainer

**State on 31 December 2026: Malyx knows the first key, and no update is published yet.**
The tests use another key, which is public, and that a normal build does not know: CI checks
it.

### Once: create the key

```bash
cargo xtask new-key "$HOME/malyx.key"
```

The first time, Rust builds the tools, which takes several minutes. Then the command asks for
a password twice, without showing what you type, and writes the secret key in your personal
folder. Copy the file to a USB stick. Never put it in this repository, in CI or in a message.

It also displays the public key. Add it to the list `KEYS` in
`crates/malyx-update/src/lib.rs`. Only the versions built after that accept updates.

If the secret key is stolen, create another one, replace the public key and publish a new
version of the program at once. That is why the program can hold two keys: the second one,
kept elsewhere, lets updates continue.

### For each update

1. Get a list of SHA-256, one per line. A name can follow each of them. Check that its
   licence allows us to publish it.
2. Make the update. It takes the rules of this folder:

   ```bash
   cargo xtask make-update --key "$HOME/malyx.key" --known list.txt
   ```

3. Install it on your computer:

   ```bash
   cargo run --release --bin malyx -- update --from malyx.update
   ```

4. Look for false alarms. This uses the installed update. If a harmless file is in the list,
   remove its line and start again:

   ```bash
   cargo xtask check-corpus "C:\Windows\System32" "C:\Program Files"
   ```

5. Publish `malyx.update` in the release named `detections`, in place of the previous file.
   The first time, create this release with the tag `detections`, and mark it as a
   pre-release so that nobody takes it for a version of the program.
