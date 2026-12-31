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
| `malyx-formats` | Real type of a file, from its bytes. Opens archives and documents. |
| `malyx-known` | List of known malware, by the SHA-256 of their content. |
| `malyx-rules` | Loads rules and runs YARA-X. |
| `malyx-update` | Checks who signed an update, then reads it. |
| `malyx-sys` | Everything asked directly to the system: isolation, file mapping, signatures, safe removal, changes in folders. The only place where `unsafe` is allowed. |
| `malyx-worker` | Both sides of a scan: the program that opens files, and the isolated process that looks inside. |
| `malyx-service` | What the command and the application share: watched folders, quarantine, history, updates, settings. |
| `malyx-guard` | On Linux, the small service that makes new files wait for their scan. |
| `malyx-cli` | The `malyx` command. |
| `malyx-app` | The application: the window, and the watch in the background. |
| `xtask` | Development tasks, such as the memory benchmark. |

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
4. The SHA-256 is searched in the list of known malware. Then the rules are applied to the
   whole content, with a time limit.
5. If it is an archive or a document, or if an archive was added at its end, each file
   inside goes through the same steps, as explained below.
6. The main program looks at the name, and asks Windows about the signature.
7. Size and date are compared with the start. If they changed, the analysis is
   incomplete.

## What happens inside archives

ZIP and the formats based on it (new Office documents, OpenDocument, JAR, APK), 7z, TAR,
gzip, bzip2, XZ, Zstandard, ASAR (the scripts of Electron programs), Debian packages and
static libraries are opened, also when they are inside each other.

- Everything happens in the isolated process and in memory. Nothing is written to disk,
  so an archive cannot place a file anywhere.
- Archives can be tiny and hold gigabytes. For one scanned file, whatever its levels:
  112 MiB of memory, 4 GiB of content, 500,000 files, 8 levels, and the time limit of
  the file. A limit that is reached makes the scan "incomplete".
- A file that does not fit in the memory left is scanned partly, and said so. So is
  what comes before a damage.
- The answer tells where something was found: `backup.zip/docs/invoice.exe`.
- Programs do not all read a ZIP in the same way, and attackers use it to hide files.
  Malyx opens every archive when several are glued together, reads both files when two
  have the same name, and reports a file that is missing from the list.
- When a password is needed, the names that can be read are still checked.

## What happens inside documents

An attack rarely shows in the document itself: it is compressed, encrypted, or cut in
pieces. Malyx undoes this before applying the rules. The limits are those of archives.

| Format | What is read |
|---|---|
| Old Office (DOC, XLS, PPT), Outlook messages, MSI packages | Every stream, even those that the list no longer shows. Files added to the document, with their name. |
| Macros, in old and new Office documents | Their source, decompressed. All the macros of a document are read together, because one often calls another. |
| OneNote | Files added to the pages, without their name. |
| RTF | Hidden objects and pictures, however they are written. |
| PDF | Every object, even if it was replaced later. Scripts, attached files, and all other contents except pictures in their own format. |

- A PDF writes the same word in many ways: `/JavaScript` can become `/J#61vaScript`. The
  rules receive a rewritten version, named `structure`, where each word has one form.
- A PDF encrypted with an empty password opens without asking anything. Malyx decrypts it
  as well. If a password is really needed, the document is "incomplete".
- A macro can keep only its compiled form, which Office still runs, so that nobody can
  read it. Such a document is "incomplete" too.
- A program, a script or a shortcut placed in a document is a hint: this is unusual, but
  some companies do it.
- Objects that overlap could be read again and again. The work is limited, and going
  above makes the document "incomplete".

## What happens inside scripts

A dangerous script seldom says what it does. It writes `"WScr" & Chr(105) & "pt.Shell"`
instead of `"WScript.Shell"`, so that no search finds it. Malyx works out such expressions
in every text, whatever its name: PowerShell, JavaScript, VBScript, and the macros and
scripts found in documents.

- **Nothing is run.** Malyx only knows a short list of operations on texts, numbers and
  lists: joining, cutting, reversing, replacing, base64, `%41`, `\x41`, XOR, gzip... All the
  rest has an unknown value.
- The rules read the script twice: as it is written, then with each expression replaced by
  its value. The answer says `in decoded script` when something only shows there.
- A script can hide another one. Up to 10 are read inside each other, also after
  `powershell -EncodedCommand` and in files encoded by the tool of Microsoft (`.vbe`,
  `.jse`).
- `malyx/hidden-command` is given when a dangerous word, such as `DownloadString`, can
  only be read once decoded. An ordinary script has no reason to do this.
- `malyx/program-in-script` is given when a text holds a whole program in base64. That
  program is then analysed like any file.
- Simple loops over a list are followed. Functions written by the author of the script are
  not, so some scripts stay unreadable. A rule reports those that also have what it takes
  to start a program.

The limits are those of archives. Besides, a script can only read 64 MB of itself again.

## Known malware

The SHA-256 of a file is its fingerprint: two different files never have the same one. If a
file has the fingerprint of a known malware, it is that malware, so this is a proof.

- The fingerprint is checked for the scanned file, and for each file found inside.
- A list holds up to 4 million fingerprints, sorted, of 14 bytes each: the first 12 bytes
  of the SHA-256 and the number of a name. It is searched as it is, without a second copy.
- A file of less than 32 bytes is never known malware. Lists sometimes hold the
  fingerprint of an empty file by mistake.
- One changed byte gives another fingerprint. This recognises copies of a malware, not its
  variants, which are the work of the rules.
- A line that is not a fingerprint stops the program before the first scan.

The program comes without a list: `malyx update` brings it. `--known FILE` adds yours: a
text with one SHA-256 per line, that a name can follow.

## Watched folders

- The system tells what changes in a folder and in all those that it holds (inotify on
  Linux, `ReadDirectoryChangesW` on Windows). Nothing is done while nothing happens.
- This can miss something: too many changes at once, network folders, limits of Linux. So
  each folder is also compared with what was already seen, every minute, or less often if
  the folder is so big that this takes more than one hundredth of the time.
- A file is scanned when it has not changed for half a second and no program can still write
  in it. A file that never stops changing is scanned anyway, every 10 minutes.
- No name is left out, not even those of unfinished downloads.
- What was there before the first watch of a folder is not scanned. After that, Malyx
  remembers 8 bytes per file, computed from its path, its size and its dates. What arrives
  while Malyx is stopped is scanned at the next start.
- A folder that is missing is told, then watched as soon as it is there. Everything on a USB
  stick that was never seen is new.
- What is found is written in a history before anyone is told.

## Preventing the start of a file

In a watched folder, nothing starts before it is scanned, and a malicious file never starts.
This needs no driver: on Windows, a driver needs a signature that costs money.

### Windows

- Windows looks at the permissions of a program before it starts it, and a folder can give a
  permission to everything that is created in it. The watch adds one to the folder: "everyone:
  may not start it". It is taken away from each file after its scan.
- The user owns these files, so the rights of an administrator are not needed.
- Reading, writing and renaming go on as usual, for the browser too.
- Programs are scanned before the other files. The one who opens a program too early gets a
  refusal from Windows, and has to try again: permissions cannot make a program wait.
- A malicious program that is not in quarantine can never be started, unless the quarantine gave
  it back.
- Scripts, shortcuts and installers are not started but read by another program, so nothing can
  hold them. They are scanned [as soon as they arrive](benchmarks.md#start-of-a-program), without
  waiting half a second to know that they are complete, and a malicious one goes to quarantine
  at once. If more than 100 files arrive together, they wait as the others do.
- A file that leaves the folder before its scan is found where it went, thanks to its number
  on the drive, and scanned there.
- When the watch ends, the folders are as they were before. If it was stopped by force, the
  next start of Malyx, or the installer, does it.

What this does not do:

- A program that reads a script to run it does not "start" it. A double click on a `.bat` file
  is refused, but not `cmd /c file.bat`, nor `.js`, `.vbs` or `.msi` files. A program that opens
  one of them in the first hundredths of a second, before its scan, is faster than Malyx. To
  close this too, a part of Malyx would have to run inside PowerShell and Office (AMSI): this
  needs the rights of an administrator, and one mistake there would stop them.
- Drives without permissions, such as most USB sticks, cannot prevent anything. The Protection
  page tells it.
- A file that changes after its scan is scanned again, but it can be started meanwhile.

### Linux

- Linux can ask a program before a file is opened (`fanotify`), and the one who opens it waits
  for the answer. Only the system may ask for this, so the packages install a small service,
  `malyx-guard`.
- The service never reads a file. It hands the open file to the watch of the user, which scans it
  and answers. It accepts only the folders of the user who asks.
- A file is scanned when the system starts it, or when a program such as `bash` or `python` opens
  the file that its command names. Everything else is opened at once.
- What was already scanned gets its answer at once. The files that were there before the watch
  are scanned the first time that they start.
- The watch has a second scanner for this, so that nobody waits for the end of the scan of
  another file. It stops after five minutes without a start.
- Everything starts as before if the watch or the service stops, or if there is no answer after
  30 seconds: a computer that does not answer any more would be worse.
- The service has only three of the rights of the system, and cannot see the folders of the users,
  the network or the devices: see `packaging/malyx-guard.service`.

What this does not do:

- The archive for other distributions has no service. The Protection page tells it.
- A script that the terminal reads by itself (`. file`, `bash < file`), and the parts that a
  program loads later, are not asked about. They are still scanned when they arrive.

## The application

The program `malyx-app` runs as up to three kinds of processes:

| Process | Started by | Ends |
|---|---|---|
| Window | The user, or the watch when it finds something | When it is closed, even during a scan |
| `background` | The window, or the computer when it starts | When the user turns the protection off |
| `worker` | The two others | With them, and one minute after the last scan of the window |

- They speak through files in the folder of Malyx: settings, state of the watch, history,
  quarantine. Nothing listens to the network. A lock, released by the system however a
  process ends, prevents two windows or two watches.
- Everything slow is done outside the thread that draws, so the window always answers. It
  draws only when something changes.
- The window is drawn by the processor, with [egui](https://github.com/emilk/egui). This
  takes about 5 ms per image and 45 MB of memory, against 115 MB in our trial with OpenGL.
  It also works on a computer without a graphics card.
- Colours have a meaning: the band at the top is green when folders are watched, yellow when
  they are not, and red when something prevents it. Each verdict also has its own shape and
  its own words, for those who do not tell colours apart. A test measures that every text can
  be read on its background.
- The page is light or dark like the computer, unless the user chooses. Windows tells it to
  the window. On Linux, Malyx asks the desktop portal with `gdbus`.
- Texts exist in English and in French, and the compiler refuses a text that lacks one of
  them. The language of the computer is used unless the user chooses.
- When the protection is turned on, Malyx starts with the computer: `Run` key of the user on
  Windows, `~/.config/autostart` on Linux. Turning it off removes this. The rights of an
  administrator are never needed.
- An installer asks both processes to stop with `malyx-app pause`, and starts the watch again
  with `malyx-app resume`. On Linux, a package replaces a program that runs: the watch notices
  it and gives way to the new version.
- Tests click in every page without a screen. Others open the real window, drop a file in it
  and close it. CI runs them on both systems.
- On Linux, the window goes through X11, or XWayland. Files are chosen with `zenity` or
  `kdialog`, one of which nearly every desktop has.

## Quarantine

A file goes to quarantine in five steps, and stays in its place if one of them fails:

1. It is opened once, and everything below uses that same file. Links, folders and pipes
   are refused.
2. It is copied in the folder of Malyx, each byte combined with a key. No program can run
   or open this form, and the key is next to it: this protects from accidents, it is not a
   secret.
3. The copy is written to the disk for good, then read again and compared.
4. After a scan, its SHA-256 must be the one that was scanned.
5. The file is removed, and Malyx checks that its name is free.

- **Windows** removes the very file that was opened, and nobody can modify it in the
  meantime. It refuses for a program that is running: Malyx then says that the file is
  still there.
- **Linux** removes a name, not an open file. Malyx checks just before that the name still
  leads to the same file, in the same folder.
- If the same file has other names on the disk, Malyx says so. It does not look for them.
- With `--quarantine`, only malicious files are taken. If the malware is inside an archive,
  the whole archive is. Files of the system are left in place, because the computer could
  stop working: Windows folder, `/usr`, `/etc`, `/boot`...
- Restoring never replaces a file. The date and the rights come back, except the right to
  act as the owner (setuid), and so does the mark that makes Windows ask for a confirmation
  before it opens a file from Internet.
- A damaged copy is listed as such, and never restored.
- A file that was given back is not taken again by `--quarantine`: otherwise, a false alarm
  could never be corrected. It is still called malicious. `malyx quarantine add` cancels this
  choice.

The quarantine is in `%LOCALAPPDATA%\malyx\quarantine`, or
`~/.local/share/malyx/quarantine` on Linux. Only the user can open this folder.

## Where trust comes from

- **Built-in rules** are part of the program and say whether they are a proof or a
  hint. A proof needs several texts that exist nowhere else. Each rule has two
  tests, and CI looks for false alarms in the files of Windows and Linux.
- **Updates** can bring rules and known malware. They are believed like the built-in rules,
  because only the project can sign them ([details](updates.md)).
- **Rules given with `--rules`** are only hints, whatever they claim. So are the
  fingerprints given with `--known`: Malyx does not know who made the list.
- **A valid signature** is displayed but never cancels evidence: signed malware
  exists. A program modified after being signed is a hint.
- An invalid rule stops the program before the first scan. Skipping it would
  silently reduce protection.
- File names are chosen by attackers. The text output escapes control characters
  and those that reverse the reading order.

## Known limits of this preview

- **Very few rules, and a list that stops in December 2024.** Most malware is not
  recognised.
- An ASAR archive can leave some files next to it, in a folder whose name ends in
  `.unpacked`. They are only scanned if this folder is.
- A file that takes control of the worker cannot reach the computer, but it can
  lie about itself and about the files scanned after it by the same worker.
- Signatures are read by Windows itself, outside the isolated process. Malyx stays
  offline, so a certificate cancelled recently may still be accepted.
- RAR, CAB and disk images are reported as "incomplete", because their content is not
  opened yet. So are the rare ZIP files that use LZMA or PPMd, old Excel files with Excel
  4.0 macros, OneNote files downloaded from its web version, and PDF files encrypted with
  a certificate.
- A script that decodes itself with its own functions, or with a key received from
  Internet, is not decoded. Batch, Python and shell scripts are read as they are.
- Only the first 64 MB of a text are decoded (32 MB in UTF-16). A longer one is
  "incomplete" if it looks like a script.
- The table used for `.vbe` and `.jse` files comes from a single source, the `scrdec`
  project, and was only checked with a few examples.
- Office documents saved as a single XML or MHT file are scanned as they are, and
  nothing says that their macros are not decoded.
- A file inside an archive is scanned completely up to about 100 MB, and less when the
  archive needs memory for itself.
- Installers that use their own format instead of ZIP or 7z are scanned as programs
  only, without any mention of it.
