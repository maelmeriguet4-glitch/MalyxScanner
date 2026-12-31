# Publishing a version

GitHub makes the files, so nobody has to trust the computer of one person:
[`release.yml`](../.github/workflows/release.yml).

1. Change `version` in `Cargo.toml`, run `cargo check`, and merge both files into `main`.
2. Push a tag with the same version:

   ```bash
   git tag v5.0.0-beta.2 origin/main
   ```

   ```bash
   git push origin v5.0.0-beta.2
   ```

3. After about half an hour, a draft appears on the releases page, with the packages and
   `SHA256SUMS`. Read it again, then publish it.

Without Git, step 2 can be done on the website: create a release with a new tag, as a
pre-release if the version has a `-`, and publish it. GitHub then adds the files to it.

Before the draft, each package is installed, used and removed on Windows, Debian 12, Ubuntu
22.04 and Fedora. The one of Windows is also installed above itself while the protection
runs. The service of Linux is tried on a whole Ubuntu. A pull request that changes `packaging` does the same without making a draft.

## What the packages hold

- `malyx-app`, the application, and `malyx`, the command.
- The licences of everything they contain, listed by `cargo xtask notices`.
- On Windows, everything is in the account of the user, and the rights of an administrator
  are never asked. The programs are not signed yet.
- For Fedora and Debian, `malyx-guard`, a small service of the system that makes new files wait
  for their scan ([how](architecture.md#linux)).
- On Linux, they need glibc 2.35 or later, and X11 or XWayland.

Removing Malyx keeps the quarantine and the settings. They are in `%LOCALAPPDATA%\malyx`, or
`~/.local/share/malyx` on Linux.
