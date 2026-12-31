#!/usr/bin/env bash
# Makes the installer for Windows, from Linux: windows.sh PROGRAMS NOTICES OUTPUT
#
# PROGRAMS holds `malyx.exe` and `malyx-app.exe`. See linux.sh for the others.
# Needs the package `nsis`.
set -euo pipefail

programs=$(realpath "$1")
notices=$(realpath "$2")
mkdir -p "$3"
output=$(realpath "$3")
cd "$(dirname "$0")"

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' ../Cargo.toml | head -1)
# Windows only knows four numbers.
numbers="${version%%-*}.0"
makensis -V2 "-DVERSION=$version" "-DNUMBERS=$numbers" "-DPROGRAMS=$programs" \
  "-DNOTICES=$notices" "-DOUTPUT=$output/malyx-$version-windows-setup.exe" windows.nsi
ls -l "$output"
