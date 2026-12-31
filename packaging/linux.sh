#!/usr/bin/env bash
# Makes the packages for Linux: linux.sh PROGRAMS NOTICES OUTPUT
#
# PROGRAMS holds `malyx` and `malyx-app`, NOTICES is the file written by
# `cargo xtask notices`, and OUTPUT is the folder of the packages.
set -euo pipefail

programs=$(realpath "$1")
notices=$(realpath "$2")
mkdir -p "$3"
output=$(realpath "$3")
cd "$(dirname "$0")/.."

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
# `4.0.0~beta.1` comes before `4.0.0` for both kinds of packages.
package_version=${version/-/\~}
# The oldest glibc that has everything the programs use.
glibc=$(objdump -T "$programs/malyx" "$programs/malyx-app" \
  | grep -o 'GLIBC_2\.[0-9]*' | sort -uV | tail -1 | cut -d_ -f2)
summary="File scanner that explains its verdicts"
address="https://github.com/maelmeriguet4-glitch/MalyxScanner"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
files="$work/files"
install -D -m 755 -t "$files/usr/bin" "$programs/malyx" "$programs/malyx-app"
install -D -m 644 -t "$files/usr/share/applications" packaging/malyx.desktop
install -D -m 644 -t "$files/usr/share/icons/hicolor/256x256/apps" packaging/malyx.png

# For every distribution, without any installation.
folder="malyx-$version-linux-x86_64"
mkdir "$work/$folder"
cp "$files"/usr/bin/* LICENSE "$work/$folder"
cp "$notices" "$work/$folder/THIRD-PARTY-LICENCES.txt"
tar -C "$work" --owner=0 --group=0 --numeric-owner -czf "$output/$folder.tar.gz" "$folder"

# Debian, Ubuntu, Mint...
deb="$work/deb"
mkdir "$deb"
cp -r "$files/usr" "$deb"
# The only file of this folder that small systems keep.
mkdir -p "$deb/DEBIAN" "$deb/usr/share/doc/malyx"
cat LICENSE "$notices" > "$deb/usr/share/doc/malyx/copyright"
cat > "$deb/DEBIAN/control" <<END
Package: malyx
Version: $package_version
Architecture: amd64
Maintainer: The Malyx project <maelmeriguet4-glitch@users.noreply.github.com>
Installed-Size: $(du -sk "$files" | cut -f1)
Depends: libc6 (>= $glibc), libgcc-s1, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxkbcommon-x11-0
Recommends: zenity | kdialog, xdg-utils
Section: utils
Priority: optional
Homepage: $address
Description: $summary
 Malyx scans files and folders, tells what it found and what it could not
 look at, and can watch the folders where files arrive.
END
dpkg-deb --root-owner-group --build "$deb" "$output/malyx_${package_version}_amd64.deb" > /dev/null

# Fedora, openSUSE...
cat > "$work/malyx.spec" <<END
Name: malyx
Version: $package_version
Release: 1
Summary: $summary
License: Apache-2.0
URL: $address
Requires: libX11.so.6()(64bit)
Requires: libX11-xcb.so.1()(64bit)
Requires: libXcursor.so.1()(64bit)
Requires: libXi.so.6()(64bit)
Requires: libxkbcommon-x11.so.0()(64bit)
Recommends: (zenity or kdialog)
Recommends: xdg-utils

%description
Malyx scans files and folders, tells what it found and what it could not
look at, and can watch the folders where files arrive.

%install
cp -r "$files/usr" "%{buildroot}/usr"
install -D -m 644 -t "%{buildroot}/usr/share/licenses/malyx" "$PWD/LICENSE"
install -m 644 "$notices" "%{buildroot}/usr/share/licenses/malyx/THIRD-PARTY-LICENCES.txt"

%files
/usr/bin/malyx
/usr/bin/malyx-app
/usr/share/applications/malyx.desktop
/usr/share/icons/hicolor/256x256/apps/malyx.png
/usr/share/licenses/malyx
END
rpmbuild -bb --quiet --target x86_64 \
  --define "_topdir $work/rpm" --define "_rpmdir $output" \
  --define "_rpmfilename malyx-$package_version.x86_64.rpm" \
  --define "debug_package %{nil}" --define "__strip /bin/true" \
  --define "_build_id_links none" \
  "$work/malyx.spec"

ls -l "$output"
