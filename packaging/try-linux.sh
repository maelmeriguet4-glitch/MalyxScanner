#!/usr/bin/env bash
# Installs a package in an empty system, uses it, then removes it.
set -euo pipefail
cd "$(dirname "$0")/../packages"

if command -v apt-get > /dev/null; then
  apt-get update -q
  apt-get install -y -q --no-install-recommends ./*.deb xvfb
  remove="apt-get remove -y -q malyx"
  licences=/usr/share/doc/malyx/copyright
else
  dnf install -y -q --setopt=install_weak_deps=False ./*.rpm xorg-x11-server-Xvfb
  remove="dnf remove -y -q malyx"
  licences=/usr/share/licenses/malyx/THIRD-PARTY-LICENCES.txt
fi

# There is no system to start it here.
/usr/libexec/malyx/malyx-guard /tmp/guard &
sleep 1
kill %1 || { echo "The service does not start."; exit 1; }

malyx --version
malyx self-test
printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-' 'STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/a.com
code=0
malyx scan /tmp/a.com || code=$?
test "$code" = 1
grep -q "Atkinson Hyperlegible Next (font)" "$licences"

# The window stays open until it is asked to close.
Xvfb :9 -screen 0 1280x800x24 &
screen=$!
trap 'kill "$screen"' EXIT
sleep 2
DISPLAY=:9 malyx-app /tmp/a.com &
window=$!
sleep 5
kill -0 "$window"
malyx-app pause
wait "$window"

$remove
test ! -e /usr/bin/malyx
test ! -e /usr/bin/malyx-app
test ! -e /usr/libexec/malyx
test ! -e /usr/lib/systemd/system/malyx-guard.service
echo "Everything works."
