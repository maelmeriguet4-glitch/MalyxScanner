#!/usr/bin/env bash
# Checks that a malicious file cannot start, as an ordinary user, with the installed
# package and its service: try-guard.sh
set -euo pipefail

export XDG_DATA_HOME
XDG_DATA_HOME=$(mktemp -d)
# The service cannot see this folder: it only receives the files.
watched=$(mktemp -d -p "$HOME")
trap 'kill "$watch" 2> /dev/null || true' EXIT

mkdir "$XDG_DATA_HOME/malyx"
# Without quarantine, so that the file stays.
cat > "$XDG_DATA_HOME/malyx/settings.json" <<END
{ "watch": true, "folders": ["$watched"], "quarantine": false }
END

fail() {
  echo "$1"
  cat "$XDG_DATA_HOME/malyx/status.json"
  exit 1
}

# The harmless file that every antivirus must find.
printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-' 'STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$watched/bad"
printf '#!/bin/sh\necho started\n' > "$watched/good"
chmod +x "$watched"/{bad,good}

malyx-app background &
watch=$!
for _ in $(seq 100); do
  grep -q '"path"' "$XDG_DATA_HOME/malyx/status.json" 2> /dev/null && break
  sleep 0.2
done
grep -q '"not_held":null' "$XDG_DATA_HOME/malyx/status.json" || fail "The service does not answer."

test "$("$watched/good")" = started || fail "A harmless file does not start."
# Both were there before the watch: the service asks when someone starts them.
for command in "$watched/bad" "bash $watched/bad"; do
  problem=$($command 2>&1) && fail "A malicious file started: $command"
  echo "$problem"
  grep -q "Operation not permitted" <<< "$problem" || fail "Another problem: $command"
done
grep -q "Operation" <<< "$(cat "$watched/bad" 2>&1)" && fail "A malicious file cannot be read."

kill "$watch"
wait "$watch" || true
problem=$(bash "$watched/bad" 2>&1) || true
grep -q "Operation not permitted" <<< "$problem" && fail "It still waits after the watch."
echo "The service works."
