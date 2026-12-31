#!/bin/sh
# Tries one of the targets during SECONDS_FOR_EACH, on all processors.
# Stops at the first content that crashes, takes 15 s or needs too much memory.
set -eu
cd "$(dirname "$0")"

# The checker of memory keeps what was freed for a while. Without a limit, this
# would count as memory of the program.
export ASAN_OPTIONS="quarantine_size_mb=32"

mkdir -p "corpus/$1"
cargo "+${NIGHTLY:-nightly}" fuzz run "$1" --jobs "$(nproc)" -- \
  -dict=words.txt \
  -max_total_time="${SECONDS_FOR_EACH:-90}" \
  -timeout=15 -ignore_timeouts=0 \
  -rss_limit_mb=1500 -malloc_limit_mb=300 -ignore_ooms=0

# The fuzzer says that all is well if the failure came while it sorted contents.
if [ -n "$(ls "artifacts/$1" 2>/dev/null)" ]; then
  echo "Some contents failed, see fuzz/artifacts/$1" >&2
  exit 1
fi
