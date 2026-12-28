#!/usr/bin/env bash
# Unit tests for the portable transmit batch core (src/txbatch.c). This does
# not open raw sockets or send packets; it exercises the exact batching,
# partial-send, retry, fallback and disable policy used by rawsock.c.
#
# Run: bash scripts/test-txbatch.sh
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CC="${CC:-gcc}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/masscan-txbatch-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

BIN="$WORK/test-txbatch.exe"
"$CC" -std=c99 -O2 -Wall -Wextra -Werror \
    -I"$SRC_DIR/src" \
    "$SRC_DIR/src/txbatch.c" \
    "$SRC_DIR/scripts/test-txbatch.c" \
    -o "$BIN"
"$BIN"
