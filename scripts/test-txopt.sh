#!/usr/bin/env bash
# Tests for 5.4 cheaper per-packet TX CPU work:
#   - golden byte-for-byte packet digest versus the pre-5.4 generator;
#   - fast non-security source-selection mixer vectors/spread;
#   - unchanged SYN-cookie SipHash vectors.
# Also run `bin/masscan --selftest` for the incremental IPv4 checksum test.
#
# Run: bash scripts/test-txopt.sh
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -z "${CC:-}" ]; then
    if command -v clang >/dev/null 2>&1; then
        CC=clang
    elif command -v gcc >/dev/null 2>&1; then
        CC=gcc
    else
        CC=cc
    fi
fi
AR="${AR:-ar}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/masscan-txopt-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# The archive pulls only the objects the test references.
"${MAKE:-make}" -s -C "$SRC_DIR" CC="$CC" >/dev/null
objects=()
for obj in "$SRC_DIR"/tmp/*.o; do
    [ "$(basename "$obj")" = "main.o" ] && continue
    objects+=("$obj")
done
"$AR" rcs "$WORK/libmasscan-test.a" "${objects[@]}"

case "$(uname -s)" in
Darwin) LIBS="-lm -lpthread" ;;
*) LIBS="-lm -lrt -ldl -lpthread" ;;
esac

BIN="$WORK/test-txopt"
"$CC" -std=c99 -O2 -Wall -Wextra -Werror \
    -I"$SRC_DIR/src" \
    "$SRC_DIR/scripts/test-txopt.c" \
    "$WORK/libmasscan-test.a" $LIBS \
    -o "$BIN"
"$BIN"
