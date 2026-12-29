#!/usr/bin/env bash
# Tests for the P2 exact hash optimizations:
#   - golden BlackRock digest across ranges/seeds/rounds;
#   - BlackRock permutation and unshuffle checks;
#   - fixed 16-byte SipHash-2-4 equals the generic implementation;
#   - IPv4 SYN cookies equal the generic hash and original golden digest.
#
# Run: bash scripts/test-p2opt.sh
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
WORK="$(mktemp -d "${TMPDIR:-/tmp}/masscan-p2opt-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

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

BIN="$WORK/test-p2opt"
"$CC" -std=c99 -O2 -Wall -Wextra -Werror \
    -I"$SRC_DIR/src" \
    "$SRC_DIR/scripts/test-p2opt.c" \
    "$WORK/libmasscan-test.a" $LIBS \
    -o "$BIN"
"$BIN"
