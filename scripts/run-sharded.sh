#!/usr/bin/env bash
# Run masscan as 2 sharded processes on disjoint CPU pairs.
#
# Stock masscan uses exactly 2 threads (1 TX + 1 RX) per NIC no matter
# how many cores exist. Two processes x --shard 1/2, 2/2, pinned with
# taskset to opposite CPU halves, uses all 4 vCPUs. Demultiplexing:
# each shard gets a disjoint --adapter-port range, and masscan's SYN
# cookie verification already drops the other shard's responses.
#
# Usage:
#   ./scripts/run-sharded.sh <total_rate> <output_prefix> <masscan args...>
# Example:
#   ./scripts/run-sharded.sh 400000 results 10.0.0.0/8 -p80,443
#
# Optional env: SRC1/SRC2 = routed source IPs per shard (usually you
# only have one routed IP on a VPS - leave unset and port ranges demux),
# MASSCAN_BIN = path to binary (default ./bin/masscan).
set -euo pipefail

BIN="${MASSCAN_BIN:-./bin/masscan}"
if [ $# -lt 3 ]; then
    echo "usage: $0 <total_rate> <output_prefix> <masscan args...>" >&2
    exit 1
fi
RATE=$1; PREFIX=$2; shift 2

NPROC="$(nproc)"
HALF=$(( NPROC / 2 ))
if [ "$HALF" -lt 1 ]; then HALF=1; fi
C1="0-$((HALF - 1))"
C2="$HALF-$((NPROC - 1))"
RATE1=$(( RATE / 2 ))
RATE2=$(( RATE - RATE1 ))

TASKSET=""
command -v taskset >/dev/null && TASKSET="taskset -c"

SRCARGS1=(); SRCARGS2=()
[ -n "${SRC1:-}" ] && SRCARGS1=(--source-ip "$SRC1")
[ -n "${SRC2:-}" ] && SRCARGS2=(--source-ip "$SRC2")

echo "[+] shard 1/2: cpus=$C1 rate=$RATE1 ports=20000-29999 -> ${PREFIX}.shard1.lst"
echo "[+] shard 2/2: cpus=$C2 rate=$RATE2 ports=30000-39999 -> ${PREFIX}.shard2.lst"

$TASKSET $C1 "$BIN" \
    --shard 1/2 --rate "$RATE1" --adapter-port 20000-29999 \
    --retries 2 --output-format list \
    --output-filename "${PREFIX}.shard1.lst" \
    "${SRCARGS1[@]}" "$@" &
PID1=$!

$TASKSET $C2 "$BIN" \
    --shard 2/2 --rate "$RATE2" --adapter-port 30000-39999 \
    --retries 2 --output-format list \
    --output-filename "${PREFIX}.shard2.lst" \
    "${SRCARGS2[@]}" "$@" &
PID2=$!

RC1=0; wait "$PID1" || RC1=$?
RC2=0; wait "$PID2" || RC2=$?

# Shards cover disjoint targets; a sorted union is a valid result file.
sort -u "${PREFIX}.shard1.lst" "${PREFIX}.shard2.lst" > "${PREFIX}.lst" 2>/dev/null || true
echo "[+] done (rc1=$RC1 rc2=$RC2): $(wc -l < "${PREFIX}.lst" 2>/dev/null || echo 0) unique results in ${PREFIX}.lst"
