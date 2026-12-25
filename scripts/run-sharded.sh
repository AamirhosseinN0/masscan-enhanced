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
# Target may also be a text file of CIDRs/ranges/IPs (one per line,
# '#' comments and blank lines ok) -- auto-detected and passed as -iL:
#   ./scripts/run-sharded.sh 400000 results targets.txt -p80,443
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

# If the target argument is an existing regular file, treat it as a
# masscan -iL target list (one CIDR/range/IP per line).
if [ "$#" -ge 1 ] && [ -f "$1" ]; then
    echo "[+] target list file: $1 (via masscan -iL)"
    set -- -iL "$1" "${@:2}"
fi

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

echo "[+] shard 1/2: cpus=$C1 rate=$RATE1 ports=16384-32767 -> ${PREFIX}.shard1.lst"
echo "[+] shard 2/2: cpus=$C2 rate=$RATE2 ports=32768-49151 -> ${PREFIX}.shard2.lst"

$TASKSET $C1 "$BIN" \
    --shard 1/2 --rate "$RATE1" --adapter-port 16384-32767 \
    --retries 2 --output-format list \
    --output-filename "${PREFIX}.shard1.lst" \
    "${SRCARGS1[@]}" "$@" &
PID1=$!

$TASKSET $C2 "$BIN" \
    --shard 2/2 --rate "$RATE2" --adapter-port 32768-49151 \
    --retries 2 --output-format list \
    --output-filename "${PREFIX}.shard2.lst" \
    "${SRCARGS2[@]}" "$@" &
PID2=$!

# --- combined-speed monitor ----------------------------------------------
# Each masscan prints only its OWN rate on its status line. This monitor
# samples the NIC TX packet counter every 2s and prints the true combined
# wire rate of BOTH shards (target: $RATE pps total).
IFACE_DET="$(ip route show default 2>/dev/null | awk '{print $5; exit}')"
IFACE_DET="${IFACE_DET:-eth0}"
tx_now() { ip -s link show dev "$IFACE_DET" 2>/dev/null | awk '/TX:/{getline; print $2; exit}'; }
(
    prev="$(tx_now)"; prevns="$(date +%s%N)"
    while kill -0 "$PID1" 2>/dev/null || kill -0 "$PID2" 2>/dev/null; do
        sleep 2
        cur="$(tx_now)"; ns="$(date +%s%N)"
        dt=$(( (ns - prevns) / 1000000000 ))
        if [ -n "${cur:-}" ] && [ -n "${prev:-}" ] && [ "$dt" -ge 1 ]; then
            echo "[run-sharded] combined speed (both shards): $(( (cur - prev) / dt )) pps   (target total: $RATE pps)"
        fi
        prev="$cur"; prevns="$ns"
    done
) &
MONITOR_PID=$!

RC1=0; wait "$PID1" || RC1=$?
RC2=0; wait "$PID2" || RC2=$?
kill "$MONITOR_PID" 2>/dev/null || true

# Shards cover disjoint targets; a sorted union is a valid result file.
sort -u "${PREFIX}.shard1.lst" "${PREFIX}.shard2.lst" > "${PREFIX}.lst" 2>/dev/null || true
echo "[+] done (rc1=$RC1 rc2=$RC2): $(wc -l < "${PREFIX}.lst" 2>/dev/null || echo 0) unique results in ${PREFIX}.lst"
