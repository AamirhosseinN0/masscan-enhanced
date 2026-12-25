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
# With NO arguments it asks interactively (target, ports, output
# name, total rate; answers are read from stdin and can be piped):
#   ./scripts/run-sharded.sh
# Results stream live into <output>.lst while scanning (2s appends
# by the monitor) and are replaced by the final sorted merge at end.
#
# Optional env: SRC1/SRC2 = routed source IPs per shard (usually you
# only have one routed IP on a VPS - leave unset and port ranges demux),
# MASSCAN_BIN = path to binary (default ./bin/masscan).
set -euo pipefail

BIN="${MASSCAN_BIN:-./bin/masscan}"

# No arguments -> interactive mode: ask for target, ports, output
# name and total rate, then fall through into the normal flow below
# (answers read from stdin; defaults shown in [brackets]).
if [ "$#" -eq 0 ]; then
    TARGET_IN=""
    while [ -z "$TARGET_IN" ]; do
        printf 'Target (CIDR / IP / range / list file): '
        if ! IFS= read -r TARGET_IN; then
            echo "" >&2
            echo "No target given. Usage: $0 <total_rate> <output_prefix> <targets> [-p ports]" >&2
            exit 1
        fi
        TARGET_IN="$(printf '%s' "$TARGET_IN" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        [ -z "$TARGET_IN" ] && echo "Target is required -- please enter one." >&2
    done

    printf 'Ports (e.g. 80,443 / 1-1000 / 1-65535=all ports) [80,443]: '
    IFS= read -r PORTS_IN || PORTS_IN=""
    PORTS_IN="$(printf '%s' "$PORTS_IN" | tr -d ' \t\r')"
    [ -z "$PORTS_IN" ] && PORTS_IN="80,443"

    printf 'Output name [results]: '
    IFS= read -r PREFIX_IN || PREFIX_IN=""
    PREFIX_IN="$(printf '%s' "$PREFIX_IN" | tr -d ' \t\r')"
    [ -z "$PREFIX_IN" ] && PREFIX_IN="results"
    PREFIX_IN="${PREFIX_IN%.lst}"

    RATE_DEF=100000
    if [ -f ./best-rate.txt ]; then
        _v="$(head -n 1 ./best-rate.txt | tr -cd '0-9')"
        [ -n "$_v" ] && RATE_DEF="$_v"
    fi
    printf 'Total rate pps [%s]: ' "$RATE_DEF"
    IFS= read -r RATE_IN || RATE_IN=""
    RATE_IN="$(printf '%s' "$RATE_IN" | tr -cd '0-9')"
    [ -z "$RATE_IN" ] && RATE_IN="$RATE_DEF"

    echo "[+] interactive scan: target=$TARGET_IN ports=$PORTS_IN output=${PREFIX_IN}.lst total_rate=$RATE_IN retries=2"
    set -- "$RATE_IN" "$PREFIX_IN" "$TARGET_IN" "-p$PORTS_IN"
elif [ "$#" -lt 3 ]; then
    echo "usage: $0 <total_rate> <output_prefix> <masscan args...>" >&2
    echo "   or run with no arguments for interactive prompts" >&2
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
: > "${PREFIX}.lst" 2>/dev/null || true   # live-merged results start clean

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

# --- combined-speed monitor + live result streaming ----------------------
# Each masscan prints only its OWN rate on its status line. This monitor
# samples the NIC TX packet counter every 2s, prints the true combined
# wire rate of BOTH shards (target: $RATE pps total), and streams newly
# written shard results into ${PREFIX}.lst as the scan runs (the file is
# finally replaced by a sorted unique merge when both shards finish).
IFACE_DET="$(ip route show default 2>/dev/null | awk '{print $5; exit}')" || true
IFACE_DET="${IFACE_DET:-eth0}"
tx_now() { ip -s link show dev "$IFACE_DET" 2>/dev/null | awk '/TX:/{getline; print $2; exit}'; }
(
    set +e   # monitor must never die on a failed sample or append
    prev="$(tx_now)"; prevns="$(date +%s%N)"
    off1=0; off2=0; seen=0
    CHUNK="${PREFIX}.chunk.tmp"
    while kill -0 "$PID1" 2>/dev/null || kill -0 "$PID2" 2>/dev/null; do
        sleep 2
        # append any new shard output to the merged file (live results)
        if [ -f "${PREFIX}.shard1.lst" ]; then
            sz1="$(stat -c%s "${PREFIX}.shard1.lst" 2>/dev/null || echo 0)"
            if [ "$sz1" -gt "$off1" ]; then
                tail -c "+$((off1 + 1))" "${PREFIX}.shard1.lst" > "$CHUNK" 2>/dev/null || true
                cat "$CHUNK" >> "${PREFIX}.lst" 2>/dev/null || true
                seen=$(( seen + $(wc -l < "$CHUNK" 2>/dev/null || echo 0) ))
                off1="$sz1"
            fi
        fi
        if [ -f "${PREFIX}.shard2.lst" ]; then
            sz2="$(stat -c%s "${PREFIX}.shard2.lst" 2>/dev/null || echo 0)"
            if [ "$sz2" -gt "$off2" ]; then
                tail -c "+$((off2 + 1))" "${PREFIX}.shard2.lst" > "$CHUNK" 2>/dev/null || true
                cat "$CHUNK" >> "${PREFIX}.lst" 2>/dev/null || true
                seen=$(( seen + $(wc -l < "$CHUNK" 2>/dev/null || echo 0) ))
                off2="$sz2"
            fi
        fi
        cur="$(tx_now)"; ns="$(date +%s%N)"
        dt=$(( (ns - prevns) / 1000000000 ))
        if [ -n "${cur:-}" ] && [ -n "${prev:-}" ] && [ "$dt" -ge 1 ]; then
            echo "[run-sharded] combined speed (both shards): $(( (cur - prev) / dt )) pps   (target total: $RATE pps)   results so far: $seen in ${PREFIX}.lst"
        fi
        prev="$cur"; prevns="$ns"
    done
    rm -f "$CHUNK" 2>/dev/null || true
) &
MONITOR_PID=$!

RC1=0; wait "$PID1" || RC1=$?
RC2=0; wait "$PID2" || RC2=$?
kill "$MONITOR_PID" 2>/dev/null || true
rm -f "${PREFIX}.chunk.tmp" 2>/dev/null || true

# Shards cover disjoint targets; a sorted union is a valid result file.
sort -u "${PREFIX}.shard1.lst" "${PREFIX}.shard2.lst" > "${PREFIX}.lst" 2>/dev/null || true
echo "[+] done (rc1=$RC1 rc2=$RC2): $(wc -l < "${PREFIX}.lst" 2>/dev/null || echo 0) unique results in ${PREFIX}.lst"
