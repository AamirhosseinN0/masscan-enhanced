#!/usr/bin/env bash
# Regression test: CPU detection + dynamic shard plan (fake masscan, no scan).
#
# Why: stock masscan runs exactly 2 threads (1 TX + 1 RX) per process, so a
# shard can use at most 2 CPUs. run-sharded.sh must detect the usable CPU
# count and start CPUs/2 shards (8 vCPUs -> 4 shards), pin each shard to its
# own contiguous CPU slice, split the total rate, give every shard a disjoint
# power-of-two --adapter-port range, and pass ONE shared --seed to all shards
# (without a shared seed each process picks its own permutation and the
# shards do not partition the target space).
#
# Run on Linux/WSL/Git-Bash:  bash scripts/test-run-sharded-shards.sh
set -uo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_SHARDED="$SRC_DIR/run-sharded.sh"
[ -f "$RUN_SHARDED" ] || { echo "FAIL: $RUN_SHARDED not found" >&2; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/runsharded-shards-test.XXXXXX")"
cleanup() {
    if [ "${FAILURES:-0}" != "0" ]; then
        echo "Test work dir kept for debugging: $WORK" >&2
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

CASE="$WORK/case"
mkdir -p "$CASE/scripts" "$CASE/bin" "$CASE/stubs"
cp "$RUN_SHARDED" "$CASE/scripts/run-sharded.sh"
chmod +x "$CASE/scripts/run-sharded.sh"

# --- stubs -----------------------------------------------------------------
# nproc: prints STUB_NPROC; "FAIL" makes it exit 1 (missing/broken nproc).
cat > "$CASE/stubs/nproc" <<'STUBEOF'
#!/usr/bin/env bash
[ "${STUB_NPROC:-8}" = "FAIL" ] && exit 1
printf '%s\n' "${STUB_NPROC:-8}"
STUBEOF
# getconf: fallback CPU count; empty/FAIL exits 1.
cat > "$CASE/stubs/getconf" <<'STUBEOF'
#!/usr/bin/env bash
[ -z "${STUB_GETCONF:-}" ] || [ "${STUB_GETCONF:-}" = "FAIL" ] && exit 1
printf '%s\n' "$STUB_GETCONF"
STUBEOF
cat > "$CASE/stubs/ip" <<'STUBEOF'
#!/usr/bin/env bash
case "$*" in
    *"route show default"*) echo "default via 127.0.0.1 dev eth0 proto dhcp" ;;
    *"link show"*) cat <<'IPSTATS'
2: eth0: <BROADCAST,MULTICAST> mtu 1500
    RX:  bytes packets errors dropped missed overrun mcast
    8000 80 1 2 3 4 5
    TX:  bytes packets errors dropped carrier collsns
    9000 90 6 7 8 9
IPSTATS
        ;;
    *) : ;;
esac
exit 0
STUBEOF
cat > "$CASE/stubs/tc" <<'STUBEOF'
#!/usr/bin/env bash
cat <<'TCOUT'
qdisc fq_codel 0: dev eth0 root refcnt 2 limit 10240p flows 1024
 Sent 12345 bytes 100 pkt (dropped 11, overlimits 12 requeues 13)
 backlog 4096b 17p requeues 13
TCOUT
exit 0
STUBEOF
cat > "$CASE/stubs/ethtool" <<'STUBEOF'
#!/usr/bin/env bash
cat <<'ETHSTATS'
NIC statistics:
     rx_packets: 80
     rx_dropped: 21
     rx_fifo_errors: 0
     rx_missed_errors: 22
     tx_queue_0_packets: 90
     tx_queue_0_drops: 23
     bw_out_allowance_exceeded: 24
ETHSTATS
exit 0
STUBEOF
# taskset stub: record the CPU set the shard was pinned to in TASKSET_CPUS,
# drop "-c <cpulist>" and exec the rest.
cat > "$CASE/stubs/taskset" <<'STUBEOF'
#!/usr/bin/env bash
_cpu=""
if [ "$1" = "-c" ]; then _cpu="${2:-}"; shift 2; fi
export TASKSET_CPUS="$_cpu"
exec "$@"
STUBEOF
chmod +x "$CASE/stubs/nproc" "$CASE/stubs/getconf" "$CASE/stubs/ip" \
    "$CASE/stubs/taskset" "$CASE/stubs/tc" "$CASE/stubs/ethtool"

# Fake masscan: records TASKSET_CPUS + argv, creates its shard output with a
# per-shard unique line and a shared duplicate line (to test the union merge).
cat > "$CASE/bin/masscan" <<'FAKEEOF'
#!/usr/bin/env bash
mkdir -p "$FAKE_RECORD.d"
{
    printf 'CPUS=%s\n' "${TASKSET_CPUS:-}"
    printf 'ARG=%s\n' "$@"
    echo '---'
} > "$FAKE_RECORD.d/$$.$RANDOM"
_out=""; _shard=""; _prev=""
for _a in "$@"; do
    if [ "$_prev" = "--output-filename" ]; then _out="$_a"; fi
    if [ "$_prev" = "--shard" ]; then _shard="$_a"; fi
    case "$_a" in
        --output-filename=*) _out="${_a#*=}" ;;
        --shard=*) _shard="${_a#*=}" ;;
    esac
    _prev="$_a"
done
if [ -n "$_out" ]; then
    _idx="${_shard%%/*}"
    printf 'open tcp 80 127.0.0.%s 1234567890\n' "${_idx:-1}" > "$_out"
    printf 'dup tcp 443 127.0.0.1 1\n' >> "$_out"
fi
if [ -n "${FAKE_SLEEP:-}" ]; then sleep "$FAKE_SLEEP"; fi
exit 0
FAKEEOF
chmod +x "$CASE/bin/masscan"

RECORD="$WORK/record.txt"
PLAN="$WORK/plan.tsv"
FAILURES=0

reset_case() {
    : > "$RECORD"
    rm -rf "$RECORD.d"
    mkdir -p "$RECORD.d"
    rm -f "$CASE"/.run-sharded.state "$CASE"/.run-sharded.state.tmp \
          "$CASE"/*.chunk.tmp "$CASE"/*.netstat.log 2>/dev/null || true
}

run_cli() { # $1 = log file, rest = run-sharded args; env: STUB_NPROC etc.
    local log="$1"; shift
    ( cd "$CASE" && \
        export FAKE_RECORD="$RECORD" PATH="$CASE/stubs:$PATH" \
               STUB_NPROC="${STUB_NPROC:-8}" STUB_GETCONF="${STUB_GETCONF:-}" \
               MASSCAN_SHARDS="${MASSCAN_SHARDS:-}" \
               FAKE_SLEEP="${FAKE_SLEEP:-}" \
               MASSCAN_NETSTAT_INTERVAL="${MASSCAN_NETSTAT_INTERVAL:-}" && \
        bash scripts/run-sharded.sh "$@" > "$log" 2>&1 )
}

# Normalize the record into one TSV row per shard invocation, sorted by index:
# idx shard cpus rate portrange seed seedcount retries fmt outfile bpf bpfcount
build_plan() {
    for _f in "$RECORD.d"/*; do
        [ -f "$_f" ] && cat "$_f"
    done | awk '
        /^CPUS=/ { cpus = substr($0, 6) }
        /^ARG=/  { a[++n] = substr($0, 5) }
        /^---$/ {
            shard = ""; rate = ""; portr = ""; seed = ""; seeds = 0
            retries = ""; outf = ""; fmt = ""; bpf = ""; bpfs = 0
            for (i = 1; i <= n; i++) {
                if (a[i] == "--shard") shard = a[++i]
                else if (a[i] == "--rate") rate = a[++i]
                else if (a[i] == "--adapter-port") portr = a[++i]
                else if (a[i] == "--seed") { seed = a[++i]; seeds++ }
                else if (a[i] ~ /^--seed=/) { seed = substr(a[i], 8); seeds++ }
                else if (a[i] == "--bpf") { bpf = a[++i]; bpfs++ }
                else if (a[i] ~ /^--bpf=/) { bpf = substr(a[i], 7); bpfs++ }
                else if (a[i] == "--retries") retries = a[++i]
                else if (a[i] == "--output-filename") outf = a[++i]
                else if (a[i] == "--output-format") fmt = a[++i]
            }
            split(shard, s, "/")
            idx = s[1] + 0
            printf "%d\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\t%d\n", \
                idx, shard, cpus, rate, portr, seed, seeds, retries, fmt, outf, bpf, bpfs
            n = 0; cpus = ""
        }
        END { }
    ' | sort -n -k1,1 > "$PLAN"
}

col() { # $1 = column number -> space-joined field values
    awk -F'\t' -v c="$1" '{ printf "%s%s", (NR > 1 ? " " : ""), $c }' "$PLAN"
}
row() { # $1 = shard idx, $2 = field number -> value
    awk -F'\t' -v i="$1" -v c="$2" '$1 == i { print $c; exit }' "$PLAN"
}
nrows() { awk 'END { print NR + 0 }' "$PLAN" 2>/dev/null || echo 0; }

check_eq() { # $1 = description, $2 = got, $3 = expected
    if [ "$2" != "$3" ]; then
        echo "FAIL $1: got [$2] expected [$3]" >&2
        FAILURES=$((FAILURES + 1))
    else
        echo "PASS $1: $2"
    fi
}

check_auto_bpf() { # $1 = case name; every shard gets narrowed SYN-ACK filter
    local name="$1" i n range got
    n="$(nrows)"
    for (( i=1; i<=n; i++ )); do
        range="$(row "$i" 5)"
        got="$(row "$i" 11)"
        check_eq "$name shard $i BPF" "$got" \
            "arp or icmp or icmp6 or (tcp and dst portrange $range and (tcp[13] & 0x12) = 0x12)"
    done
    check_eq "$name one BPF per shard" \
        "$(col 12 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "1"
}

check_broad_bpf() { # $1 = case name; broader all-TCP filter retained when needed
    local name="$1" i n range got
    n="$(nrows)"
    for (( i=1; i<=n; i++ )); do
        range="$(row "$i" 5)"
        got="$(row "$i" 11)"
        check_eq "$name shard $i broad BPF" "$got" \
            "arp or icmp or icmp6 or (tcp and dst portrange $range)"
    done
    check_eq "$name one broad BPF per shard" \
        "$(col 12 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "1"
}

check_plan() { # $1 = name, $2 = expected shard phases, $3 = cpus, $4 = rates, $5 = ranges
    local name="$1" exp_shards="$2" exp_cpus="$3" exp_rates="$4" exp_ranges="$5"
    local n exp_seed
    n="$(printf '%s\n' "$exp_shards" | awk '{ print NF }')"
    check_eq "$name shard count" "$(nrows)" "$n"
    check_eq "$name shard phases" "$(col 2)" "$exp_shards"
    check_eq "$name cpu slices" "$(col 3)" "$exp_cpus"
    check_eq "$name rates" "$(col 4)" "$exp_rates"
    check_eq "$name port ranges" "$(col 5)" "$exp_ranges"
    check_eq "$name retries" "$(col 8 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "2"
    check_eq "$name output format" "$(col 9 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "list"
    check_eq "$name unique output files" "$(col 10 | tr ' ' '\n' | sort -u | grep -c .)" "$n"
    # All shards must carry one identical numeric seed.
    exp_seed="$(row 1 6)"
    case "$exp_seed" in ''|*[!0-9]*) check_eq "$name numeric seed" "$exp_seed" "numeric" ;; esac
    check_eq "$name identical seeds" "$(col 6 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "$exp_seed"
    check_eq "$name one --seed per shard" "$(col 7 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "1"
    check_auto_bpf "$name"
}

# --- Case A: 8 vCPUs -> 4 shards on CPU pairs 0-1..6-7 ---------------------
reset_case; STUB_NPROC=8 run_cli "$WORK/logA.txt" 400000 outA 127.0.0.1 -p80
build_plan
check_plan "A-8vcpu" "1/4 2/4 3/4 4/4" "0-1 2-3 4-5 6-7" \
    "100000 100000 100000 100000" \
    "16384-24575 24576-32767 32768-40959 40960-49151"
check_eq "A-8vcpu rate sum" "$(col 4 | awk '{ for (i=1;i<=NF;i++) s+=$i } END { print s }')" "400000"
check_eq "A-8vcpu merged result lines" "$(wc -l < "$CASE/outA.lst" | tr -d ' ')" "5"
check_eq "A-8vcpu merged result content" \
    "$(sort "$CASE/outA.lst" | tr '\n' '|')" \
    "dup tcp 443 127.0.0.1 1|open tcp 80 127.0.0.1 1234567890|open tcp 80 127.0.0.2 1234567890|open tcp 80 127.0.0.3 1234567890|open tcp 80 127.0.0.4 1234567890|"
check_eq "A-8vcpu shard output files" "$(ls "$CASE"/outA.shard*.lst 2>/dev/null | wc -l | tr -d ' ')" "4"
if grep -q "detected 8 CPU(s) -> 4 shard(s)" "$WORK/logA.txt" && grep -q "shared seed .* for all shards" "$WORK/logA.txt"; then
    echo "PASS A-8vcpu launch summary mentions 4 shards + shared seed"
else
    echo "FAIL A-8vcpu launch summary missing shard/seed lines:" >&2
    sed 's/^/    /' "$WORK/logA.txt" >&2
    FAILURES=$((FAILURES + 1))
fi
if grep -q '^# interface=eth0' "$CASE/outA.netstat.log" && \
   grep -q '^=== start ' "$CASE/outA.netstat.log" && \
   grep -q '^=== final ' "$CASE/outA.netstat.log" && \
   grep -q '^link: iface=eth0 .*rx_dropped=2 .*rx_missed=3 .*tx_dropped=7' "$CASE/outA.netstat.log" && \
   grep -q '^qdisc: summary: qdiscs=1 .*dropped_sum=11 .*overlimits_sum=12 .*requeues_sum=13 .*max_backlog_bytes=4096 .*max_backlog_packets=17 .*root="qdisc fq_codel' "$CASE/outA.netstat.log" && \
   grep -q '^qdisc: nonzero: .*dropped 11' "$CASE/outA.netstat.log" && \
   grep -q '^qdisc: backlog: .*backlog 4096b 17p' "$CASE/outA.netstat.log" && \
   grep -q '^ethtool: .*rx_missed_errors: 22' "$CASE/outA.netstat.log" && \
   grep -q '^ethtool: .*tx_queue_0_drops: 23' "$CASE/outA.netstat.log" && \
   grep -q '^ethtool: .*bw_out_allowance_exceeded: 24' "$CASE/outA.netstat.log" && \
   ! grep -q '^ethtool: .*rx_packets: 80' "$CASE/outA.netstat.log" && \
   ! grep -q '^ethtool: .*rx_fifo_errors: 0' "$CASE/outA.netstat.log"; then
    echo "PASS A-8vcpu network diagnostics log captures link drops/misses, qdisc queue, and driver counters"
else
    echo "FAIL A-8vcpu network diagnostics log missing expected sections" >&2
    sed 's/^/    /' "$CASE/outA.netstat.log" >&2
    FAILURES=$((FAILURES + 1))
fi

# --- Case B: 4 vCPUs -> 2 shards (same layout as before) -------------------
reset_case; STUB_NPROC=4 run_cli "$WORK/logB.txt" 400000 outB 127.0.0.1 -p80
build_plan
check_plan "B-4vcpu" "1/2 2/2" "0-1 2-3" "200000 200000" "16384-32767 32768-49151"

# --- Case C: 16 vCPUs -> 8 shards ------------------------------------------
reset_case; STUB_NPROC=16 run_cli "$WORK/logC.txt" 1600000 outC 127.0.0.1 -p80
build_plan
check_plan "C-16vcpu" "1/8 2/8 3/8 4/8 5/8 6/8 7/8 8/8" \
    "0-1 2-3 4-5 6-7 8-9 10-11 12-13 14-15" \
    "200000 200000 200000 200000 200000 200000 200000 200000" \
    "16384-20479 20480-24575 24576-28671 28672-32767 32768-36863 36864-40959 40960-45055 45056-49151"

# --- Case D: 6 vCPUs -> 3 shards, uneven rate split, 8192-port blocks ------
reset_case; STUB_NPROC=6 run_cli "$WORK/logD.txt" 100000 outD 127.0.0.1 -p80
build_plan
check_plan "D-6vcpu" "1/3 2/3 3/3" "0-1 2-3 4-5" \
    "33334 33333 33333" \
    "16384-24575 24576-32767 32768-40959"
check_eq "D-6vcpu rate sum" "$(col 4 | awk '{ for (i=1;i<=NF;i++) s+=$i } END { print s }')" "100000"

# --- Case E: 5 vCPUs (odd) -> 2 shards, spare CPU goes to shard 1 ----------
reset_case; STUB_NPROC=5 run_cli "$WORK/logE.txt" 100000 outE 127.0.0.1 -p80
build_plan
check_plan "E-5vcpu" "1/2 2/2" "0-2 3-4" "50000 50000" "16384-32767 32768-49151"

# --- Case F: 2 vCPUs -> 1 shard, full rate, whole source-port pool ---------
reset_case; STUB_NPROC=2 run_cli "$WORK/logF.txt" 100000 outF 127.0.0.1 -p80
build_plan
check_eq "F-2vcpu shard count" "$(nrows)" "1"
check_eq "F-2vcpu shard phase" "$(col 2)" "1/1"
check_eq "F-2vcpu cpu slice" "$(col 3)" "0-1"
check_eq "F-2vcpu rate" "$(col 4)" "100000"
check_eq "F-2vcpu port range" "$(col 5)" "16384-49151"
check_eq "F-2vcpu no seed added for single shard" "$(col 7)" "0"
check_eq "F-2vcpu merged result lines" "$(wc -l < "$CASE/outF.lst" | tr -d ' ')" "2"
check_auto_bpf "F-2vcpu"

# --- Case G: 1 vCPU -> 1 shard pinned to CPU 0 -----------------------------
reset_case; STUB_NPROC=1 run_cli "$WORK/logG.txt" 50000 outG 127.0.0.1 -p80
build_plan
check_eq "G-1vcpu shard count" "$(nrows)" "1"
check_eq "G-1vcpu cpu slice" "$(col 3)" "0"
check_eq "G-1vcpu rate" "$(col 4)" "50000"
check_eq "G-1vcpu port range" "$(col 5)" "16384-49151"
check_auto_bpf "G-1vcpu"

# --- Case H: nproc fails -> getconf fallback (8) -> 4 shards --------------
reset_case; STUB_NPROC=FAIL STUB_GETCONF=8 run_cli "$WORK/logH.txt" 800000 outH 127.0.0.1 -p80
build_plan
check_plan "H-getconf-fallback" "1/4 2/4 3/4 4/4" "0-1 2-3 4-5 6-7" \
    "200000 200000 200000 200000" \
    "16384-24575 24576-32767 32768-40959 40960-49151"

# --- Case J: user --seed <n> is respected, not duplicated ------------------
reset_case; STUB_NPROC=8 run_cli "$WORK/logJ.txt" 400000 outJ 127.0.0.1 -p80 --seed 12345
build_plan
check_eq "J-user-seed shard count" "$(nrows)" "4"
check_eq "J-user-seed values" "$(col 6 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "12345"
check_eq "J-user-seed one per shard" "$(col 7 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "1"
check_auto_bpf "J-user-seed"

# --- Case K: user --seed=<n> equals form is respected ----------------------
reset_case; STUB_NPROC=4 run_cli "$WORK/logK.txt" 400000 outK 127.0.0.1 -p80 --seed=777
build_plan
check_eq "K-user-seed-equals values" "$(col 6 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "777"
check_eq "K-user-seed-equals one per shard" "$(col 7 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "1"
check_auto_bpf "K-user-seed-equals"

# --- Case L: MASSCAN_SHARDS=2 override on 8 vCPUs -> 2 shards, 4 CPUs each -
reset_case; STUB_NPROC=8 MASSCAN_SHARDS=2 run_cli "$WORK/logL.txt" 400000 outL 127.0.0.1 -p80
build_plan
check_plan "L-shard-override" "1/2 2/2" "0-3 4-7" "200000 200000" "16384-32767 32768-49151"
if grep -q "MASSCAN_SHARDS override" "$WORK/logL.txt"; then
    echo "PASS L-shard-override note shown"
else
    echo "FAIL L-shard-override note missing" >&2; FAILURES=$((FAILURES + 1))
fi

# --- Case M: 12 vCPUs -> 6 shards, 4096-port blocks, leftover pool unused --
reset_case; STUB_NPROC=12 run_cli "$WORK/logM.txt" 600000 outM 127.0.0.1 -p80
build_plan
check_plan "M-12vcpu" "1/6 2/6 3/6 4/6 5/6 6/6" \
    "0-1 2-3 4-5 6-7 8-9 10-11" \
    "100000 100000 100000 100000 100000 100000" \
    "16384-20479 20480-24575 24576-28671 28672-32767 32768-36863 36864-40959"

# --- Case N: very high CPU count is capped at 64 shards (512-port blocks) --
reset_case; STUB_NPROC=130 run_cli "$WORK/logN.txt" 640000 outN 127.0.0.1 -p80
build_plan
check_eq "N-cap64 shard count" "$(nrows)" "64"
check_eq "N-cap64 first cpu slice (extra CPU)" "$(row 1 3)" "0-2"
check_eq "N-cap64 third cpu slice" "$(row 3 3)" "6-7"
check_eq "N-cap64 last cpu slice" "$(row 64 3)" "128-129"
check_eq "N-cap64 last shard phase" "$(row 64 2)" "64/64"
check_eq "N-cap64 last port range" "$(row 64 5)" "48640-49151"
check_eq "N-cap64 rate sum" "$(col 4 | awk '{ for (i=1;i<=NF;i++) s+=$i } END { print s }')" "640000"
check_eq "N-cap64 first shard BPF" "$(row 1 11)" \
    "arp or icmp or icmp6 or (tcp and dst portrange 16384-16895 and (tcp[13] & 0x12) = 0x12)"
check_eq "N-cap64 last shard BPF" "$(row 64 11)" \
    "arp or icmp or icmp6 or (tcp and dst portrange 48640-49151 and (tcp[13] & 0x12) = 0x12)"

# --- Case P: stale shard files from a previous run are removed -------------
reset_case
printf 'stale tcp 1 127.0.0.1 1\n' > "$CASE/outP.shard7.lst"
STUB_NPROC=4 run_cli "$WORK/logP.txt" 400000 outP 127.0.0.1 -p80
build_plan
check_eq "P-stale-cleanup shard count" "$(nrows)" "2"
if [ -e "$CASE/outP.shard7.lst" ]; then
    echo "FAIL P-stale-cleanup: stale outP.shard7.lst survived" >&2; FAILURES=$((FAILURES + 1))
else
    echo "PASS P-stale-cleanup: stale shard file removed"
fi
check_eq "P-stale-cleanup merged lines" "$(wc -l < "$CASE/outP.lst" | tr -d ' ')" "3"
check_auto_bpf "P-stale-cleanup"

# --- Case Q: user --bpf is respected verbatim, once per shard, no auto filter
reset_case; STUB_NPROC=4 run_cli "$WORK/logQ.txt" 400000 outQ 127.0.0.1 -p80 \
    --bpf "tcp and dst port 80 and host 10.0.0.1"
build_plan
check_eq "Q-custom-bpf shard count" "$(nrows)" "2"
check_eq "Q-custom-bpf shard 1 filter" "$(row 1 11)" "tcp and dst port 80 and host 10.0.0.1"
check_eq "Q-custom-bpf shard 2 filter" "$(row 2 11)" "tcp and dst port 80 and host 10.0.0.1"
check_eq "Q-custom-bpf one per shard" \
    "$(col 12 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "1"
if grep -q "user --bpf supplied" "$WORK/logQ.txt"; then
    echo "PASS Q-custom-bpf launch summary notes user filter"
else
    echo "FAIL Q-custom-bpf launch summary missing user-filter note" >&2; FAILURES=$((FAILURES + 1))
fi
if grep -q "total probes: 1 unique pairs" "$WORK/logQ.txt"; then
    echo "PASS Q-custom-bpf filter text not counted as a scan target"
else
    echo "FAIL Q-custom-bpf filter text distorted total probe count" >&2; FAILURES=$((FAILURES + 1))
fi

# --- Case R: --bpf=<filter> equals form also accepted and not duplicated --
reset_case; STUB_NPROC=4 run_cli "$WORK/logR.txt" 400000 outR 127.0.0.1 -p443 \
    "--bpf=tcp and dst port 443"
build_plan
check_eq "R-custom-bpf-equals shard count" "$(nrows)" "2"
check_eq "R-custom-bpf-equals shard 1 filter" "$(row 1 11)" "tcp and dst port 443"
check_eq "R-custom-bpf-equals one per shard" \
    "$(col 12 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "1"

# --- Case S: VLAN scans stay unfiltered (VLAN tags would not match `tcp`) --
reset_case; STUB_NPROC=4 run_cli "$WORK/logS.txt" 400000 outS 127.0.0.1 -p80 \
    --vlan 100
build_plan
check_eq "S-vlan no auto BPF per shard" \
    "$(col 12 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "0"
if grep -q "automatic per-shard kernel BPF skipped (VLAN-tagged scan)" "$WORK/logS.txt"; then
    echo "PASS S-vlan launch summary explains unfiltered fallback"
else
    echo "FAIL S-vlan launch summary missing unfiltered note" >&2; FAILURES=$((FAILURES + 1))
fi

# --- Case T: non-TCP port prefix (UDP) stays unfiltered for accuracy -------
reset_case; STUB_NPROC=4 run_cli "$WORK/logT.txt" 400000 outT 127.0.0.1 -pU:53
build_plan
check_eq "T-udp no auto BPF per shard" \
    "$(col 12 | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//')" "0"
if grep -q "automatic per-shard kernel BPF skipped (non-TCP port specifier)" "$WORK/logT.txt"; then
    echo "PASS T-udp launch summary explains unfiltered fallback"
else
    echo "FAIL T-udp launch summary missing unfiltered note" >&2; FAILURES=$((FAILURES + 1))
fi

# --- Case U: explicit open-only remains eligible for SYN-ACK narrowing ----
reset_case; STUB_NPROC=4 run_cli "$WORK/logU.txt" 400000 outU 127.0.0.1 -p80 \
    --open-only
build_plan
check_auto_bpf "U-open-only"
if grep -q "open-only TCP scan.*SYN-ACK replies only" "$WORK/logU.txt"; then
    echo "PASS U-open-only launch summary notes kernel SYN-ACK narrowing"
else
    echo "FAIL U-open-only launch summary missing narrowed-filter note" >&2
    FAILURES=$((FAILURES + 1))
fi

# --- Case V: --show closed <value> needs RSTs, so keep the broad filter ---
reset_case; STUB_NPROC=4 run_cli "$WORK/logV.txt" 400000 outV 127.0.0.1 -p80 \
    --show closed
build_plan
check_broad_bpf "V-show-closed"
if grep -q "broad filter because closed-port output requested" "$WORK/logV.txt"; then
    echo "PASS V-show-closed launch summary explains broad fallback"
else
    echo "FAIL V-show-closed launch summary missing broad-fallback note" >&2
    FAILURES=$((FAILURES + 1))
fi

# --- Case W: equals form with closed included also keeps broad filter ------
reset_case; STUB_NPROC=4 run_cli "$WORK/logW.txt" 400000 outW 127.0.0.1 -p80 \
    --output-status=open,closed
build_plan
check_broad_bpf "W-output-status-closed"

# --- Case X: banners need all TCP replies, so keep the broad filter --------
reset_case; STUB_NPROC=4 run_cli "$WORK/logX.txt" 400000 outX 127.0.0.1 -p80 \
    --banners
build_plan
check_broad_bpf "X-banners"
if grep -q "broad filter because banner or protocol-specific TCP handling" "$WORK/logX.txt"; then
    echo "PASS X-banners launch summary explains broad fallback"
else
    echo "FAIL X-banners launch summary missing broad-fallback note" >&2
    FAILURES=$((FAILURES + 1))
fi

# --- Case Y: raw capture/tracing/config also disable the narrowing ---------
reset_case; STUB_NPROC=4 run_cli "$WORK/logY.txt" 400000 outY 127.0.0.1 -p80 \
    --pcap=capture.pcap --packet-trace
build_plan
check_broad_bpf "Y-capture-trace"

# --- Case Z: --show open (without closed) stays narrowed -------------------
reset_case; STUB_NPROC=4 run_cli "$WORK/logZ.txt" 400000 outZ 127.0.0.1 -p80 \
    --show=open
build_plan
check_auto_bpf "Z-show-open"

# --- Case AA: protocol-specific banner options keep the broad filter ------
reset_case; STUB_NPROC=4 run_cli "$WORK/logAA.txt" 400000 outAA 127.0.0.1 -p443 \
    --heartbleed
build_plan
check_broad_bpf "AA-heartbleed"

# --- Case AB: closed-output values are case-insensitive like masscan ------
reset_case; STUB_NPROC=4 run_cli "$WORK/logAB.txt" 400000 outAB 127.0.0.1 -p80 \
    --show CLOSED
build_plan
check_broad_bpf "AB-show-closed-uppercase"

# --- Case AC: attached single-dash config-file option also keeps broad ----
reset_case; STUB_NPROC=4 run_cli "$WORK/logAC.txt" 400000 outAC 127.0.0.1 -p80 \
    -cplan.conf
build_plan
check_broad_bpf "AC-attached-config"

# --- Case AD: periodic diagnostics, interval override, interface override ---
reset_case; STUB_NPROC=2 FAKE_SLEEP=5 MASSCAN_NETSTAT_INTERVAL=1 \
    run_cli "$WORK/logAD.txt" 100000 outAD 127.0.0.1 -p80 --interface eth1
if grep -q '^# interface=eth1' "$CASE/outAD.netstat.log" && \
   grep -q '^=== start .*iface=eth1' "$CASE/outAD.netstat.log" && \
   grep -q '^=== periodic elapsed=[0-9].*iface=eth1 tx_mbps=0.000 rx_mbps=0.000' "$CASE/outAD.netstat.log" && \
   grep -q '^=== final .*iface=eth1' "$CASE/outAD.netstat.log"; then
    echo "PASS AD-periodic network diagnostics honors interval and explicit interface"
else
    echo "FAIL AD-periodic network diagnostics missing periodic/interface entries" >&2
    sed 's/^/    /' "$CASE/outAD.netstat.log" >&2
    FAILURES=$((FAILURES + 1))
fi
if grep -Eq '^\[run-sharded\].*mean [0-9]+, target [^|]+ \| found [0-9]+ \| ETA [0-9:-]+[^|]* \| net tx=0\.0Mbps rx=0\.0Mbps drp=rx0/tx0 miss0 qdrop0 qback=4096B/17p$' "$WORK/logAD.txt"; then
    echo "PASS AD-inline network metrics appear with mean pps on the run progress line"
else
    echo "FAIL AD-inline network metrics missing or malformed on the run progress line" >&2
    grep -n 'run-sharded' "$WORK/logAD.txt" | sed 's/^/    /' >&2 || true
    FAILURES=$((FAILURES + 1))
fi

if [ "$FAILURES" -ne 0 ]; then
    echo "RESULT: $FAILURES shard-plan case(s) FAILED" >&2
    exit 1
fi
echo "RESULT: all shard-plan cases passed"
