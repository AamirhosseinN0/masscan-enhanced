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
# name, total rate, retries; answers are read from stdin and can be piped):
#   ./scripts/run-sharded.sh
# Results stream live into <output>.lst while scanning (2s appends
# by the monitor) and are replaced by the final sorted merge at end.
# Interrupted scan (Ctrl+C/kill/crash)? State in .run-sharded.state;
# next run offers to continue it (results kept) or start a new scan.
# State is cleared only when a scan finishes normally.
# Terminal shows only a progress bar (percent, sent/total wire packets
# including retry repeats, measured + mean pps, found count, ETA); per-hit
# shard chatter goes to <output>.shards.log instead of the terminal.
#
# Optional env: SRC1/SRC2 = routed source IPs per shard (usually you
# only have one routed IP on a VPS - leave unset and port ranges demux),
# MASSCAN_BIN = path to binary (default ./bin/masscan).
set -euo pipefail

BIN="${MASSCAN_BIN:-./bin/masscan}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
# Fall back to the repo-root binary when run from another folder.
if [ -z "${MASSCAN_BIN:-}" ] && [ ! -x "$BIN" ] && [ -x "$REPO_DIR/bin/masscan" ]; then
    BIN="$REPO_DIR/bin/masscan"
fi

# --- resume an interrupted previous scan ---------------------------------
# .run-sharded.state (cwd) is written at scan start and updated by the
# monitor with sent/found progress; it is removed only on normal
# completion. If it is still here at startup, the last scan did not
# finish normally: offer to continue it (saved settings, previous
# results kept and merged in) or to start a new scan. EOF = new scan.
STATE_FILE=".run-sharded.state"
RESUME=0; RESUME_SENT=0; SEED_FILE=""
if [ -f "$STATE_FILE" ]; then
    PREFIX=""; RATE=""; SENT=0; SEEN=0; TOTAL=0; STARTED=0; RETRIES=""; SCANARGS=()
    . "$STATE_FILE" 2>/dev/null || true
    _saved_prefix="${PREFIX:-}"; _saved_rate="${RATE:-}"; _saved_sent="${SENT:-0}"
    _saved_seen="${SEEN:-0}"; _saved_total="${TOTAL:-0}"; _saved_started="${STARTED:-0}"; _saved_retries="${RETRIES:-}"
    if [ -n "$_saved_prefix" ] && [ "${#SCANARGS[@]}" -ge 1 ]; then
        _pct="$(awk -v s="$_saved_sent" -v t="$_saved_total" 'BEGIN{ p=(t>0)? s*100/t : 0; if(p>100)p=100; printf "%d", p }')" || _pct=0
        printf '[-] Previous scan did not finish normally: output=%s.lst found=%s (~%s%% done, started %s). Continue it? [y/N] ' "$_saved_prefix" "$_saved_seen" "$_pct" "$(date -d "@$_saved_started" '+%F %T' 2>/dev/null || echo unknown)"
        _ans=""
        IFS= read -r _ans || _ans=""
        case "$_ans" in
            y|Y|yes|YES)
                RESUME=1; RESUME_SENT="$_saved_sent"
                set -- "$_saved_rate" "$_saved_prefix" "${SCANARGS[@]}"
                ;;
            *)
                echo "[+] starting a new scan (previous state replaced when the new scan starts)"
                ;;
        esac
    fi
    PREFIX=""; RATE=""
fi

# No arguments -> interactive mode: ask for target, ports, output
# name and total rate, then fall through into the normal flow below
# (answers read from stdin; defaults shown in [brackets]).
if [ "$RESUME" = 1 ]; then
    echo "[+] resuming interrupted scan: ${_saved_prefix}.lst (keeping previous results, progress continues)"
elif [ "$#" -eq 0 ]; then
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
    _brf=""
    if [ -f ./best-rate.txt ]; then
        _brf="./best-rate.txt"
    elif [ -n "$REPO_DIR" ] && [ -f "$REPO_DIR/best-rate.txt" ]; then
        _brf="$REPO_DIR/best-rate.txt"
    fi
    if [ -n "$_brf" ]; then
        _v="$(head -n 1 "$_brf" | tr -cd '0-9')"
        [ -n "$_v" ] && RATE_DEF="$_v"
    fi
    printf 'Total rate pps [%s]: ' "$RATE_DEF"
    IFS= read -r RATE_IN || RATE_IN=""
    RATE_IN="$(printf '%s' "$RATE_IN" | tr -cd '0-9')"
    [ -z "$RATE_IN" ] && RATE_IN="$RATE_DEF"

    printf 'Retries per target [2]: '
    IFS= read -r RETRIES_IN || RETRIES_IN=""
    RETRIES_IN="$(printf '%s' "$RETRIES_IN" | tr -cd '0-9')"
    [ -z "$RETRIES_IN" ] && RETRIES_IN="2"
    [ "$RETRIES_IN" -gt 999 ] && RETRIES_IN="999"

    echo "[+] interactive scan: target=$TARGET_IN ports=$PORTS_IN output=${PREFIX_IN}.lst total_rate=$RATE_IN retries=$RETRIES_IN"
    set -- "$RATE_IN" "$PREFIX_IN" "$TARGET_IN" "-p$PORTS_IN" "--retries" "$RETRIES_IN"
elif [ "$#" -lt 3 ]; then
    echo "usage: $0 <total_rate> <output_prefix> <masscan args...>" >&2
    echo "   or run with no arguments for interactive prompts" >&2
    exit 1
fi
RATE=$1; PREFIX=$2; shift 2

# If the target argument is an existing regular file, treat it as a
# masscan -iL target list (one CIDR/range/IP per line). A bare filename
# is searched in the cwd first, then next to this script, then in the
# repo root -- so targets.txt can live beside run-sharded.sh itself.
if [ "$#" -ge 1 ] && [ -f "$1" ]; then
    echo "[+] target list file: $1 (via masscan -iL)"
    set -- -iL "$1" "${@:2}"
elif [ "$#" -ge 1 ]; then
    for _cand in "$SCRIPT_DIR/$1" "$REPO_DIR/$1"; do
        if [ -f "$_cand" ]; then
            echo "[+] target list file: $1 found at $_cand (via masscan -iL)"
            set -- -iL "$_cand" "${@:2}"
            break
        fi
    done
fi

# On resume, keep the interrupted run's results: copy the merged output
# aside as a seed file; it is merged back in at the end (deduplicated).
if [ "$RESUME" = 1 ] && [ -f "${PREFIX}.lst" ]; then
    SEED_FILE="${PREFIX}.seed.lst"
    cp "${PREFIX}.lst" "$SEED_FILE" 2>/dev/null || SEED_FILE=""
    if [ -n "$SEED_FILE" ]; then
        echo "[+] keeping $(wc -l < "$SEED_FILE" 2>/dev/null || echo 0) existing results from the interrupted run (merged at end)"
    fi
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

# --- total probe count (for progress bar / ETA; approximate) ------------
human() {
    awk -v n="${1:-0}" 'BEGIN{ if (n>=1e9) printf "%.2fG", n/1e9; else if (n>=1e6) printf "%.2fM", n/1e6; else if (n>=1e3) printf "%.2fK", n/1e3; else printf "%d", n }'
}
count_ports() {
    awk -v s="$1" 'BEGIN{ n=split(s,a,","); tot=0;
        for (i=1;i<=n;i++){ t=a[i]; sub(/^[A-Za-z]:/,"",t); if (t=="") continue;
            if (t ~ /^-/) { sub(/^-/,"",t); tot+=t }
            else if (t ~ /-$/) { sub(/-$/,"",t); tot+=65536-t }
            else if (t ~ /-/) { split(t,x,"-"); tot+=x[2]-x[1]+1 }
            else tot+=1 }
        printf "%d", tot }'
}
IPS_AWK='{ sub(/#.*/,""); sub(/;.*/,""); for(i=1;i<=NF;i++){ t=$i; gsub(/[\[\]]/,"",t); if(t=="")continue; if(t~/\//){ split(t,a,"/"); bits=(index(a[1],":")?128:32); c=1; for(k=0;k<bits-a[2];k++)c*=2; s+=c } else if(t~/-/ && t~/\./){ split(t,x,"-"); split(x[1],p,"."); split(x[2],q,"."); s+=(q[1]*16777216+q[2]*65536+q[3]*256+q[4])-(p[1]*16777216+p[2]*65536+p[3]*256+p[4])+1 } else s+=1 } } END{ printf "%.0f", s+0 }'
count_ips_text() { printf '%s' "$1" | awk "$IPS_AWK"; }
count_ips_file() { awk "$IPS_AWK" "$1"; }
TOTAL_PORTS=0; TOTAL_IPS=0
_skipnext=0; _portnext=0; _wantfile=0
for tok in "$@"; do
    if [ "$_portnext" = 1 ]; then
        TOTAL_PORTS=$(( TOTAL_PORTS + $(count_ports "$tok") )) || true; _portnext=0; continue
    fi
    if [ "$_wantfile" = 1 ]; then
        if [ -f "$tok" ]; then TOTAL_IPS=$(count_ips_file "$tok"); else echo "[-] warning: target list file not found: $tok" >&2; fi
        _wantfile=0; continue
    fi
    if [ "$_skipnext" = 1 ]; then _skipnext=0; continue; fi
    case "$tok" in
        -p) _portnext=1 ;;
        -p*) TOTAL_PORTS=$(( TOTAL_PORTS + $(count_ports "${tok#-p}") )) || true ;;
        --ports) _portnext=1 ;;
        --ports=*) TOTAL_PORTS=$(( TOTAL_PORTS + $(count_ports "${tok#--ports=}") )) ;;
        -iL) _wantfile=1 ;;
        -iL*) _f="${tok#-iL}"; if [ -n "$_f" ] && [ ! -f "$_f" ]; then echo "[-] warning: target list file not found: $_f" >&2; elif [ -n "$_f" ]; then TOTAL_IPS=$(count_ips_file "$_f"); fi ;;
        --rate|--max-rate|--adapter-port|--adapter-ip|--source-ip|--router-ip|--router-mac|--interface|--wait|--retries|--shard|--seed|--output-format|--output-filename|--excludefile|--exclude|--top-ports|--banners|--nmap-payloads|--http-method|--http-body|--http-url|--spoof-ip|--spoof-mac|--source-mac|--echo-interval|--offset|--ttl|--mtu) _skipnext=1 ;;
        -*=*) : ;;
        -*) : ;;
        *)
            case "$tok" in
                *[.:]*|*/*) TOTAL_IPS=$(awk -v s="$TOTAL_IPS" -v t="$tok" 'BEGIN{ gsub(/[\[\]]/,"",t); if(t~/\//){ split(t,a,"/"); bits=(index(a[1],":")?128:32); c=1; for(k=0;k<bits-a[2];k++)c*=2; s+=c } else if(t~/-/ && t~/\./){ split(t,x,"-"); split(x[1],p,"."); split(x[2],q,"."); s+=(q[1]*16777216+q[2]*65536+q[3]*256+q[4])-(p[1]*16777216+p[2]*65536+p[3]*256+p[4])+1 } else s+=1; printf "%.0f", s }') ;;
            esac
            ;;
    esac
done
[ "$TOTAL_PORTS" -gt 0 ] || TOTAL_PORTS=65535
TOTAL_PROBES="$(awk -v a="$TOTAL_IPS" -v b="$TOTAL_PORTS" 'BEGIN{ printf "%.0f", a*b }')"

# Effective retries: built-in default 2 (see launches below), overridden
# by the LAST --retries/--retry/--max-retries in the scan args (masscan
# also takes the last value). Wire packets = pairs x (1 + retries):
# masscan sends every pair 1+retries times (src/main.c range logic).
EFF_RETRIES=2
if [ "$RESUME" = 1 ] && [ -n "${_saved_retries:-}" ]; then EFF_RETRIES="$_saved_retries"; fi
_rnext=0
for tok in "$@"; do
    if [ "$_rnext" = 1 ]; then
        case "$tok" in
            ''|*[!0-9]*) : ;;
            *) EFF_RETRIES="$tok" ;;
        esac
        _rnext=0; continue
    fi
    case "$tok" in
        --retries|--retry|--max-retries|--max-retry) _rnext=1 ;;
        --retries=*|--retry=*|--max-retries=*|--max-retry=*) EFF_RETRIES="${tok#*=}" ;;
    esac
done
case "$EFF_RETRIES" in ''|*[!0-9]*) EFF_RETRIES=2 ;; esac
[ "$EFF_RETRIES" -gt 999 ] && EFF_RETRIES=999
TOTAL_WIRE="$(awk -v a="$TOTAL_PROBES" -v r="$EFF_RETRIES" 'BEGIN{ printf "%.0f", a*(1+r) }')"

IFACE_DET="$(ip route show default 2>/dev/null | awk '{print $5; exit}')" || true
IFACE_DET="${IFACE_DET:-eth0}"
tx_now() { ip -s link show dev "$IFACE_DET" 2>/dev/null | awk '/TX:/{getline; print $2; exit}'; }
TX_START="$(tx_now)" || true

echo "[+] shard 1/2: cpus=$C1 rate=$RATE1 src-ports=16384-32767 -> ${PREFIX}.shard1.lst"
echo "[+] shard 2/2: cpus=$C2 rate=$RATE2 src-ports=32768-49151 -> ${PREFIX}.shard2.lst"
if [ -n "${TOTAL_PROBES:-}" ] && [ "${TOTAL_PROBES:-0}" != "0" ]; then
    echo "[+] total probes: $(human "$TOTAL_PROBES") unique pairs ($TOTAL_IPS IPs x $TOTAL_PORTS ports) x $((EFF_RETRIES + 1)) attempts (retries=$EFF_RETRIES) = $(human "$TOTAL_WIRE") packets on wire -- progress/ETA in monitor below"
fi
# If a previous run on this machine already found the AF_PACKET TX ring
# broken (kernel silently drops ring frames; masscan logs "TX ring
# disabled" via its ARP self-heal or submit fallback), skip the ring
# from the start: avoids the ~11s ARP timeout + self-heal detour on
# every (re)start, which looks like a hang/death on long resumed scans.
# Checked BEFORE the shards.log truncation below wipes the evidence.
if [ -z "${MASSCAN_NO_TXRING:-}" ] && grep -lq "TX ring disabled" -- *.shards.log 2>/dev/null; then
    export MASSCAN_NO_TXRING=1
    echo "[+] prior run shows the TX ring is broken on this kernel -- using libpcap TX directly (MASSCAN_NO_TXRING=1; no ARP timeout wait)"
fi
: > "${PREFIX}.lst" 2>/dev/null || true        # live-merged results start clean
: > "${PREFIX}.shards.log" 2>/dev/null || true # shard chatter goes here; terminal stays clean

if [ ! -x "$BIN" ] && ! command -v "$BIN" >/dev/null 2>&1; then
    echo "[-] masscan binary not found or not executable: $BIN" >&2
    echo "    Run this script from the masscan-enhanced folder (where ./bin/masscan exists)." >&2
    exit 1
fi
shard_dead() { # bash reaps dead background jobs, so a gone /proc entry also means dead
    local st
    kill -0 "$1" 2>/dev/null || return 0
    [ -d "/proc/$1" ] || return 0
    st="$(awk '{print $3}' "/proc/$1/stat" 2>/dev/null)"
    [ -z "$st" ] || [ "$st" = "Z" ]
}

# --- resume state helpers -------------------------------------------------
SCANARGS_STR=""
for _a in "$@"; do SCANARGS_STR+=" $(printf '%q' "$_a")"; done
write_state() { # $1=sent-so-far $2=found-so-far; atomic via tmp+mv
    {
        printf 'PREFIX=%q\n' "$PREFIX"
        printf 'RATE=%q\n' "$RATE"
        printf 'STARTED=%q\n' "${STATE_STARTED:-0}"
        printf 'SENT=%q\n' "${1:-0}"
        printf 'SEEN=%q\n' "${2:-0}"
        printf 'TOTAL=%q\n' "${TOTAL_WIRE:-0}"
        printf 'RETRIES=%q\n' "${EFF_RETRIES:-2}"
        printf 'SCANARGS=(%s)\n' "$SCANARGS_STR"
    } > "$STATE_FILE.tmp" 2>/dev/null && mv "$STATE_FILE.tmp" "$STATE_FILE" 2>/dev/null
}
do_merge() { # sorted-union merge of shard outputs (+ seed on resume)
    _mi=("${PREFIX}.shard1.lst" "${PREFIX}.shard2.lst")
    if [ -n "${SEED_FILE:-}" ] && [ -f "$SEED_FILE" ]; then
        _mi=("$SEED_FILE" "${_mi[@]}")
    fi
    sort -u "${_mi[@]}" > "${PREFIX}.lst" 2>/dev/null || true
}
handle_interrupt() { # Ctrl+C / SIGTERM: stop shards, save partials, keep state
    set +e
    trap - INT TERM
    echo ""
    echo "[-] interrupted -- stopping shards and saving partial results..."
    kill "${PID1:-}" "${PID2:-}" 2>/dev/null || true
    [ -n "${PID1:-}" ] && wait "$PID1" 2>/dev/null
    [ -n "${PID2:-}" ] && wait "$PID2" 2>/dev/null
    [ -n "${MONITOR_PID:-}" ] && kill "$MONITOR_PID" 2>/dev/null
    rm -f "${PREFIX}.chunk.tmp" 2>/dev/null || true
    do_merge
    echo "[+] partial results saved: $(wc -l < "${PREFIX}.lst" 2>/dev/null || echo 0) unique results in ${PREFIX}.lst"
    echo "[+] unfinished scan state saved -- run this script again and choose to continue, or start a new scan"
    exit 130
}
STATE_STARTED="$(date +%s)"
write_state "$RESUME_SENT" 0 || true

$TASKSET $C1 "$BIN" \
    --shard 1/2 --rate "$RATE1" --adapter-port 16384-32767 \
    --retries "$EFF_RETRIES" --output-format list \
    --output-filename "${PREFIX}.shard1.lst" \
    "${SRCARGS1[@]}" "$@" >> "${PREFIX}.shards.log" 2>&1 &
PID1=$!

$TASKSET $C2 "$BIN" \
    --shard 2/2 --rate "$RATE2" --adapter-port 32768-49151 \
    --retries "$EFF_RETRIES" --output-format list \
    --output-filename "${PREFIX}.shard2.lst" \
    "${SRCARGS2[@]}" "$@" >> "${PREFIX}.shards.log" 2>&1 &
PID2=$!
echo "[+] shards started (pids $PID1, $PID2); shard output: ${PREFIX}.shards.log"
sleep 2
if shard_dead "$PID1" || shard_dead "$PID2"; then
    echo "[-] a shard exited immediately -- last lines of ${PREFIX}.shards.log:" >&2
    tail -n 15 "${PREFIX}.shards.log" 2>/dev/null || true
fi

# --- combined-speed monitor + live streaming + progress/ETA -------------
# Samples the NIC TX counter every 2s: prints progress bar (sent/total
# probes from the counter delta since launch), instantaneous and
# smoothed-mean pps, live found count, and ETA from the mean rate.
# Also streams new shard results into ${PREFIX}.lst during the scan
# (finally replaced by a sorted unique merge when both shards finish).
(
    set +e   # monitor must never die on a failed sample or append
    prev="$(tx_now)"; prevns="$(date +%s%N)"
    off1=0; off2=0; seen=0
    CHUNK="${PREFIX}.chunk.tmp"
    tx0="${TX_START:-}"; mean_rate=0; total="${TOTAL_WIRE:-0}"; resume_sent="${RESUME_SENT:-0}"; total=$(( total + resume_sent ))
    dead1=0; dead2=0; prev_dsent=0; hist=()
    while kill -0 "$PID1" 2>/dev/null || kill -0 "$PID2" 2>/dev/null; do
        if [ "$dead1" = 0 ] && shard_dead "$PID1"; then
            dead1=1; echo "[-] shard 1 exited early -- other shard continues; found results are kept and resume state is saved"
        fi
        if [ "$dead2" = 0 ] && shard_dead "$PID2"; then
            dead2=1; echo "[-] shard 2 exited early -- other shard continues; found results are kept and resume state is saved"
        fi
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
            inst=$(( (cur - prev) / dt ))
            [ "$inst" -lt 0 ] && inst=0
            # Mean over a sliding window of the last 15 samples (30s)
            # instead of a fast 7:3 EMA: on a fluctuating link the old
            # mean whipsawed with every burst/dip and took the ETA with
            # it. The window mean settles near the true average while
            # still adapting fully within ~30s of a real rate change.
            hist+=("$inst")
            if [ "${#hist[@]}" -gt 15 ]; then hist=("${hist[@]:1}"); fi
            mean_rate=0
            for _h in "${hist[@]}"; do mean_rate=$(( mean_rate + _h )); done
            mean_rate=$(( mean_rate / ${#hist[@]} ))
            sent="$resume_sent"
            [ -n "${tx0:-}" ] && sent=$(( resume_sent + cur - tx0 ))
            [ "$sent" -lt 0 ] && sent=0
            # Authoritative percent from masscan's own status ("N% done" in
            # shards.log; last line of each shard averaged). The NIC counter
            # alone under-reads: qdisc/queue drops the driver never counts
            # (masscan still counts the attempt) and script-counted pairs
            # can exceed masscan's merged-range union -- either froze the
            # bar near 88% after masscan had finished sending. masscan's
            # own counter counts every attempt and reaches 100% at TX end.
            # Falls back to the NIC-based sent when no status is parseable.
            dsent="$sent"; mpct=""
            if [ -f "${PREFIX}.shards.log" ]; then
                mpct="$(tail -c 65536 "${PREFIX}.shards.log" 2>/dev/null | tr '\r' '\n' | grep -oE '[0-9]+\.[0-9]+% done' | tail -n 2 | sed 's/% done//' | awk '{s+=$1; n++} END{if(n>0) printf "%.2f", s/n}')" || mpct=""
            fi
            case "$mpct" in ''|*[!0-9.]*) mpct="" ;; esac
            if [ -n "$mpct" ] && [ -n "${TOTAL_WIRE:-0}" ] && [ "${TOTAL_WIRE:-0}" != "0" ]; then
                dsent="$(awk -v rs="$resume_sent" -v m="$mpct" -v w="${TOTAL_WIRE:-0}" 'BEGIN{ printf "%.0f", rs + w*m/100 }')"
            fi
            # Never let the status-based value undercut the NIC counter
            # (masscan prints 0.00% during startup/ARP resolve, which
            # snapped the display back to 0 after the NIC count had
            # already climbed), and never decrease between samples.
            if [ "$dsent" -lt "$sent" ] 2>/dev/null; then dsent="$sent"; fi
            if [ "$dsent" -lt "$prev_dsent" ] 2>/dev/null; then dsent="$prev_dsent"; fi
            prev_dsent="$dsent"
            pct=0; bar="--------------------"; eta="--:--:--"; tot_s="?"; waitnote=""
            if [ -n "${total:-}" ] && [ "${total:-0}" != "0" ]; then
                pct="$(awk -v s="$dsent" -v t="$total" 'BEGIN{ p=(t>0)? s*100/t : 0; if(p>100)p=100; printf "%d", p }')"
                filled=$(( pct * 20 / 100 ))
                bar="$(printf '%-20s' "$(printf '%*s' "$filled" '' | tr ' ' '#')" | tr ' ' '-')"
                if [ "$mean_rate" -gt 0 ]; then
                    eta="$(awk -v s="$dsent" -v t="$total" -v r="$mean_rate" 'BEGIN{ rem=(t>s)?t-s:0; e=int(rem/r); printf "%02d:%02d:%02d", int(e/3600), int(e%3600/60), e%60 }')"
                fi
                tot_s="$(human "$total")"
                if [ "$pct" -ge 100 ]; then
                    eta="--:--:--"; waitnote=" | sending done -- waiting for late replies"
                fi
            fi
            echo "[run-sharded] [$bar] ${pct}% | sent $(human "$dsent")/$tot_s | $inst pps (mean $mean_rate, target $RATE) | found $seen | ETA $eta$waitnote"
            write_state "$dsent" "$seen" || true
        fi
        prev="$cur"; prevns="$ns"
    done
    rm -f "$CHUNK" 2>/dev/null || true
) &
MONITOR_PID=$!
trap handle_interrupt INT TERM

RC1=0; wait "$PID1" || RC1=$?
RC2=0; wait "$PID2" || RC2=$?
kill "$MONITOR_PID" 2>/dev/null || true
rm -f "${PREFIX}.chunk.tmp" 2>/dev/null || true

# Print shard-log highlights (failures / ring self-heal) kept off the terminal.
if [ -s "${PREFIX}.shards.log" ]; then
    _hl="$(grep -iE 'fail|error|disabled|timed out|failed' "${PREFIX}.shards.log" 2>/dev/null | head -5)" || true
    [ -n "$_hl" ] && printf '%s\n' "$_hl"
fi
if [ "$RC1" != "0" ] || [ "$RC2" != "0" ]; then
    echo "[-] shard(s) exited with error (rc1=$RC1 rc2=$RC2) -- last lines of ${PREFIX}.shards.log:" >&2
    tail -n 15 "${PREFIX}.shards.log" 2>/dev/null || true
fi
echo "[+] shard log (full): ${PREFIX}.shards.log"

# Shards cover disjoint targets; a sorted union is a valid result file.
# (On resume, previous partial results are merged in from the seed file.)
do_merge
if [ "$RC1" = "0" ] && [ "$RC2" = "0" ]; then
    rm -f "$STATE_FILE" "$STATE_FILE.tmp" "${SEED_FILE:-/nonexistent}" 2>/dev/null || true
    echo "[+] scan finished normally -- resume state cleared"
else
    echo "[+] scan did not finish normally -- resume state kept (run again and choose to continue)"
fi
echo "[+] done (rc1=$RC1 rc2=$RC2): $(wc -l < "${PREFIX}.lst" 2>/dev/null || echo 0) unique results in ${PREFIX}.lst"
