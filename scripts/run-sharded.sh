#!/usr/bin/env bash
# Run masscan sharded across all detected CPUs: one 2-thread process
# (1 TX + 1 RX) per CPU pair.
#
# Stock masscan uses exactly 2 threads per process no matter how many
# cores exist. The script detects the usable CPU count and starts N/2
# shards (8 vCPUs -> 4 shards, 16 -> 8; at least 1, capped at 64), each
# pinned with taskset to its own contiguous CPU slice, with --shard i/N
# and a share of the total rate. All shards share one --seed so their
# BlackRock permutations line up and cover disjoint work. Demultiplexing:
# each shard gets a disjoint power-of-two --adapter-port range, and
# masscan's SYN cookie verification already drops the other shards'
# responses.
#
# TCP-only scope: this launcher and its automatic capture filter are for
# TCP port scans. For the default open-only TCP scan (-p..., no banners)
# each shard gets a narrowed kernel/libpcap BPF filter:
#   arp or icmp or icmp6 or (tcp and dst portrange <shard src-ports>
#                            and (tcp[13] & 0x12) = 0x12)
# so only SYN-ACK replies enter userspace and closed-port RSTs are dropped
# in the kernel. ARP/NDP still work. Modes that need closed-port or banner
# TCP traffic automatically keep the broader all-TCP port-range filter:
#   arp or icmp or icmp6 or (tcp and dst portrange <shard src-ports>)
# A user-supplied --bpf is passed unchanged and no automatic filter is
# added. Non-TCP scan options/port prefixes, VLAN-tagged scans, and custom
# --bpf deliberately fall back to unfiltered capture so the script cannot
# filter out valid replies.
#
# CPU count: nproc (respects affinity/cgroup limits) -> getconf
# _NPROCESSORS_ONLN -> /proc/cpuinfo -> 1. Optional MASSCAN_SHARDS
# overrides the shard count (clamped to 1..min(64, CPUs)).
#
# Usage:
#   ./scripts/run-sharded.sh <total_rate> <output_prefix> <masscan args...>
# Example:
#   ./scripts/run-sharded.sh 400000 results 10.0.0.0/8 -p80,443
# Ports from file (a long typed/pasted port list truncates at the prompt):
# four port lists ship in this scripts folder -- masscan_ports_tcp_part1.txt,
# masscan_ports_tcp_part2.txt, masscan_livehost_tcp_part1.txt and
# masscan_livehost_tcp_part2.txt -- and any of them placed in scripts/ is
# detected. Interactively you get a numbered menu (1..4 in that order) to
# select one file, or: blank (all detected), part1/part2, live1/live2,
# parts (ports pair), livehost (livehost pair), all (every detected),
# @<path> -- plus a Custom entry (next menu number, or `custom`): paste
# your own ports over multiple lines (one per line, commas, ranges ok)
# or give a file as the single paste line (@path), then confirm the
# parsed unique-port count shown. CLI: --ports-file <path>, --ports-file=<path>, -p@<path>,
# -p @<path>, -p part1/live2/... . File format: comma/whitespace
# separated singletons and a-b ranges, '#' comments ok; duplicates and
# overlaps between parts are merged, sorted, and compressed to ranges:
#   ./scripts/run-sharded.sh 400000 results targets.txt \
#       --ports-file masscan_ports_tcp_part1.txt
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
# Optional env: SRC1..SRCN = routed source IPs per shard (usually you
# only have one routed IP on a VPS - leave unset and port ranges demux),
# MASSCAN_BIN = path to binary (default ./bin/masscan),
# MASSCAN_AUTO_BUILD = 1 rebuilds bin/masscan via scripts/build-vps.sh
#   first when pulled source is newer than the binary (default: warn only),
# MASSCAN_SHARDS = shard count override (default = detected CPUs / 2).
# MASSCAN_LOSS_AUDIT = 0 disables softnet/steal sampling, cumulative drop
#   totals and the end-of-scan loss-audit verdict (default: on).
set -euo pipefail

BIN="${MASSCAN_BIN:-./bin/masscan}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
# Fall back to the repo-root binary when run from another folder.
if [ -z "${MASSCAN_BIN:-}" ] && [ ! -x "$BIN" ] && [ -x "$REPO_DIR/bin/masscan" ]; then
    BIN="$REPO_DIR/bin/masscan"
fi

# --- stale-binary guard ---------------------------------------------------
# `git pull` updates SOURCE, not the compiled binary (Linux builds use
# -march=native, so the binary must be rebuilt on this machine anyway).
# If any src/*.c|h or the Makefile is newer than $REPO_DIR/bin/masscan,
# the scan would silently run the OLD binary: warn loudly. With
# MASSCAN_AUTO_BUILD=1, rebuild first via scripts/build-vps.sh.
if [ -e "$REPO_DIR/bin/masscan" ] && [ -d "$REPO_DIR/src" ]; then
    _bin_abs="$(cd "$(dirname "$REPO_DIR/bin/masscan")" 2>/dev/null && pwd)/$(basename -- "$REPO_DIR/bin/masscan")"
    case "$BIN" in
        /*) _run_abs="$BIN" ;;
        *)  _run_abs="$(pwd)/${BIN#./}" ;;
    esac
    if [ "$_run_abs" = "$_bin_abs" ]; then
        _newer="$(find "$REPO_DIR/src" "$REPO_DIR/Makefile" -type f \( -name '*.c' -o -name '*.h' -o -name 'Makefile' \) -newer "$REPO_DIR/bin/masscan" -print -quit 2>/dev/null || true)"
        if [ -n "$_newer" ]; then
            echo "[!] WARNING: bin/masscan is OLDER than ${_newer#$REPO_DIR/}" >&2
            echo "[!] You pulled new source without rebuilding - this scan would run the OLD binary." >&2
            echo "[!] Rebuild with:  (cd \"$REPO_DIR\" && ./scripts/build-vps.sh)" >&2
            if [ "${MASSCAN_AUTO_BUILD:-0}" = "1" ]; then
                echo "[!] MASSCAN_AUTO_BUILD=1: rebuilding now..." >&2
                (cd "$REPO_DIR" && ./scripts/build-vps.sh) || { echo "[!] rebuild failed; aborting" >&2; exit 1; }
            fi
        fi
        unset _newer
    fi
    unset _bin_abs _run_abs
fi

# --- ports from file: masscan_ports_tcp_part1.txt / part2.txt -------------
# Typing/pasting thousands of ports truncates (prompt line limits, argv
# length), so when the part files sit next to this script (scripts/), the
# ports are imported from them. Accepted references: part1, part2, parts
# (= every detected part file), all, all-parts, or a file path (searched
# as given, then in the scripts folder, then in the repo root). File
# format: comma/whitespace separated singletons and a-b ranges, '#'
# comments to end of line; an optional T: prefix per token is stripped.
# CRLF line endings and a UTF-8 BOM are tolerated (Windows-made files).
# Imported ports are deduplicated, sorted, and compressed to ranges
# (e.g. 6483 singletons -> a ~7 KB -p spec instead of a ~32 KB one).
PORTS_PART1="masscan_ports_tcp_part1.txt"
PORTS_PART2="masscan_ports_tcp_part2.txt"
LIVEHOST_PART1="masscan_livehost_tcp_part1.txt"
LIVEHOST_PART2="masscan_livehost_tcp_part2.txt"
# Catalogue order = interactive menu order (numbers assigned to detected
# files only, in this order).
PORT_FILE_CATALOGUE=("$PORTS_PART1" "$PORTS_PART2" "$LIVEHOST_PART1" "$LIVEHOST_PART2")

resolve_port_file() { # $1 = name/path -> echo first existing path, or return 1
    local _p="${1:-}" _cand
    [ -n "$_p" ] || return 1
    for _cand in "$_p" "$SCRIPT_DIR/$(basename -- "$_p")" "$REPO_DIR/$(basename -- "$_p")" "$SCRIPT_DIR/$_p" "$REPO_DIR/$_p"; do
        if [ -f "$_cand" ]; then printf '%s\n' "$_cand"; return 0; fi
    done
    return 1
}

resolve_ports_ref() { # $1 = keyword|path -> paths, one per line
    # Keywords: part1/part2 = ports halves, live1/live2 = livehost halves,
    # parts|ports = both ports files, livehost|live|liveparts = both
    # livehost files, all|all-parts = every detected catalogue file.
    local _found=0 _f
    case "$1" in
        part1) resolve_port_file "$PORTS_PART1" ;;
        part2) resolve_port_file "$PORTS_PART2" ;;
        live1|livehost1) resolve_port_file "$LIVEHOST_PART1" ;;
        live2|livehost2) resolve_port_file "$LIVEHOST_PART2" ;;
        parts|ports)
            for _f in "$PORTS_PART1" "$PORTS_PART2"; do
                if resolve_port_file "$_f"; then _found=1; fi
            done
            [ "$_found" = 1 ] ;;
        livehost|live|liveparts)
            for _f in "$LIVEHOST_PART1" "$LIVEHOST_PART2"; do
                if resolve_port_file "$_f"; then _found=1; fi
            done
            [ "$_found" = 1 ] ;;
        all|all-parts|everything)
            for _f in "${PORT_FILE_CATALOGUE[@]}"; do
                if resolve_port_file "$_f"; then _found=1; fi
            done
            [ "$_found" = 1 ] ;;
        *)
            resolve_port_file "$1" ;;
    esac
}

detect_port_files() { # echo detected catalogue paths, in menu order
    local _f
    for _f in "${PORT_FILE_CATALOGUE[@]}"; do
        resolve_port_file "$_f" || true
    done
}

ports_spec_from_sources() { # sources: @<file> or literal spec -> normalized -p spec
    {
        local _s
        for _s in "$@"; do
            case "$_s" in
                @*) cat -- "${_s#@}" ;;
                *) printf '%s\n' "$_s" ;;
            esac
        done
    } | awk '
        {
            # Tokenize explicitly with split(): relying on $0 re-splitting
            # after sub/gsub is not portable across awks, and a CR from
            # CRLF (Windows-made) files would glue to the last token of
            # the line ("2411\r" -> invalid port token) under Linux awk.
            # [:space:] includes CR, so CRLF files parse cleanly.
            line = $0
            sub(/#.*/, "", line)
            ntok = split(line, parts, /[,;[:space:]]+/)
            for (i=1; i<=ntok; i++) {
                tok = parts[i]
                if (tok == "") continue
                # Strip a UTF-8 BOM clinging to a token (start of any
                # imported file). Valid tokens start with a digit or T:.
                while (tok != "" && substr(tok,1,1) !~ /[0-9A-Za-z]/) tok = substr(tok, 2)
                if (tok == "") continue
                if (tok ~ /^[A-Za-z]:/) {
                    p=substr(tok,1,1)
                    if (p!="T" && p!="t") { print "[-] unsupported protocol-prefixed port token: " tok > "/dev/stderr"; bad=1; continue }
                    tok=substr(tok,3)
                }
                if (tok ~ /^[0-9]+$/) { lo=hi=tok+0 }
                else if (tok ~ /^[0-9]+-[0-9]+$/) { split(tok,a,"-"); lo=a[1]+0; hi=a[2]+0 }
                else { print "[-] invalid port token: " tok > "/dev/stderr"; bad=1; continue }
                if (lo<1 || hi>65535 || lo>hi) { print "[-] port out of range: " tok > "/dev/stderr"; bad=1; continue }
                for (pnum=lo; pnum<=hi; pnum++) print pnum
            }
        }
        END { if (bad) exit 1 }
    ' | sort -n -u | awk '
        function emit() { printf "%s%s", (started ? "," : ""), (lo==prev ? lo : lo "-" prev); started=1 }
        NF==0 { next }
        count==0 { lo=prev=$1+0; count=1; next }
        { p=$1+0; if (p==prev+1) { prev=p; next } emit(); lo=prev=p }
        END { if (count) { emit(); printf "\n" } }
    '
}

spec_port_count() { # $1 = normalized spec -> expanded port count
    printf '%s' "$1" | awk -F, '{ for (i=1; i<=NF; i++) { if ($i=="") continue; split($i,a,"-"); c += (a[2]=="" ? 1 : a[2]-a[1]+1) } } END { print c+0 }'
}

_pf_sources=()
add_ports_ref() { # $1 = part1|part2|parts|all|all-parts|<path>; appends "@path" to _pf_sources
    local _ref="$1" _resolved _f
    _resolved="$(resolve_ports_ref "$_ref")" || {
        echo "[-] ports file not found: $_ref (looked in ./, $SCRIPT_DIR/, $REPO_DIR/)" >&2; return 1; }
    while IFS= read -r _f; do [ -n "$_f" ] && _pf_sources+=("@$_f"); done <<< "$_resolved"
}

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

    PORTS_LABEL=""
    _detected_ports="$(detect_port_files)"
    _detected_count=0
    if [ -n "$_detected_ports" ]; then
        _detected_count="$(printf '%s\n' "$_detected_ports" | grep -c .)"
    fi
    while :; do
        if [ -n "$_detected_ports" ]; then
            printf '[+] detected port file(s) -- enter its number, a keyword, or press Enter for ALL detected:\n'
            _menu_i=1
            while IFS= read -r _df; do
                if [ -n "$_df" ]; then printf '  %d) %s\n' "$_menu_i" "$_df"; _menu_i=$((_menu_i + 1)); fi
            done <<< "$_detected_ports"
            printf '  %d) Custom ports (paste your own ports, or enter a file)\n' "$((_detected_count + 1))"
            printf '     keywords: part1/part2 (ports), live1/live2 (livehost), parts/livehost (pairs), all (every file), custom, @path; or type ports manually (a number above %s counts as a literal port)\n' "$((_detected_count + 1))"
            printf 'Ports [Enter=all %s detected]: ' "$_detected_count"
        else
            printf 'Ports (e.g. 80,443 / 1-1000 / custom for pasted ports / 1-65535=all ports) [80,443]: '
        fi
        IFS= read -r PORTS_IN || PORTS_IN=""
        PORTS_IN="$(printf '%s' "$PORTS_IN" | tr -d ' \t\r')"
        _want_import=""; _want_custom=""
        case "$PORTS_IN" in
            '')
                if [ -n "$_detected_ports" ]; then _want_import="all"; else PORTS_IN="80,443"; fi ;;
            custom|c) _want_custom=1 ;;
            part1|part2|parts|ports|live1|live2|livehost1|livehost2|livehost|live|liveparts|all|all-parts)
                _want_import="$PORTS_IN" ;;
            @*) _want_import="${PORTS_IN#@}" ;;
            *[!0-9]*) : ;; # literal ports as typed (e.g. 80,443 / 1-1000)
            *)
                # Pure number: 1..detected-count selects that menu file,
                # detected-count+1 selects Custom; larger stays literal.
                _sel_num=$((10#$PORTS_IN))
                if [ -n "$_detected_ports" ] && [ "$_sel_num" -ge 1 ] && [ "$_sel_num" -le "$_detected_count" ]; then
                    _want_import="$(printf '%s\n' "$_detected_ports" | sed -n "${_sel_num}p")"
                elif [ -n "$_detected_ports" ] && [ "$_sel_num" -eq $((_detected_count + 1)) ]; then
                    _want_custom=1
                fi
                ;;
        esac
        if [ -n "$_want_custom" ]; then
            printf '[+] Custom ports: paste ports (commas, spaces, ranges like 8000-8010, one per line, # comments ok),\n'
            printf '    or enter ONE line naming a file: @path/to/ports.txt (one per line, comma list, or ranges; CRLF ok).\n'
            printf '    Finish with an EMPTY line.\n'
            _custom_lines=()
            _cline=""
            while IFS= read -r _cline || [ -n "${_cline:-}" ]; do
                [ -z "$_cline" ] && break
                _custom_lines+=("$_cline")
                _cline=""
            done
            if [ "${#_custom_lines[@]}" -eq 0 ]; then
                echo "[-] no custom ports entered -- choose ports again" >&2
                continue
            fi
            _custom_sources=(); _custom_via=""
            if [ "${#_custom_lines[@]}" -eq 1 ]; then
                _only="$(printf '%s' "${_custom_lines[0]}" | tr -d ' \t\r')"
                case "$_only" in
                    @*)
                        _custom_ref="${_only#@}"
                        _resolved="$(resolve_port_file "$_custom_ref")" || _resolved=""
                        if [ -n "$_resolved" ]; then
                            _custom_sources=("@$_resolved"); _custom_via="file $_resolved"
                        else
                            echo "[-] custom ports file not found: $_custom_ref (looked in ./, $SCRIPT_DIR/, $REPO_DIR/)" >&2
                        fi
                        ;;
                    *)
                        if _resolved="$(resolve_port_file "$_only")"; then
                            _custom_sources=("@$_resolved"); _custom_via="file $_resolved"
                        fi
                        ;;
                esac
                if [ "${#_custom_sources[@]}" -eq 0 ] && [ "${_only#@}" != "$_only" ]; then
                    continue
                fi
            fi
            if [ "${#_custom_sources[@]}" -eq 0 ]; then
                _custom_sources=("${_custom_lines[@]}"); _custom_via="pasted ports"
            fi
            PORTS_IN="$(ports_spec_from_sources "${_custom_sources[@]}")" || {
                echo "[-] could not parse custom ports (see errors above) -- choose ports again" >&2; continue; }
            if [ -z "$PORTS_IN" ]; then
                echo "[-] no ports found in custom input -- choose ports again" >&2; continue
            fi
            _nports="$(spec_port_count "$PORTS_IN")"
            _firstlast="$(printf '%s' "$PORTS_IN" | awk -F, '{ split($1,a,"-"); split($NF,b,"-"); last=(b[2]=="" ? b[1] : b[2]); if (a[1]==last) print a[1]; else printf "%s-%s", a[1], last }')"
            printf '[+] custom ports (%s): %s unique ports (ports %s)\n' "$_custom_via" "$_nports" "$_firstlast"
            printf 'Use these %s ports? [Y/n]: ' "$_nports"
            IFS= read -r _confirm || _confirm=""
            _confirm="$(printf '%s' "$_confirm" | tr -d ' \t\r' | tr '[:upper:]' '[:lower:]')"
            case "$_confirm" in
                ''|y|yes) ;;
                *) echo "[-] custom ports discarded -- choose ports again"; continue ;;
            esac
            PORTS_LABEL="custom ($_custom_via, $_nports ports)"
            echo "[+] using custom ports: $_nports unique ports"
            break
        fi
        if [ -n "$_want_import" ]; then
            _resolved_ports="$(resolve_ports_ref "$_want_import")" || {
                echo "[-] ports file not found: $_want_import (looked in ./, $SCRIPT_DIR/, $REPO_DIR/)" >&2; exit 1; }
            _pf_sources=()
            while IFS= read -r _pf; do [ -n "$_pf" ] && _pf_sources+=("@$_pf"); done <<< "$_resolved_ports"
            PORTS_IN="$(ports_spec_from_sources "${_pf_sources[@]}")" || {
                echo "[-] failed to import ports from: $(printf '%s' "$_resolved_ports" | tr '\n' ' ')" >&2; exit 1; }
            [ -n "$PORTS_IN" ] || { echo "[-] no ports found in port file(s): $(printf '%s' "$_resolved_ports" | tr '\n' ' ')" >&2; exit 1; }
            _nports="$(spec_port_count "$PORTS_IN")"
            PORTS_LABEL="$(printf '%s' "$_resolved_ports" | tr '\n' ' ' | sed 's/ $//') ($_nports ports from files)"
            echo "[+] imported $_nports ports from file(s): $PORTS_LABEL (compressed to a -p spec; nothing typed to truncate)"
        fi
        break
    done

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

    echo "[+] interactive scan: target=$TARGET_IN ports=${PORTS_LABEL:-$PORTS_IN} output=${PREFIX_IN}.lst total_rate=$RATE_IN retries=$RETRIES_IN"
    set -- "$RATE_IN" "$PREFIX_IN" "$TARGET_IN" "-p$PORTS_IN" "--retries" "$RETRIES_IN"
elif [ "$#" -lt 3 ]; then
    echo "usage: $0 <total_rate> <output_prefix> <masscan args...>" >&2
    echo "   or run with no arguments for interactive prompts" >&2
    exit 1
fi
RATE=$1; PREFIX=$2; shift 2

# --- ports-file import (CLI): rewrite file-based port specs to one -p<spec> --
# Handles --ports-file <path>|=<path>, -p @<path>, -p@<path>, --ports=@<path>
# and -p part1/part2/parts. Literal -p specs are merged into the same
# normalized spec when any file ref is present. No file ref -> args untouched.
_pf_literals=()
_pf_sources=()
_pf_scan=("$@")
_pf_i=0
while [ "$_pf_i" -lt "${#_pf_scan[@]}" ]; do
    _pf_tok="${_pf_scan[$_pf_i]}"
    case "$_pf_tok" in
        --ports-file|-p|--ports)
            if [ $((_pf_i + 1)) -ge "${#_pf_scan[@]}" ]; then
                if [ "$_pf_tok" = "--ports-file" ]; then
                    echo "[-] --ports-file needs a file argument" >&2; exit 1
                fi
                break
            fi
            _pf_i=$((_pf_i + 1)); _pf_ref="${_pf_scan[$_pf_i]}"
            case "$_pf_ref" in
                @*) add_ports_ref "${_pf_ref#@}" || exit 1 ;;
                part1|part2|parts|ports|live1|live2|livehost1|livehost2|livehost|live|liveparts|all|all-parts) add_ports_ref "$_pf_ref" || exit 1 ;;
                *) if [ "$_pf_tok" = "--ports-file" ]; then add_ports_ref "$_pf_ref" || exit 1; else _pf_literals+=("$_pf_ref"); fi ;;
            esac
            ;;
        --ports-file=*) add_ports_ref "${_pf_tok#*=}" || exit 1 ;;
        -p@*|--ports=@*) add_ports_ref "${_pf_tok#*@}" || exit 1 ;;
        --ports=*) _pf_literals+=("${_pf_tok#*=}") ;;
        -p*)
            _pf_rest="${_pf_tok#-p}"
            case "$_pf_rest" in
                part1|part2|parts|ports|live1|live2|livehost1|livehost2|livehost|live|liveparts|all|all-parts) add_ports_ref "$_pf_rest" || exit 1 ;;
                *) _pf_literals+=("$_pf_rest") ;;
            esac
            ;;
    esac
    _pf_i=$((_pf_i + 1))
done
if [ "${#_pf_sources[@]}" -gt 0 ]; then
    _pf_all=("${_pf_sources[@]}" "${_pf_literals[@]}")
    _pf_spec="$(ports_spec_from_sources "${_pf_all[@]}")" || {
        echo "[-] failed to import ports from port file(s): ${_pf_sources[*]} (see errors above)" >&2; exit 1; }
    [ -n "$_pf_spec" ] || { echo "[-] no ports found in port file(s): ${_pf_sources[*]}" >&2; exit 1; }
    declare -a _pf_newargs=()
    _pf_i=0
    while [ "$_pf_i" -lt "${#_pf_scan[@]}" ]; do
        _pf_tok="${_pf_scan[$_pf_i]}"
        case "$_pf_tok" in
            --ports-file|-p|--ports) _pf_i=$((_pf_i + 2)) ;;
            --ports-file=*|-p*|--ports*|-p@*) _pf_i=$((_pf_i + 1)) ;;
            *) _pf_newargs+=("$_pf_tok"); _pf_i=$((_pf_i + 1)) ;;
        esac
    done
    set -- "${_pf_newargs[@]}" "-p$_pf_spec"
    echo "[+] imported $(spec_port_count "$_pf_spec") ports merged from file(s): ${_pf_sources[*]//@/} -> masscan -p<compressed spec>"
fi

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

# --- CPU detection + shard plan ------------------------------------------
# One masscan process = 1 TX thread + 1 RX thread. Under taskset the TX
# thread lands on the first allowed CPU and RX on the second, so a shard
# can use at most 2 CPUs: give each shard its own pair. 8 vCPUs -> 4
# shards (all 8 hardware threads busy), 4 -> 2, 2 or 1 -> 1. With an odd
# CPU count the spare CPU goes to the first shard(s) (e.g. 5 CPUs -> 3+2).
detect_cpu_count() {
    local _n=""
    if command -v nproc >/dev/null 2>&1; then
        _n="$(nproc 2>/dev/null | head -n 1 | tr -dc '0-9')" || _n=""
    fi
    case "$_n" in ''|*[!0-9]*) _n="" ;; esac
    if [ -z "$_n" ] || [ "$_n" -lt 1 ] 2>/dev/null; then
        _n="$(getconf _NPROCESSORS_ONLN 2>/dev/null | head -n 1 | tr -dc '0-9')" || _n=""
    fi
    case "$_n" in ''|*[!0-9]*) _n="" ;; esac
    if [ -z "$_n" ] || [ "$_n" -lt 1 ] 2>/dev/null; then
        _n="$(grep -c '^processor[[:space:]]*:' /proc/cpuinfo 2>/dev/null | tr -dc '0-9')" || _n=""
    fi
    case "$_n" in ''|*[!0-9]*) _n="" ;; esac
    [ -n "$_n" ] && [ "$_n" -ge 1 ] 2>/dev/null || _n=1
    printf '%s\n' "$_n"
}

NPROC="$(detect_cpu_count)"
MAX_SHARDS=64
SHARDS=$(( NPROC / 2 ))
[ "$SHARDS" -lt 1 ] && SHARDS=1
[ "$SHARDS" -gt "$MAX_SHARDS" ] && SHARDS=$MAX_SHARDS
_SHARD_OVERRIDE_NOTE=""
if [ -n "${MASSCAN_SHARDS:-}" ]; then
    case "$MASSCAN_SHARDS" in
        ''|*[!0-9]*)
            echo "[-] warning: MASSCAN_SHARDS=$MASSCAN_SHARDS is not a positive integer -- using auto ($SHARDS)" >&2 ;;
        *)
            _want=$(( 10#$MASSCAN_SHARDS ))
            [ "$_want" -lt 1 ] && _want=1
            [ "$_want" -gt "$NPROC" ] && _want="$NPROC"
            [ "$_want" -gt "$MAX_SHARDS" ] && _want="$MAX_SHARDS"
            SHARDS="$_want"
            _SHARD_OVERRIDE_NOTE=" (MASSCAN_SHARDS override)"
            ;;
    esac
fi
[ "$SHARDS" -lt 1 ] && SHARDS=1

# Contiguous CPU slices; extra CPUs (NPROC % SHARDS) go to the first shards.
SHARD_CPUSET=(); SHARD_RATE=(); SHARD_PORTRANGE=(); SHARD_SRC=()
_cpu_next=0
for (( _i=1; _i<=SHARDS; _i++ )); do
    _cnt=$(( NPROC / SHARDS + (_i <= NPROC % SHARDS ? 1 : 0) ))
    [ "$_cnt" -lt 1 ] && _cnt=1
    _start=$_cpu_next
    _end=$(( _start + _cnt - 1 ))
    _cpu_next=$(( _end + 1 ))
    if [ "$_start" -eq "$_end" ]; then
        SHARD_CPUSET[$_i]="$_start"
    else
        SHARD_CPUSET[$_i]="$_start-$_end"
    fi
done

# Split the total rate across shards; each gets at least 1 pps.
_rate_base=$(( RATE / SHARDS ))
_rate_rem=$(( RATE % SHARDS ))
for (( _i=1; _i<=SHARDS; _i++ )); do
    _r=$(( _rate_base + (_i <= _rate_rem ? 1 : 0) ))
    [ "$_r" -lt 1 ] && _r=1
    SHARD_RATE[$_i]="$_r"
done

# Disjoint power-of-two source-port blocks inside 16384-49151 (32768
# ports). masscan requires the --adapter-port range size to be a power of
# two: 2 shards -> 16384 ports each, 4 -> 8192, 8 -> 4096, 64 -> 512.
# Unique source-port blocks demultiplex responses between shards.
_port_start=16384
_port_pool=32768
_port_block=$_port_pool
while [ $(( _port_block * SHARDS )) -gt "$_port_pool" ]; do
    _port_block=$(( _port_block / 2 ))
done
[ "$_port_block" -lt 1 ] && _port_block=1
for (( _i=1; _i<=SHARDS; _i++ )); do
    _pfirst=$(( _port_start + (_i - 1) * _port_block ))
    _plast=$(( _pfirst + _port_block - 1 ))
    SHARD_PORTRANGE[$_i]="${_pfirst}-${_plast}"
done

# Per-shard source IPs: SRC1..SRC<N> (SRC1/SRC2 keep working as before).
for (( _i=1; _i<=SHARDS; _i++ )); do
    _srcvar="SRC${_i}"
    SHARD_SRC[$_i]="${!_srcvar:-}"
done

_PIN=()
command -v taskset >/dev/null 2>&1 && _PIN=(taskset -c)

# masscan picks a fresh random seed per process when --seed is omitted;
# shards with different seeds do NOT partition the range (each walks its
# own permutation, so targets are missed and rescanned). Generate one
# shared seed for all shards unless the user already passed --seed.
SCAN_HAS_SEED=0
for _tok in "$@"; do
    case "$_tok" in
        --seed|--seed=*) SCAN_HAS_SEED=1 ;;
    esac
done
SEEDARGS=()
if [ "$SHARDS" -gt 1 ] && [ "$SCAN_HAS_SEED" = 0 ]; then
    _seed=""
    if [ -r /dev/urandom ] && command -v od >/dev/null 2>&1; then
        _seed="$(od -An -N4 -tu4 /dev/urandom 2>/dev/null | tr -dc '0-9')" || _seed=""
    fi
    case "$_seed" in ''|*[!0-9]*) _seed="" ;; esac
    if [ -z "$_seed" ]; then
        _seed=$(( ( $(date +%s 2>/dev/null || echo 0) ^ ($$ * 2654435761) ^ RANDOM ) & 2147483647 ))
    fi
    if [ -z "$_seed" ] || [ "$_seed" = "0" ]; then _seed=1; fi
    SEEDARGS=(--seed "$_seed")
fi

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
        --rate|--max-rate|--adapter-port|--adapter-ip|--source-ip|--router-ip|--router-mac|--interface|--wait|--retries|--shard|--seed|--bpf|--output-format|--output-filename|--excludefile|--exclude|--top-ports|--banners|--nmap-payloads|--http-method|--http-body|--http-url|--spoof-ip|--spoof-mac|--source-mac|--echo-interval|--offset|--ttl|--mtu) _skipnext=1 ;;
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

# --- per-shard kernel capture filter (TCP port scans only) ----------------
# Each shard owns a disjoint source-port block. In the kernel, keep ARP
# (gateway resolution and replies to ARP for us), ICMP/ICMPv6 (NDP for
# IPv6 and diagnostic handlers), and only TCP replies whose destination
# port is this shard's source-port block. The default open-only scan also
# requires SYN+ACK in the reply, so closed-port RSTs are discarded by the
# kernel instead of being copied and processed in userspace. Banner,
# closed-port-output, raw-capture/trace/config paths automatically keep
# the broader all-TCP filter. Never override an explicit --bpf, and stay
# unfiltered for anything that is not a plain TCP scan (accuracy first:
# unfiltered is slower, not wrong).
SCAN_HAS_BPF=0
SCAN_BPF_SKIP=""
SCAN_BPF_SYNACK_ONLY=1
BPF_BROAD_REASON=""
_prev_port=0
_prev_output_show=0
for _tok in "$@"; do
    if [ "$_prev_output_show" = 1 ]; then
        case "$_tok" in
            *[Cc][Ll][Oo][Ss][Ee]*|*[Aa][Ll][Ll]*)
                SCAN_BPF_SYNACK_ONLY=0
                BPF_BROAD_REASON="${BPF_BROAD_REASON:-closed-port output requested}" ;;
        esac
        _prev_output_show=0
    fi
    if [ "$_prev_port" = 1 ]; then
        case "$_tok" in
            *[UuSsOoIi]:*) SCAN_BPF_SKIP="${SCAN_BPF_SKIP:-non-TCP port specifier}" ;;
        esac
        _prev_port=0
    fi
    case "$_tok" in
        --bpf|--bpf=*) SCAN_HAS_BPF=1 ;;
        --output-show|--output-status|--show) _prev_output_show=1 ;;
        --output-show=*|--output-status=*|--show=*)
            case "${_tok#*=}" in
                *[Cc][Ll][Oo][Ss][Ee]*|*[Aa][Ll][Ll]*)
                    SCAN_BPF_SYNACK_ONLY=0
                    BPF_BROAD_REASON="${BPF_BROAD_REASON:-closed-port output requested}" ;;
            esac ;;
        --banners|--banners=*|--banner|--banner=*|--rawudp|--rawudp=*|\
        --heartbleed|--ticketbleed|--vuln|--vuln=*|--hello*|--http-*|\
        --capture|--capture=*|--script|--script=*|--nmap-service-probes|\
        --nmap-service-probes=*|--nmap-payloads|--nmap-payloads=*)
            SCAN_BPF_SYNACK_ONLY=0
            BPF_BROAD_REASON="${BPF_BROAD_REASON:-banner or protocol-specific TCP handling}" ;;
        --pcap|--pcap=*|--pcap-filename|--pcap-filename=*|\
        --packet-trace|--trace-packet|--conf|--conf=*|--config|--config=*|\
        --resume|--resume=*|-c|-c*)
            SCAN_BPF_SYNACK_ONLY=0
            BPF_BROAD_REASON="${BPF_BROAD_REASON:-raw capture, tracing, or config-file options}" ;;
        --vlan|--adapter-vlan|--vlan=*|--adapter-vlan=*)
            SCAN_BPF_SKIP="${SCAN_BPF_SKIP:-VLAN-tagged scan}" ;;
        --ping|--ping-sweep|--udp-ports|--udp-port|--oprotos|--oproto|--arp|--arpscan|\
        --ping=*|--ping-sweep=*|--udp-ports=*|--udp-port=*|--oprotos=*|--oproto=*|--arp=*|--arpscan=*)
            SCAN_BPF_SKIP="${SCAN_BPF_SKIP:-non-TCP scan option}" ;;
        -p) _prev_port=1 ;;
        -p*)
            case "${_tok#-p}" in
                *[UuSsOoIi]:*) SCAN_BPF_SKIP="${SCAN_BPF_SKIP:-non-TCP port specifier}" ;;
            esac ;;
        --ports|--port|--dst-port|--dest-port|--destination-port|--target-port|--tcp-ports|--tcp-port)
            _prev_port=1 ;;
        --ports=*|--port=*|--dst-port=*|--dest-port=*|--destination-port=*|--target-port=*|--tcp-ports=*|--tcp-port=*)
            case "${_tok#*=}" in
                *[UuSsOoIi]:*) SCAN_BPF_SKIP="${SCAN_BPF_SKIP:-non-TCP port specifier}" ;;
            esac ;;
    esac
done
SHARD_BPF=()
if [ "$SCAN_HAS_BPF" = 1 ]; then
    BPF_NOTE="user --bpf supplied: passed unchanged to every shard; no automatic per-shard filter"
elif [ -n "$SCAN_BPF_SKIP" ]; then
    BPF_NOTE="automatic per-shard kernel BPF skipped ($SCAN_BPF_SKIP): capturing unfiltered"
elif [ "$SCAN_BPF_SYNACK_ONLY" = 1 ]; then
    for (( _i=1; _i<=SHARDS; _i++ )); do
        SHARD_BPF[$_i]="arp or icmp or icmp6 or (tcp and dst portrange ${SHARD_PORTRANGE[$_i]} and (tcp[13] & 0x12) = 0x12)"
    done
    BPF_NOTE="per-shard kernel BPF enabled (default open-only TCP scan): ARP + ICMP/ICMPv6 + each shard's SYN-ACK replies only (closed-port RSTs filtered in kernel)"
else
    for (( _i=1; _i<=SHARDS; _i++ )); do
        SHARD_BPF[$_i]="arp or icmp or icmp6 or (tcp and dst portrange ${SHARD_PORTRANGE[$_i]})"
    done
    BPF_NOTE="per-shard kernel BPF enabled (TCP-only scan; broad filter because ${BPF_BROAD_REASON:-non-default TCP handling}): ARP + ICMP/ICMPv6 + each shard's own TCP reply port range (all TCP flags)"
fi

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

SCAN_IFACE=""
_iface_next=0
for _tok in "$@"; do
    if [ "$_iface_next" = 1 ]; then
        SCAN_IFACE="$_tok"
        _iface_next=0
        continue
    fi
    case "$_tok" in
        -e|--interface|--adapter|--if) _iface_next=1 ;;
        --interface=*|--adapter=*|--if=*) SCAN_IFACE="${_tok#*=}" ;;
        -e?*) SCAN_IFACE="${_tok#-e}" ;;
    esac
done
IFACE_DET="$SCAN_IFACE"
if [ -z "$IFACE_DET" ]; then
    IFACE_DET="$(ip route show default 2>/dev/null | awk '{print $5; exit}')" || true
fi
IFACE_DET="${IFACE_DET:-eth0}"
tx_now() { ip -s link show dev "$IFACE_DET" 2>/dev/null | awk '/TX:/{getline; print $2; exit}'; }
TX_START="$(tx_now)" || true

# --- network diagnostics log ----------------------------------------------
# Keep a separate report-friendly log of guest NIC counters and queue state.
# The interface counters are read before the per-shard socket/BPF filters, so
# RX here includes replies that the BPF later discards from userspace.
NETDIAG_LOG="${PREFIX}.netstat.log"
NETDIAG_INTERVAL="${MASSCAN_NETSTAT_INTERVAL:-5}"
case "$NETDIAG_INTERVAL" in ''|*[!0-9]*|0) NETDIAG_INTERVAL=5 ;; esac
# Loss audit: softnet/steal sampling + cumulative totals + end-of-scan verdict.
# Set MASSCAN_LOSS_AUDIT=0 to disable (existing diagnostics unchanged).
LOSS_AUDIT="${MASSCAN_LOSS_AUDIT:-1}"
case "$LOSS_AUDIT" in 0) ;; *) LOSS_AUDIT=1 ;; esac
NETDIAG_START_NS=""
NETDIAG_START_BYTES=""

link_counters_kv() {
    ip -s link show dev "$IFACE_DET" 2>/dev/null | awk '
        /^[[:space:]]*RX:/ {
            n = 0
            for (i = 2; i <= NF; i++) key[++n] = tolower($i)
            if (getline > 0)
                for (i = 1; i <= n; i++) printf "rx_%s=%s ", key[i], $i
            next
        }
        /^[[:space:]]*TX:/ {
            n = 0
            for (i = 2; i <= NF; i++) key[++n] = tolower($i)
            if (getline > 0)
                for (i = 1; i <= n; i++) printf "tx_%s=%s ", key[i], $i
            next
        }
    '
}

link_byte_totals() { # stdout: "rx_bytes tx_bytes"
    ip -s link show dev "$IFACE_DET" 2>/dev/null | awk '
        /^[[:space:]]*RX:/ { if (getline > 0) rx = $1; next }
        /^[[:space:]]*TX:/ { if (getline > 0) tx = $1; next }
        END { if (rx != "" && tx != "") print rx " " tx }
    '
}

link_live_counters() { # stdout: "rx_bytes tx_bytes rx_dropped rx_missed tx_dropped"
    link_counters_kv 2>/dev/null | awk '
        {
            for (i = 1; i <= NF; i++) {
                p = index($i, "=")
                if (p == 0) continue
                key = substr($i, 1, p - 1)
                v[key] = substr($i, p + 1)
            }
            if ("rx_bytes" in v && "tx_bytes" in v)
                printf "%s %s %s %s %s\n", v["rx_bytes"], v["tx_bytes"], \
                    (("rx_dropped" in v) ? v["rx_dropped"] : 0), \
                    (("rx_missed" in v) ? v["rx_missed"] : 0), \
                    (("tx_dropped" in v) ? v["tx_dropped"] : 0)
        }'
}

qdisc_summary() {
    LC_ALL=C tc -s qdisc show dev "$IFACE_DET" 2>&1 | awk '
        function number(x) { gsub(/[^0-9]/, "", x); return x + 0 }
        /^qdisc / {
            qdiscs++
            q = $0
            if (root == "") root = $0
            next
        }
        /Sent [0-9]+ bytes/ {
            sent_blocks++
            d = 0; o = 0; r = 0
            for (i = 1; i <= NF; i++) {
                tok = $i; gsub(/[(),]/, "", tok)
                if (tok == "dropped") d = number($(i + 1))
                else if (tok == "overlimits") o = number($(i + 1))
                else if (tok == "requeues") r = number($(i + 1))
            }
            dropped += d; overlimits += o; requeues += r
            if (d > 0 || o > 0 || r > 0)
                detail[++nd] = "nonzero: " q " | " $0
            next
        }
        /^[[:space:]]*backlog / {
            backlog_blocks++
            b = $2; sub(/[^0-9].*$/, "", b); b += 0
            p = $3; sub(/[^0-9].*$/, "", p); p += 0
            if (b > maxb) maxb = b
            if (p > maxp) maxp = p
            if (b > 0 || p > 0)
                detail[++nd] = "backlog: " q " | " $0
            next
        }
        END {
            if (qdiscs == 0) {
                print "summary: no qdisc stats available"
                exit
            }
            printf "summary: qdiscs=%d sent_blocks=%d backlog_blocks=%d dropped_sum=%d overlimits_sum=%d requeues_sum=%d max_backlog_bytes=%d max_backlog_packets=%d root=\"%s\"\n", \
                qdiscs, sent_blocks, backlog_blocks, dropped, overlimits, requeues, maxb, maxp, root
            for (i = 1; i <= nd; i++) print detail[i]
        }
    '
}

qdisc_compact() { # stdout: "dropped_sum max_backlog_bytes max_backlog_packets"
    qdisc_summary 2>/dev/null | awk '
        /^summary:/ {
            for (i = 2; i <= NF; i++) {
                p = index($i, "=")
                if (p == 0) continue
                key = substr($i, 1, p - 1)
                val = substr($i, p + 1)
                if (key == "dropped_sum") dropped = val
                else if (key == "max_backlog_bytes") backlog_bytes = val
                else if (key == "max_backlog_packets") backlog_packets = val
            }
            print dropped + 0, backlog_bytes + 0, backlog_packets + 0
            exit
        }'
}

_is_nonneg_int() { case "${1:-}" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac }

_counter_delta() { # $1=current $2=baseline -> cur-base, cur on counter reset, else n/a
    if ! _is_nonneg_int "${1:-}" || ! _is_nonneg_int "${2:-}"; then
        echo "n/a"
    elif [ "$1" -ge "$2" ]; then
        echo $(( $1 - $2 ))
    else
        echo "$1"
    fi
}

softnet_totals() { # stdout: "processed dropped time_squeeze" (summed over CPUs)
    # /proc/net/softnet_stat columns are HEX per CPU: 1=processed,
    # 2=dropped (RX backlog enqueue loss), 3=time_squeeze (NAPI budget ran
    # out with work remaining -- precursor signal, not itself a drop).
    if [ "$LOSS_AUDIT" = "0" ]; then echo "0 0 0"; return 0; fi
    awk '
        function hex(x,    v, i, c, d) {
            v = 0
            for (i = 1; i <= length(x); i++) {
                c = substr(x, i, 1)
                d = index("0123456789abcdef", tolower(c))
                if (d == 0) return 0
                v = v * 16 + (d - 1)
            }
            return v
        }
        { p += hex($1); dr += hex($2); sq += hex($3) }
        END { printf "%s %s %s\n", p + 0, dr + 0, sq + 0 }
    ' /proc/net/softnet_stat 2>/dev/null || echo "0 0 0"
}

cpu_jiffies() { # stdout: "total_jiffies steal_jiffies" (aggregate /proc/stat line; steal is field 9)
    if [ "$LOSS_AUDIT" = "0" ]; then echo "0 0"; return 0; fi
    awk '/^cpu / { t = 0; for (i = 2; i <= NF; i++) t += $i; printf "%s %s\n", t + 0, $9 + 0; exit }' /proc/stat 2>/dev/null || echo "0 0"
}

link_pkt_totals() { # stdout: "rx_packets tx_packets"
    ip -s link show dev "$IFACE_DET" 2>/dev/null | awk '
        /^[[:space:]]*RX:/ { if (getline > 0) rx = $2; next }
        /^[[:space:]]*TX:/ { if (getline > 0) tx = $2; next }
        END { if (rx != "" && tx != "") print rx " " tx }
    '
}

netdiag_snapshot() { # $1=label $2=elapsed seconds $3=tx Mbps $4=rx Mbps
    local _label="${1:-sample}" _elapsed="${2:-?}" _tx="${3:-}" _rx="${4:-}"
    local _ts _kv _qdisc _eth _sn _snp _snd _snt _cj _cjt _cjs
    _ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date 2>/dev/null || echo '?')"
    _kv="$(link_counters_kv 2>/dev/null | sed 's/[[:space:]]*$//' || true)"
    {
        printf '\n=== %s elapsed=%ss time=%s iface=%s' "$_label" "$_elapsed" "$_ts" "$IFACE_DET"
        [ -n "$_tx" ] && printf ' tx_mbps=%s' "$_tx"
        [ -n "$_rx" ] && printf ' rx_mbps=%s' "$_rx"
        printf ' ===\n'
        if [ -n "$_kv" ]; then
            printf 'link: iface=%s %s\n' "$IFACE_DET" "$_kv"
        else
            printf 'link: iface=%s counters unavailable\n' "$IFACE_DET"
        fi
        if [ "$LOSS_AUDIT" != "0" ]; then
            _sn="$(softnet_totals 2>/dev/null || echo '0 0 0')"
            read -r _snp _snd _snt <<< "$_sn"
            printf 'softnet: processed=%s dropped=%s time_squeeze=%s\n' "${_snp:-0}" "${_snd:-0}" "${_snt:-0}"
            _cj="$(cpu_jiffies 2>/dev/null || echo '0 0')"
            read -r _cjt _cjs <<< "$_cj"
            printf 'cpu: total_jiffies=%s steal_jiffies=%s\n' "${_cjt:-0}" "${_cjs:-0}"
        fi
        if command -v tc >/dev/null 2>&1; then
            _qdisc="$(qdisc_summary 2>/dev/null || true)"
            if [ -n "$_qdisc" ]; then
                printf '%s\n' "$_qdisc" | sed 's/^[[:space:]]*/qdisc: /'
            else
                echo 'qdisc: no output'
            fi
        else
            echo 'qdisc: tc unavailable'
        fi
        if command -v ethtool >/dev/null 2>&1; then
            _eth="$(LC_ALL=C ethtool -S "$IFACE_DET" 2>/dev/null | awk 'tolower($1) ~ /(drop|miss|err|fifo|discard|overrun|busy|backlog|allowance|throttle)/ && ($2 + 0) > 0 { print }' || true)"
            if [ -n "$_eth" ]; then
                printf '%s\n' "$_eth" | sed 's/^[[:space:]]*/ethtool: /'
            else
                echo 'ethtool: no nonzero matching counters (or stats unavailable)'
            fi
        else
            echo 'ethtool: unavailable'
        fi
    } >> "$NETDIAG_LOG" 2>/dev/null || true
}

netdiag_final_snapshot() { # $1=label
    local _label="${1:-final}" _ns _elapsed _cur _rates _tx="" _rx=""
    [ -n "${NETDIAG_START_NS:-}" ] || return 0
    _ns="$(date +%s%N 2>/dev/null || echo 0)"
    _elapsed=$(( (_ns - NETDIAG_START_NS) / 1000000000 ))
    _cur="$(link_byte_totals 2>/dev/null || true)"
    if [ -n "$_cur" ] && [ -n "${NETDIAG_START_BYTES:-}" ]; then
        _rates="$(awk -v p="$NETDIAG_START_BYTES" -v c="$_cur" -v ns="$((_ns - NETDIAG_START_NS))" 'BEGIN {
            split(p, a, " "); split(c, b, " ");
            if (ns > 0 && b[1] >= a[1] && b[2] >= a[2])
                printf "%.3f %.3f", (b[2] - a[2]) * 8000 / ns, (b[1] - a[1]) * 8000 / ns;
            else
                print "? ?";
        }')"
        _tx="${_rates%% *}"; _rx="${_rates##* }"
    fi
    netdiag_snapshot "$_label" "$_elapsed" "$_tx" "$_rx"
}

loss_audit_summary() { # $1=label (final|interrupted): end-of-scan drop verdict from guest counters
    [ "$LOSS_AUDIT" != "0" ] || return 0
    local _label="${1:-final}"
    local _cur_link _cur_q _cur_sn _cur_cpu _cur_pkt
    local _l_rxdrop _l_txdrop _l_miss _q_drop _sn_drop _sn_sqz _cpu_tot _cpu_steal _pkt_tx
    local _b_rxdrop _b_txdrop _b_miss _b_qdrop _b_sndrop _b_sn_sqz _b_cpu_tot _b_cpu_steal _b_txpkt
    local _d_rxdrop _d_txdrop _d_miss _d_qdrop _d_sndrop _d_sn_sqz _d_txpkt _d_steal _d_tot _steal_pct
    local _notes="" _verdict _blk

    _cur_link="$(link_live_counters 2>/dev/null || true)"
    _cur_q="$(qdisc_compact 2>/dev/null || true)"
    _cur_sn="$(softnet_totals 2>/dev/null || echo '0 0 0')"
    _cur_cpu="$(cpu_jiffies 2>/dev/null || echo '0 0')"
    _cur_pkt="$(link_pkt_totals 2>/dev/null || true)"
    set -- $_cur_link; _l_rxdrop="${3:-}"; _l_miss="${4:-}"; _l_txdrop="${5:-}"
    set -- $_cur_q; _q_drop="${1:-}"
    set -- $_cur_sn; _sn_drop="${2:-}"; _sn_sqz="${3:-}"
    set -- $_cur_cpu; _cpu_tot="${1:-}"; _cpu_steal="${2:-}"
    set -- $_cur_pkt; _pkt_tx="${2:-}"
    set -- ${LOSS_BASE_LINK:-}; _b_rxdrop="${3:-}"; _b_miss="${4:-}"; _b_txdrop="${5:-}"
    _b_qdrop="${LOSS_BASE_QDROP:-}"
    set -- ${LOSS_BASE_SOFTNET:-}; _b_sndrop="${2:-}"; _b_sn_sqz="${3:-}"
    set -- ${LOSS_BASE_CPU:-}; _b_cpu_tot="${1:-}"; _b_cpu_steal="${2:-}"
    set -- ${LOSS_BASE_TXPKT:-}; _b_txpkt="${2:-}"

    _d_rxdrop="$(_counter_delta "$_l_rxdrop" "$_b_rxdrop")"
    _d_txdrop="$(_counter_delta "$_l_txdrop" "$_b_txdrop")"
    _d_miss="$(_counter_delta "$_l_miss" "$_b_miss")"
    _d_qdrop="$(_counter_delta "$_q_drop" "$_b_qdrop")"
    _d_sndrop="$(_counter_delta "$_sn_drop" "$_b_sndrop")"
    _d_sn_sqz="$(_counter_delta "$_sn_sqz" "$_b_sn_sqz")"
    _d_txpkt="$(_counter_delta "$_pkt_tx" "$_b_txpkt")"
    _d_steal="$(_counter_delta "$_cpu_steal" "$_b_cpu_steal")"
    _d_tot="$(_counter_delta "$_cpu_tot" "$_b_cpu_tot")"
    if _is_nonneg_int "$_d_steal" && _is_nonneg_int "$_d_tot"; then
        _steal_pct="$(awk -v s="$_d_steal" -v t="$_d_tot" 'BEGIN { printf "%.2f", (t > 0) ? 100 * s / t : 0 }')"
    else
        _steal_pct="n/a"
    fi

    _verdict="CLEAN -- no drops in any guest counter during the scan window"
    if _is_nonneg_int "$_d_qdrop" && [ "$_d_qdrop" -gt 0 ]; then
        _notes+="  - TX qdisc drops: $_d_qdrop packets (TX queue full / virtqueue not draining)"$'\n'
        _verdict="LOSS DETECTED -- see source(s) listed above"
    fi
    if _is_nonneg_int "$_d_txdrop" && [ "$_d_txdrop" -gt 0 ]; then
        _notes+="  - TX driver drops: $_d_txdrop packets (virtio TX path saturated)"$'\n'
        _verdict="LOSS DETECTED -- see source(s) listed above"
    fi
    if _is_nonneg_int "$_d_rxdrop" && [ "$_d_rxdrop" -gt 0 ]; then
        _notes+="  - RX driver drops: $_d_rxdrop packets (alloc/refill failure in virtio RX)"$'\n'
        _verdict="LOSS DETECTED -- see source(s) listed above"
    fi
    if _is_nonneg_int "$_d_miss" && [ "$_d_miss" -gt 0 ]; then
        _notes+="  - RX missed errors: $_d_miss packets (RX ring overrun)"$'\n'
        _verdict="LOSS DETECTED -- see source(s) listed above"
    fi
    if _is_nonneg_int "$_d_sndrop" && [ "$_d_sndrop" -gt 0 ]; then
        _notes+="  - RX softnet backlog drops: $_d_sndrop packets (kernel RX backlog full)"$'\n'
        _verdict="LOSS DETECTED -- see source(s) listed above"
    fi
    if _is_nonneg_int "$_d_sn_sqz" && [ "$_d_sn_sqz" -gt 0 ]; then
        _notes+="  - softnet time_squeeze events: $_d_sn_sqz (NAPI budget exhausted with work remaining -- precursor signal, not itself a drop)"$'\n'
    fi
    if _is_nonneg_int "$_d_steal" && [ "${_steal_pct:-0}" != "n/a" ]; then
        _steal_hi="$(awk -v p="$_steal_pct" 'BEGIN { print (p + 0 >= 1) ? 1 : 0 }')"
        if [ "$_steal_hi" = "1" ]; then
            _notes+="  - CPU steal: ${_steal_pct}% of total CPU time (host descheduling vCPUs -- explains rate/dip bursts)"$'\n'
        fi
    fi

    _blk="$(
        printf '=== loss audit (%s): guest-counter deltas since scan start ===\n' "$_label"
        printf 'tx_qdisc_dropped=%s tx_driver_dropped=%s rx_driver_dropped=%s rx_missed=%s softnet_dropped=%s softnet_time_squeeze=%s steal=%s%% nic_tx_packets_delta=%s planned_wire=%s\n' \
            "$_d_qdrop" "$_d_txdrop" "$_d_rxdrop" "$_d_miss" "$_d_sndrop" "$_d_sn_sqz" "$_steal_pct" "$_d_txpkt" "${TOTAL_WIRE:-n/a}"
        if [ -n "$_notes" ]; then printf '%b' "$_notes"; fi
        printf 'verdict: %s\n' "$_verdict"
        printf 'note: guest counters cannot see provider/host-side drops after packets leave the guest; proof standard = zero deltas here + zero diff on a golden low-rate retest. Per-shard RX-ring/TX-fallback detail: see loss-audit line in %s.shards.log\n' "${PREFIX}"
        printf '=== end loss audit (%s) ===\n' "$_label"
    )"
    printf '%s\n' "$_blk"
    printf '%s\n' "$_blk" >> "$NETDIAG_LOG" 2>/dev/null || true
}

echo "[+] detected $NPROC CPU(s) -> $SHARDS shard(s)${_SHARD_OVERRIDE_NOTE}: each shard is one masscan process (TX+RX) pinned to its own CPU set"
for (( _i=1; _i<=SHARDS; _i++ )); do
    echo "[+] shard $_i/$SHARDS: cpus=${SHARD_CPUSET[$_i]} rate=${SHARD_RATE[$_i]} src-ports=${SHARD_PORTRANGE[$_i]} -> ${PREFIX}.shard${_i}.lst"
done
echo "[+] $BPF_NOTE"
if [ "${#SEEDARGS[@]}" -gt 0 ]; then
    echo "[+] shared seed ${SEEDARGS[1]} for all shards (same permutation => disjoint coverage)"
fi
if [ -n "${TOTAL_PROBES:-}" ] && [ "${TOTAL_PROBES:-0}" != "0" ]; then
    echo "[+] total probes: $(human "$TOTAL_PROBES") unique pairs ($TOTAL_IPS IPs x $TOTAL_PORTS ports) x $((EFF_RETRIES + 1)) attempts (retries=$EFF_RETRIES) = $(human "$TOTAL_WIRE") packets on wire -- progress/ETA in monitor below"
fi
# The sendmmsg batch is the default TX path and never opens the ring, so
# this auto-skip matters only when MASSCAN_TXRING=1 opted into the ring.
# If a previous run found the ring broken (silently dropped ring frames;
# masscan logs "TX ring disabled" via its ARP self-heal or submit
# fallback), skip it from the start: avoids the ~11s ARP timeout +
# self-heal detour on every restart. Checked BEFORE the shards.log
# truncation below wipes the evidence.
if [ -n "${MASSCAN_TXRING:-}" ] && [ -z "${MASSCAN_NO_TXRING:-}" ] && grep -lq "TX ring disabled" -- *.shards.log 2>/dev/null; then
    export MASSCAN_NO_TXRING=1
    echo "[+] prior run shows the opted-in TX ring is broken on this kernel -- using AF_PACKET sendmmsg TX directly (MASSCAN_NO_TXRING=1; no ARP timeout wait)"
fi
: > "${PREFIX}.lst" 2>/dev/null || true        # live-merged results start clean
: > "${PREFIX}.shards.log" 2>/dev/null || true # shard chatter goes here; terminal stays clean
rm -f "${PREFIX}".shard*.lst 2>/dev/null || true # stale shard outputs from a previous run
{
    echo "# run-sharded network diagnostics"
    echo "# interface=$IFACE_DET"
    echo "# interval=${NETDIAG_INTERVAL}s (override with MASSCAN_NETSTAT_INTERVAL)"
    echo "# tx_mbps/rx_mbps are guest interface byte-rate deltas; RX includes packets later dropped by the per-shard BPF"
    echo "# link: interface counters before BPF/userspace; qdisc: tc backlog/queue/drop summary; ethtool: nonzero drop/miss/error/queue-drop driver counters"
    echo "# softnet: /proc/net/softnet_stat summed over CPUs (hex cols processed/dropped/time_squeeze); cpu: /proc/stat total+steal jiffies (steal% = host descheduling)"
    echo "# loss_cum: cumulative drop deltas since monitor start; loss audit (end): counter DELTAS since scan start naming the bottleneck source (disable: MASSCAN_LOSS_AUDIT=0)"
} > "$NETDIAG_LOG" 2>/dev/null || true

if [ ! -x "$BIN" ] && ! command -v "$BIN" >/dev/null 2>&1; then
    echo "[-] masscan binary not found or not executable: $BIN" >&2
    echo "    Run this script from the masscan-enhanced folder (where ./bin/masscan exists)." >&2
    exit 1
fi
NETDIAG_START_NS="$(date +%s%N 2>/dev/null || echo 0)"
NETDIAG_START_BYTES="$(link_byte_totals 2>/dev/null || true)"
# Loss-audit baselines (absolute counters at scan start; verdict = delta).
LOSS_BASE_LINK="$(link_live_counters 2>/dev/null || true)"
LOSS_BASE_QDROP="$(qdisc_compact 2>/dev/null | awk '{print $1 + 0}')"; LOSS_BASE_QDROP="${LOSS_BASE_QDROP:-0}"
LOSS_BASE_SOFTNET="$(softnet_totals 2>/dev/null || echo '0 0 0')"
LOSS_BASE_CPU="$(cpu_jiffies 2>/dev/null || echo '0 0')"
LOSS_BASE_TXPKT="$(link_pkt_totals 2>/dev/null || true)"
netdiag_snapshot "start" "0" || true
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
    local _mi=() _i _f
    if [ -n "${SEED_FILE:-}" ] && [ -f "$SEED_FILE" ]; then
        _mi+=("$SEED_FILE")
    fi
    for (( _i=1; _i<=SHARDS; _i++ )); do
        _f="${PREFIX}.shard${_i}.lst"
        [ -f "$_f" ] && _mi+=("$_f")
    done
    if [ "${#_mi[@]}" -eq 0 ]; then
        : > "${PREFIX}.lst" 2>/dev/null || true
        return 0
    fi
    sort -u "${_mi[@]}" > "${PREFIX}.lst" 2>/dev/null || true
}
handle_interrupt() { # Ctrl+C / SIGTERM: stop shards, save partials, keep state
    set +e
    trap - INT TERM
    echo ""
    echo "[-] interrupted -- stopping shards and saving partial results..."
    for (( _int_i=1; _int_i<=SHARDS; _int_i++ )); do
        [ -n "${PIDS[$_int_i]:-}" ] && kill "${PIDS[$_int_i]}" 2>/dev/null || true
    done
    for (( _int_i=1; _int_i<=SHARDS; _int_i++ )); do
        [ -n "${PIDS[$_int_i]:-}" ] && wait "${PIDS[$_int_i]}" 2>/dev/null
    done
    if [ -n "${MONITOR_PID:-}" ]; then
        kill "$MONITOR_PID" 2>/dev/null
        wait "$MONITOR_PID" 2>/dev/null
    fi
    netdiag_final_snapshot "interrupted" || true
    loss_audit_summary "interrupted" || true
    rm -f "${PREFIX}.chunk.tmp" 2>/dev/null || true
    do_merge
    echo "[+] partial results saved: $(wc -l < "${PREFIX}.lst" 2>/dev/null || echo 0) unique results in ${PREFIX}.lst"
    echo "[+] network diagnostics saved: ${NETDIAG_LOG}"
    echo "[+] unfinished scan state saved -- run this script again and choose to continue, or start a new scan"
    exit 130
}
STATE_STARTED="$(date +%s)"
write_state "$RESUME_SENT" 0 || true

PIDS=()
for (( _i=1; _i<=SHARDS; _i++ )); do
    _src_args=()
    [ -n "${SHARD_SRC[$_i]:-}" ] && _src_args=(--source-ip "${SHARD_SRC[$_i]}")
    _bpf_args=()
    [ -n "${SHARD_BPF[$_i]:-}" ] && _bpf_args=(--bpf "${SHARD_BPF[$_i]}")
    _pin=()
    if [ "${#_PIN[@]}" -gt 0 ]; then
        _pin=("${_PIN[@]}" "${SHARD_CPUSET[$_i]}")
    fi
    "${_pin[@]}" "$BIN" \
        --shard "${_i}/${SHARDS}" --rate "${SHARD_RATE[$_i]}" \
        --adapter-port "${SHARD_PORTRANGE[$_i]}" \
        "${SEEDARGS[@]}" "${_bpf_args[@]}" \
        --retries "$EFF_RETRIES" --output-format list \
        --output-filename "${PREFIX}.shard${_i}.lst" \
        "${_src_args[@]}" "$@" >> "${PREFIX}.shards.log" 2>&1 &
    PIDS[$_i]=$!
done
echo "[+] shards started (pids ${PIDS[*]}); shard output: ${PREFIX}.shards.log"
echo "[+] network diagnostics: ${NETDIAG_LOG} (guest TX/RX Mbps, interface errors/drops/misses, driver counters, qdisc queue; every ${NETDIAG_INTERVAL}s)"
sleep 2
_died_early=0
for (( _i=1; _i<=SHARDS; _i++ )); do
    if shard_dead "${PIDS[$_i]}"; then _died_early=1; fi
done
if [ "$_died_early" = 1 ]; then
    echo "[-] a shard exited immediately -- last lines of ${PREFIX}.shards.log:" >&2
    tail -n 15 "${PREFIX}.shards.log" 2>/dev/null || true
fi

# --- combined-speed monitor + live streaming + progress/ETA -------------
# Samples the NIC TX counter every 2s: prints progress bar (sent/total
# probes from the counter delta since launch), instantaneous and
# smoothed-mean pps, live found count, and ETA from the mean rate.
# Also streams new shard results into ${PREFIX}.lst during the scan
# (finally replaced by a sorted unique merge when all shards finish).
(
    set +e   # monitor must never die on a failed sample or append
    prev="$(tx_now)"; prevns="$(date +%s%N)"
    seen=0
    CHUNK="${PREFIX}.chunk.tmp"
    tx0="${TX_START:-}"; mean_rate=0; total="${TOTAL_WIRE:-0}"; resume_sent="${RESUME_SENT:-0}"; total=$(( total + resume_sent ))
    _netdiag_prev_ns="${NETDIAG_START_NS:-$(date +%s%N)}"
    _netdiag_prev_bytes="${NETDIAG_START_BYTES:-}"
    _live_prev_ns="$prevns"
    _live_prev_rxbytes=0; _live_prev_txbytes=0; _live_prev_rxdrop=0; _live_prev_miss=0; _live_prev_txdrop=0
    _live_init="$(link_live_counters 2>/dev/null || true)"
    if [ -n "$_live_init" ]; then
        set -- $_live_init
        _live_prev_rxbytes="${1:-0}"; _live_prev_txbytes="${2:-0}"
        _live_prev_rxdrop="${3:-0}"; _live_prev_miss="${4:-0}"; _live_prev_txdrop="${5:-0}"
    fi
    _live_tx="?"; _live_rx="?"; _live_rxdrop_delta=0; _live_txdrop_delta=0; _live_miss_delta=0
    _prev_qdrop=0; _live_qbackb=0; _live_qbackp=0; _live_qdrop_delta=0
    _qcompact_init="$(qdisc_compact 2>/dev/null || true)"
    if [ -n "$_qcompact_init" ]; then
        set -- $_qcompact_init
        _prev_qdrop="${1:-0}"; _live_qbackb="${2:-0}"; _live_qbackp="${3:-0}"
    fi
    # Cumulative loss totals (sum of per-sample deltas since monitor start).
    _cum_rxdrop=0; _cum_txdrop=0; _cum_miss=0; _cum_qdrop=0; _cum_sdrop=0; _cum_sqz=0
    _live_sdrop_delta=0; _live_sqz_delta=0; _prev_sdrop=""; _prev_sqz=""
    if [ "$LOSS_AUDIT" != "0" ]; then
        _sn_init="$(softnet_totals 2>/dev/null || true)"
        if [ -n "$_sn_init" ]; then
            set -- $_sn_init
            _prev_sdrop="${2:-0}"; _prev_sqz="${3:-0}"
        fi
    fi
    prev_dsent=0; hist=()
    off=(); dead=()
    for (( _mi=1; _mi<=SHARDS; _mi++ )); do off[$_mi]=0; dead[$_mi]=0; done
    any_alive() {
        local _ai
        for (( _ai=1; _ai<=SHARDS; _ai++ )); do
            kill -0 "${PIDS[$_ai]}" 2>/dev/null && return 0
        done
        return 1
    }
    while any_alive; do
        for (( _mi=1; _mi<=SHARDS; _mi++ )); do
            if [ "${dead[$_mi]}" = 0 ] && shard_dead "${PIDS[$_mi]}"; then
                dead[$_mi]=1
                echo "[-] shard ${_mi} exited early -- other shards continue; found results are kept and resume state is saved"
            fi
        done
        sleep 2
        # append any new shard output to the merged file (live results)
        for (( _mi=1; _mi<=SHARDS; _mi++ )); do
            _sf="${PREFIX}.shard${_mi}.lst"
            if [ -f "$_sf" ]; then
                sz="$(stat -c%s "$_sf" 2>/dev/null || echo 0)"
                sz="${sz:-0}"
                if [ "$sz" -gt "${off[$_mi]:-0}" ]; then
                    tail -c "+$(( ${off[$_mi]:-0} + 1 ))" "$_sf" > "$CHUNK" 2>/dev/null || true
                    cat "$CHUNK" >> "${PREFIX}.lst" 2>/dev/null || true
                    seen=$(( seen + $(wc -l < "$CHUNK" 2>/dev/null || echo 0) ))
                    off[$_mi]="$sz"
                fi
            fi
        done
        cur="$(tx_now)"; ns="$(date +%s%N)"
        # Compact live network metrics for the progress line. Interface
        # counters update every progress sample; qdisc drop/backlog shows
        # the current sample's increase and present maximum backlog.
        _live_now="$(link_live_counters 2>/dev/null || true)"
        if [ -n "$_live_now" ]; then
            set -- $_live_now
            _lrxb="${1:-0}"; _ltxb="${2:-0}"; _lrxd="${3:-0}"; _lmiss="${4:-0}"; _ltxd="${5:-0}"
            _ldt_ns=$(( ns - _live_prev_ns ))
            if [ "$_ldt_ns" -gt 0 ] && [ "$_lrxb" -ge "$_live_prev_rxbytes" ] && [ "$_ltxb" -ge "$_live_prev_txbytes" ]; then
                _live_rx="$(awk -v a="$_live_prev_rxbytes" -v b="$_lrxb" -v ns="$_ldt_ns" 'BEGIN { printf "%.1f", (b - a) * 8000 / ns }')"
                _live_tx="$(awk -v a="$_live_prev_txbytes" -v b="$_ltxb" -v ns="$_ldt_ns" 'BEGIN { printf "%.1f", (b - a) * 8000 / ns }')"
            else
                _live_rx="?"; _live_tx="?"
            fi
            if [ "$_lrxd" -ge "$_live_prev_rxdrop" ]; then _live_rxdrop_delta=$(( _lrxd - _live_prev_rxdrop )); else _live_rxdrop_delta="$_lrxd"; fi
            if [ "$_ltxd" -ge "$_live_prev_txdrop" ]; then _live_txdrop_delta=$(( _ltxd - _live_prev_txdrop )); else _live_txdrop_delta="$_ltxd"; fi
            if [ "$_lmiss" -ge "$_live_prev_miss" ]; then _live_miss_delta=$(( _lmiss - _live_prev_miss )); else _live_miss_delta="$_lmiss"; fi
            _live_prev_rxbytes="$_lrxb"; _live_prev_txbytes="$_ltxb"
            _live_prev_rxdrop="$_lrxd"; _live_prev_miss="$_lmiss"; _live_prev_txdrop="$_ltxd"
            _live_prev_ns="$ns"
        else
            _live_tx="?"; _live_rx="?"
            _live_rxdrop_delta=0; _live_txdrop_delta=0; _live_miss_delta=0
        fi
        _qc="$(qdisc_compact 2>/dev/null || true)"
        if [ -n "$_qc" ]; then
            set -- $_qc
            _cur_qdrop="${1:-0}"; _live_qbackb="${2:-0}"; _live_qbackp="${3:-0}"
            if [ "$_cur_qdrop" -ge "$_prev_qdrop" ]; then _live_qdrop_delta=$(( _cur_qdrop - _prev_qdrop )); else _live_qdrop_delta="$_cur_qdrop"; fi
            _prev_qdrop="$_cur_qdrop"
        else
            _live_qdrop_delta="?"; _live_qbackb="?"; _live_qbackp="?"
        fi
        # Cumulative loss totals since monitor start + softnet sample.
        _is_nonneg_int "$_live_rxdrop_delta" && _cum_rxdrop=$(( _cum_rxdrop + _live_rxdrop_delta ))
        _is_nonneg_int "$_live_txdrop_delta" && _cum_txdrop=$(( _cum_txdrop + _live_txdrop_delta ))
        _is_nonneg_int "$_live_miss_delta" && _cum_miss=$(( _cum_miss + _live_miss_delta ))
        _is_nonneg_int "$_live_qdrop_delta" && _cum_qdrop=$(( _cum_qdrop + _live_qdrop_delta ))
        _live_sdrop_delta=0; _live_sqz_delta=0
        if [ "$LOSS_AUDIT" != "0" ]; then
            _sn_now="$(softnet_totals 2>/dev/null || true)"
            if [ -n "$_sn_now" ]; then
                set -- $_sn_now
                _cur_sdrop="${2:-}"; _cur_sqz="${3:-}"
                if _is_nonneg_int "$_cur_sdrop" && _is_nonneg_int "${_prev_sdrop:-}"; then
                    if [ "$_cur_sdrop" -ge "$_prev_sdrop" ]; then _live_sdrop_delta=$(( _cur_sdrop - _prev_sdrop )); else _live_sdrop_delta="$_cur_sdrop"; fi
                    _cum_sdrop=$(( _cum_sdrop + _live_sdrop_delta ))
                fi
                if _is_nonneg_int "$_cur_sqz" && _is_nonneg_int "${_prev_sqz:-}"; then
                    if [ "$_cur_sqz" -ge "$_prev_sqz" ]; then _live_sqz_delta=$(( _cur_sqz - _prev_sqz )); else _live_sqz_delta="$_cur_sqz"; fi
                    _cum_sqz=$(( _cum_sqz + _live_sqz_delta ))
                fi
                _is_nonneg_int "$_cur_sdrop" && _prev_sdrop="$_cur_sdrop"
                _is_nonneg_int "$_cur_sqz" && _prev_sqz="$_cur_sqz"
            fi
        fi
        _cum_note=""
        if [ "$_cum_rxdrop" -gt 0 ] || [ "$_cum_txdrop" -gt 0 ] || [ "$_cum_qdrop" -gt 0 ] || [ "$_cum_sdrop" -gt 0 ] || [ "$_cum_miss" -gt 0 ]; then
            _cum_note=" cumdrop(rx${_cum_rxdrop} tx${_cum_txdrop} miss${_cum_miss} q${_cum_qdrop} sd${_cum_sdrop})"
        fi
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
                mpct="$(tail -c 65536 "${PREFIX}.shards.log" 2>/dev/null | tr '\r' '\n' | grep -oE '[0-9]+\.[0-9]+% done' | tail -n "$SHARDS" | sed 's/% done//' | awk '{s+=$1; n++} END{if(n>0) printf "%.2f", s/n}')" || mpct=""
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
            echo "[run-sharded] [$bar] ${pct}% | sent $(human "$dsent")/$tot_s | $inst pps (mean $mean_rate, target $RATE) | found $seen | ETA $eta$waitnote | net tx=${_live_tx}Mbps rx=${_live_rx}Mbps drp=rx${_live_rxdrop_delta}/tx${_live_txdrop_delta} miss${_live_miss_delta} qdrop${_live_qdrop_delta} qback=${_live_qbackb}B/${_live_qbackp}p sd=${_live_sdrop_delta} sqz=${_live_sqz_delta}${_cum_note}"
            write_state "$dsent" "$seen" || true
        fi
        diag_ns="$(date +%s%N)"
        diag_dt=$(( (diag_ns - _netdiag_prev_ns) / 1000000000 ))
        if [ "$diag_dt" -ge "$NETDIAG_INTERVAL" ]; then
            diag_cur="$(link_byte_totals 2>/dev/null || true)"
            diag_tx=""; diag_rx=""
            if [ -n "$diag_cur" ] && [ -n "$_netdiag_prev_bytes" ]; then
                diag_rates="$(awk -v p="$_netdiag_prev_bytes" -v c="$diag_cur" -v ns="$((diag_ns - _netdiag_prev_ns))" 'BEGIN {
                    split(p, a, " "); split(c, b, " ");
                    if (ns > 0 && b[1] >= a[1] && b[2] >= a[2])
                        printf "%.3f %.3f", (b[2] - a[2]) * 8000 / ns, (b[1] - a[1]) * 8000 / ns;
                    else
                        print "? ?";
                }')"
                diag_tx="${diag_rates%% *}"; diag_rx="${diag_rates##* }"
            fi
            diag_elapsed=$(( (diag_ns - ${NETDIAG_START_NS:-$diag_ns}) / 1000000000 ))
            netdiag_snapshot "periodic" "$diag_elapsed" "$diag_tx" "$diag_rx"
            if [ "$LOSS_AUDIT" != "0" ]; then
                printf 'loss_cum: rx_dropped=%s tx_dropped=%s rx_missed=%s qdisc_dropped=%s softnet_dropped=%s softnet_time_squeeze=%s\n' "$_cum_rxdrop" "$_cum_txdrop" "$_cum_miss" "$_cum_qdrop" "$_cum_sdrop" "$_cum_sqz" >> "$NETDIAG_LOG" 2>/dev/null || true
            fi
            _netdiag_prev_ns="$diag_ns"
            [ -n "$diag_cur" ] && _netdiag_prev_bytes="$diag_cur"
        fi
        prev="$cur"; prevns="$ns"
    done
    rm -f "$CHUNK" 2>/dev/null || true
) &
MONITOR_PID=$!
trap handle_interrupt INT TERM

RC=(); _all_ok=1; _rcs=""
for (( _i=1; _i<=SHARDS; _i++ )); do
    _rc=0; wait "${PIDS[$_i]}" || _rc=$?
    RC[$_i]="$_rc"
    [ "$_rc" = "0" ] || _all_ok=0
    _rcs+="${_rcs:+ }shard${_i}=${_rc}"
done
kill "$MONITOR_PID" 2>/dev/null || true
wait "$MONITOR_PID" 2>/dev/null || true
netdiag_final_snapshot "final" || true
loss_audit_summary "final" || true
rm -f "${PREFIX}.chunk.tmp" 2>/dev/null || true

# Print shard-log highlights (failures / ring self-heal) kept off the terminal.
if [ -s "${PREFIX}.shards.log" ]; then
    _hl="$(grep -iE 'fail|error|disabled|timed out|failed' "${PREFIX}.shards.log" 2>/dev/null | head -5)" || true
    [ -n "$_hl" ] && printf '%s\n' "$_hl"
fi
if [ "$_all_ok" != "1" ]; then
    echo "[-] shard(s) exited with error ($_rcs) -- last lines of ${PREFIX}.shards.log:" >&2
    tail -n 15 "${PREFIX}.shards.log" 2>/dev/null || true
fi
echo "[+] shard log (full): ${PREFIX}.shards.log"
echo "[+] network diagnostics log (full): ${NETDIAG_LOG}"

# Shards cover disjoint targets; a sorted union is a valid result file.
# (On resume, previous partial results are merged in from the seed file.)
do_merge
if [ "$_all_ok" = "1" ]; then
    rm -f "$STATE_FILE" "$STATE_FILE.tmp" "${SEED_FILE:-/nonexistent}" 2>/dev/null || true
    echo "[+] scan finished normally -- resume state cleared"
else
    echo "[+] scan did not finish normally -- resume state kept (run again and choose to continue)"
fi
echo "[+] done ($_rcs): $(wc -l < "${PREFIX}.lst" 2>/dev/null || echo 0) unique results in ${PREFIX}.lst"
