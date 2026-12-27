#!/usr/bin/env bash
# Regression test: port selection via masscan_ports_tcp_part1/part2.txt files.
#
# Why: typing/pasting thousands of ports at the interactive prompt truncates.
# If masscan_ports_tcp_part1.txt / part2.txt sit next to run-sharded.sh (the
# scripts folder), the ports must be imported from those files instead --
# interactive choices part1/part2/parts/blank(=all detected), and CLI forms
# --ports-file <path> / --ports-file=<path> / -p@<path> / -p @<path>.
# Files use comma/whitespace separated singletons and ranges, may contain
# '#' comments, duplicates, and unsorted entries; the import must dedupe,
# sort, and pass a complete -p<spec> to masscan (here: a fake recording bin).
#
# Run on Linux/WSL/Git-Bash:  bash scripts/test-run-sharded-ports.sh
# Exit 0 = all cases pass. No real scanning happens (fake masscan binary).
set -uo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_SHARDED="$SRC_DIR/run-sharded.sh"
[ -f "$RUN_SHARDED" ] || { echo "FAIL: $RUN_SHARDED not found" >&2; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/runsharded-ports-test.XXXXXX")"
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

# Synthetic part files exercising: unsorted, dup within/across files,
# consecutive runs, an in-file range, comments, whitespace, trailing comma.
printf '80,443,22,80\n# a comment line\n100-102, 23\n9999,\n' \
    > "$CASE/scripts/masscan_ports_tcp_part1.txt"
printf '443,8000-8002,23,9000\n' \
    > "$CASE/scripts/masscan_ports_tcp_part2.txt"
printf '22,8080\n' \
    > "$CASE/scripts/masscan_livehost_tcp_part1.txt"
printf '443,9000-9001\n' \
    > "$CASE/scripts/masscan_livehost_tcp_part2.txt"

EXP_PART1="22 23 80 100 101 102 443 9999"
EXP_PART2="23 443 8000 8001 8002 9000"
EXP_BOTH="22 23 80 100 101 102 443 8000 8001 8002 9000 9999"
EXP_LIVE1="22 8080"
EXP_LIVE2="443 9000 9001"
EXP_LIVEHOST="22 443 8080 9000 9001"
EXP_ALL4="22 23 80 100 101 102 443 8000 8001 8002 8080 9000 9001 9999"

# Fake masscan: record argv (one per line, '---' between invocations) and
# create the --output-filename target so the wrapper's merge step succeeds.
cat > "$CASE/bin/masscan" <<'FAKEEOF'
#!/usr/bin/env bash
printf '%s\n' "$@" >> "$FAKE_RECORD"
echo "---" >> "$FAKE_RECORD"
_out=""
_prev=""
for _a in "$@"; do
    if [ "$_prev" = "--output-filename" ]; then _out="$_a"; fi
    case "$_a" in --output-filename=*) _out="${_a#*=}" ;; esac
    _prev="$_a"
done
[ -n "$_out" ] && printf 'open tcp 80 127.0.0.1 1234567890\n' > "$_out"
exit 0
FAKEEOF
chmod +x "$CASE/bin/masscan"

# Stubs for Linux-only probes the wrapper samples (absent on Git-Bash).
cat > "$CASE/stubs/ip" <<'STUBEOF'
#!/usr/bin/env bash
case "$*" in
    *"route show default"*) echo "default via 127.0.0.1 dev eth0 proto dhcp" ;;
    *"link show"*) printf '2: eth0: <BROADCAST,MULTICAST> mtu 1500\n    TX: bytes packets errs dropped fifo coll carrier mcast\n    0 0 0 0 0 0 0 0\n' ;;
    *) : ;;
esac
exit 0
STUBEOF
cat > "$CASE/stubs/nproc" <<'STUBEOF'
#!/usr/bin/env bash
echo 4
STUBEOF
# taskset stub: drop "-c <cpulist>" and exec the rest. Linux always ships
# util-linux taskset; Git-Bash does not, and the wrapper only pins CPUs
# through it (a missing taskset must not derail the port assertions).
cat > "$CASE/stubs/taskset" <<'STUBEOF'
#!/usr/bin/env bash
while [ "$#" -gt 0 ]; do
    case "$1" in
        -c) shift 2 ;;
        *) break ;;
    esac
done
exec "$@"
STUBEOF
chmod +x "$CASE/stubs/ip" "$CASE/stubs/nproc" "$CASE/stubs/taskset"

RECORD="$WORK/record.txt"
FAILURES=0

expand_spec() { # $1 = comma spec (singletons and a-b ranges) -> sorted numbers
    printf '%s' "$1" | tr ',' '\n' | awk -F- '
        NF==1 { print $1 }
        NF==2 { for (i=$1; i<=$2; i++) print i }' | sort -n -u | tr '\n' ' ' | sed 's/ $//'
}

reset_case() {
    : > "$RECORD"
    rm -f "$CASE"/case*.lst "$CASE"/case*.shards.log "$CASE"/.run-sharded.state \
          "$CASE"/.run-sharded.state.tmp "$CASE"/*.chunk.tmp 2>/dev/null || true
}

# first_port_spec: print the spec of the first -p<spec> or -p <spec> in $RECORD
first_port_spec() {
    awk '/^-p$/ { getline; sub(/^-p/, ""); print; exit }
         /^-p/   { sub(/^-p/, ""); print; exit }' "$RECORD"
}

assert_ports() { # $1 case name, $2 expected expanded set, $3 record-grep-must-not-match (or '')
    local name="$1" expected="$2" forbid="${3:-}" spec got
    spec="$(first_port_spec)"
    if [ -z "$spec" ]; then
        echo "FAIL $name: no -p spec reached masscan; recorded argv:" >&2
        sed 's/^/    /' "$RECORD" >&2
        FAILURES=$((FAILURES + 1)); return
    fi
    got="$(expand_spec "$spec")"
    if [ "$got" != "$expected" ]; then
        echo "FAIL $name: expanded -p ports differ" >&2
        echo "  spec:     $spec" >&2
        echo "  got:      $got" >&2
        echo "  expected: $expected" >&2
        FAILURES=$((FAILURES + 1)); return
    fi
    if [ -n "$forbid" ] && grep -q -- "$forbid" "$RECORD"; then
        echo "FAIL $name: '$forbid' leaked through to masscan argv" >&2
        FAILURES=$((FAILURES + 1)); return
    fi
    echo "PASS $name: -p spec expands to expected $expected"
}

run_interactive() { # $1 stdin-lines file, $2 log file
    ( cd "$CASE" && FAKE_RECORD="$RECORD" PATH="$CASE/stubs:$PATH" \
        bash scripts/run-sharded.sh < "$1" > "$2" 2>&1 )
}
run_cli() { # remaining args are masscan-args style; $1 = log file
    local log="$1"; shift
    ( cd "$CASE" && FAKE_RECORD="$RECORD" PATH="$CASE/stubs:$PATH" \
        bash scripts/run-sharded.sh "$@" > "$log" 2>&1 )
}

# --- Case A: interactive, blank ports => all detected part files ----------
printf '127.0.0.1\n\ncaseAout\n1000\n0\n' > "$WORK/inA.txt"
reset_case
run_interactive "$WORK/inA.txt" "$WORK/logA.txt"
assert_ports "A-interactive-blank-uses-all-detected" "$EXP_ALL4"

# --- Case B: interactive, explicit part2 -----------------------------------
printf '127.0.0.1\npart2\ncaseBout\n1000\n0\n' > "$WORK/inB.txt"
reset_case
run_interactive "$WORK/inB.txt" "$WORK/logB.txt"
assert_ports "B-interactive-part2" "$EXP_PART2"

# --- Case C: CLI --ports-file <path> ---------------------------------------
reset_case
run_cli "$WORK/logC.txt" 1000 caseCout 127.0.0.1 \
    --ports-file scripts/masscan_ports_tcp_part1.txt
assert_ports "C-cli-ports-file-part1" "$EXP_PART1" "--ports-file"

# --- Case D: CLI -p@<path> --------------------------------------------------
reset_case
run_cli "$WORK/logD.txt" 1000 caseDout 127.0.0.1 \
    -p@scripts/masscan_ports_tcp_part2.txt
assert_ports "D-cli-at-file-part2" "$EXP_PART2"

# --- Case E: regression -- typed literal ports still pass through ---------
printf '127.0.0.1\n80,443\ncaseEout\n1000\n0\n' > "$WORK/inE.txt"
reset_case
run_interactive "$WORK/inE.txt" "$WORK/logE.txt"
assert_ports "E-typed-literal-ports" "80 443"

# --- Case G: CLI literal -p merged with a ports file -----------------------
reset_case
run_cli "$WORK/logG.txt" 1000 caseGout 127.0.0.1 -p9001 \
    --ports-file scripts/masscan_ports_tcp_part1.txt
assert_ports "G-cli-literal-plus-file-merges" "22 23 80 100 101 102 443 9001 9999" "--ports-file"

# --- Case H: CLI --ports-file=<path> equals form ----------------------------
reset_case
run_cli "$WORK/logH.txt" 1000 caseHout 127.0.0.1 \
    --ports-file=scripts/masscan_ports_tcp_part2.txt
assert_ports "H-cli-ports-file-equals-form" "$EXP_PART2" "--ports-file"

# --- Case I: CRLF line endings (Windows-made files on a Linux VPS) ----------
# Regression: a trailing CR glued to the last port token ("2411\r") used to
# fail as "invalid port token" under Linux awk, even though Git-Bash awk
# (text-mode read) hides it. The token must come through clean.
printf '8080,8443\r\n443\r\n' > "$CASE/scripts/crlf_ports.txt"
reset_case
run_cli "$WORK/logI.txt" 1000 caseIout 127.0.0.1 \
    --ports-file scripts/crlf_ports.txt
assert_ports "I-crlf-ports-file" "443 8080 8443" "--ports-file"

# --- Case J: UTF-8 BOM at file start ---------------------------------------
printf '\357\273\2779090,9091\n' > "$CASE/scripts/bom_ports.txt"
reset_case
run_cli "$WORK/logJ.txt" 1000 caseJout 127.0.0.1 \
    --ports-file scripts/bom_ports.txt
assert_ports "J-bom-ports-file" "9090 9091" "--ports-file"

# --- Case K: long single line starting with small ports ---------------------
# Regression: the range-expansion loop variable must not collide with the
# split-token count; with a collision, a line like "3,2,1,7000,..." was
# silently truncated after the first few tokens on real-file-sized lines.
printf '3,2,1,7000,7001,7002,7003,7004,7005,7006,7007,7008,7009,7010\n' \
    > "$CASE/scripts/longline_ports.txt"
reset_case
run_cli "$WORK/logK.txt" 1000 caseKout 127.0.0.1 \
    --ports-file scripts/longline_ports.txt
assert_ports "K-longline-small-first" "1 2 3 7000 7001 7002 7003 7004 7005 7006 7007 7008 7009 7010" "--ports-file"

# --- Case L: BOM at the start of the SECOND imported file -------------------
printf '\357\273\2779090\n' > "$CASE/scripts/bom2_ports.txt"
reset_case
run_cli "$WORK/logL.txt" 1000 caseLout 127.0.0.1 \
    --ports-file scripts/masscan_ports_tcp_part2.txt \
    --ports-file scripts/bom2_ports.txt
assert_ports "L-bom-second-file" "23 443 8000 8001 8002 9000 9090" "--ports-file"

# --- Case M: interactive menu number 3 = livehost part1 ----------------------
# Detected catalogue order: 1 ports part1, 2 ports part2, 3 livehost part1,
# 4 livehost part2 (only files present are numbered).
printf '127.0.0.1\n3\ncaseMout\n1000\n0\n' > "$WORK/inM.txt"
reset_case
run_interactive "$WORK/inM.txt" "$WORK/logM.txt"
assert_ports "M-menu-3-livehost-part1" "$EXP_LIVE1"

# --- Case P: interactive menu number 1 = ports part1 -------------------------
printf '127.0.0.1\n1\ncasePout\n1000\n0\n' > "$WORK/inP.txt"
reset_case
run_interactive "$WORK/inP.txt" "$WORK/logP.txt"
assert_ports "P-menu-1-ports-part1" "$EXP_PART1"

# --- Case N: interactive livehost keyword = both livehost parts --------------
printf '127.0.0.1\nlivehost\ncaseNout\n1000\n0\n' > "$WORK/inN.txt"
reset_case
run_interactive "$WORK/inN.txt" "$WORK/logN.txt"
assert_ports "N-interactive-livehost-pair" "$EXP_LIVEHOST"

# --- Case R: interactive parts keyword still = ports pair only ---------------
printf '127.0.0.1\nparts\ncaseRout\n1000\n0\n' > "$WORK/inR.txt"
reset_case
run_interactive "$WORK/inR.txt" "$WORK/logR.txt"
assert_ports "R-interactive-parts-pair" "$EXP_BOTH"

# --- Case O: CLI --ports-file live2 keyword ----------------------------------
reset_case
run_cli "$WORK/logO.txt" 1000 caseOout 127.0.0.1 --ports-file live2
assert_ports "O-cli-live2-keyword" "$EXP_LIVE2" "--ports-file"

# --- Case S: interactive custom section, multi-line paste -------------------
# Paste lines until an empty line, then confirm (Enter = yes). Lines may be
# one port per line, comma lists, ranges, spaces, and # comments.
printf '127.0.0.1\ncustom\n8080\n443, 9000-9001\n22 # ssh\n\n\ncaseSout\n1000\n0\n' > "$WORK/inS.txt"
reset_case
run_interactive "$WORK/inS.txt" "$WORK/logS.txt"
assert_ports "S-custom-paste-multiline" "22 443 8080 9000 9001"

# --- Cases T/V: custom section via a file (one port per line, CRLF) ---------
printf '9090\r\n22\r\n9090,443\r\n8000-8001\r\n' > "$CASE/scripts/custom_ports.txt"
printf '127.0.0.1\ncustom\n@scripts/custom_ports.txt\n\n\ncaseTout\n1000\n0\n' > "$WORK/inT.txt"
reset_case
run_interactive "$WORK/inT.txt" "$WORK/logT.txt"
assert_ports "T-custom-file-at-one-per-line" "22 443 8000 8001 9090"

printf '127.0.0.1\ncustom\nscripts/custom_ports.txt\n\n\ncaseVout\n1000\n0\n' > "$WORK/inV.txt"
reset_case
run_interactive "$WORK/inV.txt" "$WORK/logV.txt"
assert_ports "V-custom-file-bare-path" "22 443 8000 8001 9090"

# --- Case U: decline at confirm -> back to Ports prompt, literal still works -
# Menu number 5 (= detected 4 + custom) enters the custom section; answer
# 'n' at the confirm prompt, then type a literal port at the re-asked prompt.
printf '127.0.0.1\n5\n8080\n\nn\n443\ncaseUout\n1000\n0\n' > "$WORK/inU.txt"
reset_case
run_interactive "$WORK/inU.txt" "$WORK/logU.txt"
assert_ports "U-custom-decline-then-literal" "443"

# --- Case F: missing ports file must fail loudly, not silently scan --------
reset_case
if run_cli "$WORK/logF.txt" 1000 caseFout 127.0.0.1 \
        --ports-file scripts/does-not-exist.txt; then
    echo "FAIL F-missing-ports-file: exited 0 with a nonexistent ports file" >&2
    FAILURES=$((FAILURES + 1))
elif grep -q "does-not-exist" "$WORK/logF.txt"; then
    echo "PASS F-missing-ports-file: nonzero exit, error names the file"
else
    echo "FAIL F-missing-ports-file: nonzero exit but error does not name the file:" >&2
    sed 's/^/    /' "$WORK/logF.txt" >&2
    FAILURES=$((FAILURES + 1))
fi

if [ "$FAILURES" -ne 0 ]; then
    echo "RESULT: $FAILURES case(s) FAILED" >&2
    exit 1
fi
echo "RESULT: all port-file cases passed"
