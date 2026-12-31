#!/usr/bin/env bash
# =============================================================================
# masscan-enhanced — ONE-COMMAND VPS SETUP (Ubuntu 22.04, x86_64, virtio-net)
#
# Fresh VPS, just run this (as root, or a user with passwordless/normal sudo):
#
#   curl -fsSL https://raw.githubusercontent.com/AamirhosseinN0/masscan-enhanced/master/scripts/setup-vps.sh | sudo bash
#
# What it does, in order:
#   1. FETCH   installs git if needed, clones/updates this repo from GitHub
#              into ./masscan-enhanced under the current folder, then re-runs
#              itself from the clone (everything stays in that folder)
#   2. TUNING  kernel + virtio tuning (scripts/vps-tune.sh --persist)
#   3. BUILD   compiles the optimized masscan ON this machine (-march=native),
#              runs --selftest, sets cap_net_raw
#   4. SWEEP   ramps --rate up step by step and measures real packet drops
#              (softnet_stat + link counters); stops at the first rate that drops
#   5. REPORT  prints:  "YOUR BEST SWEEP RATE IS: <n> pps" + exact run commands
#
# Already inside a clone? Just run:  bash scripts/setup-vps.sh
#
# Environment knobs:
#   REPO_URL     repo to clone        (default: AamirhosseinN0/masscan-enhanced)
#   BRANCH       branch to clone      (default: master)
#   INSTALL_DIR  clone destination    (default: $PWD/masscan-enhanced, i.e.
#                                     a folder inside the directory you run from)
#   TARGET       sweep target range   (default: this VPS's own subnet)
#   RATES        sweep rates to try   (default: 25000 50000 100000 200000 400000 800000)
#   SKIP_TUNE=1 / SKIP_SWEEP=1        skip those steps (the sweep is also
#                                     asked about interactively, default No)
#   RUN_SWEEP=1                       run the sweep without asking
# =============================================================================
set -uo pipefail

REPO_URL="${REPO_URL:-https://github.com/AamirhosseinN0/masscan-enhanced.git}"
BRANCH="${BRANCH:-master}"
INSTALL_DIR="${INSTALL_DIR:-$PWD/masscan-enhanced}"

log()  { echo "[setup] $*"; }
warn() { echo "[setup][warn] $*"; }
die()  { echo "[setup][FATAL] $*" >&2; exit 1; }

# ---------------------------------------------------------------- sudo / root
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 || die "need root or sudo (re-run with sudo)"
    SUDO="sudo"
fi

# ------------------------------------------------------------ repo? or bootstrap
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
SCRIPT_DIR=""
if [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
    SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" 2>/dev/null && pwd || true)"
fi

if [ -z "$SCRIPT_DIR" ] || [ ! -f "$SCRIPT_DIR/../Makefile" ]; then
    # ---- bootstrap mode: we were piped via curl, fetch the repo first ----
    log "bootstrap mode: fetching $REPO_URL"

    export DEBIAN_FRONTEND=noninteractive
    $SUDO apt-get update -qq
    $SUDO apt-get install -y -qq git ca-certificates curl || die "apt install git failed"

    if [ -d "$INSTALL_DIR/.git" ]; then
        log "updating existing clone in $INSTALL_DIR"
        $SUDO git -C "$INSTALL_DIR" fetch --quiet origin "$BRANCH" || die "git fetch failed"
        $SUDO git -C "$INSTALL_DIR" checkout --quiet "$BRANCH" || die "git checkout failed"
        $SUDO git -C "$INSTALL_DIR" pull --ff-only --quiet || die "git pull failed"
    else
        $SUDO mkdir -p "$(dirname "$INSTALL_DIR")"
        log "cloning into $INSTALL_DIR"
        $SUDO git clone --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR" || die "git clone failed"
    fi
    $SUDO chmod +x "$INSTALL_DIR/scripts/"*.sh 2>/dev/null || true

    log "re-running installer from the clone..."
    exec $SUDO bash "$INSTALL_DIR/scripts/setup-vps.sh" "$@"
fi

REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_DIR" || die "cannot cd to $REPO_DIR"
chmod +x scripts/*.sh 2>/dev/null || true

log "repo: $REPO_DIR"

# ---------------------------------------------------------------- iface + sweep target
IFACE="${IFACE:-$(ip route show default 2>/dev/null | awk '{print $5; exit}')}"
IFACE="${IFACE:-eth0}"

detect_target() {
    local cidr addr pfx a b c d ipnum mask net
    cidr="$(ip -o -4 addr show dev "$IFACE" scope global 2>/dev/null | awk '{print $4}' | head -n1)"
    if [ -z "$cidr" ]; then echo ""; return; fi
    addr="${cidr%/*}"; pfx="${cidr##*/}"
    IFS=. read -r a b c d <<<"$addr"
    ipnum=$(( (a << 24) | (b << 16) | (c << 8) | d ))
    mask=$(( 0xFFFFFFFF << (32 - pfx) & 0xFFFFFFFF ))
    net=$(( ipnum & mask ))
    echo "$(( (net >> 24) & 255 )).$(( (net >> 16) & 255 )).$(( (net >> 8) & 255 )).$(( net & 255 ))/$pfx"
}
TARGET="${TARGET:-$(detect_target)}"
[ -n "$TARGET" ] || TARGET="127.0.0.1/32"

# ---------------------------------------------------------------- step 2: tuning
log "step 1/3: installing build dependencies..."
export DEBIAN_FRONTEND=noninteractive
$SUDO apt-get update -qq || die "apt-get update failed"
$SUDO apt-get install -y gcc make libpcap-dev git ethtool iproute2 util-linux procps libcap2-bin || die "apt install failed"

if [ "${SKIP_TUNE:-0}" != "1" ]; then
    log "step 2/3: kernel/virtio tuning..."
    $SUDO bash "$REPO_DIR/scripts/vps-tune.sh" --persist "$IFACE" || warn "tuning had errors (continuing)"
    echo "[setup] TUNING DONE"
else
    log "step 2/3: tuning skipped (SKIP_TUNE=1)"
fi

# ---------------------------------------------------------------- step 3: build
log "step 3/3: building optimized masscan on $(uname -m) (native CPU)... "
make clean >/dev/null 2>&1 || true
make -j"$(nproc)" CC=gcc || die "build failed"
./bin/masscan --selftest >/dev/null 2>&1 || die "selftest failed after build"
$SUDO setcap cap_net_raw+eip bin/masscan 2>/dev/null || warn "setcap failed; run masscan with sudo"
log "build OK: $REPO_DIR/bin/masscan"
echo "[setup] MASSCAN INSTALLED"

# ---------------------------------------------------------------- step 4: rate sweep (asked first, default: skip)
BEST=0
SWEEP_DONE=0
RATES="${RATES:-25000 50000 100000 200000 400000 800000}"
SWEEP_SECS="${SWEEP_SECS:-20}"
RUN_SWEEP_NOW=0
if [ "${SKIP_SWEEP:-0}" = "1" ]; then
    log "sweep skipped (SKIP_SWEEP=1)"
elif [ "${RUN_SWEEP:-0}" = "1" ]; then
    RUN_SWEEP_NOW=1
else
    # Ask on the terminal. NB: when this script is piped via curl, stdin
    # IS the script stream, so the answer must be read from /dev/tty.
    # No tty (non-interactive run) means: skip the sweep.
    ans=""
    if [ -r /dev/tty ]; then
        printf "Run the packet-drop rate sweep? (tests rates [%s], ~%ss each, max ~2 min) [y/N] " "$RATES" "$SWEEP_SECS" > /dev/tty
        read -r ans < /dev/tty || ans=""
    fi
    case "$ans" in
        y|Y|yes|YES) RUN_SWEEP_NOW=1 ;;
        *) log "sweep skipped — run it later anytime with: RUN_SWEEP=1 bash scripts/setup-vps.sh" ;;
    esac
fi

if [ "$RUN_SWEEP_NOW" = "1" ]; then
    SWEEP_DONE=1
    log "rate sweep: target=$TARGET iface=$IFACE rates=[$RATES] (${SWEEP_SECS}s each)"
    log "sweep stops at the first rate that drops a single packet"

    # softnet_stat columns are hex per CPU: 1=processed 2=dropped 3=time_squeeze.
    # (Was $3: that summed time_squeeze events, not actual backlog drops.)
    softnet_dropped() { awk '{s+=$2} END{print s+0}' /proc/net/softnet_stat 2>/dev/null || echo 0; }
    link_dropped() {
        local v
        v="$(ip -s link show dev "$IFACE" 2>/dev/null | awk '/RX:/{getline; print $3; exit}')"
        case "$v" in ''|*[!0-9]*) echo 0 ;; *) echo "$v" ;; esac
    }

    : > sweep-results.txt
    for r in $RATES; do
        b_soft="$(softnet_dropped)"; b_link="$(link_dropped)"
        start="$(date +%s)"
        timeout -k 2 "$SWEEP_SECS" $SUDO ./bin/masscan "$TARGET" -p1-65535 \
            --rate "$r" --retries 0 --wait 0 \
            -oL "$REPO_DIR/.sweep-$r.lst" >"$REPO_DIR/.sweep-$r.log" 2>&1
        rc=$?
        dur=$(( $(date +%s) - start ))
        a_soft="$(softnet_dropped)"; a_link="$(link_dropped)"
        delta=$(( (a_soft - b_soft) + (a_link - b_link) ))

        if [ "$delta" -le 0 ]; then
            BEST="$r"
            echo "rate $r pps: OK (zero drops, ${dur}s)" >> sweep-results.txt
            log "  rate $r pps ............ OK (zero drops, ${dur}s)"
            if [ "$rc" = "0" ] && [ "$dur" -lt $((SWEEP_SECS - 2)) ]; then
                warn "  range exhausted in ${dur}s before ${SWEEP_SECS}s — set TARGET to a bigger range you own for a stricter sweep"
                break
            fi
        else
            echo "rate $r pps: DROPPED $delta packets" >> sweep-results.txt
            log "  rate $r pps ............ DROPS ($delta packets) — stopping sweep"
            break
        fi
    done
    echo "sweep results saved to $REPO_DIR/sweep-results.txt"
fi

# ---------------------------------------------------------------- step 5: report
echo ""
echo "==============================================================="
echo "TUNING DONE"
echo "MASSCAN INSTALLED: $REPO_DIR/bin/masscan"
if [ "$BEST" -gt 0 ]; then
    echo "$BEST" > best-rate.txt
    echo "YOUR BEST SWEEP RATE IS: ${BEST} pps  (zero packet drops, saved to best-rate.txt)"
    echo ""
    echo "Run it like this (single process):"
    echo "  $REPO_DIR/bin/masscan <TARGET-RANGE> -p80,443 --rate $BEST --retries 2 -oL results.lst"
    echo ""
    echo "Run it like this (all cores, recommended):"
    echo "  cd $REPO_DIR && bash scripts/run-sharded.sh $BEST results <TARGET-RANGE> -p80,443"
else
    if [ "$SWEEP_DONE" = "1" ]; then
        echo "YOUR BEST SWEEP RATE IS: none found clean — even the lowest rate dropped packets."
        echo "Try manual low rates first, e.g.:  RATES='5000 10000 25000' RUN_SWEEP=1 bash scripts/setup-vps.sh"
        echo "Or check: link saturated? provider policing pps? other traffic on the box?"
    else
        echo "RATE SWEEP SKIPPED — no measured best rate (by your choice)."
        echo "Start conservative (e.g. --rate 100000) and validate with the golden test"
        echo "in OPTIMIZATION-VPS.md before going faster. Run the sweep anytime with:"
        echo "  RUN_SWEEP=1 bash scripts/setup-vps.sh"
        echo ""
        echo "Run it like this (single process):"
        echo "  $REPO_DIR/bin/masscan <TARGET-RANGE> -p80,443 --rate 100000 --retries 2 -oL results.lst"
        echo ""
        echo "Run it like this (all cores, recommended):"
        echo "  cd $REPO_DIR && bash scripts/run-sharded.sh 100000 results <TARGET-RANGE> -p80,443"
    fi
fi
echo "==============================================================="
