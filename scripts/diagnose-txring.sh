#!/usr/bin/env bash
# diagnose-txring.sh -- collect everything needed to debug the
# "ARP timed-out resolving MAC address" failure when the opt-in AF_PACKET
# TX ring (MASSCAN_TXRING=1) is enabled, on a specific VPS/kernel/NIC combo.
#
# Usage (inside the masscan-enhanced repo on the VPS):
#     git pull
#     bash scripts/diagnose-txring.sh
#
# It runs automated tests (ring on, ring off, --router-mac bypass,
# tcpdump capture, strace of the ring syscalls) and writes ONE log
# file: diagnose-<host>-<date>.log in the repo directory.
# Paste the ENTIRE file back. It changes nothing on the system and
# sends only a handful of harmless test probes to 8.8.8.8:443.
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || pwd)"
if [ -x "$SCRIPT_DIR/../bin/masscan" ]; then
    REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
elif [ -x "./bin/masscan" ]; then
    REPO_DIR="$PWD"
else
    echo "ERROR: run this from inside the masscan-enhanced repo (bin/masscan not found)."
    echo "       cd <repo> && bash scripts/diagnose-txring.sh"
    exit 1
fi
cd "$REPO_DIR" || exit 1

LOG="diagnose-$(hostname 2>/dev/null || echo vps)-$(date +%Y%m%d-%H%M%S).log"
exec > >(tee "$LOG") 2>&1

unset MASSCAN_NO_TXRING
SUDO=""
if [ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1; then
    SUDO=sudo
fi

hdr() { echo; echo "===== $* ====="; }
run() { echo "+ $*"; "$@" 2>&1 || true; }

# masscan single-target test; extra masscan args in "$@"
mt() {
    echo "+ masscan-test (MASSCAN_TXRING=1): ./bin/masscan 8.8.8.8 -p443 --rate 1000 --wait 0 $*"
    timeout -k 2 25 $SUDO env MASSCAN_TXRING=1 ./bin/masscan 8.8.8.8 -p443 --rate 1000 --wait 0 "$@" 2>&1 || true
}

hdr "BASIC INFO"
run date
run uname -a
run hostname
head -3 /etc/os-release 2>/dev/null || true
lscpu 2>/dev/null | grep -E '^(Architecture|Model name|CPU\(s\))' || true
run nproc

hdr "REPO / BINARY STATE"
run git log --oneline -3
run git status --short
run ls -l bin/masscan
run file bin/masscan
command -v getcap >/dev/null 2>&1 && run getcap bin/masscan
ldd bin/masscan 2>&1 | head -8 || true

hdr "NETWORK STATE"
run ip -br link
run ip route
IFACE="$(ip route 2>/dev/null | awk '/default/{print $5; exit}')"
[ -n "$IFACE" ] || IFACE=eth0
GW="$(ip route 2>/dev/null | awk '/default/{print $3; exit}')"
echo "detected iface=$IFACE gateway=$GW"
run ip -o addr show dev "$IFACE"
run ip neigh show dev "$IFACE"
run ip -s link show dev "$IFACE"
command -v ethtool >/dev/null 2>&1 && run ethtool -i "$IFACE"
for f in address type mtu operstate; do
    echo "sysfs $IFACE/$f: $(cat /sys/class/net/$IFACE/$f 2>/dev/null || echo '?')"
done

hdr "KERNEL ARP SANITY (ping gateway -- proves kernel-level ARP works)"
if [ -n "$GW" ]; then
    run ping -c 2 -W 2 "$GW"
    run ip neigh show "$GW"
else
    echo "no default gateway found"
fi

hdr "TEST 1: opt-in ring ON (MASSCAN_TXRING=1 -- the failing case)"
run ip -s link show dev "$IFACE"
mt
run ip -s link show dev "$IFACE"

hdr "TEST 2: default sendmmsg TX (MASSCAN_NO_TXRING=1 -- expected to work)"
echo "+ MASSCAN_NO_TXRING=1 ./bin/masscan 8.8.8.8 -p443 --rate 1000 --wait 0"
timeout -k 2 25 $SUDO env MASSCAN_NO_TXRING=1 ./bin/masscan 8.8.8.8 -p443 --rate 1000 --wait 0 2>&1 || true

hdr "TEST 3: --router-mac bypass, ring ON (skips ARP entirely)"
GW_MAC=""
if [ -n "$GW" ]; then
    GW_MAC="$(ip neigh show "$GW" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="lladdr") print $(i+1)}')"
fi
if [ -n "$GW_MAC" ]; then
    RM="$(echo "$GW_MAC" | tr ':' '-')"
    echo "gateway MAC=$GW_MAC -> --router-mac $RM"
    mt --router-mac "$RM"
else
    echo "no gateway MAC in neighbor table -- run the ping in the previous section first, then re-run this script"
fi

hdr "TEST 4: tcpdump while ring ON (do ARP requests leave the NIC?)"
if command -v tcpdump >/dev/null 2>&1; then
    TFILE=".diag-tcpdump.txt"
    run ip -s link show dev "$IFACE"
    $SUDO timeout 22 tcpdump -i "$IFACE" -e -n -l arp -c 30 >"$TFILE" 2>&1 &
    TPID=$!
    sleep 2
    mt
    wait "$TPID" 2>/dev/null || true
    echo "--- tcpdump capture ---"
    cat "$TFILE" 2>/dev/null || true
    echo "--- end tcpdump ---"
    run ip -s link show dev "$IFACE"
    rm -f "$TFILE"
else
    echo "tcpdump NOT installed (install: apt-get install -y tcpdump)"
fi

hdr "TEST 5: strace of ring syscalls, ring ON (the smoking gun)"
if command -v strace >/dev/null 2>&1; then
    SFILE=".diag-strace.txt"
    echo "+ strace -f -tt -e trace=socket,bind,setsockopt,mmap,sendto,sendmsg,send env MASSCAN_TXRING=1 ./bin/masscan 8.8.8.8 -p443 --rate 1000 --wait 0"
    timeout -k 2 25 $SUDO strace -f -tt -e trace=socket,bind,setsockopt,mmap,sendto,sendmsg,send -o "$SFILE" env MASSCAN_TXRING=1 ./bin/masscan 8.8.8.8 -p443 --rate 1000 --wait 0 >/dev/null 2>&1 || true
    echo "--- strace (ring-relevant lines) ---"
    grep -E "AF_PACKET|PACKET_TX_RING|PACKET_VERSION|PACKET_QDISC|sendto\(|bind\(|socket\(|mmap\(.*PROT|E[A-Z][A-Z]+ " "$SFILE" 2>/dev/null | head -300 || true
    echo "--- strace raw head ---"
    head -120 "$SFILE" 2>/dev/null || true
    echo "--- end strace ---"
    rm -f "$SFILE"
else
    echo "strace NOT installed (install: apt-get install -y strace)"
fi

hdr "TEST 6: minimal canonical ring sender variants (ringtest)"
# Independent minimal sender (kernel-selftest style). Variants:
# bypass on/off x single-block(32MiB)/multi-block ring geometry.
# Sniffs its own wire bytes and waits for the gateway ARP reply.
if command -v gcc >/dev/null 2>&1; then
    if gcc -O2 -Wall -o /tmp/ringtest scripts/ringtest.c 2>&1; then
        echo "ringtest compiled OK"
        OURIP="$(ip -o -4 addr show dev "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1)"
        OURMAC="$(cat /sys/class/net/$IFACE/address 2>/dev/null)"
        if [ -n "$GW" ] && [ -n "$OURIP" ] && [ -n "$OURMAC" ]; then
            for cfg in raw-all trig-null trig-msg trig-mac trig-sllzero trig-ap raw-arpproto arpproto-tcp raw-tpmac dgram dgram-tpmac; do
                echo "--- ringtest mode=$cfg (iface=$IFACE gw=$GW ourip=$OURIP mac=$OURMAC) ---"
                timeout -k 2 15 $SUDO /tmp/ringtest "$IFACE" "$GW" "$OURIP" "$OURMAC" "$cfg" 2>&1 || true
            done
        else
            echo "cannot determine gw/ourip/mac for ringtest (GW=$GW OURIP=$OURIP OURMAC=$OURMAC)"
        fi
    else
        echo "ringtest COMPILE FAILED"
    fi
else
    echo "gcc NOT installed"
fi

hdr "KERNEL LOG TAIL"
$SUDO dmesg 2>/dev/null | tail -25 || echo "dmesg not available"

hdr "DONE"
echo "paste the ENTIRE file below back in chat:"
echo "  $REPO_DIR/$LOG"
wc -l "$LOG" 2>/dev/null || true
