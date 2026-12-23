#!/usr/bin/env bash
# Kernel / virtio tuning for masscan on a KVM VPS (Ubuntu 22.04, virtio_net).
#
# Everything here is runtime-only unless --persist is given. All steps
# are best-effort: whatever the hypervisor/driver refuses is skipped
# with a warning, never fatal.
#
# Usage:  sudo ./scripts/vps-tune.sh [--persist] [interface]
#         interface defaults to the iface with the default route.
set -uo pipefail

PERSIST=0
IFACE=""
for arg in "$@"; do
    case "$arg" in
        --persist) PERSIST=1 ;;
        *) IFACE="$arg" ;;
    esac
done
if [ -z "$IFACE" ]; then
    IFACE="$(ip route show default | awk '{print $5; exit}')"
fi
IFACE="${IFACE:-eth0}"

warn() { echo "[!] $*"; }
ok()   { echo "[+] $*"; }

echo "== masscan VPS tuning: iface=$IFACE cpus=$(nproc) driver=$(ethtool -i "$IFACE" 2>/dev/null | awk -F': ' '/^driver:/{print $2}')"

# ---------------------------------------------------------------- sysctl
# rmem_max caps the 128 MiB libpcap buffer masscan requests; backlog and
# budget size the softirq drain path that bursty SYNACKs arrive on.
for kv in \
    "net.core.rmem_max=268435456" \
    "net.core.wmem_max=268435456" \
    "net.core.netdev_max_backlog=250000" \
    "net.core.netdev_budget=600" \
    "net.ipv4.conf.$IFACE.rp_filter=0" \
; do
    sysctl -w "$kv" >/dev/null 2>&1 && ok "sysctl $kv" || warn "sysctl $kv failed"
done

if [ "$PERSIST" = 1 ]; then
    cat > /etc/sysctl.d/99-masscan.conf <<EOF
net.core.rmem_max=268435456
net.core.wmem_max=268435456
net.core.netdev_max_backlog=250000
net.core.netdev_budget=600
net.ipv4.conf.$IFACE.rp_filter=0
EOF
    ok "persisted sysctl to /etc/sysctl.d/99-masscan.conf"
fi

# ---------------------------------------------------------------- rings
# Grow virtio RX/TX rings to the driver maximum so bursts of SYNACKs
# are absorbed by the NIC ring instead of dropped by softnet.
rxtx() { ethtool -g "$IFACE" 2>/dev/null | awk -v sec="$1" -v key="$2" '
    /^Pre-set maximums:/ {insec=1; next}
    /^Current hardware/ {insec=0}
    insec && $1==key":" {print $2}'; }
RXMAX="$(rxtx x RX)"; TXMAX="$(rxtx x TX)"
for rings in "rx $RXMAX" "tx $TXMAX"; do
    set -- $rings
    [ -n "$2" ] && [ "$2" != "0" ] || continue
    if ethtool -G "$IFACE" "$1" "$2" >/dev/null 2>&1; then
        ok "ethtool -G $IFACE $1 $2"
    else
        warn "ethtool -G $IFACE $1 $2 refused by driver (keeping current)"
    fi
done

# ---------------------------------------------------------------- queues
# Multiqueue virtio (if the host is configured for it) spreads RX/TX
# across vCPUs. Single-queue vhost setups will refuse this; that's fine.
CURCOMB="$(ethtool -l "$IFACE" 2>/dev/null | awk '/^Combined:/{print $2; exit}')"
if [ -n "$CURCOMB" ] && [ "$CURCOMB" -lt "$(nproc)" ]; then
    if ethtool -L "$IFACE" combined "$(nproc)" >/dev/null 2>&1; then
        ok "ethtool -L $IFACE combined $(nproc) (was $CURCOMB)"
    else
        warn "ethtool -L combined $(nproc) refused (single-queue vNIC; continuing)"
    fi
fi

# ---------------------------------------------------------------- offloads
# GRO can delay/coalesce the tiny SYNACK/RST packets masscan lives on;
# GSO/TSO are meaningless for raw 60-byte probes. Turn them off.
ethtool -K "$IFACE" gro off gso off tso off >/dev/null 2>&1 \
    && ok "offloads gro/gso/tso off" \
    || warn "could not change offloads (continuing)"

# ---------------------------------------------------------------- RPS/XPS
# Spread softirq packet processing across all vCPUs (RPS) and pick TX
# queues on the sending CPU (XPS) instead of everything landing on CPU0.
NPROC="$(nproc)"
MASK="$(printf '%x' $(( (1 << NPROC) - 1 )))"
for q in /sys/class/net/"$IFACE"/queues/rx-*; do
    [ -e "$q/rps_cpus" ] && echo "$MASK" > "$q/rps_cpus" 2>/dev/null
    [ -e "$q/rps_flow_cnt" ] && echo 32768 > "$q/rps_flow_cnt" 2>/dev/null
    [ -e "$q/xps_cpus" ] && echo "$MASK" > "$q/xps_cpus" 2>/dev/null
done
for q in /sys/class/net/"$IFACE"/queues/tx-*; do
    [ -e "$q/xps_cpus" ] && echo "$MASK" > "$q/xps_cpus" 2>/dev/null
done
ok "RPS/XPS mask=$MASK on $IFACE queues"

# ---------------------------------------------------------------- IRQ affinity
# Round-robin the vNIC IRQs over CPUs 1..N-1, keeping CPU0 free for TX.
IRQS="$(grep -E ":.*$IFACE" /proc/interrupts 2>/dev/null | cut -d: -f1 | tr -d ' ')"
i=1
for irq in $IRQS; do
    cpu=$(( (i % NPROC) ))
    echo "$cpu" > "/proc/irq/$irq/smp_affinity_list" 2>/dev/null \
        && ok "irq $irq -> cpu $cpu" || warn "irq $irq affinity failed"
    i=$((i + 1))
done

# ---------------------------------------------------------------- summary
echo "== summary"
ethtool -g "$IFACE" 2>/dev/null | tail -n +2
ethtool -l "$IFACE" 2>/dev/null | tail -n +2
ip -s link show "$IFACE" | grep -A2 -E 'RX:|TX:'
echo "queues: rx=$(ls -d /sys/class/net/$IFACE/queues/rx-* 2>/dev/null | wc -l) tx=$(ls -d /sys/class/net/$IFACE/queues/tx-* 2>/dev/null | wc -l)"
echo "done. Now run the rate sweep in OPTIMIZATION-VPS.md before any big scan."
