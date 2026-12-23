#!/usr/bin/env bash
# Build the optimized masscan ON the target VPS (Ubuntu 22.04, x86_64).
#
# The Makefile's Linux flags use -march=native, so this binary is tied
# to the CPU generation of the machine that built it. Always rebuild
# on the VPS itself; never copy a binary built elsewhere.
#
# Usage:  ./scripts/build-vps.sh        (run as root, or with sudo)
set -euo pipefail

cd "$(dirname "$0")/.."

SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

export DEBIAN_FRONTEND=noninteractive
$SUDO apt-get update
$SUDO apt-get install -y \
    gcc make libpcap-dev git \
    ethtool iproute2 util-linux procps libcap2-bin

make clean
make -j"$(nproc)" CC=gcc

echo "[+] running selftest..."
./bin/masscan --selftest

$SUDO setcap cap_net_raw+eip bin/masscan || \
    echo "[!] setcap failed - run masscan with sudo instead"

echo "[+] done: $(pwd)/bin/masscan"
echo "    next: sudo ./scripts/vps-tune.sh   then   ./scripts/run-sharded.sh ... (see OPTIMIZATION-VPS.md)"
