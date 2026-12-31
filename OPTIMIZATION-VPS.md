# Masscan optimization for Ubuntu 22.04 / x86_64 / virtio-net VPS (4 vCPU)

Target machine profile (from `ethtool -i eth0`): Ubuntu 22.04, `x86_64`,
KVM/QEMU `virtio_net` NIC. Stock masscan wastes most of this machine:
it runs exactly **2 threads** (1 TX + 1 RX) regardless of core count,
sends every packet with a `sendto()` syscall via libpcap, captures with
a ~2 MiB buffer at 64 KiB snaplen, and was built `-O2` generic with
per-packet `assert()` calls. All changes below preserve scan semantics:
same probe wire format, target coverage, SYN-cookie verification formula,
and BlackRock permutation — output must match at equal zero-drop rates
(verify with the golden test). Since 5.4, only the non-security choice of
source IP/port within the configured range uses a different mixer, so the
selected source port (and therefore the cookie value for a given probe)
can differ from stock; it always stays inside the configured range/shard
block. Fixed IPv4 probe bytes for the same inputs are unchanged.

## One-command setup (recommended)

On a fresh VPS (Ubuntu 22.04, root or sudo):

```bash
curl -fsSL https://raw.githubusercontent.com/AamirhosseinN0/masscan-enhanced/master/scripts/setup-vps.sh | sudo bash
```

This fetches this repo, tunes the kernel/virtio NIC, builds the
optimized masscan on the machine, runs the rate sweep, and finishes by
printing `YOUR BEST SWEEP RATE IS: <n> pps` plus the exact commands to
run your scans. Already inside a clone: `bash scripts/setup-vps.sh`.

## What changed in the code

| File | Change |
|---|---|
| `Makefile` | Linux: `-O3 -march=native -mtune=native -DNDEBUG -flto` (was `-O2` generic, asserts on) |
| `src/rawsock.c` + `src/stub-pcap.[ch]` | Snaplen 65536 → 2048 (RX drops >1514 B anyway); `pcap_set_buffer_size(128 MiB)` before activate (non-fatal if refused); **AF_PACKET `sendmmsg()` TX batching is the default Linux transmit path** (256 packets per syscall on the normal kernel send path; partial sends are retried and unsent packets fall back to libpcap). The **AF_PACKET TX ring** (TPACKET_V2, 16384×2048 B frames, `PACKET_QDISC_BYPASS`) remains available by opting in with `MASSCAN_TXRING=1`; if it is disabled, unavailable or fails, transmit uses the sendmmsg batch, then libpcap. `MASSCAN_NO_TXBATCH=1` disables batching and `MASSCAN_NO_TXRING=1` skips the ring. The `--bpf` filter is compiled and installed with libpcap (`pcap_compile`/`pcap_setfilter`); if filter setup fails, capture continues unfiltered rather than dropping an entire scan. |
| `src/txbatch.[ch]` | Platform-neutral bounded TX batch: 256 x 2048-byte slots, copies each packet, flushes on explicit flush or full batch, retries partial `sendmmsg()` suffixes, sends only the unsent packets through libpcap, and disables batching after 3 consecutive failed batches. Also provides a single-producer reserve/commit/cancel direct-slot API so builders can fill the slot in place; the original enqueue API remains. Unit-tested without raw sockets. |
| `src/rawsock.c` + `src/txbatch.[ch]` (5.4) | On Linux, `rawsock_send_probe_ipv4/ipv6` build the probe directly in a reserved sendmmsg batch slot when the batch is the active TX path, removing the temporary stack frame and enqueue copy. If a slot is unavailable, a length is invalid, or the batch is disabled, the normal stack frame + send path handles that packet. `--packet-trace` still emits the same trace. |
| `src/templ-pkt.c` (5.4) | IPv4 header checksum is finished incrementally from the template's partial header sum (including IPv4 options and UDP length fixup) instead of re-summing the whole header per packet. IP ID, addresses, lengths, ports, sequence numbers and TCP/UDP/SCTP/ICMP checksums use safe wider big-endian stores. Checksum math and all packet bytes are unchanged. |
| `src/main.c` + `src/util-mix.h` (5.4) | Only the non-security source-IP/source-port selection hash inside the configured range uses a fast SplitMix64-style mixer. Mask/range and shard-block logic are unchanged. Actual SYN cookies are still SipHash; retries, random walk and BlackRock are untouched. |
| `src/main.c` | TCP replies are checked against this shard's source-port range before the SYN-cookie SipHash is calculated. Non-TCP handlers keep their original order. The probe flush flag is now `batch_size == 1` (IPv4 and IPv6), so the last probe of each throttle batch is actually flushed; previously `!batch_size` was always false inside the loop. |
| `src/crypto-blackrock.[ch]` | `blackrock_init()` precomputes exact reciprocals for the two Feistel divisors. `blackrock_shuffle()` replaces each hot-path divide/modulo with a 128-bit multiply-high reciprocal step plus one correction subtraction. The output and permutation are identical for every range, seed and round count tested. Compilers without 128-bit integer support keep the original `/` and `%` implementation. |
| `src/crypto-siphash24.h` + `src/syn-cookie.c` | The fixed 16-byte SipHash-2-4 used by IPv4 SYN cookies is a register-based, always-inline specialization (`siphash24_2x64`). On little-endian hosts the cookie function builds the two message words and two key words directly, eliminating the generic byte-oriented buffer path without changing the hash formula or output. Big-endian and unknown-endianness builds, plus the generic `siphash24()` used elsewhere, keep the original implementation. |
| `scripts/run-sharded.sh` | The automatic per-shard kernel BPF filter is narrowed to TCP SYN-ACK replies for the default open-only scan, so closed-port RSTs are dropped before reaching userspace. Modes that need other TCP flags (banners, closed-port/all output, protocol-specific handlers, raw capture/tracing/config files) automatically retain the previous all-TCP port-range filter. Explicit `--bpf`, non-TCP modes and VLAN scans keep their existing pass-through or unfiltered behavior. |
| `src/pixie-threads.c` + `src/main.c` | CPU affinity actually enabled (was stubbed out; old code also pinned to `processor+1`, invalid on 4 cores). TX → even CPU, RX → odd CPU, taken modulo the process cpuset so `taskset` sharding works |
| `src/output.c` | No `fflush(stdout)` per found port unless stdout is a real tty |

New: `scripts/build-vps.sh`, `scripts/vps-tune.sh`, `scripts/run-sharded.sh`,
`scripts/test-txopt.sh` (with `scripts/test-txopt.c`),
`scripts/test-p2opt.sh` (with `scripts/test-p2opt.c`).

Linux TX defaults to **AF_PACKET `sendmmsg()` batch -> libpcap**; the TX
ring is not opened unless requested. `MASSCAN_TXRING=1` opts into the
mmap ring first, giving **AF_PACKET TX ring -> sendmmsg batch -> libpcap**.
`MASSCAN_NO_TXBATCH=1` disables batching, after which the default falls
to the ring if it can open; adding `MASSCAN_NO_TXRING=1` leaves libpcap.
`MASSCAN_NO_TXRING=1` alone skips only the ring, so the sendmmsg batch
remains active on virtio hosts where the ring is broken.
`MASSCAN_TXBATCH_QDISC_BYPASS=1` opts into `PACKET_QDISC_BYPASS`; it is
off by default until A/B tested on the target kernel/NIC. When an
opted-in TX ring fails at runtime (ARP self-heal or repeated submit
errors), masscan switches to the sendmmsg batch immediately; the next
`run-sharded.sh` run with `MASSCAN_TXRING=1` skips the ring from the
start because the prior log still records `TX ring disabled`.

## Step 1 — build ON the VPS (required: `-march=native`)

```bash
./scripts/build-vps.sh        # apt deps, make CC=gcc, --selftest, setcap
```

⚠️ The binary is tied to this CPU generation. Rebuild if the VPS moves
to a different host type. For a portable binary, replace
`-march=native` with `-march=x86-64-v3` in the Makefile Linux block.

Note: Windows Defender quarantines the compiled `masscan` ELF when it
appears on the Windows C: drive — build on the VPS (or in WSL's home
dir), not on Windows. If scripts arrive with CRLF endings:
`sed -i 's/\r$//' scripts/*.sh`.

## Step 2 — kernel/virtio tuning (once per boot, or `--persist`)

```bash
sudo ./scripts/vps-tune.sh --persist
```

Raises `rmem_max/wmem_max` to 256 MiB (caps the pcap buffer request),
`netdev_max_backlog`/`budget`, grows virtio rings to driver max, tries
`combined` queues = nproc (host may refuse single-queue vNICs — fine),
turns off GRO/GSO/TSO, sets RPS/XPS masks across all vCPUs, spreads
vNIC IRQs over CPUs 1..N−1.

## Step 3 — find your real (zero-drop) rate: rate sweep

Never trust a guessed `--rate`. Sweep on a range you own/control:

```bash
for r in 25000 50000 100000 200000 400000; do
  ip -s link show eth0 | grep -A1 RX:        # note dropped count
  sudo ./bin/masscan <your-range> -p80 --rate $r --retries 0 \
       -oL /tmp/sweep-$r.lst
  ip -s link show eth0 | grep -A1 RX:        # dropped must stay 0
  grep dropped /proc/net/softnet_stat        # column 3 must stay 0
done
```

Your usable rate = highest rate with **zero** drops. If a TX/RX thread
pins at 100% CPU but drops stay 0, you are CPU-bound (good — the
optimizations raise this ceiling). If the rate plateaus far below CPU
saturation, the provider/NIC is policing pps and no code helps further.

On startup look for the active transmit path:
`[+] if(eth0): AF_PACKET sendmmsg TX active (...)` is the default, or
`[+] if(eth0): AF_PACKET TX ring active (...)` when `MASSCAN_TXRING=1`.
If neither appears, transmit fell back to libpcap (check earlier log
lines for the reason).

## Step 4 — golden accuracy test (do once, before trusting speed)

```bash
# Baseline: low rate, retries 3, on a controlled range
sudo ./bin/masscan <range> -p<ports> --rate 5000 --retries 3 -oL golden.lst

# Optimized config at your swept rate, retries 2
./scripts/run-sharded.sh <your_zero_drop_rate> test <range> -p<ports>

diff <(sort golden.lst) <(sort test.lst)   # must be empty (modulo hosts that flapped)
```

Repeat the optimized run 3×; results must be stable and drop-free.

## Step 5 — production runs: one shard per CPU pair (all cores)

```bash
./scripts/run-sharded.sh 400000 results 10.0.0.0/8 -p80,443
# -> results.shard1.lst .. results.shardN.lst, merged sorted to results.lst
```

Shard count is derived from the detected CPU count: `N = CPUs / 2`
(4 vCPUs -> 2 shards, 8 -> 4, 16 -> 8; minimum 1, capped at 64;
odd extra CPUs go to the first shards). Each masscan process runs
exactly 2 threads (TX + RX), so each shard is pinned with `taskset`
to its own contiguous CPU slice, gets `--shard i/N`, its share of
the total `--rate`, a disjoint power-of-two `--adapter-port` block
(16384-49151 split across shards), and all shards receive the same
`--seed` so their BlackRock permutations partition the target
space. Override the shard count with `MASSCAN_SHARDS=<n>` (clamped
to 1..min(64, CPUs)). The launch lines print the full plan.

**TCP-only scope and per-shard capture filter.** This launcher is
intended for TCP port scans. For the default open-only TCP scan each
shard gets its own narrowed kernel/libpcap BPF filter:

```text
arp or icmp or icmp6 or (tcp and dst portrange <shard source-port block> and (tcp[13] & 0x12) = 0x12)
```

Example (4 shards): shard 1 gets `dst portrange 16384-24575`, shard 2
`24576-32767`, and so on. The TCP flag test accepts only SYN+ACK replies
(`0x12`), so closed-port RSTs are discarded in the kernel instead of
being copied into this process's pcap ring and handled in userspace. ARP
is kept for gateway resolution and for answering ARP requests for our
IP; ICMP/ICMPv6 keeps NDP and the diagnostic handlers working. All other
shards' TCP replies are still discarded by the kernel.

The launcher automatically keeps the previous broader filter for modes
that may need non-SYN-ACK TCP replies or raw packets:

```text
arp or icmp or icmp6 or (tcp and dst portrange <shard source-port block>)
```

This broad TCP fallback applies to `--banners`/`--banner`, `--rawudp`,
protocol/banner handlers (`--heartbleed`, `--ticketbleed`, `--vuln`,
`--http-*`, `--hello*`, `--script`, nmap payload/probe options),
`--capture`, `--pcap`/`--pcap-filename`, `--packet-trace`/
`--trace-packet`, config-file options (`--conf`/`--config`/`-c`), and
`--resume`. Closed-port or `all` output (`--show closed`, `--show all`,
`--output-status=open,closed`, etc.) needs RSTs and therefore also
selects the broad all-TCP filter. `--output-noshow` only removes output
categories and does not enable closed-port results, so it does not
disable the narrowed filter. Open-only output such as `--open-only` or
`--show open` keeps the narrowed SYN-ACK filter. The launch output states
which filter is active and the reason when the broad fallback is used.

`run-sharded.sh` inspects `--bpf`; a user-supplied filter is passed to
every shard unchanged and no automatic filter is added. Non-TCP scan
options or port prefixes (`U:`, `S:`, `O:`, `I:`), VLAN-tagged scans,
and custom `--bpf` stay unfiltered so a too-narrow filter cannot lose
valid results. Filter compile/install failure also falls back to
unfiltered capture (it is slower, not wrong). Every filter change must
still pass the golden scan diff and zero-drop sweep below.

**Network diagnostics log.** Each `run-sharded.sh` run now writes
`<name>.netstat.log` alongside `<name>.shards.log`. It records `start`,
`periodic` (default every 5 s; override with
`MASSCAN_NETSTAT_INTERVAL=<seconds>`), and `final` snapshots for the
selected interface (respects masscan `--interface`/`-e`, otherwise the
default-route interface). Each snapshot contains:

- `tx_mbps`/`rx_mbps` from guest interface byte-counter deltas, plus
  normalized `ip -s link` counters: bytes, packets, errors, dropped,
  missed, overrun, carrier errors, etc.;
- a compact `tc -s qdisc` summary: qdisc count, summed
  dropped/overlimits/requeues, maximum backlog bytes/packets and root
  qdisc, with detail lines only for nonzero drops/backlogs;
- nonzero matching `ethtool -S` driver counters for drops, misses,
  errors, FIFO/overrun, throttling, backlog, busy, and bandwidth
  allowance/queue drops when the driver exposes them;
- loss-audit counters (default on, `MASSCAN_LOSS_AUDIT=0` disables):
  `softnet:` processed/dropped/time_squeeze summed over CPUs from
  `/proc/net/softnet_stat` (hex columns 1/2/3), and `cpu:` total/steal
  jiffies from `/proc/stat` (steal delta % = host descheduling vCPUs).

The RX counters are read from the guest interface **before** the
per-shard BPF filters. If this file shows RX traffic (and/or non-zero
interface drops or backlog) while masscan's userspace reply traffic is
low, that distinguishes replies arriving and being filtered from replies
never reaching the VPS or being dropped by the provider. Share
`<name>.netstat.log` with support when diagnosing scan symmetry.

The monitor also appends a compact network segment to every live progress
line next to the mean pps:

```text
... | found 123 | ETA 00:10:00 | net tx=174.2Mbps rx=1.8Mbps drp=rx0/tx0 miss0 qdrop0 qback=0B/0p
```

`tx`/`rx` are guest interface upload/download Mbps, `drp=rx/tx` are
interface RX/TX packet drops since the previous sample, `miss` is RX
missed, `qdrop` is the qdisc drop increase, and `qback` is the current
maximum qdisc backlog in bytes/packets. The detailed cumulative counters
remain in `<name>.netstat.log`. The loss audit adds `sd=` (softnet
backlog drops) and `sqz=` (softnet time_squeeze) per sample, a
`cumdrop(...)` cumulative total that appears only once any drop counter
has moved, and a periodic `loss_cum:` line in the netstat log.

**Loss audit: proving zero-drop and locating the bottleneck.** At normal
finish and on interruption, `run-sharded.sh` prints an end-of-scan
`=== loss audit ===` block (also appended to `<name>.netstat.log`) with
every counter's **delta since scan start** and a verdict naming the
source. The binary prints a matching one-line summary to
`<name>.shards.log` at exit (`[-] loss-audit: attempts=... found=...
pcap_drop=... tx_fallback_failed=...`), including libpcap ring drops
(`pcap_drop`, Linux `ps_drop`) and per-class RX reject counts
(parse failures, not-my-IP/port, bad SYN-cookie, duplicates) that guest
counters cannot see. Reading a nonzero delta:

| Counter (delta > 0) | Bottleneck |
|---|---|
| `tx_qdisc_dropped` | TX queue full: driver/virtqueue not draining (steal burst, one hot TX queue) |
| `tx_driver_dropped` | virtio TX path saturated (`xmit_skb` failure) |
| `rx_driver_dropped`, `rx_missed` | virtio RX ring/alloc-refill failure: guest RX falling behind |
| `softnet_dropped` | kernel RX backlog full (`net.core.netdev_max_backlog`) |
| `softnet_time_squeeze` | NAPI budget exhausted with work left: precursor warning, not itself a drop |
| `steal` % high | hypervisor descheduling vCPUs: explains simultaneous TX/RX bursts and pps dips |
| binary `pcap_drop` > 0 (guest counters flat) | libpcap RX ring full: receive thread not draining fast enough |
| binary `tx_fallback_failed` > 0 | sendmmsg failed AND libpcap fallback failed: packets lost inside masscan |
| binary `bad_cookie`/`parse_fail` rising | replies arriving but rejected in userspace (wrong shard port range/BPF would show as `not_my_port`) |

`verdict: CLEAN` means zero increments in all guest drop counters over
the scan window. Guest counters cannot see provider/host-side policer
drops after packets leave the guest, so the full proof standard is:
**CLEAN verdict + empty diff on a golden low-rate retest** (same target
list at a known-safe rate, results diffed). If guest counters are clean
but a controlled receiver sees fewer arrivals than packets sent, the
loss is off-guest (provider fabric) — no guest counter can show it.

**TX batching on by default.** On Ethernet adapters, Linux transmit opens
a TX-only AF_PACKET `SOCK_RAW` socket (protocol 0, so it receives no
packet copies) and uses `sendmmsg()` on the regular kernel send path, not
`PACKET_TX_RING`, without requiring any environment flag. The mmap TX
ring is opt-in with `MASSCAN_TXRING=1`; if an opted-in ring is disabled,
cannot be opened, or fails at runtime, masscan switches to this batch
path. Non-Ethernet link types keep using libpcap framing. Prepared
packets are copied into a 256 x 2048-byte batch. The batch is
submitted at the existing flush points (last probe of each throttle
batch, ARP/NDP immediate flush, stack transmit-queue flush, final flush)
or when full. The probe loop's flush flag was corrected from
`!batch_size` (always false inside the loop) to `batch_size == 1`, so
that intended last-probe flush now really occurs for IPv4 and IPv6. If `sendmmsg()` accepts only a prefix of the batch, the
remaining suffix is retried; if it reports an error, only packets not
accepted by the kernel are sent through libpcap. After three consecutive
failed batches the batch socket is closed and transmit continues via
libpcap. This path carries the same packets and retries as before and
does not change SYN-cookie, probe, or output semantics. Benchmark it on
the VPS with the golden test and zero-drop sweep; the expected gain is
mainly syscall/TX-CPU overhead when batching is active.

**5.4 — cheaper per-packet TX CPU work.** When sendmmsg is the active TX
path, the probe is now written straight into the reserved batch slot (no
`px[2048]` stack buffer and no enqueue memcpy). The IPv4 header checksum
is finished from the template's precomputed partial sum rather than
looping over the header for every packet, and field/checksum writes use
wide big-endian stores. On the TX hot loop, the source IP/port selector
inside `--adapter-port`/source-ip masks uses a fast non-cryptographic
SplitMix64-style mixer instead of SipHash; **actual SYN cookies still use
the unchanged SipHash formula**, retries are unchanged, and the chosen
port stays inside the shard block. Consequently a given probe may get a
different source port/cookie value than before, while fixed probe bytes
and scan output stay identical.

Tests for 5.4: `bash scripts/test-txopt.sh` checks a golden digest of
probe bytes from the pre-5.4 generator (TCP/UDP/SCTP/ICMP, TCP options,
TTL, VLAN, raw-IP, target/source grids), mixer vectors/bit sensitivity,
port-block containment, and fixed unchanged SYN-cookie SipHash vectors.
`bin/masscan --selftest` runs 50,000 randomized IPv4 checksum cases
(header lengths 20–60 bytes) comparing incremental and full checksums.
`bash scripts/test-txbatch.sh` covers direct-slot reservation,
commit/cancel, auto-flush, invalid length, and send-failure fallback.

Component microbenchmarks on WSL x86_64 (gcc `-O3 -march=native -DNDEBUG
-flto`, CPU time, best of 7 rounds × 5M iterations) show probe build
including the old copy at **9.63–9.72 ns → 4.68–4.70 ns/packet (~2.06×
faster)**, and source selection at **8.93–8.97 ns → 0.61 ns (~14.6×
faster)**. The real SipHash call stayed at ~8.9–9.0 ns. These are
component microbenchmarks, not an end-to-end scan rate: overall TX CPU
gain will be smaller because throttling, loop bookkeeping, batching and
kernel/syscall work remain. Measure full scan throughput on the VPS.

**Exact hash optimizations and kernel RST filtering.** These changes are
also on by default in a normal build and in `run-sharded.sh`; none
requires an environment flag. They are optimizations only, not a weaker
hash or changed scan behavior:

- `bash scripts/test-p2opt.sh` checks the BlackRock golden digest from
  the pre-change implementation across 22 ranges (1 through
  `1099511627775`), four seeds, and rounds 1, 2, 3, 4, 14, and 15; it
  also exhaustively checks permutation/bounds and
  `unshuffle(shuffle(i)) == i` for ranges through 4096 at 14 rounds. It
  checks the standard 16-byte SipHash vector, 100,000 randomized
  fixed-length word pairs against generic `siphash24()`, and 200,000
  deterministic IPv4 SYN cookies against both generic SipHash and the
  pre-change golden digest.
- WSL x86_64 component timings (gcc `-O3 -march=native -DNDEBUG -flto`,
  CPU time, best of five 2M-shuffle rounds) measured BlackRock at
  **~87 ns → 72–73 ns per shuffle (~15–17% lower)** across ranges
  1001, 65535, 16M, and `1e12`. The specialized inline 16-byte SipHash
  measured **6.56 ns/hash**; the pre-change generic cookie component
  measured **~10.3 ns** in the comparison oracle. These are component
  numbers, not end-to-end pps; production cookie calls also include call
  overhead, so measure the real workload on the VPS.
- `bash scripts/test-run-sharded-shards.sh` covers the default narrowed
  filter and the broad fallbacks for closed/all output, banners,
  protocol handlers, pcap/tracing/config options, plus custom `--bpf`,
  UDP, and VLAN pass-through/unfiltered cases. An isolated WSL veth
  end-to-end run of the real script against ports 18080 (open) and
  12345 (closed) completed normally, reported the narrowed SYN-ACK
  filter, produced only the open-port result in the merged list, and
  captured no scanner RST sent back to the closed port. The shard log
  reported `found=1`, and the open-port entry was merged into the final
  result list.

Long port lists (thousands of ports) truncate when typed/pasted at the
prompt — import them from a file instead. Four files ship in `scripts/`:
`masscan_ports_tcp_part1.txt`, `masscan_ports_tcp_part2.txt`,
`masscan_livehost_tcp_part1.txt`, `masscan_livehost_tcp_part2.txt`
(comma/whitespace singletons and ranges, `#` comments, CRLF tolerated).
Interactively the prompt lists the detected files numbered 1–4 in that
order — enter a number to use that file, press Enter for all detected,
or type `part1`/`part2`/`live1`/`live2`/`parts`/`livehost`/`all`. The
next menu number (`custom`) opens a custom section: paste your own
ports over multiple lines (one per line, commas, spaces, ranges,
`#` comments) or enter one `@path/to/file` line (any of those formats,
CRLF ok), then confirm the unique-port count shown. On the
command line: `--ports-file live2`, `--ports-file masscan_ports_tcp_part1.txt`,
`-p@masscan_livehost_tcp_part1.txt`. Files are merged, deduplicated,
sorted and compressed into ranges, so the 6,483-port two-part list
becomes a ~7 KB `-p` spec. Regression test:
`bash scripts/test-run-sharded-ports.sh` and
`bash scripts/test-run-sharded-shards.sh` (fake masscan, no scanning;
the second covers CPU detection, shard plan, ports, shared seed,
narrowed/broad/custom/unfiltered BPF selection, and the network
diagnostics log including periodic sampling and explicit interface
selection).
`bash scripts/test-p2opt.sh` covers exact BlackRock and SipHash
optimization equality. `bash scripts/test-txbatch.sh`
compiles and runs the portable C unit tests for TX batching, partial
sends, ordered fallback, direct-slot ownership/fallback, and automatic
disable (no raw sockets). `bash scripts/test-txopt.sh` builds and runs
the probe-byte golden test, mixer tests, and unchanged SYN-cookie SipHash
vectors against the current tree.

`run-sharded.sh` detects the usable CPU count, starts one shard per
CPU pair (8 vCPUs -> 4 shards pinned to CPUs 0-1, 2-3, 4-5, 6-7), splits
`--rate` between them, shares one `--seed` across all shards, and gives
each shard a disjoint power-of-two `--adapter-port` block inside
16384-49151 (8192 ports each with 4 shards — masscan requires the
source-port range size to be a power of two) so SYN-cookie
verification demultiplexes responses. It forces `--retries 2` — keep
retries; dropping them to "go faster" silently loses accuracy on lossy
paths. Keep `--wait` at the default 10 s.

Scan time estimate: `time = addresses × ports × (retries+1) / rate + wait`.

## Expected speedup (vs stock build, same zero-drop accuracy)

| Config | Typical gain |
|---|---|
| Optimized build + tuning only (1 process) | ~1.2–1.5× (more if the stock build was dropping on the small pcap buffer) |
| + sharding (one process per CPU pair; 4 threads on 4 vCPU, 8 threads on 8 vCPU) | ~1.8–2.2× cumulative on 4 vCPU |
| + AF_PACKET TX ring (opt-in with `MASSCAN_TXRING=1`) | up to ~3× cumulative when CPU-bound |
| + AF_PACKET sendmmsg TX batch (default Linux Ethernet TX path) | medium to large TX syscall/CPU savings; measure on the VPS |
| + 5.4 cheaper per-packet TX (component microbenchmark only) | probe build ~2.06× faster, source selection ~14.6× faster; overall scan gain is smaller, measure on the VPS |
| + exact P2 hashes (component microbenchmark only) | BlackRock shuffle ~87 → 72–73 ns (~15–17% lower); specialized 16-byte SipHash 6.56 ns vs ~10.3 ns generic cookie component; overall scan gain is smaller, measure on the VPS |
| + SYN-ACK-only per-shard BPF (default open-only `run-sharded.sh`) | closed-port RST copies and userspace work removed; gain depends on closed-port share and CPU headroom, measure on the VPS |
| If provider polices pps first | ~1.0–1.2× — nothing to gain, keep the accuracy anyway |

Ceiling reminder: 60-byte probes ≈ 84 B on the wire incl. preamble/FCS,
so 500k pps ≈ 336 Mbps, 1M pps ≈ 672 Mbps.

## What was deliberately NOT changed

- **BlackRock rounds stay 14.** Fewer rounds is still a bijection but
  weakens randomization and can burst traffic into one subnet —
  practical accuracy loss on lossy paths.
- **SipHash-2-4 SYN cookie stays.** Cheapening it lets spoofed
  SYNACK/RST traffic inject false results. Only the non-security source
  IP/port selection within the configured range uses the cheap mixer in
  5.4; every actual cookie is still calculated and verified with the
  unchanged SipHash-2-4 formula and output (the P2 change only
  specializes the fixed 16-byte input in registers).
- **No PF_RING DNA / DPDK.** Both need a supported physical NIC/driver;
  virtio-net vNICs cannot use them.
- **No AF_PACKET RX ring / multi-RX workers.** RX still goes through
  libpcap (now with a 128 MiB buffer), but each shard's libpcap handle
  has the per-shard kernel BPF filter above, so it no longer copies every
  shard's replies. A custom RX ring/PACKET_FANOUT stays the next lever
  only if profiling shows RX is still bound after filtering; it needs an
  architecture change best validated against your VPS with the golden
  test above.
- `--banners` remains a separate, slower second phase: scan SYN-only
  at full rate first, then banner-grab only the live hosts found.
