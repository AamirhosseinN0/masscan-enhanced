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
| `src/pixie-threads.c` + `src/main.c` | CPU affinity actually enabled (was stubbed out; old code also pinned to `processor+1`, invalid on 4 cores). TX → even CPU, RX → odd CPU, taken modulo the process cpuset so `taskset` sharding works |
| `src/output.c` | No `fflush(stdout)` per found port unless stdout is a real tty |

New: `scripts/build-vps.sh`, `scripts/vps-tune.sh`, `scripts/run-sharded.sh`,
`scripts/test-txopt.sh` (with `scripts/test-txopt.c`).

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
intended for TCP port scans. For a plain TCP scan, each shard gets its
own kernel/libpcap BPF filter:

```text
arp or icmp or icmp6 or (tcp and dst portrange <shard source-port block>)
```

Example (4 shards): shard 1 gets `dst portrange 16384-24575`, shard 2
`24576-32767`, and so on. ARP is kept for gateway resolution and for
answering ARP requests for our IP; ICMP/ICMPv6 keeps NDP and the
diagnostic handlers working. All other shards' TCP replies are discarded
by the kernel before they enter this process's pcap ring or userspace.
`run-sharded.sh` inspects `--bpf`; a user-supplied filter is passed to
every shard unchanged and no automatic filter is added. Non-TCP scan
options or port prefixes (`U:`, `S:`, `O:`, `I:`), VLAN-tagged scans,
and custom `--bpf` stay unfiltered so a too-narrow filter cannot lose
valid results. Filter compile/install failure also falls back to
unfiltered capture (it is slower, not wrong). Every filter change must
still pass the golden scan diff and zero-drop sweep below.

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
the second covers CPU detection, shard plan, ports, shared seed, and
per-shard/custom/unfiltered BPF selection). `bash scripts/test-txbatch.sh`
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
| If provider polices pps first | ~1.0–1.2× — nothing to gain, keep the accuracy anyway |

Ceiling reminder: 60-byte probes ≈ 84 B on the wire incl. preamble/FCS,
so 500k pps ≈ 336 Mbps, 1M pps ≈ 672 Mbps.

## What was deliberately NOT changed

- **BlackRock rounds stay 14.** Fewer rounds is still a bijection but
  weakens randomization and can burst traffic into one subnet —
  practical accuracy loss on lossy paths.
- **SipHash-24 SYN cookie stays.** Cheapening it lets spoofed
  SYNACK/RST traffic inject false results. Only the non-security source
  IP/port selection within the configured range uses the cheap mixer in
  5.4; every actual cookie is still calculated and verified with the
  unchanged SipHash formula.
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
