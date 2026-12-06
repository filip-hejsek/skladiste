# Download benchmarks

How parallel downloads are measured, and what the measurements show;
the decisions they support are in DECISIONS.md (Downloads). Most runs
use simulated mirrors: reproducible, independent of the internet
connection, and they cost the mirrors no bandwidth. Real mirrors
calibrate the simulation and validate its results.

Why it matters: requests aren't pipelined, so each file costs a round
trip to the server, and one connection moves at most one file per round
trip. With many small files, that bounds throughput long before
bandwidth does.

## Simulated network

`scripts/netsim.sh` (usage in its header) runs a command in a client
network namespace behind simulated mirrors, all under `unshare -rn`
(no root needed: veth, bridges and netem work in a user namespace):

- the namespace of the script is the router: a bridge, whose port to
  the client is the access link shared by all mirrors (rate, base RTT,
  jitter, loss, queue);
- one namespace per mirror: nginx on its own IP (10.77.0.11 on), with
  the mirror's extra RTT and bandwidth (netem), and optionally
  `limit_rate` (per request, and only after the first write, so it
  slows large files only), a connection limit (`503` beyond it),
  `keepalive_requests`, or `404` for every Kth file (a mirror that
  isn't in sync).

HTB does the downlink's rate, and its queue (`--qdisc`) is a FIFO
(`--queue` packets of 1514 bytes, counted in bytes: 1000 by default,
16 ms at 730 Mbit/s, 200 ms at 60) or fq_codel, as Linux and many
routers use (default limits); the downlink's delay, jitter and loss are
applied on the mirrors' side, before it. Not netem's own limit: it
counts buffers, which GSO makes up to 64 KB, so 1000 of them held up
to 11.6 MB. Nor capping GSO at a packet (`gso_max_size 1500`), which
makes the mirror's stack pay for each packet: one connection was then
app-limited at about 590 Mbit/s.

Static neighbour entries, so the first connection pays no ARP round
trip. HTTPS by default, as the handshake is part of what a new
connection costs; the script's own CA (in `tmp/netsim/tls`) has the
mirrors' IPs as SANs. Checked: TCP connect and TLS each take one round
trip of the configured RTT, and two mirrors share a 20 Mbit/s downlink
at 18.7 Mbit/s in all. `--logs DIR` keeps each mirror's access log,
with nginx's connection number and the request's number on it, to see
how a client uses its connections.

Network profiles (`--profile`), from the calibration (Real mirrors):
`fiber` (730/720 Mbit/s, 19 ms), `router` (90 Mbit/s, 19 ms),
`wifi-5ghz` (60 Mbit/s, 20 ms), `wifi-24ghz` (45 Mbit/s, 20 ms),
`wifi-weak` (12 Mbit/s, 20 ms); the RTT is the whole round trip to geo,
and uplinks other than fiber's are guesses. Not yet modelled: a server,
and the jitter and retransmissions of weak WiFi.

## Workloads

Lists of sizes, which `netsim.sh files SIZES DIR` turns into sparse
files, a pacman repo of them and the list the example reads.
`scripts/workload.sh NAME` prints the benchmarks' workloads:

- `small`: the packages under 1 MB of a week's upgrade, every other one
  by size: 1138 files, 243 MiB, median 123 KB. The case where round
  trips dominate: at 19 ms, 22 s of round trips over one connection
  against 2.8 s of transfer on `fiber`.
- `mixed`: the packages under 60 MB of that week, every tenth by size:
  311 files, 770 MiB, 84 over 1 MB. Large and small files at once, as
  in an upgrade.
- `medium`, 300 files of 1-2 MB, and `large60`, 60 of 8 MB: where
  bodies take most of a file's time.
- `COUNTxSIZE+...`, e.g. 300 files of 20 KB and a large one.

The week is `scripts/workloads/week.sizes`, from
`scripts/upgrade-sizes.sh 2026/11/08 2026/11/15`: the packages of core
and extra whose version changed between two days of the archive (3190
packages, 29.7 GiB, far more than one system downloads). Given a file
of names (e.g. `pacman -Qq` of a real system, kept locally, as no list
of anyone's packages is kept in the repo), it counts only those.

End to end, with importing: the 42 packages of `build --fetch
filesystem bash coreutils` from the test mirror's snapshot (CLAUDE.md).

## Running them

`examples/download.rs` downloads a list from the mirrors given through
`download_all`, as skl does, into sinks that only count, so it measures
the network and not importing. It prints the time, and files, bytes
and the last finish per origin; `--trace FILE` writes each file's
finish time, size, origin and the worker's wait for its response.
`-n`, `--mirrors-at-once` and `--connections-per-server` are skl's
options of the same names, and `--small` sets `Parallel::small`.

pacman as a comparison: `scripts/pacman-bench.sh DIR N`, run in
`netsim.sh`, times `pacman -Sw` of a workload's repo with
`ParallelDownloads = N`, a database and cache of its own, as root of
the user namespace without download user and sandbox, and the netsim CA
bind-mounted over the system's bundle. Its time includes checking the
SHA-256 after the downloads. pacman takes each file from the first
server that has it, so its parallel downloads are connections to one
origin.

`scripts/bench.sh TABLE` runs a table below, defined in
`scripts/bench/TABLE.sh`: the workload, and each configuration's netsim
options and example options (or pacman's). It runs every configuration
once per round, interleaved, each in a netsim of its own, and gives the
median and range of each over the rounds, also of the files each mirror
served and what the table adds (in `tmp/bench/TABLE-DATE/results.txt`,
with each run's output and trace). Build the example first (`cargo
build --release --example download`). A table's numbers change with the
machine (those below: a Ryzen 7 4700U), so compare within one run of
it.

## Results

Simulated, measured on 2026-12-06 at the commit that added these
tables (3 rounds unless said otherwise; medians, with the range where
it matters). Each heading names its table.

### Downloads at once (`connections`)

`small` from one mirror, against skl's `-n` and pacman 7.1's
`ParallelDownloads`:

| profile     | `-n` 1  | 2      | 3     | 5      | 8      | 12     | 16     | pacman 5, 8, 16       |
|-------------|---------|--------|-------|--------|--------|--------|--------|-----------------------|
| `fiber`     | 25.4 s  | 13.1 s | 9.5 s | 6.3 s  | 4.7 s  | 4.1 s  | 3.75 s | 6.7, 4.9, 3.7 s       |
| `wifi-5ghz` | 58.3 s  | 42.5 s |       | 36.1 s |        |        |        | 36.6 s                |
| `wifi-weak` | 197.6 s |        |       | 178.6 s |       |        |        |                       |

The bytes alone take about 3 s on `fiber`, 36 s on `wifi-5ghz` and
170 s on `wifi-weak`. On fiber, more connections keep paying off up to
16 (5 to 8 saves 24 %, 8 to 16 another 21 %); over WiFi 5 are at the
link's rate, and 2 within 20 % of it. pacman's connections do about as
well as skl's (its time also includes checking the files' SHA-256).

### Link sharing and queueing (`sharing`, `queueing`)

What a model of scheduling may assume. Throughput against connections,
files of equal size from one mirror (`large60` on `fiber`, 24 files of
4 MB on `wifi-5ghz`), Mbit/s:

| link, queue           | N=1  | 2    | 3    | 5    | 8    |
|-----------------------|------|------|------|------|------|
| `fiber`, FIFO         | 529 (502-534) | 602 (593-622) | 648 (637-663) | 661 | 661 (646-667) |
| `fiber`, fq_codel     | 556  | 617  | 636  | 648  | 628  |
| `wifi-5ghz`, FIFO     | 54.6 | 56.6 | 56.6 | 56.7 | 56.7 |
| `wifi-5ghz`, fq_codel | 54.0 | 55.7 | 56.2 | 56.5 | 56.6 |

One connection loses the round trip between its files (60 of about
20 ms of 7 s on `fiber`, 24 of 14 s on WiFi); from 3 on, the
connections fill the link between them. fq_codel holds its queue at
5 ms, under the bandwidth-delay product of `fiber` (1.7 MB), which
costs 2-5 % from 3 connections on.

The wait for a response (from the request to its first bytes, as the
worker measures it) of 300 files of 20 KB over one connection, alone
and while 1 or 4 others download large files (200 MB or 4×50 MB on
`fiber`, 40 MB or 4×10 MB on `wifi-5ghz`; `--small 1`; the waits of
files that ended from 0.5 s until the large ones did), ms:

| link, queue           | alone, median | next to 1: p10, median, p90 | next to 4          |
|-----------------------|---------------|-----------------------------|--------------------|
| `fiber`, FIFO         | 19.5 | 19.7, 20.2, 20.9    | 19.3, 19.6, 32.9   |
| `fiber`, fq_codel     | 19.5 | 19.4, 19.7, 20.0    | 19.3, 19.4, 19.7   |
| `wifi-5ghz`, FIFO     | 20.5 | 105, 166, 192       | 83, 129, 165       |
| `wifi-5ghz`, fq_codel | 20.5 | 20.4, 20.7, 21.2    | 20.4, 20.5, 20.8   |

Behind the FIFO on WiFi (200 ms of queue at 60 Mbit/s) a large download
fills the queue, and every request waits behind it: 5-8 times the round
trip. On `fiber` its 16 ms stay mostly empty, filling at times with 4
large downloads. fq_codel keeps a sparse flow ahead of the queue, so
the waits stay at the round trip. The whole runs: next to 1 large file,
8.86 s behind the FIFO against 7.23 s behind fq_codel on WiFi (the
large file alone takes about 5.6 s there), 4.45 s against 4.36 s on
`fiber`; the small files alone take 6.1 s on `fiber` and 7.1 s on WiFi.

### Mirrors (`mirrors`)

The five calibrated mirrors (Real mirrors): the direct fiber link at
6 ms, each mirror adding the rest of its time per request on a kept
connection (it4i's server time as round trip), in reflector's order
(purring, n-ix, it4i, foxmire, 23m) and with it4i, the slowest per
file, first. `small`, against mirrors at once:

| mirrors at once | N=5, reflector's order | N=5, it4i first | N=8, reflector's order |
|-----------------|------------------------|-----------------|------------------------|
| N (default)     | 3.87 s                 | 4.13 s          | 3.42 s                 |
| 2               | 3.87 s (3.74-3.91)     | 5.53 s          | 3.38 s                 |
| 1               | 4.16 s                 | 16.86 s         | 3.55 s                 |

With all five, connections move: it4i, foxmire and 23m serve 7 files
each, and n-ix (about 700 files) and purring (about 400) the rest.
Whichever mirror comes first, that is within 7 % of the best choice of
mirrors made in advance, which loses 4-fold when a slow mirror is
first. Other workloads, N=5, reflector's order and it4i first: `mixed`
9.41 s and 9.88 s (9.79-12.86), `medium` 5.71 s (5.44-5.79) and 5.54
s, `large60` 6.00 s and 5.94 s (5.66-6.16), all near the link's rate;
with the larger files, connections stay on more mirrors (in `medium`
foxmire and 23m serve 60-95 files each, it4i 12). `small` over a
60 Mbit/s link (`--down 60mbit --rtt 7`): 35.9 s and 36.0 s, the link's
rate, with files spread over all five.

### Small files first (`small-first`, `breakdown`)

`mixed` from one mirror over `fiber`, N=8, against `--small K` (5
rounds):

| K | 0      | 1      | 2      | 3      | 4      | 5      | 6      | 7      | 8      |
|---|--------|--------|--------|--------|--------|--------|--------|--------|--------|
|   | 9.73 s | 9.52 s | 9.50 s | 9.51 s | 9.55 s | 9.51 s | 9.52 s | 9.57 s | 9.73 s |

The ranges are within 0.1 s except single slow runs with K=5 to 7
(9.90-10.18 s); the bytes alone take 9.2 s at the 704 Mbit/s the link
peaks at. Where the time goes (`breakdown`: the client's received
bytes sampled every 2 ms by `scripts/sample-link.py`, the mirror's
access log, `scripts/breakdown.py`; time lost = a span's length less
its bytes at the peak rate; the end runs from the first connection
being done):

| K | lost: first second | middle | end               | end's length |
|---|--------------------|--------|-------------------|--------------|
| 0 | 0.07 s             | 0.28 s | 0.01 s            | 0.02 s       |
| 3 | 0.08               | 0.05   | 0.00 (0-0.12)     | 0.04         |
| 5 | 0.10               | 0.04   | 0.00 (0-0.02)     | 0.05         |
| 7 | 0.13               | 0.06   | 0.11 (0.03-0.20)  | 0.15         |
| 8 | 0.33               | 0.04   | 0.00              | 0.07         |

With largest first alone (K=0), the small files come last, where each
waits a round trip with the link mostly idle: 0.28 s lost. With all
small first (K=8), the first second is lost to the small files' waits
before a large file fills the link. In between, the small files' waits
overlap the large bodies, and once the connections switch to largest
first, they end together; the end costs more only when the one
large-first connection still has a large file (K=7). The mirror's
sockets are sampled too (`ss -ti` every 20 ms, in each run's `ss`):
their congestion windows show how the connections share the link.

## Real mirrors

- Calibration: `scripts/calibrate.sh LABEL [SERVER...]` (only bash,
  curl, tar and awk, so it runs on a host, in a container and on a
  server alike) measures per server new connections (TCP, TLS, first
  byte), requests over a kept connection, one package of about 10 MB
  over one connection and 4 at once, about 50 MB in all, and records
  the local link (WiFi band and signal where `iw` sees them; a
  container's virtual device is marked as such). Results with median
  and range go to `tmp/calibrate/LABEL-DATE.txt`. To run from each
  place, against `geo.mirror.pkgbuild.com` (the default) and a few of
  the nearest mirrors (`--mirrorlist FILE --top N` takes them from a
  mirror list).
- pasta: the container reaches the internet through pasta. TCP connect
  takes a real round trip (about 23-26 ms to geo over WiFi), so pasta
  doesn't complete handshakes locally. On the direct link, geo with
  50 MB gave 604 and 496 Mbit/s in the container against 619 and 510 on
  the host, and the same handshake and request times to the
  millisecond; so the container is fine for benchmarks.
- Places (2026-11-22, the host, geo only, 10 samples each; medians):

  | place                        | request on a kept connection | TCP, TLS | 10 MB alone, 4 at once |
  |------------------------------|------------|----------|-----------------|
  | ethernet without the router  | 19.2 ms    | 16, 28 ms | 347, 387 Mbit/s |
  | ethernet through the router  | 18.9 ms    | 18, 28 ms | 88, 92 Mbit/s   |
  | WiFi 5 GHz, -67 dBm          | 20.0 ms    | 19, 31 ms | 63, 54 Mbit/s   |
  | WiFi 2.4 GHz, -21 dBm        | 19.0 ms    | 18, 34 ms | 50, 44 Mbit/s   |
  | WiFi 2.4 GHz, -58 dBm        | 20.5 ms    | 22, 94 ms | 44, 42 Mbit/s   |
  | WiFi 2.4 GHz, -73 dBm        | 21.4 ms    | 20, 32 ms | 24, 23 Mbit/s   |
  | WiFi 5 GHz, -86 dBm          | 19.2 ms    | 21, 33 ms | 14, 11 Mbit/s   |

  A web speed test without the router: 730 Mbit/s down, 721 up, 14 ms
  to a server in Prague, 3.7 ms jitter. The round trip to geo is the
  same everywhere (WiFi adds a millisecond or two); bandwidth varies
  50-fold. The router's port negotiates 100 Mbit/s. 4 at once gain
  nothing except on the direct link, so the link is the limit, not a
  limit per connection; there 10 MB is too short for slow start
  (`--size 50` instead). WiFi at -58 dBm on 2.4 GHz had handshakes up to
  240 ms (retransmissions, probably).
- Mirrors (the direct link; the 5 fastest of a fresh `reflector
  --country Czechia,Germany --fastest 10` list, in its order; 10 MB,
  geo with 50 MB):

  | mirror                 | request, kept | TCP, TLS, first byte new | alone, 4 at once |
  |------------------------|---------|---------------------|------------------|
  | mirrors.purring.online | 9.5 ms  | 9, 23, 9 ms         | 241, 526 Mbit/s  |
  | mirrors.n-ix.net       | 7.9 ms  | 9, 79, 56 ms        | 692, 799 Mbit/s  |
  | mirror.it4i.cz         | 64.8 ms | 10, 22, 64 ms       | 540, 597 Mbit/s  |
  | mirrors.foxmire.space  | 16.0 ms | 15, 26, 16 ms       | 484, 398 Mbit/s  |
  | mirror.23m.com         | 11.7 ms | 12, 34, 14 ms       | 556, 530 Mbit/s  |
  | geo.mirror.pkgbuild.com | 18.7 ms | 15, 30, 17 ms      | 619, 510 Mbit/s  |

  The cost per file differs 8-fold, and reflector's order (by
  throughput) doesn't show it: it4i is 10 ms away but takes about
  55 ms to answer each request. n-ix is slow to set up a connection and
  the fastest over a kept one.
- Servers: an Oracle cloud VM is 1.2 ms from geo but gets 51 Mbit/s
  alone and 49 with 4 at once (a cap of the VM, apparently), with
  TLS handshakes of 100-200 ms. An Anthropic cloud environment reaches
  mirrors through a local proxy (TCP connect 0.1 ms): 70 ms per request
  on a kept connection, 106 Mbit/s over one connection and 308 with 4,
  where parallel downloads matter most.

- Validation: `scripts/real-list.sh SERVER` picks a fixed random
  sample of current packages from a mirror's core and extra databases
  (default 500 of at most 300 KB, about 50 MB; `--names FILE` keeps only
  those named, e.g. by `pacman -Qq`, kept locally), as current files are
  all that mirrors have. `scripts/validate.sh LABEL LIST SERVER...`
  (or `--mirrorlist F --top 5`) downloads it in rounds that interleave
  configurations (in its header: one connection, 5 to the first server
  as pacman does, the defaults, the defaults with `--first HOST` first,
  and pacman itself). Results, with what each mirror served, go to
  `tmp/validate/LABEL-DATE.txt`. About 750 MB per place with 3 rounds;
  the question is whether the configurations rank as the simulation
  predicts. Still to run from the direct fiber link and a server, where
  round trips matter more than over WiFi.
- Validated so far: WiFi 5 GHz in the container (2026-11-25; 500
  packages of at most 300 KB, 37.9 MiB; the 5 mirrors above in
  reflector's order, `--first mirror.it4i.cz`; 3 rounds; median and
  range): `one` 10.23 s (9.95-12.24), `first5` 4.98 s (4.86-5.42),
  `default` 5.29 s (4.50-5.74), `default-first` 5.70 s (5.50-6.24),
  pacman 5.26 s (5.21-5.46). One connection is clearly slowest; the
  parallel configurations are bandwidth-bound (about 64 Mbit/s) and
  within WiFi's noise of each other, though `default-first` was slower
  than pacman in all its rounds. With files this small no connection
  switches to largest first. The slower mirrors served 15-197 files
  each in `default`, nearly all small; in `default-first` it4i's
  largest-first connection never moved and served 49-84 of the largest
  files (TODO.md, moves with small-first connections).
