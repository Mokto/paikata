# Small warm jobs and native RE2

Starting source analysis alongside Gitleaks reduced the mixed tiny-job
median by 6–12% and p95 by 15–19% in three paired comparisons. It didn't
reduce CPU consistently and made one of the two inputs slower.

## Reproduction

The first 200-job batch reproduced [#8](https://github.com/Mokto/paikata/issues/8):
172 ms median with the upstream Gitleaks binary and 205 ms with native RE2.
The two Gitleaks processes each spent about 15 ms longer starting up. That
cost matters less as the input grows.

Warm `tests/bundles.py` runs on a shared Apple M5 Max, OrbStack Linux arm64,
2 CPU quota, 2 GiB cgroup limit, no swap, 1,200 MiB `/tmp` tmpfs, no network.
Each row used a fresh container with the same read-only advisory snapshots,
scanner and rules. Only the Gitleaks 8.28.0 executable changed. Native amd64
was unavailable; emulation isn't a comparable timing environment.

| Fixture | Gitleaks | Jobs | Median / p95 ms | Median CPU ms | Worker startup ms | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Tiny | Upstream | 200 | 172 / 280 | 323 | 340 | 738 |
| Tiny | Native | 200 | 205 / 325 | 354 | 301 | 505 |
| Medium | Upstream | 5 | 2,794 / 2,847 | 5,047 | 288 | 406 |
| Medium | Native | 5 | 1,666 / 1,712 | 2,870 | 288 | 407 |
| Large | Upstream | 4 | 7,005 / 7,200 | 13,049 | 296 | 601 |
| Large | Native | 4 | 3,589 / 3,627 | 6,454 | 300 | 548 |

Job latency includes checkout and report writes, not worker startup. CPU is
per-job cgroup usage. Peak is `memory.peak` for the whole container, including
the driver, tmpfs and file cache, **not** process RSS. Medium and large p95s
are the observed maxima. These samples aren't production tail estimates.
Repeating the tiny batches in reverse order gave 216 ms native and 209 ms
upstream. Interleaving the two builds in ten-job blocks (200 jobs each)
reproduced the difference again: 185 ms upstream vs 215 ms native. The exact
wall-time gap is sensitive to host load.

## Building CLI arguments on demand

Compared with `7a17924`, using the same locked Clap 4.6.10. Clap registers
all 14 commands for top-level help but builds the arguments only for the
selected command. For example, `worker` no longer sets up `cluster`'s
`KUBECONFIG` option. The two arm64 binaries returned identical exit codes,
stdout and stderr in 110 CLI checks covering help, global options and errors.
The stripped executable shrank by 65,536 bytes (51,197,192 to 51,131,656).
The gzip layers in `docker image save` shrank by 17,633 bytes (466,955,478
to 466,937,845). No linker or release profile changes.

Linux arm64, two CPUs, 2 GiB, no network, identical read-only snapshots and
`--metrics`. Medians of nine alternating pairs of fresh containers after
one warm-up pair. Each startup container ran 24 workers, closing stdin after
readiness. Within-container medians for time and `/proc/<pid>/smaps_rollup`.
Cgroup CPU includes the driver. Cgroup peak includes charged file cache.

| At readiness | Before | After |
| --- | ---: | ---: |
| Wall (ms) | 2.605 | 2.673 |
| CPU (ms) | 2.827 | 2.925 |
| Private dirty (KiB) | 1,304 | 1,184 |
| Anonymous (KiB) | 1,304 | 1,184 |
| RSS (KiB) | 7,678 | 11,844 |
| Container peak across starts (KiB) | 12,188 | 10,920 |

The packaged RSS increase was repeatable (7,676 to 11,848 KiB on a second
run), but a spot check of `smaps` showed extra clean executable pages, not
more private dirty memory. With fresh copies of both executables mounted
read-only under `/usr/local/bin` in the same container, RSS went from 7,676
to 7,620 KiB. That control alternated 48 measured starts per binary after
two warm-ups each in ten fresh containers. Private dirty memory fell by
116–120 KiB across the three comparisons. Readiness went from 3.201 to
3.137 ms on the repeat and 2.968 to 2.904 ms with fresh copies. Don't
assume lower total RSS or faster startup from the private memory saving.

Separately, each worker processed three full one-commit bundles with distinct
job IDs. Same inputs as [manifest-free jobs](#manifest-free-bundle-jobs).
All jobs completed with byte-identical JSON and SARIF and equivalent
inventories after accounting for generated IDs, paths, timestamps and
dependency row order. Wall excludes startup; CPU covers startup through
retirement. Idle RSS is from `/proc/<pid>/status` after the second job.

| Before / after | README | 513 files | npm |
| --- | ---: | ---: | ---: |
| Three requests (ms) | 28.04 / 25.94 | 80.43 / 82.29 | 327.38 / 312.45 |
| Total CPU (ms) | 41.99 / 40.90 | 132.43 / 134.55 | 392.47 / 374.25 |
| Idle RSS (MiB) | 9.52 / 15.22 | 9.53 / 14.66 | 9.71 / 14.91 |
| Container peak (MiB) | 17.92 / 16.57 | 21.13 / 21.04 | 61.39 / 61.25 |

The 513-file case took 1.86 ms longer. `tests/performance.py --iac` matched
reports over five runs per binary. Median wall went from 262 to 264 ms for
250 manifests, 38 to 35 ms for the saved inventory and 150 to 147 ms for
5,000 distinct names. These samples don't establish a throughput gain.

## Starting the worker helper on demand

Compared with `c4d91b9`, including its one-time idle memory reclamation.
Linux arm64, two CPUs, 2 GiB, no network, identical read-only Trivy and
indexed npm snapshots, `--metrics` on. Each case used fresh containers,
one warm-up pair and seven measured pairs in alternating order. Times
exclude container launch. The idle case waited two seconds after readiness.
The other cases submitted three consecutive requests with distinct IDs:
either the same full one-commit bundle of `fixtures/repo` or its saved
CycloneDX inventory. All jobs completed and the JSON and SARIF digests
matched across repetitions and builds for each input.

Wall time starts at worker launch for readiness and launch-to-first-result,
or at submission for individual jobs. CPU is cgroup usage through worker
retirement, including the Python driver during that interval. Cgroup memory
includes the driver, tmpfs and charged file cache. Helper RSS includes
shared mappings and is not additive with cgroup memory. Medians before / after:

| Metric | Idle | Three SBOMs | Three bundles |
| --- | ---: | ---: | ---: |
| Ready (ms) | 302.56 / 1.73 | 299.72 / 1.59 | 306.53 / 1.70 |
| Launch to first result (ms) | — | 313.06 / 15.26 | 381.31 / 405.35 |
| First request (ms) | — | 13.23 / 13.59 | 75.44 / 403.42 |
| Second request (ms) | — | 12.37 / 12.95 | 74.18 / 75.41 |
| Third request (ms) | — | 12.29 / 13.04 | 77.89 / 81.72 |
| Total CPU (ms) | 399.35 / 2.42 | 404.26 / 44.75 | 675.07 / 707.21 |
| Cgroup peak (MiB) | 113.32 / 9.77 | 125.65 / 25.33 | 173.92 / 172.40 |
| Helper RSS before retirement (MiB) | 149.51 / 0 | 172.48 / 0 | 170.05 / 180.60 |

Idle cgroup usage fell from 91.84 to 7.91 MiB. SBOM-only workers avoid
helper startup, not the recheck itself. Bundle workers move compilation
from readiness to the first request. Launch to first bundle result rose
24.04 ms comparing medians (2.68 ms median within-pair increase). These
small samples don't establish a throughput gain for repository jobs.

### Starting only when a bundle requests configuration

Compared with `b4699d6`, which starts the helper for every first valid
bundle. Linux arm64, two CPUs, 2 GiB, no network, identical read-only
snapshots and `--metrics`. Each fresh container ran three jobs with the
same full bundle and different IDs. One warm-up pair per input was excluded;
the measured pairs alternated build order. The tiny bundle contains a README;
the helper case adds `bucket.tf` from the first [worker fixture](worker.py).
The [1,001-commit history](history.md#workload) needs no helper. All jobs
completed with byte-identical JSON and SARIF per input. Medians before / after:

| Metric | Tiny (7 pairs) | Helper (7 pairs) | History (3 pairs) |
| --- | ---: | ---: | ---: |
| Ready (ms) | 2.39 / 2.35 | 2.47 / 2.51 | 2.68 / 2.61 |
| First request (ms) | 334.42 / 63.65 | 348.29 / 319.85 | 1686.41 / 1436.36 |
| Second request (ms) | 64.77 / 62.91 | 82.22 / 64.53 | 1453.33 / 1448.40 |
| Third request (ms) | 59.57 / 61.53 | 70.70 / 70.47 | 1421.90 / 1444.21 |
| Total CPU (ms) | 637.96 / 298.85 | 846.86 / 846.70 | 5215.88 / 4924.43 |
| Idle worker RSS (MiB) | 11.63 / 11.06 | 11.88 / 11.31 | 11.88 / 11.25 |
| Idle helper RSS (MiB) | 180.19 / 0 | 176.80 / 182.85 | 146.93 / 0 |
| Idle cgroup (MiB) | 138.75 / 33.88 | 122.72 / 131.72 | 152.39 / 71.94 |
| Peak cgroup (MiB) | 166.61 / 60.70 | 187.40 / 190.76 | 404.11 / 323.84 |

Request times exclude readiness. CPU covers worker launch through retirement,
including the driver. Idle samples follow the second reply. RSS includes
shared mappings; cgroup memory includes the driver and charged file cache.
The savings are in skipped startup, not faster warm jobs. The third tiny
request took 1.96 ms longer and the helper case used 9 MiB more between jobs.

### Helper exit between jobs and bundle I/O

Compared with `52f890b` on Linux arm64 with two CPUs, 2 GiB, no network,
read-only snapshots and tmpfs scratch. The [worker test](worker.py) stops
one helper between jobs and waits for its exit using a pidfd. The next
configuration request was `partial` on the baseline. It now completes and
matches the standalone reports. A stalled helper during a request still
produces a partial report. Neither case retries a running job.

A separate timing build on the 12,504-file bundle measured 66.32 ms for
reading and indexing the pack, 29.48 ms for worktree materialization,
2.10 ms for object header checks and 19.81 ms for cleanup. Medians of nine
requests after one excluded three-request worker. Cleanup is outside the
checkout timer. The worker keeps the same verification and cleanup steps.

The production builds used the same full one-commit bundles as in
[wide checkouts](#mapped-inventories-and-wide-checkouts), with
`--offline --metrics`, one excluded warm-up pair and seven pairs alternating
build order. The input buffer grew from 8 to 256 KiB, capped at the bundle
length. For `run`, stage the bundle in tmpfs or use a read-only Docker
Desktop bind mount. Read `syscr` from `/proc/<pid>/io` after `waitid` with
`WNOWAIT` and before `wait4`. These are whole-command read calls, not
physical disk operations. CPU and peak process RSS come from `wait4`.

Median **within-pair savings** for 84 measured `run` jobs. Negative means
a regression. Write counts were unchanged. Read calls fell in every pair
for both larger inputs, but wall time and CPU did not consistently improve.

| Bundle | Input | Read calls | Checkout ms | Wall ms | CPU ms | RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| README | tmpfs | 0 | -0.03 | -0.40 | -0.63 | 0.73 |
| README | bind | 0 | -0.18 | -0.06 | -0.80 | 1.02 |
| 2,504 files | tmpfs | 1,222 | 0.19 | -3.38 | -2.34 | 0.04 |
| 2,504 files | bind | 1,222 | 1.38 | 1.45 | -0.55 | -0.18 |
| 12,504 files | tmpfs | 6,113 | 10.08 | 6.39 | 19.50 | 0.10 |
| 12,504 files | bind | 6,112 | -0.42 | -6.85 | -3.87 | -0.05 |

Separately, each worker handled three requests on tmpfs with distinct IDs.
Median savings below use each worker's mean wall and cgroup CPU per request
and its whole cgroup peak including driver, tmpfs and charged file cache.
All 252 requests completed. JSON and SARIF were byte-identical across
builds, repeats and the corresponding standalone runs.

| Input | Wall ms | CPU ms | Peak MiB |
| --- | ---: | ---: | ---: |
| README | 0.08 | -0.17 | -0.82 |
| Configuration | 2.01 | -4.18 | 3.14 |
| 250 lockfiles | -0.97 | 3.20 | -0.21 |
| 2,504 files | -0.54 | -1.65 | -1.04 |
| 12,504 files | 1.33 | 2.15 | -1.09 |
| 2 KiB inventory | -0.04 | 0.03 | 0.44 |

Median readiness was 2.61 ms on both builds (42 starts each). On the
configuration bundle the first job took 322.56 / 317.18 ms, the second
63.32 / 65.95 ms and the third, after a 1.7 s gap, 82.67 / 86.77 ms.
Idle CPU during the gap was 61.13 / 64.47 ms and helper RSS at its end
153.56 / 153.34 MiB. The healthy helper kept its PID. There is no idle
memory or CPU improvement here; the change recovers from an exited helper
without retiring healthy ones or giving up their compiled policies.

## Manifest-free bundle jobs

Compared with `75a47d2` on Linux arm64 with two CPUs, 2 GiB, no network,
`--metrics` and identical read-only Trivy and OSV snapshots. Each fresh
container ran three worker jobs with the same full one-commit bundle under
distinct IDs. The inputs were a README alone, the README plus 512 short text
files, and the README plus `fixtures/transitive/package-lock.json`. One
warm-up pair per input was excluded. Measured pairs alternated build order.

All jobs completed with byte-identical JSON and SARIF per input. Linux
inotify observed the Trivy executable open for both manifest-free inputs
before the change and neither afterward. The npm control used neither
build's Trivy CLI. The empty CycloneDX graph retained its root and no
packages; its generator changed from Trivy to Paikata.

Medians before / after. Request times exclude worker readiness. CPU covers
worker launch through retirement, including the driver. Worker RSS was
sampled after the second response. Cgroup peak includes the driver and
charged file cache, not just resident worker pages.

| Metric | README (9 pairs) | 513 files (7 pairs) | npm control (7 pairs) |
| --- | ---: | ---: | ---: |
| Ready (ms) | 7.54 / 6.53 | 3.48 / 3.47 | 3.73 / 3.68 |
| First request (ms) | 143.77 / 16.71 | 103.90 / 20.16 | 86.51 / 90.53 |
| Three requests, wall (ms) | 453.62 / 69.01 | 308.10 / 59.92 | 268.01 / 253.39 |
| Total CPU (ms) | 558.87 / 44.35 | 477.66 / 79.98 | 318.75 / 302.43 |
| Idle worker RSS (MiB) | 11.32 / 11.31 | 11.32 / 11.32 | 11.62 / 11.62 |
| Cgroup peak (MiB) | 58.22 / 15.75 | 66.00 / 21.46 | 62.09 / 62.45 |

The npm control's first request took 4.02 ms longer and its peak rose by
0.36 MiB. The control used the same package path on both builds; these
samples don't establish a throughput change for repositories with packages.

## Empty dependency graphs and local history startup

Compared with `89b0467`, which already handles trees without manifests.
Linux arm64, two CPUs, 2 GiB, no network, identical read-only Trivy and OSV
snapshots. Each fresh container ran three separate `--metrics` invocations.
Medians of seven alternating pairs per case after one warm-up pair. Wall
and cgroup CPU are per-invocation means within each container. Each worker
invocation started a fresh worker, submitted one full one-commit bundle and
waited for retirement. The other source inputs were local one-commit Git
trees with loose objects unless marked packed. Rechecks used the directory
SBOM from the same build. All reports were complete with byte-identical JSON
and SARIF across repetitions and builds.

| Before / after | Wall ms | CPU ms | Max child RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| README | 36.38 / 11.42 | 38.28 / 11.88 | 35.04 / 30.58 | 34.34 / 55.04 |
| Go, no requirements | 59.95 / 11.86 | 99.02 / 15.35 | 103.92 / 30.44 | 65.88 / 55.52 |
| Same Go bundle, worker | 67.98 / 13.76 | 73.59 / 12.91 | 103.67 / 19.97 | 50.26 / 15.29 |
| Same Go SBOM, recheck | 33.93 / 4.05 | 33.87 / 1.88 | 102.67 / 15.61 | 41.00 / 10.40 |
| Go, one requirement | 40.01 / 12.45 | 44.11 / 15.97 | 35.25 / 30.50 | 34.65 / 51.19 |
| Packed README | 5.12 / 5.51 | 6.58 / 6.40 | 20.08 / 18.62 | 19.10 / 18.78 |

Linux inotify observed Trivy only on the previous build's three root-only
Go cases. Gitleaks still opened on every loose history scan and neither
packed README scan. The one-requirement control used `golang.org/x/text`
v0.31.0. Neither build opened OSV-Scanner or Opengrep on these inputs.
The packed control took 0.39 ms longer. Maximum child RSS includes fixture
setup and measures one process, not the process tree. Cgroup peak includes
the driver, setup, all three invocations and charged file cache.

With three back-to-back scans the README and one-requirement Go cgroup
peaks rose by 20.70 and 16.54 MiB. In a separate check with just one scan
per container (seven pairs after warm-up, concurrent with other local
checks), those peaks fell from 34.37 to 29.42 MiB and 34.22 to 29.87 MiB.
The packed control took 6.38 / 9.93 ms in that check. These measurements
don't establish a memory reduction for repeated local history scans.

Compared both verifier binaries on the five synthetic histories from
[the history test](secret_history.py). All 1,546 records matched across
packed screening, full history with loose objects and Git-generated patches.

### Small full-history patches

Secret checks now run [in-process](#secret-detection-in-rust); this section
describes the Gitleaks executable they replaced.

On Linux arm64 (OrbStack), fast consecutive local scans could charge the
next process to the cgroup before the previous process's anonymous memory
had dropped out of the counters. Across 70 containers comparing the two
Gitleaks builds above on `d5d3f7d`, anonymous memory was within 0.04 MiB of
its starting value 150 ms after the final exit. A separate control with
three sequential Python children touching 20 MiB each reproduced the spike
without either scanner. This is not evidence of a retained worker heap.

Compared with `7a0de7d` on the same host, two CPUs, 2 GiB, no network,
identical read-only advisory snapshots. Each fresh container ran three
back-to-back `scan --offline --metrics` commands unless noted. Seven
alternating pairs after one warm-up pair per input. Wall and cgroup CPU are
medians of the per-container means per scan. Maximum child RSS includes
fixture setup and measures one process. Cgroup peak includes the driver,
setup, all launches and charged file cache. All 588 measured scans completed
with byte-identical JSON and SARIF across repetitions and builds per input.

| Before / after | Wall ms | CPU ms | Max child RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| README | 11.66 / 12.50 | 11.94 / 11.51 | 30.41 / 29.97 | 50.66 / 30.34 |
| Go, one requirement | 12.15 / 11.23 | 15.93 / 15.39 | 30.65 / 30.01 | 56.38 / 30.26 |
| 12,155 bytes | 13.18 / 12.03 | 14.34 / 11.84 | 30.50 / 30.02 | 65.52 / 30.24 |
| 21,395 bytes | 13.17 / 12.26 | 12.99 / 12.61 | 30.41 / 30.08 | 50.84 / 30.29 |
| 60,990 bytes, 64 files | 14.34 / 15.12 | 14.87 / 14.95 | 30.95 / 30.32 | 51.73 / 31.07 |
| 64,636 bytes, eight changes | 14.13 / 15.32 | 13.55 / 14.56 | 30.75 / 30.21 | 48.84 / 30.45 |
| 65,623 bytes | 13.11 / 12.95 | 13.11 / 12.97 | 30.98 / 30.91 | 52.09 / 51.54 |
| 128,984 bytes | 13.56 / 13.81 | 14.79 / 14.05 | 31.28 / 31.26 | 55.10 / 52.47 |
| 2,133,387 bytes | 25.41 / 28.25 | 26.93 / 29.06 | 37.87 / 38.00 | 40.96 / 40.36 |
| Packed README | 6.74 / 6.27 | 6.96 / 6.60 | 19.30 / 18.40 | 16.64 / 18.73 |
| README, 12 launches | 12.94 / 11.41 | 12.11 / 11.69 | 30.69 / 30.35 | 73.71 / 35.68 |

The README and Go fixtures are the loose one-commit trees above. The
single-file controls added 180, 320, 990 or 1,950 lines in one commit,
or replaced 512 lines in each of 32 commits for the largest patch. The
64-file case added 13 lines per file; the eight-change case rewrote 64
lines per commit. Inotify recorded Gitleaks opens on every loose scan
and none on the packed control. The parity test measures patch size at
the verifier's stdin and checks the default at 65,536 and 65,537 bytes.

The initial 16 KiB limit left the 21,395-byte case at 50.84 MiB. A separate
comparison on `7ee2d8d` with explicit `GOMAXPROCS=2` and `1` reduced the
64-file peak from 51.50 to 31.23 MiB and the eight-change peak from 51.87
to 30.39 MiB. The 64 KiB limit covers both without changing defaults for
larger histories. It is not a memory cap or a measured break-even point.

The 64-file and eight-change inputs saved 20.66 and 18.39 MiB of peak
memory at a cost of 0.78 and 1.19 ms per scan. The three-scan README
case took 0.84 ms longer. The 12-scan README burst previously cost 2.53 ms
more per scan with the 16 KiB limit; that slowdown did not repeat here.
On unchanged paths the largest input took 2.84 ms longer and the packed
control peaked 2.09 MiB higher. These timings do not establish a general
speedup.

## OSV snapshot preparation

`prepare-osv-cache` buffers ZIP writes, flushing each local header before
reading the file offset for the index and flushing the completed archive
before publishing. This changes refresh cost, not scan latency.

Compared with `1918011` on Linux arm64, two CPUs, 2 GiB and no network.
Each fresh container repacked the same 234,471-entry npm archive, either
stored (425,680,555 bytes) or recompressed entry by entry with DEFLATE
level 6 (222,598,584 bytes). Source and destination were on tmpfs. The
source copy and output hashing were outside the timed interval. One
warm-up pair followed by five alternating measured pairs per input.
Medians before / after, wall from process launch to exit, CPU and peak
process RSS from `wait4`, write calls from `/proc/<pid>/io` (`syscw`):

| Input | Wall ms | CPU ms | Peak RSS MiB | Write calls |
| --- | ---: | ---: | ---: | ---: |
| Stored | 1,462.71 / 1,181.15 | 1,460.14 / 1,180.64 | 108.26 / 108.77 | 1,875,773 / 705,292 |
| DEFLATE | 2,473.22 / 2,160.23 | 2,472.51 / 2,160.11 | 107.40 / 107.62 | 1,875,773 / 705,292 |

Median within-pair wall savings were 239.22 ms and 259.74 ms respectively.
Peak RSS rose slightly in both cases. Every run reproduced the same
425,680,555-byte `all.zip` and 7,538,368-byte `all.idx` by SHA-256. Fewer
write calls do not imply fewer bytes written or a measured disk speedup.

## Reusing generated CycloneDX inventories

`scan`, `run`, bundle workers, directory `sbom` and `image` hand the
validated inventory to the next stage after publishing `sbom.cdx.json`.
Previously the Rust engine reopened the file and parsed it into a second
JSON tree. An incomplete directory inventory can still provide metadata
for other stages. A failed write does not supply an inventory. Saved-file
rechecks still read their input, and external tools that need the published
file still receive its path.

Compared with `d3ee281` on Linux arm64, two CPUs, 2 GiB, `--metrics`, no
network, identical read-only snapshots. Each case used seven alternating
pairs of fresh containers after one warm-up pair. All 266 measured jobs
completed with byte-identical JSON and SARIF per input. CycloneDX matched
after normalizing generated IDs, checkout name, timestamp and graph order.
Repeated libraries were matched by manifest and package URL, not position.

The large lock has 5,000 distinct `@fixture/package-N` entries at 1.0.0
with MIT licences, all direct, in npm lockfile format 3. The 250-lock case
copies `fixtures/transitive/package-lock.json` into numbered directories.
Each tree has one full commit. Worker measurements cover two consecutive
requests (12 for README) from submission to reply, excluding startup.
Other timings cover a single command through exit. Medians before / after.
CPU includes the driver. RSS is the largest child process high-water mark,
not the sum of concurrent processes. Container peak includes setup, the
driver and charged file cache, measured before report comparisons.

| Job | Wall ms/job | CPU ms/job | RSS MiB | Container peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Directory `sbom`, large lock | 87.02 / 75.25 | 86.39 / 75.35 | 61.77 / 61.52 | 68.07 / 68.16 |
| `scan`, large lock | 368.03 / 372.92 | 500.35 / 493.58 | 135.75 / 135.42 | 149.75 / 150.63 |
| Worker, large lock | 342.18 / 361.12 | 451.20 / 475.39 | 135.88 / 135.86 | 165.77 / 167.67 |
| Worker, 250 locks | 275.71 / 269.35 | 229.69 / 221.48 | 163.89 / 164.85 | 150.54 / 150.63 |
| Worker, README | 6.35 / 6.21 | 8.42 / 8.60 | 18.03 / 17.90 | 23.38 / 25.09 |
| `run`, one transitive lock | 79.85 / 79.85 | 93.23 / 93.71 | 94.16 / 94.19 | 59.11 / 59.55 |

Inotify saw one rename to `sbom.cdx.json` and one open of that name per
`sbom`, `scan` and `run` job before, and the rename alone after. On large
worker jobs, `/proc/<worker>/io` (`rchar`) fell by 4,173,119 bytes per job
(median paired difference) for a 4,173,623-byte inventory. This measures
read calls including pipes, not disk traffic. The stripped binary grew by
65,536 bytes and gzip image layers by 2,207 bytes.

The large worker case was slower in all seven initial pairs. A separate
run alternating fresh workers in one container (baseline mounted read-only,
candidate in the image, two jobs per worker, 15 pairs after warm-up) did
not reproduce a consistent slowdown. Median wall went from 623.83 to
623.30 ms and CPU from 861.65 to 822.79 ms. The candidate was faster in
eight pairs. Wall differences ranged from −241 to +132 ms and had the
same sign as the overlapping `sast` stage difference in all 15 pairs.
The `sbom` stage was shorter in 13 pairs, but that timer covers generation
and publication, not the subsequent read removed here.

Repeating with both executables mounted read-only gave 420.60 / 428.81 ms
wall and 554.76 / 554.93 ms CPU per job. Again eight of 15 pairs were faster.
All 120 additional measured jobs matched reports and normalized inventories.
The reliable saving is the avoided read and parse, not a general reduction
in worker latency or peak memory.

### Serializing Trivy conversion input once

When the native CycloneDX writer declines a report, the engine now filters
the owned package rows in place and serializes them directly to the private
input file. It releases that report before launching `trivy convert`. The
previous version kept both the typed report and a second JSON tree while
Trivy ran. Native generation also releases the source report once its labels
are stored. The advisory snapshot stays available for later verification.

Compared with `06fccca` on Linux arm64. A separate offline check replayed
identical `trivy fs` output into both builds and compared the converter's
input file byte for byte. It matched for directory `sbom` on one transitive
lock, 250 locks and the large lock above, and for `scan` on the large lock.
The large input was 1,381,981 bytes. JSON, SARIF and normalized inventories
also matched. The stripped binary shrank by 65,536 bytes and gzip image
layers by 19,722 bytes versus `06fccca`.

Same container limits, fixtures and seven-pair protocol as above. For
`sbom` and `scan`, `TRIVY_BIN` selected a wrapper which copied the parent’s
`/proc` status at conversion and then executed the packaged Trivy. For
the large worker input, a README inside `node_modules` exercised the
installed-package fallback without an override. The README-only control
used ten requests per worker, without Trivy. All 210 measured jobs matched
JSON, SARIF and normalized inventories. Medians before / after:

| Job | Wall ms/job | CPU ms/job | Rust anon at conversion MiB | Largest child peak RSS MiB | Container peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Directory `sbom`, large lock | 900.19 / 894.81 | 951.65 / 943.96 | 41.74 / 26.54 | 170.58 / 166.35 | 139.65 / 125.29 |
| `scan`, large lock | 875.63 / 856.37 | 1,388.59 / 1,415.16 | 38.16 / 33.02 | 177.05 / 177.34 | 230.81 / 227.96 |
| Worker, large lock | 840.55 / 862.39 | 1,354.58 / 1,355.67 | — | 170.85 / 183.77 | 244.47 / 243.18 |
| Directory `sbom`, transitive lock | 127.58 / 144.95 | 140.70 / 152.30 | 1.18 / 1.18 | 102.93 / 103.12 | 40.43 / 38.50 |
| Worker, README | 11.42 / 10.34 | 12.54 / 12.09 | — | 17.88 / 23.56 | 20.00 / 20.23 |

Rust anonymous RSS at conversion fell in every large `sbom` and `scan`
pair. The large directory job also had a lower container peak in all seven
pairs. This does not imply a lower peak across modes: the large worker's
largest process RSS rose by 12.92 MiB. The small directory case took
17.36 ms longer by difference of medians. These timings include the
external tools and are not measurements of serialization alone.

### Using the Rust writer after `trivy fs`

Compared with `277227f` on Linux arm64. A README in `node_modules`
selects external package extraction even for a supported lock. The new
path still runs `trivy fs` and keeps its results, but passes compatible
package rows directly to the Rust CycloneDX writer. It skips both the
private conversion input file and `trivy convert`. The published inventory
names Paikata as the writer. Trivy is still installed and required.

In a separate process audit, sampling `/proc` showed `trivy fs` followed
by `trivy convert` on the baseline and only `trivy fs` on the candidate
for npm, Python and their combination in directory `sbom`, `scan`, `run`
and a one-job bundle worker. The Go control still ran both commands in
all four modes. Sampling can miss short calls, so `tests/ecosystems.py`
also records actual invocations through `PATH`. It compares a mixed npm
and Python inventory with repeated package URLs against forced conversion,
then adds a Go manifest and requires the converter again.

Same container limits, snapshots, full single-commit history, large npm
lock and seven alternating pairs as above. The small lock is the transitive
fixture. Worker runs used two requests for the large lock, three for the
small lock and ten for the README-only control. All 266 measured jobs
completed with byte-identical JSON and SARIF. Inventories matched after
checking the expected writer and normalizing tool metadata, generated
IDs, checkout name, timestamp and graph order. Medians before / after:

| Job | Wall ms/job | CPU ms/job | Largest process RSS MiB | Container peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Directory `sbom`, large lock | 981.56 / 882.90 | 1,033.71 / 920.55 | 160.38 / 173.64 | 122.66 / 114.22 |
| Worker, large lock | 731.10 / 713.00 | 1,163.48 / 1,092.25 | 175.75 / 175.90 | 237.60 / 221.98 |
| `scan`, large lock | 725.08 / 710.06 | 1,181.36 / 1,099.18 | 165.73 / 164.92 | 222.24 / 195.66 |
| Directory `sbom`, small lock | 93.29 / 63.42 | 95.09 / 65.53 | 103.27 / 103.58 | 43.64 / 44.34 |
| `run`, small lock | 84.52 / 69.85 | 198.85 / 158.35 | 104.04 / 104.09 | 80.97 / 76.37 |
| Worker, small lock | 91.56 / 76.50 | 190.71 / 152.62 | 104.84 / 104.80 | 85.37 / 83.22 |
| Worker, README | 5.59 / 4.74 | 7.16 / 6.80 | 17.91 / 24.11 | 25.09 / 30.10 |

Both lockfile workers were faster in all seven pairs. Memory varied:
the large directory job's largest process RSS rose by 13.26 MiB despite
a lower container peak. Even the README control, which does not call
Trivy, showed 6.20 MiB higher RSS. The stripped binary stayed at
51,197,192 bytes and gzip image layers shrank by 23,980 bytes locally.

### Serializing Go modules from `trivy fs`

Compared with `e272a31` on Linux arm64 using the same two CPUs, 2 GiB,
offline snapshots, metrics and single-commit history as above. The small
and large fixtures have two and 2,000 `go.mod` requirements respectively,
all at `v1.0.0`, half marked indirect. Each has a matching `go.sum` entry.
A `toolchain go1.22.1` directive selects Trivy extraction. The mixed tree
adds the transitive npm lock and a pinned Python requirement. The Go root
and all dependency edges, labels, package URLs and hashes are part of the
inventory comparison. The writer changes from Trivy to Paikata; `trivy fs`
remains required for these fixtures.

A separate `/proc` audit with the installed-tree marker saw one fewer
`trivy convert` invocation on each of three trees (root only, Go with a
checksum, and Go with npm and Python) in each of `sbom`, `scan`, `run`
and a one-job worker. Adding a Gradle lock retained conversion in all
four modes. The `PATH` probe in `tests/ecosystems.py` checks the combined
case against forced conversion, including saved-file rechecks, and uses
Gradle as the fallback control instead of Go.

Seven alternating pairs of fresh containers per case after one warm-up
pair. Workers handled two requests for the large and mixed trees, three
for the small one and ten for the README control, excluding startup. All
294 measured jobs completed with byte-identical JSON and SARIF. Inventories
matched after checking the writer and normalizing tool metadata, generated
IDs, checkout name, timestamp and graph order. Medians before / after:

| Job | Wall ms/job | CPU ms/job | Largest process RSS MiB | Container peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Directory `sbom`, large | 283.98 / 204.70 | 314.33 / 224.01 | 129.55 / 129.03 | 67.58 / 64.28 |
| Worker, large | 228.41 / 176.84 | 424.81 / 320.67 | 133.11 / 134.64 | 83.71 / 86.04 |
| `scan`, large | 236.44 / 179.66 | 439.71 / 337.96 | 130.46 / 134.59 | 78.43 / 83.06 |
| Directory `sbom`, small | 172.14 / 122.57 | 186.26 / 136.73 | 102.63 / 102.92 | 38.06 / 37.06 |
| `run`, small | 122.41 / 129.37 | 244.90 / 189.98 | 102.84 / 102.82 | 54.81 / 52.36 |
| Worker, small | 130.63 / 112.47 | 258.92 / 181.12 | 103.06 / 103.08 | 57.81 / 56.72 |
| Worker, mixed | 212.15 / 175.37 | 446.22 / 338.93 | 104.60 / 104.60 | 86.54 / 83.93 |
| Worker, README | 9.89 / 8.76 | 13.67 / 12.12 | 17.62 / 24.21 | 19.46 / 19.54 |

All three large cases were faster in every pair. Small `run` saved
54.92 ms CPU but took 6.96 ms longer by difference of wall medians
(faster in four pairs). Container peaks rose 2.33 MiB for the large
worker and 4.62 MiB for the large scan. The README control's process RSS
rose 6.59 MiB without using Trivy. The stripped binary stayed at 51,197,192
bytes; gzip image layers shrank by 7,840 bytes locally.

### Mixed source inventories

The Rust writer now handles compatible mixtures of the package managers
in [native package checks](../README.md#native-package-checks) and Bun
reports. It checks Trivy's version, target and analyzer, package fields,
IDs, package URLs, licence choices and graph limits before publishing.
The report stays on `trivy convert` if any row needs it. In particular,
Trivy uses a package UID to identify the parent and a package ID to look
up each child. Distinct pnpm peer sets can share a package URL, not a UID
or package ID within a manifest. For npm and Yarn, a missing child key is
dropped and a parent with only missing children has no dependency row.
Direct packages attach to the application only when there is no root.

The extraction decision is separate. At this revision an unpaired manifest
still required `trivy fs`, even if the package report was empty. See the
[later extraction comparison](stateless.md#unpaired-source-manifests).
`tests/ecosystems.py` checks flat OSV additions and incomplete scopes, plus a
mixed tree with repeated URLs, a missing Yarn edge and an unsupported
licence control. The Rust Gradle reader now handles `buildscript-gradle.lockfile`
under the same cache and syntax restrictions as `gradle.lockfile`. The
Python reader accepts simple extras on exact pins but keeps independent
OSV extraction. Unpinned versions still leave a gap.

Compared with `642381a`, a separate process audit of `sbom`, `scan`, `run`
and a one-job Linux worker saw these changes in all four modes:

| Fixture | Before | After |
| --- | --- | --- |
| Three buildscript entries | Trivy filesystem and conversion, OSV extraction | Neither package executable |
| `requests[socks,security]==2.21.0` | Trivy filesystem and OSV extraction | OSV extraction |
| Installed-tree marker, with or without mixed locks | Trivy filesystem and conversion | Trivy filesystem |
| Mixed locks with an unsupported free-text licence | Trivy filesystem and conversion | Both retained |

All 25 JSON and SARIF pairs matched, including five saved rechecks. The
buildscript recheck still used `trivy sbom`. The installed-tree cases kept
OSV extraction. The audit sampled `/proc` and watched executable opens;
short invocations can escape sampling. The integration checks also trace
commands on `PATH`.

On 35 pinned development snapshots the Rust writer went from 18 to 35
inventories in each of `sbom` and `scan`. `trivy convert` calls fell from
17 to zero per mode. `trivy fs` calls stayed at 19 per mode. This is not a
production coverage estimate: only 18 inventory jobs and 13 full scans
were complete, unchanged. Of the 17 affected snapshots, three inventories
and two full scans were complete. No completeness or severity gate changed.

Of 210 ordinary and forced source, inventory and saved comparisons, 207
matched JSON and SARIF byte for byte. The exceptions were forced `marked`
and its two saved rechecks. Both builds reproduced both sets of reports;
only dependency paths and remediation varied, not fingerprints. All 33
ordinary `marked` reruns matched. On the 17 changed snapshots, replaying
the same filesystem report through both writers matched all 34 normalized
CycloneDX graphs and report pairs, plus saved rechecks of the scan outputs.
Normalization ignores generated IDs, time, writer identity and ordering,
not component properties, owning manifests or omitted dependency rows.

Running extraction twice can itself change npm edges. Six extractions each
produced four graphs for Axios, two for Mocha and one each for nyc and
Framework. For each of those 24 reports both writers agreed, and each npm
adjacency matched the resolved child IDs in the input, including omissions.
This writer preserves the selected edges; it does not apply the native npm
lock reader's union to an external report.

For timing, seven alternating pairs per case followed one discarded pair
on Linux arm64 with two CPUs, 3 GiB, no network and the same read-only
snapshots. Each side ran in a fresh container. Wall and cgroup CPU are
per job, excluding setup and worker startup. Workers processed the listed
number of single-commit bundles sequentially after signalling readiness.
Memory is per container, not divided by jobs: RSS is the largest child
process high-water mark, not a sum; cgroup peak includes setup, the harness
and charged file cache. The two measures account for shared pages differently.
All 294 measured jobs were complete and matched their counterpart's JSON,
SARIF and normalized inventory. Changes are paired medians, new minus old.

| Fixture and command | Wall ms | CPU ms | RSS MiB | Cgroup peak MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2,000 entries, `sbom` | −39.6 | −46.0 | −2.4 | −5.5 | 7 |
| 2,000 entries, `scan` | −26.1 | −62.4 | −4.8 | −3.3 | 7 |
| 2,000 entries, worker ×2 | −19.9 | −44.8 | −0.4 | −0.6 | 7 |
| Mixed, `run` | −6.4 | −39.9 | −0.3 | −6.0 | 4 |
| Mixed, worker ×3 | −14.6 | −33.7 | +0.1 | −5.5 | 6 |
| Installed-tree marker only, `sbom` | −37.0 | −36.8 | −0.3 | −0.9 | 7 |
| Three buildscript entries, worker ×3 | −68.9 | −136.5 | −84.9 | −38.4 | 7 |
| Python extras, `scan` | +3.7 | −37.6 | −52.0 | −19.7 | 2 |
| Unsupported licence, worker ×2 | −0.7 | −4.8 | −0.3 | +1.4 | 5 |
| README only, worker ×6 | +0.3 | +0.1 | −0.3 | −3.0 | 2 |

The large case used a buildscript lock plus an installed-tree marker to
keep extraction external. Mixed used the same marker, three Gradle entries
and Bundler, Composer, pip and npm inputs. Removing only conversion saved
less time than removing both subprocesses. The extras scan used less CPU
and memory but took longer in five pairs; the README control also slowed.
The mixed `run` wall difference ranged from −31 to +27 ms. These are local
synthetic results, not worker capacity estimates. No runtime was retired.

### Unpaired manifest timings

Compared the unpaired manifest change alone (`8e484af`) with `3e59d74`
using the [same paired setup](#mixed-source-inventories) above: Linux
arm64, offline, two CPUs, 3 GiB, seven alternating measured
pairs after a warm-up pair. All 294 measured jobs were complete and matched
JSON, SARIF and normalized inventories. Changes are median paired differences
(new minus old). Wall and cgroup CPU are per job after worker readiness or
from fresh CLI launch. Largest child RSS and cgroup peak are per container,
including setup; cgroup peak also includes charged file cache. Worker counts
are sequential single-commit bundle jobs per worker.

| Fixture and command | Wall ms | CPU ms | RSS MiB | Cgroup peak MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: |
| One npm pin, `sbom` | −26.3 | −30.1 | −52.9 | −15.3 | 7 |
| One npm pin, `scan` | −1.9 | −30.8 | −1.3 | −20.0 | 5 |
| One npm pin, worker ×3 | −4.4 | −32.1 | −1.1 | −14.6 | 5 |
| 101 npm manifests plus other declarations, `sbom` | −29.5 | −32.4 | −55.0 | −16.8 | 7 |
| Mixed with 2,000 Gradle entries, `sbom` | −41.8 | −49.0 | −65.0 | −12.5 | 7 |
| Mixed with 2,000 Gradle entries, worker ×2 | −20.3 | −68.7 | −26.8 | −24.5 | 7 |
| Mixed with three Gradle entries, `run` | +3.1 | −27.0 | +0.2 | −15.2 | 3 |
| Mixed with three Gradle entries, worker ×3 | −0.9 | −28.4 | −1.2 | −15.0 | 4 |
| Same with `node_modules/README`, worker ×2 | +5.3 | +11.1 | +0.3 | −0.6 | 2 |
| README only, worker ×6 | 0.0 | 0.0 | −0.1 | +0.7 | 5 |

Mixed used exact npm, Ruby, Python and Composer declarations, a Pub manifest
and a buildscript lock. The 101-manifest case omitted the lock. A standalone
`go.sum` left coverage incomplete, so it stayed in correctness checks only.
Latency gains were consistent for inventories and the larger worker job,
not small scans. The installed control retained the same subprocesses and
was slower in five pairs. These local samples do not measure production
capacity or retire a runtime.

Separate process traces of the single, mixed, 101-manifest, installed and
README cases matched all 25 report pairs across `sbom`, `scan`, `run`, a
one-job worker and saved rechecks. The first three cases skipped `trivy fs`
but kept OSV extraction. Their full scans still ran `trivy sbom` on
supplemental packages. The [repository audit](stateless.md#unpaired-source-manifests)
includes incomplete jobs and is separate from these timings.

### Workspace and installed directory timings

Compared the combined change with `3e59d74` using the same limits and
seven alternating pairs after one discarded pair. Only nyc and Excalidraw
of the four [additional trees](stateless.md#workspace-and-installed-directory-inventories)
had complete source scans. These are development snapshots, not held-out
measurements. Timed ordinary offline commands without `--metrics` or
process tracing in fresh containers, excluding unpacking and making a
single-commit repository. All 56 measured jobs completed with identical
JSON, SARIF and normalized inventories. Scans retained 115 and 526 findings.

| Snapshot | Median wall before → after, ms | Paired wall ms | CPU ms | RSS MiB | Cgroup peak MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| nyc, `sbom` | 147.9 → 113.0 | −36.2 | −42.4 | −56.9 | −8.3 | 7 |
| nyc, `scan` | 273.3 → 233.3 | −40.1 | −39.0 | +0.8 | −4.3 | 7 |
| Excalidraw, `sbom` | 192.2 → 115.6 | −79.3 | −86.1 | −73.7 | −16.7 | 7 |
| Excalidraw, `scan` | 981.4 → 850.0 | −109.4 | −179.0 | −0.8 | +3.9 | 7 |

The median of paired changes need not equal the difference of medians.
The largest process RSS fell on both inventories but barely changed on full
scans. Excalidraw's scan cgroup peak rose by 3.9 MiB. The cgroup includes
setup, the test harness and charged file cache, not just scanner processes.

A separate `--metrics` run repeated the ten synthetic cases above and added
six more, using the same paired method. All 434 measured jobs were complete
and matched reports and normalized inventories. The pnpm workspace has two
peer sets with distinct children. The larger one adds 1,500 registry records.

| Fixture and command | Paired wall ms | CPU ms | RSS MiB | Cgroup peak MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: |
| pnpm workspace, `sbom` | −46.8 | −53.3 | −52.8 | −12.5 | 7 |
| pnpm workspace, worker ×3 | −21.0 | −53.0 | −9.6 | −14.9 | 5 |
| Large pnpm workspace, `sbom` | −53.9 | −68.1 | −58.3 | −8.0 | 7 |
| Large pnpm workspace, worker ×2 | −37.9 | −82.3 | −20.9 | −7.2 | 7 |
| Bundler prerelease, `sbom` | −32.6 | −32.3 | −53.7 | −17.4 | 7 |
| Installed `package.json`, worker ×2 | +1.3 | −2.2 | −0.7 | −1.0 | 3 |
| Mixed with `node_modules/README`, worker ×2 | −16.4 | −51.8 | −0.6 | −16.0 | 6 |
| One npm pin, `scan` | +12.1 | −6.1 | −1.5 | −17.8 | 3 |
| README only, worker ×6 | +0.7 | +1.1 | +0.3 | 0.0 | 3 |

The `node_modules/README` fixture now skips filesystem extraction. An
installed `package.json` still triggers it. Small-job latency was noisy:
paired wall changes for the single-pin scan ranged from −179 to +327 ms.
The large pnpm worker improved in every pair, by 8.6–46.5 ms per job.
These measurements exclude worker startup and do not establish production
throughput.

### Bun source timings

Compared with `3e59d74` on Linux arm64, offline, two CPUs and 3 GiB.
Each case used one discarded pair and seven measured pairs, alternating
order, with `--metrics`. The small lock has five installations, including
two copies of one ID with different children. The large one adds 1,500
registry packages. The installed control adds a `node_modules` manifest
with a licence. All 154 measured jobs were complete and matched JSON,
SARIF and normalized inventories. The [Hono comparison](stateless.md#mixed-bun-source-inventories)
is excluded because its coverage was incomplete.

| Fixture and command | Paired wall ms | CPU ms | RSS MiB | Cgroup peak MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Small, `sbom` | −31.0 | −32.0 | −54.1 | −15.8 | 7 |
| Small, `scan` | −4.3 | −41.6 | −52.9 | −16.8 | 6 |
| Small, `run` | −7.3 | −34.6 | −53.5 | −22.7 | 4 |
| Small, worker ×3 | −1.5 | −39.0 | −52.9 | −24.7 | 5 |
| Large, `sbom` | −43.9 | −42.9 | −61.5 | −9.4 | 7 |
| Large, worker ×2 | +3.0 | −52.5 | −64.5 | −27.4 | 1 |
| Installed control, worker ×2 | −2.7 | −1.2 | −0.1 | −1.4 | 4 |

As above, changes are median paired differences, new minus old. Wall and
cgroup CPU are per job from CLI launch or after worker readiness. Worker
jobs used sequential single-commit bundles. RSS is the largest child peak,
not a sum. The cgroup peak includes setup, the harness and charged cache.
Both inventories were faster in all seven pairs. The large worker saved
CPU and peak memory but was slower in six pairs (wall changes from −0.5
to +8.3 ms per job). The installed control still ran `trivy fs`.

### Installed prerelease timings

Same method and baseline (`3e59d74`) as the Bun timings. The synthetic lock has one
prerelease gem and one stable gem. `library` is a pinned public snapshot
whose only prerelease is an npm package. All 98 measured jobs were
complete, and JSON, SARIF and normalized inventories matched. Other scanner
containers ran on the host, so treat small wall changes as noise.

| Input and command | Paired wall ms | CPU ms | RSS MiB | Cgroup peak MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Gem lock, `scan` | +6.6 | −50.9 | −54.7 | −19.4 | 3 |
| Gem lock, `run` | −3.4 | −55.9 | −54.4 | −23.9 | 5 |
| Gem lock, worker ×3 | −10.1 | −51.6 | −54.1 | −25.6 | 4 |
| `library`, `scan` | −3.4 | −44.9 | +0.7 | −0.1 | 5 |
| `library`, saved recheck | −34.2 | −39.0 | −72.4 | −17.2 | 7 |

Only the saved recheck was faster in every pair. In a scan, Trivy overlaps
other work, so removing it saves CPU without reliably shortening the job.
The gem `scan` was slower in four of seven pairs, by up to 29 ms. Peak
memory in the `library` scan is set by another process and didn't change.
Hono and Brakeman are excluded because their coverage is incomplete.

### Lock reader timings

Compared with `0302935` on Linux arm64 with two CPUs, 3 GiB and no network, in
fresh processes. The inputs are three pinned repositories from the
[guiding panel](stateless.md#fallbacks-on-unseen-repositories) that stopped
needing Trivy: `openai/symphony` (`mix.lock`), `jordanbaird/Ice`
(`Package.resolved`) and `TauricResearch/TradingAgents` (a licence ID). Pairs
alternate after one discarded pair. Every job was complete, and JSON, SARIF and
normalized inventories matched.

| Input and command | Paired wall ms | CPU ms | RSS MiB | Cgroup peak MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ice, `scan` | −131.0 | −184.6 | −54.5 | −9.9 | 7 of 7 |
| Ice, saved recheck | −57.1 | −105.5 | −53.9 | −21.0 | 7 of 7 |
| TradingAgents, `scan` | −16.0 | −95.0 | −7.9 | −6.9 | 5 of 7 |
| TradingAgents, saved recheck | −48.5 | −51.5 | −86.4 | −28.7 | 7 of 7 |
| symphony, `scan` | +2.1 | −94.7 | −30.7 | −24.9 | 10 of 20 |
| symphony, saved recheck | −5.8 | −79.6 | −43.8 | −22.6 | 15 of 20 |

Other work ran on the host. A first run of seven symphony pairs measured
+22.9 ms and +23.5 ms of wall time, with single jobs from 109 to 564 ms, so it
was repeated with 20. The symphony scan is no faster: Trivy overlapped other
work there. These repositories were picked because they changed, so the savings
don't apply to scans that still fall back.

### Configuration fallback timings

Compared with `7fa8398` in the same setup. The inputs are three pinned
repositories from the [guiding panels](stateless.md#configuration-files-on-unseen-repositories)
whose configuration files stopped needing Trivy: `matteocrippa/awesome-swift`
(JSON), `phoenixframework/phoenix` (a Dockerfile) and `wagoodman/dive`
(`.tar` archives). Every scan was complete, and JSON, SARIF and normalized
inventories matched.

| `scan` | Paired wall ms | CPU ms | RSS MiB | Cgroup peak MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: |
| awesome-swift | −375.5 | −495.5 | −176.1 | −133.0 | 7 of 7 |
| phoenix | −109.0 | −440.0 | −109.1 | −98.5 | 7 of 7 |
| dive | −181.5 | −440.7 | −11.5 | −104.5 | 7 of 7 |

`dive` still runs Trivy for its packages, so its largest process barely
changes. Other work ran on the host. These repositories were picked because
they changed; scans that never needed Trivy for configuration save nothing.

### Exact version timings

Compared with `70451c5` in the same setup. `wagoodman/dive` and
`docusealco/docuseal` are from the [guiding
panels](stateless.md#exact-version-matching), `charmbracelet/bubbletea` is from
the unseen one. All three stopped needing Trivy in the mode shown. Every job was
complete, and JSON, SARIF and normalized inventories matched.

| Input and command | Paired wall ms | CPU ms | RSS MiB | Cgroup peak MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: |
| dive, saved recheck | −34.2 | −42.0 | −87.3 | −30.7 | 7 of 7 |
| docuseal, saved recheck | −42.5 | −66.0 | −1.2 | −1.3 | 7 of 7 |
| bubbletea, saved recheck | −34.0 | −36.2 | +0.2 | +2.7 | 7 of 7 |
| dive, `scan` | −37.9 | −157.3 | +0.1 | −1.7 | 18 of 20 |

The dive scan no longer runs `trivy fs` because Rust now reads its Go
`+incompatible` version. The rechecks no longer run `trivy sbom`.

The memory columns include the step that writes the inventory before a recheck.
For docuseal and bubbletea that step runs `trivy fs` on both builds, which hides
any memory saved by the recheck. For dive only the baseline runs it, so its
saving isn't the recheck's alone. The dive scan's largest process is another tool.

Other work ran on the host. A first run of seven dive scans was faster in only
four pairs, so it was repeated with 20. The other scans freed of Trivy have
incomplete coverage and weren't timed. These repositories were picked because
they changed, so the savings don't apply to jobs whose Trivy calls are the same.

### Package reader timings

Compared with `16951c8` in the same setup. The inputs are seven pinned
repositories from the [guiding
panels](stateless.md#package-files-on-unseen-repositories) whose scans stopped
needing Trivy. Every scan was complete, and JSON, SARIF and normalized
inventories matched.

| `scan` | Lock | Paired wall ms | CPU ms | RSS MiB | Cgroup peak MiB | Faster pairs |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| docusealco/docuseal | Bundler | −159.5 | −236.4 | −1.0 | +3.5 | 5 of 7 |
| basecamp/kamal | Bundler | −53.0 | −86.6 | +1.0 | +1.1 | 5 of 7 |
| modelcontextprotocol/servers | npm | −35.9 | −77.3 | −1.2 | +1.6 | 4 of 7 |
| charmbracelet/bubbletea | Go | −35.6 | −78.3 | +4.4 | +4.2 | 4 of 7 |
| poteto/hiring-without-whiteboards | Yarn | −30.7 | −125.3 | −58.6 | −27.0 | 7 of 7 |
| spf13/cobra | Go | +2.5 | −20.6 | −1.7 | −1.7 | 9 of 20 |
| public-apis/public-apis | pip | +1.1 | −31.7 | −53.5 | −24.3 | 9 of 20 |

CPU fell on all seven. Wall time fell clearly only for
hiring-without-whiteboards, which also ran `trivy convert` and `trivy sbom`
before. cobra and public-apis are no faster: Trivy overlapped other work there.
They were first run with seven pairs, which gave −4.8 and +3.4 ms, then repeated
with 20. Memory falls only where Trivy was the largest process.

Other work ran on the host. These repositories were picked because they changed,
so the savings don't apply to scans that still fall back.

### Maven timings

Compared with `cc69450` in the same setup. The inputs are three repositories
from the [unseen Java
panel](stateless.md#maven-projects-on-unseen-repositories), picked from the 9
complete scans to cover a large, a medium and a tiny project. `express` is an
npm control that never needed Trivy, because npm licence names now go through
the larger shared port. Every job was complete, and JSON, SARIF and normalized
inventories matched.

| Input and command | Packages | Paired wall ms | CPU ms | RSS MiB | Cgroup peak MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| alibaba/DataX, `scan` | 860 | −183.0 | −379.4 | −83.4 | −63.6 | 9 of 10 |
| alibaba/DataX, `sbom` | 860 | −217.9 | −277.7 | −77.8 | −30.4 | 10 of 10 |
| code4craft/webmagic, `scan` | 87 | −40.6 | −83.1 | −55.4 | −22.7 | 10 of 10 |
| code4craft/webmagic, `sbom` | 87 | −69.0 | −79.0 | −58.2 | −14.1 | 10 of 10 |
| junit-team/junit4, `scan` | 2 | −22.5 | −52.5 | −58.1 | −28.9 | 10 of 10 |
| junit-team/junit4, `sbom` | 2 | −39.5 | −44.2 | −57.7 | −15.2 | 10 of 10 |
| express control, `scan` | 552 | −1.0 | +1.1 | −0.1 | −0.0 | 13 of 20 |
| express control, `sbom` | 552 | +0.6 | +0.1 | +0.1 | −0.0 | 7 of 20 |

The median DataX `scan` went from 1,233 to 998 ms and its `sbom` from 350 to
133 ms. Medians of paired changes differ from the change in medians. The
`express` inventory, about 10 ms, may be 0.6 ms slower. OSV-Scanner still runs
three times for each of these Java scans and once for each inventory. Other work
ran on the host. The savings don't apply to scans that still fall back.

### Heredoc and small format gap timings

Offline scans on arm64 Linux with two CPUs, comparing `c628cb8` with the change
that reads [heredocs and small format gaps](stateless.md#heredocs-ansible-and-small-format-gaps)
natively. Medians of ten alternating pairs of fresh containers after a discarded
pair, 20 for Express. Reports were identical in every pair and no scope was
incomplete.

| Repository | Wall ms | CPU ms | Largest process RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| `nerves` | 283.9 → 76.1 | 451 → 122 | 179.3 → 59.2 | 133.0 → 60.7 |
| `fzf` | 505.7 → 342.3 | 1,013 → 653 | 185.8 → 80.8 | 177.0 → 70.4 |
| `Xray-core` | 1,386.7 → 1,191.1 | 2,776 → 2,382 | 193.8 → 72.9 | 187.2 → 102.6 |
| `express`, already without Trivy | 24.9 → 24.9 | 50.0 → 49.7 | 53.2 → 53.5 | 41.7 → 41.8 |

The first three no longer start Trivy. The paired median savings are 175 to
207 ms. The local uncompressed image grew by 155,091 bytes.

## Streaming worker inventories and archive layers

Compared with `4b5a198` on Linux arm64 with two CPUs, 2 GiB and no network.
One warm-up pair, then seven alternating pairs per input. The first table
isolates I/O in a release harness: stage a verified inventory on tmpfs, or
open a synthetic single-layer Docker archive, walk the tar headers and skip
payloads. Wall time covers the operation; CPU and peak RSS (`wait4`) cover
the fresh harness process. The layer digest, expanded length and header
count matched. Medians before / after:

| Input | Wall ms | CPU ms | Peak RSS MiB |
| --- | ---: | ---: | ---: |
| Stage 1 MiB | 0.80 / 0.68 | 1.20 / 1.10 | 2.87 / 2.19 |
| Stage 10 MiB | 6.72 / 5.60 | 7.49 / 6.25 | 11.88 / 2.19 |
| Stage 50 MiB | 33.64 / 26.23 | 35.48 / 28.14 | 51.96 / 2.20 |
| Stage 128 MiB | 83.81 / 64.62 | 88.97 / 68.90 | 129.88 / 2.19 |
| Gzip, 1 MiB random | 0.85 / 0.83 | 1.26 / 1.17 | 4.03 / 4.04 |
| Gzip, 16 MiB random | 11.76 / 10.26 | 12.16 / 10.69 | 33.99 / 2.48 |
| Gzip, 64 MiB random | 42.24 / 39.02 | 42.71 / 39.56 | 130.04 / 2.48 |
| Gzip, 52 MiB random + 12 MiB zeros | 33.96 / 32.00 | 34.36 / 32.07 | 118.09 / 2.48 |
| Gzip, 64 MiB zeros | 8.88 / 7.58 | 9.14 / 7.87 | 66.32 / 66.32 |
| Two gzip members, 64 MiB random | 48.35 / 35.76 | 48.61 / 36.10 | 97.97 / 2.48 |
| Zstd, 64 MiB random | 34.57 / 32.86 | 34.89 / 33.23 | 3.33 / 3.33 |
| Plain tar, 64 MiB random | 5.93 / 4.29 | 6.31 / 4.73 | 2.20 / 2.20 |

Layer payloads used Python `Random(437).randbytes`, gzip or zstd level 1,
and four tar entries. Streaming avoids keeping both buffers for large,
poorly compressed blobs. The zeros case still uses libdeflate. Separate
CLI checks matched JSON and SARIF byte for byte on all eight archives;
offline lifecycle coverage was incomplete, so no image job timing is claimed.

For SBOMs, the same saved `fixtures/repo` inventory was padded with trailing
JSON whitespace to isolate byte volume, not component count. With identical
read-only Trivy and npm snapshots, the worker child command (including
SHA-256 verification, parsing and output) took 45.48 / 46.14 ms at 1 MiB
and 172.75 / 160.38 ms at 128 MiB. Largest process RSS at 128 MiB was
134.94 / 135.16 MiB: later parsing still reads the private copy into memory.
The staging improvement is not a 128 MiB saving for the full job.

In a separate run, each fresh container handled one `worker --metrics`
request after readiness. Wall and cgroup CPU cover submission to reply.
Cgroup peak includes startup, driver, tmpfs and charged file cache. All
requests completed with byte-identical JSON and SARIF across builds.
A Docker timeout interrupted an earlier run; the table uses only the full
repeat with seven measured pairs per size.

| SBOM | Wall ms | CPU ms | Cgroup peak MiB |
| --- | ---: | ---: | ---: |
| 1 MiB | 132.35 / 141.20 | 120.21 / 124.64 | 37.86 / 38.18 |
| 10 MiB | 143.00 / 158.78 | 134.62 / 139.18 | 54.41 / 51.16 |
| 50 MiB | 236.14 / 233.36 | 218.49 / 215.41 | 110.15 / 109.61 |
| 128 MiB | 415.78 / 380.98 | 383.48 / 353.36 | 265.94 / 265.90 |

At 128 MiB the median paired wall saving was 27.21 ms. The two smallest
inputs had higher median latency; the 10 MiB case ranged from 124 to 260 ms
across both builds. These samples do not establish a general speedup.

## Rust decompression of Git packs and gzip layers

Replacing libdeflate with the existing zlib-rs backend removed 103,112 bytes
from the Linux arm64 executable. It cost CPU on larger histories. These are
medians for `run --offline --metrics`, libdeflate (`b4699d6`) / zlib-rs, in
one network-disabled container with two CPUs, 3 GiB and the same read-only
Trivy and OSV snapshots. Each pair ran both binaries in alternating order,
excluding one warm-up pair per input. Wall time includes process startup and
checkout. CPU is user plus system time and RSS is the largest individual
process peak from `wait4`, not cgroup memory.

| Complete bundle | Pairs | Wall ms | CPU ms | Peak RSS MiB | History ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| One README, one commit | 10 | 85.59 / 83.85 | 143.46 / 142.80 | 103.30 / 103.22 | 2.01 / 2.17 |
| Snapshot, one commit | 8 | 1049.25 / 1093.06 | 1202.48 / 1259.54 | 137.79 / 137.86 | 62.17 / 96.78 |
| Same tree, 1,001 commits | 8 | 1630.73 / 1627.19 | 1872.17 / 1912.87 | 137.18 / 137.26 | 192.28 / 226.09 |

Both [synthetic history bundles](history.md#workload) matched their recorded
hashes. JSON and SARIF matched byte for byte within each row. Five synthetic
gzip archives also matched, including a two-member stream. Those runs lacked
offline lifecycle data and are excluded from timings.

## Mapped inventories and wide checkouts

To isolate the large-inventory regression, run the same 9,000-library
inventory with the CLI from `71cdd7e` and the shared Trivy executable from
`1918011`, each mounted read-only at the same path in each build. Use a
warm-up then eight rounds rotating the four combinations, three sequential
requests per worker. On the `1918011` image, switching just the executable
added a median **22.11 ms** per request within rounds (eight of eight
slower). On `71cdd7e` it added **17.86 ms** (seven of eight slower, one
outlier 297 ms faster). JSON and SARIF matched for all 108 requests. This
isolates a binary effect, not its internal cause. Keep the shared executable
rather than restoring a second copy.

The Rust reader now releases top-level component description strings as it
parses verified mappings even within the 16 MiB cache limit. Original bytes
remain available for exact comparisons and external readers. Checkout now
uses gitoxide's parallel implementation with a two-worker ceiling. In the
sorted index, only paths that prefix the next path need a directory search.
An intervening `a.txt` does not hide a conflict between `a` and `a/b`.

Compared with `7a0de7d` on Linux arm64, two CPUs, 2 GiB, tmpfs scratch,
no network and identical read-only snapshots. Synthetic bundles contain
full single-commit histories. One excluded warm-up pair and seven pairs
alternating build order per input. Each fresh worker took three jobs on
the same input with distinct IDs. All 294 measured jobs completed with
byte-identical JSON and SARIF per input. Across 49 starts per build,
median readiness went from 3.48 to 3.67 ms and worker RSS from 10.14 to
9.48 MiB. No startup improvement claimed.

Median **within-pair savings**, so negative means a regression. Average
per-request wall, checkout and cgroup CPU over the three jobs in each
worker before subtracting. Peak is the whole cgroup including the driver,
tmpfs and charged file cache, not process RSS.

| Input | Wall ms | Checkout ms | CPU ms | Peak MiB |
| --- | ---: | ---: | ---: | ---: |
| README | 0.16 | -0.11 | -0.21 | -0.73 |
| 250 lockfiles | 1.22 | 0.31 | 3.08 | -1.41 |
| 2,504 files | 13.95 | 8.34 | 8.89 | -0.98 |
| 12,504 files | 25.75 | 24.93 | -27.38 | -0.34 |
| 2 KiB inventory | -1.28 | — | -2.13 | -0.22 |
| Same inventory padded to 16 MiB | -0.61 | — | 3.66 | 1.07 |
| 9,000 libraries, 14.2 MiB | -1.55 | — | -1.45 | 15.22 |

Both wide checkouts improved in all seven pairs. At 12,504 files the
median paired wall savings were 0.95 ms on the first job and 40.91 ms
averaging the next two. This trades CPU for latency. The large inventory
saved 14.66 MiB of sampled peak anonymous memory. Its paired wall changes
ranged from 68 ms slower to 39 ms faster; the memory change does not
resolve the CLI latency regression.

## Parsing verified worker inventories

Compared with `67adb2e` (streamed staging) on Linux arm64 with two CPUs,
2 GiB, no network and the same read-only Trivy and npm snapshots. One
warm-up pair and five alternating measured pairs per input. The first
four inputs reuse the whitespace-padded inventories above. The other two
are compact CycloneDX 1.5 documents with distinct `@fixture/module-{i}`
libraries at `1.0.0`, matching npm package URLs, unique `bom-ref` values
and descriptions of 640 bytes (25,000 libraries) or 6,000 bytes (9,000).

A buffered `serde_json::from_reader` prototype avoided the second input
allocation but increased median worker latency on the long descriptions
from 424 to 679 ms with no peak memory saving. The worker instead uses
`from_slice` on the verified private file's read-only mapping when it
doesn't need to retain bytes. Standalone inputs are not mapped.

Each fresh container handled one job after readiness. Wall and cgroup
CPU cover submission to reply; cgroup peak includes startup, driver,
tmpfs and charged file cache. The last column is a separate run of the
worker child command measured with `wait4`, not container memory. All
jobs completed with byte-identical JSON and SARIF. Medians before / after:

| Inventory | Wall ms | CPU ms | Cgroup peak MiB | Child run peak RSS MiB |
| --- | ---: | ---: | ---: | ---: |
| 1 MiB | 71.94 / 66.86 | 86.74 / 75.06 | 43.29 / 43.27 | 102.75 / 102.78 |
| 10 MiB | 95.62 / 98.47 | 111.84 / 108.78 | 51.60 / 51.48 | 102.73 / 103.56 |
| 50 MiB | 193.45 / 180.64 | 201.01 / 200.97 | 110.25 / 85.61 | 103.16 / 103.35 |
| 128 MiB | 324.96 / 290.89 | 341.62 / 304.67 | 266.05 / 169.91 | 135.15 / 135.05 |
| 25,000 libraries (18.9 MiB) | 1694.31 / 1711.74 | 1873.73 / 1883.01 | 311.79 / 293.82 | 279.47 / 266.76 |
| 9,000 libraries (52.8 MiB) | 666.47 / 666.58 | 757.47 / 760.76 | 384.06 / 383.43 | 329.60 / 324.43 |

At 128 MiB the median cgroup peak fell by 96.14 MiB even though mapped
pages still counted towards process RSS. Long descriptions still occupy
the owned JSON tree and showed little peak saving. Timings varied: median
within-pair latency improved by 9.59 ms at 128 MiB but regressed by
114.05 ms for 25,000 libraries. These runs don't establish a general
speedup or a fixed memory saving per input byte.

## Component description memory during worker rechecks

Compared with `b4699d6` using the same six inventories and measurement
method as [the mapped reader](#parsing-verified-worker-inventories).
The control replaces each of the 25,000 descriptions with seven
`externalReferences` to documentation and a single property (18.3 MiB).
Linux arm64, two CPUs, 2 GiB, offline, one warm-up pair and five
alternating measured pairs per input. The verified file stays intact;
the mapped reader releases each component's description string as soon
as it finishes parsing that component instead of keeping all the text
in memory while other readers use the file.

All worker jobs completed and JSON and SARIF matched byte for byte.
Wall and CPU cover request to reply after readiness. Cgroup peak includes
startup, the driver, tmpfs and charged file cache. The last column is
peak process RSS from `wait4` in separate worker-child command runs.
Medians before / after:

| Inventory | Wall ms | CPU ms | Cgroup peak MiB | Child run peak RSS MiB |
| --- | ---: | ---: | ---: | ---: |
| 1 MiB | 46.39 / 47.90 | 53.70 / 53.11 | 50.56 / 51.09 | 101.87 / 101.66 |
| 10 MiB | 56.29 / 63.11 | 62.18 / 68.23 | 53.84 / 54.08 | 102.51 / 101.74 |
| 50 MiB | 92.29 / 86.43 | 100.10 / 96.36 | 92.96 / 95.79 | 103.30 / 102.57 |
| 128 MiB | 154.34 / 148.76 | 161.45 / 159.02 | 171.69 / 178.07 | 137.35 / 137.73 |
| 25,000 libraries | 1096.92 / 1122.24 | 1227.57 / 1246.63 | 309.39 / 292.52 | 267.74 / 266.25 |
| 9,000 libraries, long descriptions | 471.41 / 458.31 | 532.93 / 519.99 | 385.25 / 333.14 | 323.30 / 325.39 |
| 25,000 libraries, no descriptions | 1354.83 / 1352.24 | 1509.81 / 1496.77 | 404.07 / 410.01 | 263.46 / 276.20 |

Median container peak fell by 52.11 MiB with long descriptions and
16.87 MiB with shorter ones, but rose by 5.94 MiB on the control.
The shorter-description case took 25.32 ms longer by median wall time.
Padding alone did not save memory. The two smallest inputs stayed on
the unchanged small-file path but also had higher median latency.

## Saved library component memory

The [compact graph reader](#saved-dependency-graph-memory) now releases
unused fields from top-level `library` components as it parses them. It
validates the entire component first, then keeps `type`, `bom-ref`, `name`,
`group`, `version`, `purl` and the properties needed by the Rust readers.
For property arrays it keeps every `aquasecurity:trivy:PkgID` and `paikata:`
entry in order, including duplicates. Application relationship labels,
CPAN manifest paths and non-array property errors remain available.

This changes only the in-memory view. Trivy still reads the original file,
including licences, supplier data and hashes. Cached inventories up to
16 MiB that need byte comparisons for native eligibility stay on the
existing reader. Generation is unchanged. A single large component and
the input bytes can still contribute to peak memory.

Against `e272a31` and forced Trivy, all 112 saved-file cases matched on
JSON, SARIF, fingerprints and failed scopes. Of these, 42 were complete,
32 retained incomplete `deps`, seven incomplete `deps` and `license`, and
31 incomplete `eol`. Calls and fallback reasons matched main. Controls
included malformed and repeated properties, CPAN paths, scoped names,
versionless packages, nested components and malformed licences.

Padding the saved Node image to exactly 16 MiB kept native licence review;
one more byte switched to Trivy's combined check. Both matched the original
report with 792 licence findings. Padded Python and RPM images also matched
their originals (626 and 159 licence findings), as did the complete Composer
case (35). Eleven successive jobs in one Linux worker per build matched
standalone reports, status and routing. All 54 deployed cases matched main,
as did the eight normalized `brakeman` graphs across ordinary and forced
`scan` and `sbom` runs (251 components, 252 rows, 413 edges).

On the [35-snapshot panel](stateless.md#reference-file-coverage), 207 of
210 JSON and SARIF pairs matched. Both builds reproduced both original
`marked` variants in the forced scan and both saved rechecks. Only dependency
paths and remediation varied, not fingerprints. All 13 ordinary `marked`
scan replays matched.

Six alternating pairs per file after one excluded warm-up pair, using
[the graph benchmark setup](#saved-dependency-graph-memory) on Linux arm64.
All 120 measured reports matched; only the 12 Node image runs had incomplete
offline `eol`. Medians before → after, with `memory.peak` including the
driver and charged cache, and RSS the largest individual process peak:

| Inventory | Wall ms | CPU ms | RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Synthetic Bundler | 58.9 → 55.9 | 108.7 → 111.6 | 101.9 → 103.0 | 51.0 → 51.1 |
| `outline` | 63.8 → 67.3 | 73.2 → 78.1 | 37.2 → 36.9 | 33.9 → 36.0 |
| 20,000 libraries, plain | 789.7 → 874.3 | 911.4 → 1027.1 | 193.0 → 200.1 | 175.6 → 184.2 |
| 20,000 with properties | 615.3 → 583.9 | 770.5 → 730.8 | 244.3 → 241.7 | 322.8 → 245.4 |
| 20,000 with properties and evidence | 761.6 → 671.2 | 938.3 → 837.3 | 279.2 → 290.4 | 418.0 → 303.3 |
| 25,000 with external references | 1631.3 → 1613.4 | 1826.9 → 1787.6 | 272.3 → 263.5 | 292.1 → 265.0 |
| 25,000 with dense graph | 1926.4 → 1818.5 | 2273.8 → 2147.0 | 515.0 → 507.6 | 585.5 → 572.8 |
| 9,000 with long descriptions | 653.6 → 636.3 | 738.0 → 711.8 | 324.4 → 323.4 | 279.6 → 277.8 |
| Express, padded | 85.4 → 82.5 | 103.7 → 95.0 | 111.7 → 112.1 | 51.8 → 51.9 |
| Node image, padded, incomplete | 108.2 → 112.4 | 127.5 → 134.4 | 117.0 → 117.6 | 56.5 → 53.7 |

The 20,000 synthetic npm libraries have no graph. Adding seven properties
per library takes the plain file from 2.26 to 16.45 MiB. Adding hashes,
supplier, copyright and evidence brings it to 21.30 MiB. The two larger
files saved 77.3 and 114.7 MiB of median cgroup peak respectively. Peak
fell in all twelve pairs. Sampled cgroup anonymous memory fell by 74.8 and
116.3 MiB. With evidence, median wall and CPU fell by 90.4 and 101.0 ms,
but the largest process peak rose by 11.3 MiB.

Separate `/proc` samples about every 5 ms, six alternating pairs per file
after warm-up, showed where memory fell. All 36 reports matched. These
process peaks need not coincide and sampling can miss brief peaks.

| Inventory | Paikata peak MiB | Trivy peak MiB |
| --- | ---: | ---: |
| Properties | 151.7 → 76.5 | 245.7 → 244.9 |
| Properties and evidence | 217.9 → 91.8 | 291.7 → 275.9 |
| External references | 97.0 → 77.1 | 278.7 → 275.0 |

Paikata's sampled peak fell in all 18 pairs. Trivy still reads the original
file. Timings were noisy: the dense graph ranged from 577 ms faster to
852 ms slower, and `outline` took 3.4 ms longer at the median. The plain
control, below the compact reader's threshold, took 84.6 ms longer and
used 8.6 MiB more cgroup peak. These results do not imply a general speedup.

To check the plain control, both executables ran as fresh processes in
one container with the same Trivy binary. All 160 measured reports matched
(20 alternating pairs per file after two warm-up pairs). The plain slowdown
did not repeat: median wall was 578.05 → 576.01 ms, CPU 672.42 → 669.58 ms
and largest-process RSS 200.25 → 200.69 MiB. Each build was faster in ten
pairs. This run did not measure per-job cgroup peaks. Bundler and `outline`
median wall changed by +0.26 and −0.21 ms respectively. With properties
and evidence, wall fell in all 20 pairs (median 538.85 → 503.33 ms), CPU
fell in 19 (662.15 → 622.94 ms) and median largest-process RSS rose from
276.57 to 282.38 MiB.

## Saved dependency graph memory

On saved-file rechecks that don't need byte comparisons for native
eligibility, Paikata validates each CycloneDX `dependencies` row as JSON,
then retains only the parent reference and ordered child strings. The OSV
inventory reader and dependency paths share those rows. This preserves
repeated references, cycles and the distinction between an omitted row
and an explicit empty row. OSV still takes the last row for a repeated
parent; the path builder still declines ambiguous graphs. A missing or
non-string parent or a non-array, non-null `dependsOn` falls back to the
full JSON reader, preserving partial coverage and the original errors.

This applies to standalone files and verified worker mappings, including
inventories over 16 MiB. The native eligibility checks on smaller cached
files still use the full graph and original bytes. Generated inventories,
the worker's non-mapped file fallback and the external readers are unchanged.

Against `277227f` and forced Trivy, all 88 saved-file cases matched on
JSON, SARIF, fingerprints and failed scopes. Of those, 26 were complete,
30 retained incomplete `deps`, five incomplete `deps` and `license`, and
27 incomplete `eol`. Scanner calls and fallback reasons matched main.
Controls included repeated keys and rows, omitted links, malformed children,
extra fields and the Express inventory padded with JSON whitespace to
16 MiB and one byte over. Both padded cases matched the unpadded report
with 56 findings. Nine successive jobs in one Linux worker per build
matched standalone reports, status and routing, including the dense graph
and padded Express. All 54 deployed cases matched main, and the eight
ordinary and forced `scan` and `sbom` graphs for `brakeman` matched
after normalization (251 components, 252 rows, 413 edges).

On the [35-snapshot panel](stateless.md#reference-file-coverage), 207 of
210 JSON and SARIF pairs matched. Both builds reproduced both original
`marked` variants in the forced scan and both saved rechecks. Dependency
paths and remediation varied, not fingerprints. All 18 ordinary `marked`
scan replays matched.

Six alternating pairs per file after one excluded warm-up pair, Linux
arm64 with two CPUs, 3 GiB, no network and the same read-only snapshots.
Each `sbom --offline --metrics` ran in a fresh container without source or
history. All 108 measured reports matched; 96 were complete. Wall excludes
container startup, CPU includes children, RSS is the largest individual
process peak and cgroup peak includes the driver and charged file cache.
Medians before → after:

| Inventory | Wall ms | CPU ms | RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Synthetic Bundler | 40.6 → 40.4 | 67.5 → 68.3 | 102.3 → 102.8 | 51.5 → 49.5 |
| `outline` | 40.5 → 39.7 | 47.4 → 46.4 | 37.0 → 37.2 | 33.9 → 33.9 |
| 9,000 libraries, sparse | 256.4 → 255.5 | 310.2 → 304.1 | 154.8 → 154.0 | 120.7 → 119.6 |
| 25,000 libraries, sparse | 1027.6 → 1020.5 | 1177.1 → 1167.6 | 240.0 → 245.0 | 270.2 → 275.4 |
| 25,000 libraries, dense | 1385.2 → 1360.9 | 1652.0 → 1611.6 | 513.0 → 520.1 | 676.9 → 596.7 |
| Image with extra rows, incomplete | 307.2 → 273.9 | 348.5 → 310.6 | 213.4 → 213.1 | 304.7 → 210.5 |
| 25,000 with references, no graph | 1100.6 → 1107.0 | 1221.0 → 1225.0 | 278.2 → 278.4 | 302.1 → 295.8 |
| 9,000 with long descriptions, no graph | 471.5 → 469.2 | 520.1 → 520.3 | 323.7 → 324.5 | 278.6 → 278.3 |
| Express, padded to 16 MiB + 1 byte | 63.7 → 65.0 | 74.4 → 73.6 | 111.9 → 110.6 | 52.3 → 50.6 |

The synthetic npm graphs have one application pointing at the first library.
Each library links to the next four (sparse) or 44 (dense), stopping at the
end. The dense graph (19.44 MiB, 1,099,011 edges) saved 80.2 MiB of median
cgroup peak, 24.3 ms wall and 40.5 ms CPU. Peak fell in all six pairs,
though largest-process RSS rose 7.1 MiB. The [image fixture](../fixtures/json/image.cdx.json)
with 150,000 additional rows of four children saved 94.2 MiB in median
cgroup peak but retained incomplete offline `eol`. The sparse graphs were
below 16 MiB and kept their JSON rows. The larger one used 5.2 MiB more
cgroup peak. The references control took 6.4 ms longer and padded Express
1.3 ms longer. Bundler took longer in five pairs despite a lower median.
These synthetic measurements do not establish a general speedup.

To separate Rust memory from the external reader, another six alternating
pairs per input after warm-up sampled `/proc` RSS about every 5 ms. All
36 reports matched. These are separate process peaks, not simultaneous
measurements to add together; sampling can miss brief peaks.

| Inventory | Paikata peak MiB | Trivy peak MiB |
| --- | ---: | ---: |
| 25,000 libraries, dense | 242.1 → 146.0 | 515.3 → 529.9 |
| Image with extra rows, incomplete | 173.6 → 85.1 | 212.4 → 212.2 |
| 25,000 libraries, sparse | 108.4 → 108.2 | 241.7 → 235.6 |

Paikata's sampled peak fell in all twelve dense and image pairs. Trivy
still reads the original file and its dense-graph peak varied from
67.6 MiB lower to 86.8 MiB higher across pairs.

## Standalone inventory recheck memory

Standalone `sbom` file rechecks now use the same component reader as
[mapped worker inventories](#parsing-verified-worker-inventories). The
reader parses each top-level component before releasing its `description`
string and `externalReferences` array. It retains nested fields and the
other component data, including licences and graph evidence. It does not
map user files, rewrite the inventory or change what external readers see.
The original bytes still determine native eligibility up to the 16 MiB
cache limit. Generation keeps the complete document because it can be
rewritten.

Against `6fe5848` and forced Trivy, 69 saved files and controls matched
on JSON, SARIF, fingerprints and failed scopes. Thirteen were complete,
30 retained incomplete `deps` and 26 retained incomplete `eol`. Scanner
selection matched main: for example, adding both fields to 12 saved image
inventories still required the combined licence and advisory check. Seven
consecutive jobs in one Linux worker per build matched standalone rechecks
on both reports, status and fallback reason. The eight ordinary and forced
`scan` and `sbom` graphs for `brakeman` matched after normalization.

On the [35-snapshot panel](stateless.md#reference-file-coverage), 207 of
210 JSON and SARIF pairs matched. Both builds reproduced both original
`marked` variants in the forced scan and its two saved rechecks. Dependency
paths and remediation varied, not fingerprints. All 17 ordinary scan replays
matched. Scanner calls, fallback reasons and failed scopes were unchanged.

One warm-up pair then six alternating pairs per file, Linux arm64, two
CPUs, 3 GiB, no network and the same read-only snapshots. Each run used a
fresh container and `sbom --offline --metrics`, no source or history.
The large inputs are compact CycloneDX 1.5 files with distinct synthetic
npm packages. Each library has seven documentation references and one
property, a description of the indicated size, or neither. All 96 measured
reports matched; only `brakeman` retained incomplete `deps`.

Medians before → after. Wall excludes container startup, CPU includes
child processes, RSS is the largest individual process peak. Cgroup peak
includes the harness and charged cache. Anonymous memory is sampled every
50 ms within the job and can miss short peaks.

| Inventory | Wall ms | CPU ms | RSS MiB | Cgroup peak MiB | Anonymous MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 9,000 with references | 442.2 → 411.7 | 518.0 → 472.7 | 155.2 → 156.5 | 159.6 → 124.7 | 153.0 → 121.9 |
| 25,000 with references | 2047.1 → 1958.5 | 2269.0 → 2115.7 | 267.8 → 278.6 | 388.5 → 302.0 | 386.8 → 293.5 |
| 9,000 with 6,000-byte descriptions | 776.7 → 760.4 | 883.6 → 852.6 | 322.8 → 324.6 | 330.4 → 280.1 | 326.1 → 275.8 |
| 25,000 with 640-byte descriptions | 1935.3 → 1622.4 | 2142.4 → 1793.8 | 278.6 → 272.7 | 292.6 → 273.1 | 290.5 → 268.2 |
| 9,000 without either | 374.3 → 383.2 | 446.8 → 456.2 | 146.2 → 148.8 | 101.3 → 103.0 | 97.7 → 96.2 |
| Synthetic Bundler | 61.7 → 70.8 | 120.0 → 120.8 | 101.9 → 102.6 | 52.7 → 52.3 | 32.9 → 27.5 |
| outline | 66.7 → 75.3 | 78.8 → 97.2 | 37.4 → 37.0 | 33.9 → 37.2 | 30.8 → 31.8 |
| brakeman, incomplete | 158.8 → 158.6 | 283.4 → 281.2 | 113.5 → 114.2 | 71.4 → 72.3 | 55.3 → 61.0 |

Median cgroup peak fell by 34.9 and 86.5 MiB for the two reference cases,
with savings in all twelve pairs. Largest-process RSS rose by 1.3 and
10.8 MiB respectively. The long-description case saved 50.3 MiB at the
median but used up to 72.9 MiB more in one pair. The plain control used
1.7 MiB more and took 8.9 ms longer. Wall times were noisy: at 25,000
libraries with references the candidate ranged from 988 ms slower to
690 ms faster. These measurements do not establish a general speedup.

The small Bundler and `outline` controls regressed by 9.1 and 8.6 ms
respectively. To check repeatability, we mounted both binaries in one
candidate container and ran fresh CLI processes in alternating order.
After two warm-up pairs per input, all 120 measured reports matched.
Across 20 pairs per input, median paired wall/CPU savings were 4.05/1.84 ms
for Bundler, −1.37/−1.52 ms for `outline` and 0.61/0.91 ms for incomplete
`brakeman`. The Bundler regression did not reproduce. Neither run measures
warm-worker latency.

## Component external references in worker inventories

Compared with `4b010b9` on Linux arm64, two CPUs, 2 GiB, tmpfs scratch,
no network and identical read-only snapshots. Each new worker handled
three sequential jobs with different IDs. One excluded warm-up pair and
five alternating pairs per input. All 180 timed jobs completed, with
identical JSON and SARIF bytes per input. Across 30 starts per build,
median readiness was 2.69 / 2.70 ms and ready worker RSS 9.50 / 9.62 MiB.

The 25,000-library references case is the previous description test's
control: seven documentation references and one property per library. The
9,000-library variant takes the first 9,000 entries, below the 16 MiB
cache threshold. The mapped reader validates each full component, then
releases its `externalReferences` array. The private file is unchanged.
The description-only controls have 1,500 or 640 bytes of text per library.

Median **within-pair savings**; negatives are regressions. Wall and cgroup
CPU are averaged over three requests per worker before subtracting. Peak
is the entire cgroup including the driver, tmpfs and charged file cache.
Anonymous memory is the largest of the three sampled per-job peaks.

| Inventory | Wall ms | CPU ms | Peak MiB | Anonymous MiB |
| --- | ---: | ---: | ---: | ---: |
| 2 KiB | -0.06 | -0.15 | 0.12 | 0.00 |
| 9,000 descriptions | -8.70 | -8.97 | -1.70 | -0.61 |
| 9,000 with references | 9.02 | 12.00 | 36.77 | 40.50 |
| 25,000 with references | 19.51 | 25.45 | 86.30 | 105.55 |
| 25,000 descriptions | 9.52 | 9.33 | -0.16 | -0.58 |
| Padded to 128 MiB | -6.78 | -5.98 | -1.14 | -12.12 |

Both reference cases used less peak memory in every pair. Timings varied:
for 25,000 libraries with references, the first request took 12.50 ms
longer and subsequent jobs averaged 26.99 ms less by median paired change.
The three-job wall delta ranged from 188 ms slower to 182 ms faster per
job. These runs show a memory improvement, not a consistent speedup.

A separate local timing build measured the worker child command on those
same inputs, one warm-up then five runs each. Timers covered staging
(private copy and digest), parsing the verified mapping, and waiting for
the subprocess after spawn. Only scalar durations and byte counts were
collected. Medians in milliseconds; the subprocess can overlap other work.

| Inventory | Stage | Parse | Subprocess | Subprocess stdout bytes |
| --- | ---: | ---: | ---: | ---: |
| 2 KiB | 0.07 | 0.03 | — | — |
| 9,000 descriptions | 8.44 | 8.40 | 327.55 | 79 |
| 9,000 with references | 4.04 | 20.31 | 300.97 | 79 |
| 25,000 with references | 10.01 | 57.35 | 1,072.21 | 79 |
| 25,000 descriptions | 9.76 | 15.50 | 1,051.69 | 79 |
| Padded to 128 MiB | 64.00 | 38.72 | 37.47 | 1,530 |

Trivy gets a path to the verified file, not another serialization of the
parsed JSON. Wait time includes its own file reads and processing; this is
not a measure of IPC overhead. In separate uninstrumented `wait4` runs
with 25,000 libraries and references, median peak process RSS was 272.02 /
275.08 MiB. This measures the highest process peak, not the concurrent
memory of the whole cgroup. The timing build is not shipped.

## Verified inventory padding

Compared with `cd3bcad`, Linux arm64, two CPUs, 2 GiB, tmpfs scratch,
no network and identical read-only snapshots. Each worker handled three
sequential jobs with different IDs. One excluded warm-up pair and seven
alternating pairs per input. All 294 measured jobs completed with identical
JSON and SARIF bytes per input. Median readiness across 49 starts per
build was 2.46 / 2.48 ms. Between-job anonymous memory was 8.74 / 8.73 MiB.

Staging records the end of the last buffer containing anything other than
JSON whitespace. This avoids a second pass over trailing padding by the
mapped parser, not by external readers or exact comparisons. It does not
skip whitespace between tokens. The 16 and 128 MiB cases pad the 2 KiB
fixture with spaces. The mixed case appends 50 MiB of space, tab, CR and
LF sequences. The remaining cases are unpadded library inventories.

Median **within-pair savings**; negatives are regressions. Wall and cgroup
CPU are averaged over three requests before subtracting. Peak is the whole
cgroup including the driver, tmpfs and charged file cache.

| Inventory | Wall ms | CPU ms | Peak MiB |
| --- | ---: | ---: | ---: |
| 2 KiB | 0.30 | 0.29 | -0.11 |
| 16 MiB | 6.32 | 4.78 | 0.57 |
| Mixed 50 MiB | 12.89 | 12.56 | 0.58 |
| 128 MiB | 36.35 | 39.51 | 0.89 |
| 9,000 libraries, 1,500-byte descriptions | -1.56 | -0.60 | 0.17 |
| 25,000 libraries, seven references each | 16.17 | 18.40 | 0.48 |
| 9,000 libraries, 6,000-byte descriptions | 3.71 | 6.78 | 4.28 |

All padded cases improved wall and CPU time in every pair. At 128 MiB the
median paired wall saving was 33.37 ms on the first request and 35.78 ms
averaging requests two and three. There is no consistent speedup on
unpadded inventories and no general cgroup memory saving. An earlier run
before restoring interrupted-read retries saved just 1.94 ms wall on the
25,000-library input and cost 2.39 ms on the long descriptions. Separate
worker child runs (one warm-up, five alternating pairs, `wait4`) at 128 MiB
had median peak process RSS of 142.70 / 142.74 MiB, wall time of 149.20 /
109.15 ms and CPU of 150.81 / 113.24 ms.

In a separate I/O harness, overlapping hashing and copying with two 4 MiB
buffers saved 13.37 ms wall at 128 MiB but added 5.89 ms CPU and 7.73 MiB
peak process RSS (nine runs per variant). The worker keeps one 256 KiB
buffer.

## Rust Zstandard decoding and verified inventory reads

Compared with `75a47d2`. The Rust `zstd-native` decoder replaces the C
codec linked into `paikata`, not Debian's `libzstd1` package. This does not
change how the scanner image is published. With both changes the local
Linux arm64 image had 529,302,555 bytes of gzip layers, down 12,711 bytes.
The stripped executable stayed at 50,672,896 bytes.

The first table isolates streaming decompression on macOS arm64, not a
scan. BuildKit compressed the baseline's Linux arm64 layers with Zstandard
level 10. Both decoders reproduced each layer's uncompressed SHA-256.
Separate release harness runs read each file through a 256 KiB buffer,
limited the decoder window to 64 MiB and drained the output through another
256 KiB buffer to a sink. Wall time covers the read; `wait4` CPU and peak
RSS cover the process. One warm-up pair and seven alternating measured
pairs per layer. Medians before / after:

| Layer | Wall ms | CPU ms | Peak RSS MiB |
| --- | ---: | ---: | ---: |
| Paikata | 23.63 / 23.25 | 25.66 / 25.42 | 11.17 / 11.61 |
| Debian | 47.09 / 43.65 | 49.19 / 46.21 | 11.14 / 11.39 |
| OS packages | 124.91 / 120.38 | 126.94 / 122.49 | 11.17 / 11.47 |
| ZAP | 40.86 / 41.13 | 42.72 / 43.18 | 11.14 / 11.20 |

Four synthetic Docker and OCI archives (one or two checksummed frames)
produced byte-identical JSON and SARIF. Offline lifecycle coverage was
incomplete, so these jobs are excluded from timings.

For worker rechecks up to 16 MiB, the child can now use a read-only mapping
of its verified file for both parsing and original-byte comparisons. The
50 MiB control already used a mapping. Linux arm64, two CPUs, 2 GiB,
no network, identical read-only snapshots, one warm-up pair then seven
alternating pairs per input. The padded inputs use the inventory from the
[staging benchmark](#streaming-worker-inventories-and-archive-layers).
The 14.17 MiB input uses the [component fixture](#parsing-verified-worker-inventories)
with 9,000 libraries and 1,500-byte descriptions. The table excludes an
interrupted run with a different 90,000-library fixture. Every measured
job completed with byte-identical JSON and SARIF across builds.

| Inventory | Request ms | CPU ms | Cgroup peak MiB | Separate child run peak RSS MiB |
| --- | ---: | ---: | ---: | ---: |
| 1 MiB | 48.06 / 47.99 | 55.26 / 56.54 | 45.23 / 50.70 | 101.73 / 102.51 |
| 10 MiB | 64.02 / 63.24 | 75.83 / 74.66 | 53.82 / 47.02 | 102.16 / 102.16 |
| 16 MiB | 75.32 / 77.90 | 83.32 / 85.02 | 53.17 / 52.77 | 102.42 / 101.94 |
| 9,000 libraries | 350.39 / 371.18 | 414.73 / 447.28 | 181.98 / 176.16 | 180.87 / 180.05 |
| 50 MiB | 97.04 / 95.35 | 105.70 / 102.11 | 100.16 / 99.05 | 102.48 / 101.98 |

Each fresh container handled one request after worker readiness. CPU covers
submission to reply. Cgroup peak includes startup, driver, tmpfs and charged
file cache. The last column uses `wait4` in a separate worker child command
run. Removing an allocation doesn't guarantee a lower whole-job peak or
faster jobs: the smallest case used 5.47 MiB more cgroup memory, and the
9,000-library case took 20.79 ms longer comparing medians (7.93 ms median
within-pair increase).

A separate seven-pair run measured Linux `/proc/<pid>/io` `rchar` at child
exit. Read volume fell by exactly one input length for the four eligible
cases: 1, 10, 16 and 14.17 MiB, respectively, and was unchanged at 50 MiB.
This counts bytes returned by read calls, not page faults or physical disk
traffic. At 16 MiB, median read calls dropped from 257 to 237 and the
child's sampled peak `RssAnon` from 18.04 to 16.25 MiB (1 ms sampling).
For 9,000 libraries it rose from 43.14 to 44.13 MiB.

## JSON and SARIF output

These benchmarks only write synthetic reports to a temporary directory.
They don't run analysis or start a worker. To reproduce, build the test
binary with `cargo test --release --locked -p paikata-engine --lib --no-run`.
Use the executable path Cargo prints as `$bin`:

```sh
for size in small large metadata; do
    /usr/bin/time -l "$bin" --ignored --nocapture --exact "report::report_write_$size"
done
```

Use `/usr/bin/time -v` on Linux. For the baseline, apply only `sample_row`,
`benchmark_writes` and the three `report_write_*` tests to `2e408cd`.
Compare the printed SHA-256 digests of both files. They matched for every
sample.

Apple M5 Max, macOS arm64, Rust 1.100.0. One warm-up per build and input,
then seven fresh processes per build, alternating which ran first.
Medians **before / after**. Divide the printed time for the `Report::write`
loop by the number of pairs. CPU (user + system) and peak RSS cover the test
process including input construction, all writes and hashing the final pair.

| Synthetic input | Pairs per process | Wall ms/pair | CPU ms/process | Peak RSS MiB |
| --- | ---: | ---: | ---: | ---: |
| One finding | 1,000 | 0.428 / 0.426 | 425.4 / 423.0 | 8.38 / 8.22 |
| 10,000 findings | 5 | 37.27 / 16.29 | 195.7 / 90.0 | 16.23 / 15.89 |
| 10,000 deployments, no findings | 5 | 3.01 / 1.56 | 20.5 / 13.3 | 14.59 / 12.66 |

The one-row timing difference was smaller than run-to-run variation.
The writer now serializes common SARIF fields directly in key order and
borrows the deployment map instead of copying it into a second JSON tree.
It uses a 64 KiB output buffer. These figures don't measure scan latency.

### SARIF strings

A separate run compared `ef3175d` with streaming the message and rule ID
and borrowing paths that need no escaping. Same machine and protocol as
above. Also run `report::report_write_plain_paths` on both builds, adding
that test to the baseline. Its 10,000 rows use distinct ASCII paths and
quoted, multiline messages. All four inputs produced identical JSON and
SARIF bytes across builds.

| Synthetic input | Pairs per process | Wall ms/pair | CPU ms/process | Peak RSS MiB |
| --- | ---: | ---: | ---: | ---: |
| One finding | 1,000 | 0.320 / 0.323 | 320.0 / 319.1 | 8.17 / 8.02 |
| 10,000 findings, escaped paths | 5 | 15.10 / 13.65 | 78.7 / 70.7 | 15.89 / 15.66 |
| 10,000 findings, plain paths | 5 | 14.49 / 12.96 | 78.6 / 71.7 | 17.39 / 17.19 |
| 10,000 deployments, no findings | 5 | 1.232 / 1.245 | 11.3 / 11.2 | 12.66 / 12.56 |

Median write time rose about 1% on the one-row and deployment-only inputs.
Compare within each table: the baseline also varied between runs.

### Batched indentation and concurrent report writes

Compared with `63ea0c2` using all four release benchmarks above on macOS
arm64 (Apple M5 Max). One warm-up, then 11 fresh processes per build and
input, alternating order. `PAIKATA_WORKER_CPUS=2` selects the worker's
two-CPU path; it is not an OS CPU limit. JSON and SARIF SHA-256 digests
matched on every pair. Wall time covers the write loop per report pair.
CPU covers the process including the timing wrapper, fixtures and final
hashes. Peak RSS is for the test process. Medians before / after:

| Synthetic input | Pairs per process | Wall ms/pair | CPU ms/process | Peak RSS MiB |
| --- | ---: | ---: | ---: | ---: |
| One finding | 1,000 | 0.510 / 0.513 | 501.2 / 508.5 | 8.20 / 8.27 |
| 10,000 findings, escaped paths | 5 | 17.54 / 9.57 | 104.2 / 88.3 | 15.91 / 16.11 |
| 10,000 findings, plain paths | 5 | 17.89 / 9.86 | 107.5 / 90.5 | 17.45 / 17.67 |
| 10,000 deployments, no findings | 5 | 1.79 / 1.07 | 19.2 / 18.6 | 12.72 / 12.86 |

With `PAIKATA_WORKER_CPUS=1` the writers stay serial. In five alternating
pairs of processes the same escaped and plain path fixtures took 18.69 /
13.58 and 17.37 / 13.17 ms per report pair. This measures report output
only, not job latency. The two-file rename order is unchanged; publishing
the two files is not a single atomic operation.

### Detailed SARIF rows

`report::report_write_details` writes 10,000 synthetic findings with two
sources each, a dependency path, usage metadata and an upgrade. Compare
`87b8c73` with just `detailed_row` and `report_write_details` added against
direct serialization of the source, dependency and upgrade fields in SARIF
key order. Both versions already batch indentation and can write concurrently.
Same machine and units as above. One warm-up, then nine alternating process
pairs with `PAIKATA_WORKER_CPUS=2` and five with `PAIKATA_WORKER_CPUS=1`.
Each process writes five report pairs. All five fixtures produced identical
JSON and SARIF digests across builds.

| Worker CPU setting | Wall ms/pair | CPU ms/process | Peak RSS MiB |
| --- | ---: | ---: | ---: |
| 2 | 25.29 / 15.30 | 185.5 / 147.2 | 22.02 / 21.86 |
| 1 | 29.81 / 20.46 | 173.1 / 126.0 | 21.86 / 21.69 |

The median of the paired wall-time savings was 9.03 ms and 9.71 ms,
respectively. The other fixtures lack these fields. The one-finding case
went from 0.377 to 0.356 ms with two CPUs selected and 0.329 to 0.333 ms
with one. The two-CPU escaped-path and deployment medians rose slightly
(6.81 to 6.90 ms and 0.831 to 0.856 ms). Compare only within this run.

### One metrics snapshot per worker job

With `--metrics`, the worker child used to write `metrics.prom` before the
parent sampled final memory, then the parent read the snapshot and replaced
it with one including memory peaks. The child now returns its job duration
alongside the counts and stage times it already sent. Only the parent writes
the snapshot. Readers no longer see an interim file without memory gauges.
The cumulative `worker.prom` update is separate.

Compared with `e3f8b8a` on Linux arm64, watching the job directory with
inotify from its creation until the worker reply. Across ten full one-commit
README bundles and ten saved 500-component inventories per build, there were
40 `IN_MOVED_TO` and 20 `IN_OPEN` events for `metrics.prom` before, 20 and
zero after. The stripped binary grew by 65,536 bytes and the sum of gzip
layers in `docker image save` grew by 20,622 bytes.

Separate offline run with two CPUs, 2 GiB and identical read-only snapshots.
Medians of seven alternating pairs of fresh containers per case after one
warm-up pair. Each worker ran 20 full one-commit README bundles, six
one-component npm inventory rechecks or five 500-component rechecks. All
714 measured jobs completed with byte-identical JSON and SARIF per input.
Job and worker samples matched by label and value except variable durations,
histogram buckets and memory. Timing excludes worker startup and shutdown.
CPU includes the driver. `wchar` from `/proc/<worker>/io` counts bytes sent
to write syscalls, including child I/O and pipes, not physical disk writes.

| Before / after | Wall ms/job | CPU ms/job | `wchar`/job | Idle worker RSS KiB | Container peak KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| README | 7.53 / 7.74 | 10.23 / 10.56 | 24,990 / 22,801 | 9,648 / 9,388 | 26,104 / 24,128 |
| One component | 62.66 / 60.20 | 73.95 / 73.30 | 7,894 / 6,274 | 9,700 / 9,392 | 47,596 / 45,732 |
| 500 components | 66.29 / 62.38 | 84.32 / 77.48 | 67,069 / 65,446 | 9,700 / 9,380 | 45,844 / 45,384 |
| README without metrics | 6.13 / 5.68 | 7.84 / 7.94 | 15,815 / 15,793 | 8,520 / 8,080 | 25,976 / 25,096 |

Container peak includes setup, the driver and charged file cache. The
README case with metrics took 0.20 ms longer per job. An earlier run stopped
on a memory-gauge assertion in the unmodified one-component control. Its
README wall times were 13.29 / 10.99 ms. The full rerun passed the same
assertion. The repeatable result is one fewer publication, not a general
speedup.

## Where the time goes

Timed the same binaries separately with `GOMAXPROCS=2`, the embedded policy,
redaction and the scanner's normal arguments. For timing only, passed an empty
regular file instead of `/dev/null` as `--gitleaks-ignore-path`. Linux inotify
`IN_OPEN` on that file marks the point after configuration and detector setup,
before input traversal. Measured from just before process launch to that event,
then through scan, JSON output and process exit. This is a startup proxy, not
a direct measurement of regex compilation. The CLI's own timers start at
different points in `dir` and `git` mode.

Medians in ms, **startup / remaining time**. Each tiny input ran 30 times per
mode and binary; medium ran three times and large twice. These are isolated
measurements, not stages to sum with concurrent worker timings.

| Fixture | Upstream tree | Native tree | Upstream history | Native history |
| --- | ---: | ---: | ---: | ---: |
| Tiny A | 16.9 / 1.4 | 30.8 / 1.4 | 16.3 / 2.1 | 30.9 / 2.7 |
| Tiny B | 16.9 / 1.1 | 31.7 / 0.7 | 17.2 / 2.1 | 31.3 / 1.8 |
| Medium | 16.4 / 624 | 31.8 / 61 | 16.8 / 666 | 33.1 / 110 |
| Large | 21.2 / 1,852 | 34.5 / 183 | 17.2 / 1,852 | 35.7 / 335 |

## Secret detection in Rust

Compared `3e59d74`, which runs the patched Gitleaks 8.28.0 executable, with
the same source plus detection in Rust. OrbStack Linux arm64 on a shared
Apple M5 Max, two CPUs, 2 GiB, no network, the same read-only advisory
snapshots, a fresh container per run and alternating order. Medians of nine
pairs, or 15 for the Paikata repository. Reports were byte-identical in every
run. Worker rows are per job; peak is `memory.peak` for the container.

| Before / after | Wall ms | CPU ms | Peak MiB |
| --- | ---: | ---: | ---: |
| `scan`, README | 9.5 / 10.1 | 14.7 / 13.9 | 12.0 / 12.0 |
| `scan`, four secrets | 17.8 / 12.8 | 37.2 / 18.4 | 30.6 / 15.1 |
| `run`, four secrets | 18.7 / 12.0 | 33.5 / 16.7 | 30.2 / 15.1 |
| Worker, README, 10 jobs | 5.8 / 6.4 | 7.8 / 8.9 | 23.4 / 21.9 |
| Worker, four secrets, 10 jobs | 16.5 / 12.4 | 30.2 / 16.7 | 63.2 / 22.9 |
| `scan`, 3,000 keyword-dense files | 79.9 / 65.8 | 264.9 / 165.4 | 81.3 / 56.4 |
| Worker, same files, 3 jobs | 196.0 / 154.6 | 356.8 / 288.7 | 120.1 / 94.9 |
| `scan`, one large minified file | 182.9 / 102.8 | 329.7 / 181.7 | 171.8 / 98.4 |
| `scan`, Paikata, one pack | 2,418 / 2,365 | 4,728 / 4,636 | 523.7 / 551.5 |
| `scan`, Paikata, loose object | 3,861 / 3,809 | 7,646 / 7,514 | 546.1 / 545.1 |
| Worker, Paikata, 3 jobs | 2,594 / 2,570 | 5,014 / 5,041 | 587.8 / 611.2 |

Jobs without a candidate did not need Gitleaks before either; they gained
nothing, and the README rows were about 0.6 ms slower. On Paikata itself the
secret stages took 60 → 34 ms (`scan`) and full history 2,390 → 1,934 ms, but
other checks dominate the job. Two of its three rows peaked 23–28 MiB higher,
as did two rows of an earlier nine-pair batch. That batch, under more load from
other work on the host, also showed the worker 34% slower; the 15 pairs did not.
The compressed image is 6.4 MB (1.4%) smaller.

Detection was compared with the previous image on 15 generated corpora, whose
values came from each rule's own expression, in files, patches and awkward
positions. Working-tree and packed, loose and `GIT_BIN` history findings,
fingerprints and failed scopes were identical. Working-tree findings also
matched the previous Gitleaks executable run without the screen.

## Working-tree secret scanning

Compared `00b6157` with the Gitleaks patch updated to
reuse directory read buffers, lowercase once even on mixed UTF-8 input
and reuse the regex offsets already computed for each match. The last two
changes also apply to history. The buffer pool belongs to one traversal;
reads still stop at 100,000 bytes before the usual 25,000-byte lookahead.
On three Outline profiles, buffer reuse alone cut sampled Go allocations
from 1,264 to 366 MiB **in total**, not peak memory. Native calls including
RE2 still accounted for about half the sampled CPU.

Isolated `gitleaks dir`, ten runs per build per tree, alternating order.
Medians include launch, the embedded policy, redacted JSON output and exit,
not checkout. CPU and peak RSS are from `wait4`. Both builds returned the
same records after sorting. All runs used offline Linux arm64 containers
with two CPUs and 2 GiB, no swap. These isolated runs also pinned the CPU
pair. The host was shared with other workloads.

| Input | Wall ms | CPU ms | Peak RSS MiB |
| --- | ---: | ---: | ---: |
| Outline `805537b` | 441 → 384 | 534 → 481 | 71 → 70 |
| Excalidraw `0d01218` | 336 → 301 | 418 → 398 | 63 → 63 |
| Outline JS/TS, 2,601 files | 335 → 286 | 393 → 351 | 68 → 64 |
| Jasmine `ae32926`, 282 JS files | 79 → 77 | 86 → 84 | 50 → 42 |
| Express Local Library `a95e1e0` | 47 → 46 | 49 → 47 | 37 → 36 |
| [Synthetic tip](history.md#workload), 8,192 JS files plus lockfiles | 328 → 264 | 459 → 437 | 61 → 49 |

For the concurrent stages below, ran two warm workers with the same
read-only advisory snapshot and CPU quota, without pinning. Alternated
one job at a time, reversing order each pair. The repository bundles have
one commit; only the synthetic bundle has 1,001 commits. Medians in ms
except p95 and cgroup peak (MiB, includes file cache). Startup was separate:
331–459 → 354–474 ms over four workers per build.

| Input | Jobs/build | Tree | History | SAST | Reachability | Job / p95 | Job CPU | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Outline | 10 | 1,052 → 903 | 1,929 → 1,736 | 2,026 → 1,995 | 1,362 → 1,278 | 4,047 / 4,834 → 3,782 / 4,563 | 6,138 → 5,793 | 622 → 657 |
| Outline JS/TS | 10 | 614 → 532 | 840 → 762 | 789 → 734 | 0 → 0 | 1,158 / 1,326 → 1,032 / 1,252 | 2,060 → 1,884 | 268 → 293 |
| Library | 20 | 114 → 116 | 100 → 74 | 295 → 287 | 5 → 5 | 429 / 463 → 409 / 498 | 794 → 790 | 336 → 307 |
| Synthetic history | 6 | 570 → 485 | 3,113 → 3,133 | 710 → 680 | 0 → 0 | 4,385 / 5,993 → 4,689 / 5,110 | 6,343 → 6,601 | 547 → 517 |

Working-tree time fell 13–15% on the three larger trees. Do not infer a
consistent job or memory saving: the synthetic job got slower, Library's
p95 rose and both Outline cgroup peaks increased. In a separate pinned
run (two batches of three jobs per build, ABBA), the mean of the batch
medians for Outline's tree stage fell 1,043 → 837 ms but **job latency
rose** 3,396 → 3,645 ms. All 140 jobs across both comparisons completed;
JSON and SARIF were byte-identical per input across builds and repetitions
within each comparison. The [worker test](worker.py) also checks a match
spanning the read boundary, a Unicode keyword, locations and redaction.

### Native screening and candidate verification

The next comparison used the buffer and offset changes above (`2683a1d`)
as the baseline. This is a measurement of the arm64 prototype on that
revision, **not** of the subsequent integration with newer SAST providers.
The screen works on original bytes. It shares at most 16 MiB of source with
SAST in one job and sends only candidate paths to Gitleaks. On two CPUs
the worker starts the directory scan and OSV together, then starts the
remaining tools when either finishes. All directory work, including
verification, stays in the tree timer.

Same offline snapshots, two CPUs, 2 GiB and no swap. Rotated three warm
workers (baseline, prototype with the original stopword trie, prototype
with the compact suffix index), one job at a time. Six jobs per build and
CPU setting on each full tree and three on each of the JS/TS and Python
projections, Library and synthetic history. All 144 jobs completed with
byte-identical JSON and SARIF per input. The first pinned group shared the
host with another scanner. Ordinary quota allows bursts across more cores;
the pinned comparison also restricted each worker to the same two CPUs.

Baseline → compact index, medians in ms except cgroup peak MiB (includes
file cache). Startup was measured once per worker, outside job latency.

| Input | CPU setting | Tree | Job | Job CPU | Startup | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Outline | Quota | 896.0 → 28.4 | 2,909 → 2,519 | 4,636 → 4,090 | 266 → 347 | 892 → 875 |
| Excalidraw | Quota | 610.2 → 21.5 | 2,363 → 2,277 | 4,119 → 3,771 | 267 → 257 | 794 → 796 |
| Outline | Pinned | 589.8 → 53.6 | 2,643 → 2,300 | 4,028 → 3,591 | 504 → 324 | 928 → 557 |
| Excalidraw | Pinned | 425.0 → 34.9 | 2,212 → 2,108 | 3,566 → 3,287 | 266 → 271 | 730 → 1,012 |

The ratio of tree medians exceeded 10× across all six inputs in both
settings, but only three of six pinned Outline pairs did. This is not a
10× job or CPU improvement. Most of the gain preceded the index change:
without it the ordinary tree medians were 29.0 and 23.0 ms. Compared with
that intermediate build, ordinary Python job time rose 12% and pinned
Library rose 3%. In 24 alternating isolated directory runs per build,
the index reduced maximum individual process RSS from 35.7 to 26.5 MiB
on Outline and 35.5 to 26.9 MiB on Excalidraw (`wait4`); the worker's
cgroup peak did not consistently decline.

## Scheduling experiment

Keep native RE2. Instead of making Opengrep wait for both Gitleaks processes,
run it after infrastructure checks on the existing configuration thread.
Gitleaks still checks the working tree and history in separate processes,
sequentially. There is no new thread, persistent scanner or cross-job cache.
The report merges results in their original order.

To reduce host-load bias, ran two isolated workers with native RE2 and the
same limits as above. Only one ran jobs at a time. Alternated blocks of ten
tiny jobs (one job for the bigger inputs), reversing which worker went first
each round. Synchronization was outside the timed region. The comparison is
against the **previous native schedule**, not the upstream binary. Runs 1
and 2 used the pinned scanner image below with only `paikata` replaced for
the candidate. The final comparison rebuilt both schedules on `662f1f8`
with the updated infrastructure helper, keeping the other inputs fixed.

| Fixture | Schedule | Jobs | Median / p95 ms | Median CPU ms | Worker startup ms | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Tiny, run 1 | Before | 200 | 211 / 341 | 366 | 353 | 628 |
| Tiny, run 1 | After | 200 | 186 / 277 | 365 | 355 | 317 |
| Tiny, run 2 | Before | 200 | 210 / 338 | 372 | 315 | 254 |
| Tiny, run 2 | After | 200 | 197 / 288 | 382 | 319 | 521 |
| Tiny, final | Before | 200 | 238 / 376 | 438 | 479 | 508 |
| Tiny, final | After | 200 | 224 / 316 | 439 | 496 | 327 |
| Medium, run 1 | Before | 5 | 1,793 / 2,849 | 3,071 | 509 | 455 |
| Medium, run 1 | After | 5 | 1,781 / 2,617 | 3,064 | 509 | 366 |
| Medium, final | Before | 5 | 2,056 / 2,185 | 3,572 | 389 | 390 |
| Medium, final | After | 5 | 2,034 / 2,158 | 3,659 | 385 | 374 |
| Large, run 1 | Before | 4 | 4,150 / 5,311 | 7,663 | 315 | 616 |
| Large, run 1 | After | 4 | 4,094 / 4,437 | 7,587 | 317 | 702 |
| Large, final | Before | 4 | 4,160 / 4,180 | 7,574 | 382 | 550 |
| Large, final | After | 4 | 4,041 / 4,249 | 7,455 | 378 | 591 |

This reduces time spent waiting, not the work of compiling rules. The tiny
mix hides a consistent trade-off: in the final run A improved from 322 to
262 ms median, while B regressed from 179 to 202 ms. The two earlier runs
showed the same pattern (A: 281 → 227 and 284 → 229; B: 151 → 168 and 157 → 179).
Slow infrastructure checks can now delay Opengrep.
Don't infer a large-job speedup or a memory saving. In the final large batch
the slowest job rose from 4,180 to 4,249 ms, the cgroup peak increased by
41 MiB and the sampled anonymous maximum rose from 431 to 461 MiB.

All timed jobs in the tables completed. The driver checked byte-identical JSON
and SARIF within each run; private SHA-256 comparisons also matched across
builds and schedules for each input. A separate experiment overlapping the
two Gitleaks processes gave inconsistent results and was not retained. Three
exploratory trials paired a cached binary with the wrong helper version,
failed helper checks and were excluded. The comparisons used matching builds. Short exploratory batches under load
had widely varying tiny medians (230–454 ms even for unchanged native code).

`tests/worker.py` also checks one-shot vs warm reports for a synthetic deleted
credential, Unicode before repeated matches, unique occurrence fingerprints,
stable scope order and absence of either synthetic value in both formats.

## Inputs

- Tiny: the original alternating synthetic web (A) and service (B) bundles (1,025 and
  571 bytes), `--mode warm --repeat 100` with two `--repo` arguments.
- Medium: [Vue core](https://github.com/vuejs/core/tree/c38f697f17840716c2ce6cdaba26ed7853b1c1e3),
  705 files. Large: [TanStack Query](https://github.com/TanStack/query/tree/750e7b3168be8a943eac41f1ebe44e19b860567f),
  5,627 files. These are single-commit snapshots, not full upstream histories.
- Large JavaScript from December 2026: [Outline](https://github.com/outline/outline/tree/805537b0610d5d10468382ea049a84df7fc718b6),
  2,865 files, recommitted as orphan commit `df653dd0652436c779bafd91d8c646eb160b8f46`
  (tree `dbc27000348a730e44ccaff3d3cc9b601edb357e`, author and committer
  `snapshot <snapshot@example.invalid>` at `2026-12-15T00:00:00Z`, message
  `outline/outline@805537b0610d5d10468382ea049a84df7fc718b6`). Query no
  longer benchmarks: since #81 its unlocked `examples/vue/2.6-basic` and
  `2.7-basic` leave `deps` and `malware` incomplete, and `tests/bundles.py`
  rejects partial runs. A bundle made from a shallow clone is not a substitute:
  its history scope is incomplete.
- Scanner: `ghcr.io/mokto/paikata@sha256:9d97b69476d36e8585461ade7732a8d708b143d2a76d9b6546e56f34831ed3bc`.
  The upstream control mounted `/usr/bin/gitleaks` from
  `ghcr.io/gitleaks/gitleaks@sha256:cdbb7c955abce02001a9f6c9f602fb195b7fadc1e812065883f695d1eeaba854`
  over `/usr/local/bin/gitleaks`. It is not a second shipping configuration.
- Trivy DB SHA-256 `fb1a7a6d1478d85c70ba7d05ff578d9e9b5f090daa4b658e65b1d0257b4ff21e`;
  indexed npm OSV archive `fb22d26e62d1f55239403f7f5978b7b89bbca7791a85ce71a128cf17be408532`.

## Opengrep language selection

Compared with `a9c2416`, a small mixed Dockerfile/Terraform scan spent
about half as long in Opengrep. On Spoon-Knife there were no applicable
files. Avoiding Opengrep saved CPU, but other stages ran concurrently, so
the job finished only 5 ms sooner. The larger repositories showed no
consistent speedup.

Warm workers, before → after. Times in ms; CPU and wall are job medians.
Startup is separate. Peak is whole-container cgroup memory, including the
driver and file cache, not RSS.

| Input | Jobs/build | Rules (of 82) | Wall | CPU | SAST | Startup | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Dockerfile + EFS | 20 | 27 | 200 → 111 | 356 → 331 | 169 → 80 | 340 → 363 | 247 → 239 |
| Dockerfile fallback | 20 | 3 | 104 → 105 | 325 → 318 | 84 → 77 | 355 → 410 | 228 → 223 |
| Spoon-Knife | 20 | 0 | 132 → 127 | 392 → 286 | 109 → 0 | 528 → 445 | 323 → 181 |
| Hello Git World | 10 | 18 | 183 → 184 | 517 → 537 | 117 → 115 | 449 → 428 | 284 → 231 |
| Paikata | 10 | 67 | 506 → 486 | 1060 → 971 | 255 → 251 | 399 → 320 | 334 → 305 |
| Vue core | 6 | 24 | 1575 → 1725 | 3777 → 4092 | 1346 → 1496 | 485 → 410 | 469 → 461 |
| TanStack Query | 6 | 82 | 3114 → 3489 | 7769 → 8833 | 2210 → 2341 | 361 → 283 | 671 → 758 |

The warm regressions on Vue and Query reversed when repeating ten jobs per
build with the starting order swapped: 2156 → 2087 ms for Vue and
4425 → 4221 ms for Query. Even Query, which kept the full rule set,
varied substantially with host load.

For the same number of one-shot scans the mixed median fell from 189 to
113 ms. The Dockerfile fallback regressed from 490 to 523 ms; the IaC
stage rose from 393 to 427 ms while SAST went from 82 to 81 ms.

Shared Linux ARM64 host, two offline containers with 3 CPUs and 3 GiB
each, identical read-only Trivy and indexed OSV data. Used [bundles.py](bundles.py)
with a barrier before the timer to alternate individual jobs between builds,
rotating which went first. All measured jobs completed and the JSON and
SARIF hashes matched across builds and modes. The first Java preflight
lacked a Maven snapshot and was excluded. These are local observations,
not capacity estimates.

The two synthetic bundles each have a single commit: one Dockerfile and
a literal EFS resource, or one variable-base Dockerfile with a shell pipeline.
Spoon-Knife (`d0dd1f6`) and Hello Git World (`ef7bebf`) have 3 and 26 commits
in the benchmark bundles. Paikata has all 42 commits through `a9c2416`;
Vue and Query are the single-commit snapshots above.

## Opengrep parsing and retry costs

In a standalone `opengrep scan --time` profile with the selected rules and
three jobs, parsing TypeScript cost much more than matching rules. The
parser already skips most files. Each row is one complete profile, not a
latency estimate. Target times sum over parallel jobs and can exceed wall time.

| Input | Parsed .ts/.tsx | Config ms | Parse ms (TS) | Match ms (TS) | Wall ms | CPU ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Vue core | 129 / 491 | 3 | 2961 | 60 | 1334 | 2841 |
| TanStack Query | 179 / 2048 | 54 | 3859 | 77 | 1836 | 3824 |

A narrower literal prefilter would change error reporting: even the identifier
`FunctionFoo` triggered parsing and exposed a subsequent syntax error without
a constructor call. The Rust Tree-sitter grammar also rejected four of 50
synthetic TypeScript samples that Opengrep accepted, including an
`export type *` declaration. Neither check substitutes for an Opengrep result.

Compared with `8539b93`, Rust now runs Opengrep alongside IaC after discovery
and batches TypeScript repairs. We used the offline interleaved setup above
(3 CPUs, 3 GiB, same read-only snapshots across builds). The extra synthetic
bundles use the generic overload in [reachability.py](reachability.py)
with different line offsets, one file
in one commit or eight files across two commits. The eight-file case needs
two Opengrep launches instead of nine. With nine files, both builds kept
the scan incomplete and reported the same 17 findings (untimed).

Before → after, milliseconds except whole-container cgroup peak in MiB.
CPU, wall and stage times are job medians. Startup is separate. Cold means
a new one-shot process, not a cold disk cache. With these small samples the
observed p95 is the maximum.

| Input | Mode | Jobs/build | Wall | p95 | CPU | SAST | IaC | Startup | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Docker + TF | warm | 10 | 90 → 87 | 97 → 95 | 267 → 264 | 63 → 64 | 14 → 17 | 267 → 267 | 261 → 203 |
| Docker + TF | cold | 10 | 85 → 84 | 96 → 90 | 263 → 268 | 63 → 65 | 14 → 16 | — | 103 → 114 |
| Docker fallback | warm | 10 | 81 → 80 | 90 → 83 | 244 → 239 | 59 → 58 | 3 → 3 | 274 → 272 | 206 → 224 |
| Docker fallback | cold | 10 | 387 → 350 | 451 → 977 | 624 → 694 | 58 → 81 | 323 → 340 | — | 138 → 140 |
| one repair | warm | 10 | 128 → 130 | 142 → 141 | 306 → 315 | 119 → 121 | 0 → 0 | 275 → 271 | 219 → 211 |
| one repair | cold | 10 | 126 → 125 | 133 → 139 | 306 → 299 | 119 → 116 | 0 → 0 | — | 112 → 109 |
| eight repairs | warm | 10 | 681 → 291 | 836 → 365 | 733 → 327 | 671 → 278 | 0 → 0 | 298 → 284 | 228 → 365 |
| eight repairs | cold | 10 | 656 → 271 | 690 → 301 | 697 → 322 | 648 → 262 | 0 → 0 | — | 109 → 111 |
| Paikata | warm | 10 | 478 → 373 | 542 → 401 | 952 → 945 | 245 → 290 | 189 → 239 | 329 → 317 | 337 → 337 |
| Paikata | cold | 10 | 795 → 604 | 1444 → 975 | 1318 → 1390 | 232 → 291 | 526 → 565 | — | 181 → 261 |
| Vue core | warm | 5 | 1827 → 2010 | 2057 → 2096 | 4410 → 4755 | 1603 → 1862 | 130 → 179 | 377 → 387 | 443 → 462 |
| Vue core | cold | 5 | 2148 → 1835 | 2190 → 2086 | 4747 → 4696 | 1414 → 1722 | 576 → 867 | — | 342 → 563 |
| TanStack Query | warm | 5 | 3793 → 3542 | 4268 → 4421 | 9586 → 9032 | 2586 → 3032 | 675 → 758 | 380 → 357 | 697 → 667 |
| TanStack Query | cold | 5 | 3188 → 3166 | 3424 → 3543 | 7953 → 8077 | 1771 → 2752 | 1021 → 1479 | — | 485 → 646 |
| Vue core | warm, reversed | 8 | 1342 → 1369 | 1404 → 1460 | 3189 → 3274 | 1176 → 1270 | 76 → 86 | 247 → 250 | 474 → 456 |
| TanStack Query | warm, reversed | 8 | 2795 → 2813 | 3012 → 2985 | 7150 → 7182 | 1953 → 2418 | 478 → 610 | 279 → 246 | 664 → 738 |

The last two rows repeat the warm tests with starting order reversed.
Vue was slower on warm workers in both batches. Query didn't show a
consistent change. Overlap reduced latency on Paikata and one-shot Vue but
increased peak memory on both one-shot jobs. On the small Docker fallback,
one-shot median improved while the slowest job more than doubled. The
eight-repair case saved both time and CPU; the single-repair case did not.

All 272 timed jobs completed with byte-identical JSON and SARIF across
builds and modes per input. Separate local scans matched across builds,
including the incomplete nine-file control.

## Native JavaScript and TypeScript

Historical: this evaluator and the TypeScript constructor helper were removed
once the JavaScript policies outgrew the six rules they mirrored.

Baseline `ae60116`, same offline interleaved setup (Linux arm64, 3 CPUs and
3 GiB per container). The synthetic Git bundles have one commit each.
Scripts alternate TypeScript and JavaScript under `src/`, cycling through
a dynamic function, HTTPS request, HTTPS agent with two findings, TLS client,
process-wide TLS setting and a clean export. Mixed is 12 such scripts plus
one package.json. Unsupported adds a third script passing an options
variable instead of a literal. Web is the small synthetic web input above.
Vue and Query are the same single-commit public snapshots.

An untimed executable probe confirmed no Opengrep launch for two and 100
scripts. On Mixed, only the two JSON rules remained and Opengrep used one
job. On Web, 21 of 27 rules remained. Unsupported and 129 scripts reverted
to all six JS/TS rules. Vue and Query kept the same 24 and 82 Opengrep rules
as before. These results don't show faster parsing on large repositories.

Before → after. Wall, CPU and stage times are job medians in ms. The p95 is
the maximum for the 4- and 10-job rows. Worker startup is separate. Peak is
whole-cgroup MiB including file cache, not RSS. Cold means one-shot. The
reversed rows rerun warm jobs starting with the other build.

| Input | Mode | Jobs/build | Wall | p95 | CPU | SAST | IaC | Startup | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Two scripts | warm | 10 | 83 → 77 | 99 → 85 | 248 → 171 | 60 → 0 | 0 → 0 | 276 → 320 | 260 → 208 |
| Two scripts | cold | 10 | 80 → 81 | 85 → 85 | 237 → 174 | 58 → 0 | 0 → 0 | — | 104 → 86 |
| 100 scripts | warm | 10 | 235 → 91 | 246 → 100 | 297 → 199 | 225 → 1 | 0 → 0 | 258 → 271 | 213 → 172 |
| 100 scripts | cold | 10 | 232 → 83 | 242 → 97 | 273 → 180 | 222 → 1 | 0 → 0 | — | 113 → 88 |
| Mixed | warm | 10 | 226 → 82 | 256 → 86 | 248 → 239 | 218 → 60 | 0 → 0 | 275 → 267 | 341 → 199 |
| Mixed | cold | 10 | 222 → 81 | 227 → 86 | 245 → 236 | 215 → 59 | 0 → 0 | — | 103 → 109 |
| 129 scripts | warm | 10 | 239 → 238 | 255 → 246 | 286 → 286 | 226 → 225 | 0 → 0 | 257 → 276 | 205 → 218 |
| 129 scripts | cold | 10 | 253 → 250 | 258 → 261 | 300 → 300 | 236 → 234 | 0 → 0 | — | 110 → 115 |
| Unsupported | warm | 10 | 130 → 181 | 233 → 227 | 243 → 243 | 122 → 172 | 0 → 0 | 260 → 291 | 185 → 226 |
| Unsupported | cold | 10 | 175 → 129 | 231 → 244 | 249 → 253 | 169 → 120 | 0 → 0 | — | 105 → 104 |
| Web | warm | 10 | 204 → 231 | 275 → 261 | 425 → 433 | 194 → 222 | 38 → 39 | 247 → 260 | 276 → 227 |
| Web | cold | 10 | 393 → 377 | 423 → 414 | 866 → 857 | 220 → 220 | 382 → 368 | — | 183 → 185 |
| Vue core | warm | 4 | 1519 → 1503 | 1582 → 1559 | 3660 → 3627 | 1414 → 1399 | 122 → 123 | 296 → 283 | 451 → 467 |
| Vue core | cold | 4 | 1625 → 1687 | 1748 → 1889 | 4072 → 4333 | 1522 → 1579 | 749 → 790 | — | 354 → 367 |
| Query | warm | 4 | 3029 → 3093 | 3313 → 3150 | 7817 → 7975 | 2616 → 2666 | 679 → 689 | 301 → 314 | 765 → 663 |
| Query | cold | 4 | 2928 → 2883 | 2968 → 2991 | 7526 → 7453 | 2543 → 2511 | 1337 → 1286 | — | 592 → 636 |
| 100 scripts | warm, reversed | 20 | 244 → 87 | 258 → 96 | 294 → 188 | 232 → 1 | 0 → 0 | 309 → 292 | 235 → 180 |
| Unsupported | warm, reversed | 20 | 183 → 186 | 235 → 239 | 248 → 252 | 173 → 176 | 0 → 0 | 273 → 261 | 211 → 236 |
| Web | warm, reversed | 20 | 232 → 236 | 302 → 287 | 507 → 507 | 214 → 227 | 45 → 46 | 296 → 340 | 268 → 281 |

The largest improvement was on 100 small scripts (235 → 91 ms warm,
244 → 87 ms on repeat). Two scripts saved CPU but barely moved overall
latency. Mixed dropped from 226 to 82 ms warm, with only 9 ms less CPU.
Unsupported and Web were slower warm by 51 and 27 ms; those gaps shrank
to 3 and 4 ms with the starting order reversed. Unsupported still used
more peak memory in both warm batches. Don't extrapolate these synthetic
gains to the public snapshots.

All 392 timed scans completed. JSON and SARIF digests matched per input
across builds, modes and repetitions. Separate local scans matched across
builds. [Policy tests](coverage.py) compare both formats with forced full
Opengrep and check fallback for indirect options, a malformed script and
custom ignore rules.

## Per-file JavaScript and TypeScript fallback

Baseline `13b2460`, same offline interleaved Linux arm64 setup with 3 CPUs
and 3 GiB per container. Web, Vue core and Query use the snapshots above.
The other bundles each have one commit, alternating JS and TS under `src/`.
They cycle through a default HTTPS import and request in a function, a TLS
`require` with an arrow function, a clean namespace HTTPS agent and nested
dynamic constructors. The fallback cases replace the first or every other
script of 100 with an aliased namespace import. Repair adds one TypeScript
overload file to four supported scripts.

A separate probe observed no Opengrep launch for 2 and 100 scripts. With
one alias, Opengrep received 99 literal exclusions and ran one job. With
50 aliases it received 50 exclusions and still ran parallel jobs. With
129 scripts it received no exclusions. Repair excluded the four native
files from the first pass only. The retry still scanned the temporary copy.

Before → after, job medians in ms except p95 (sample maximum), separate
worker startup and whole-cgroup peak MiB including file cache, not RSS.
Cold means one-shot.

| Input | Mode | Jobs/build | Wall | p95 | CPU | SAST | IaC | Startup | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 scripts | warm | 10 | 89 → 87 | 98 → 96 | 266 → 196 | 68 → 0 | 0 → 0 | 356 → 284 | 362 → 169 |
| 2 scripts | cold | 10 | 86 → 87 | 89 → 97 | 251 → 190 | 63 → 0 | 0 → 0 | — | 109 → 77 |
| 100 scripts | warm | 10 | 250 → 90 | 257 → 102 | 323 → 203 | 237 → 2 | 0 → 0 | 277 → 280 | 247 → 186 |
| 100 scripts | cold | 10 | 250 → 85 | 261 → 104 | 300 → 186 | 237 → 2 | 0 → 0 | — | 118 → 79 |
| 1 fallback | warm | 10 | 248 → 86 | 266 → 94 | 297 → 256 | 238 → 71 | 0 → 0 | 266 → 264 | 193 → 211 |
| 1 fallback | cold | 10 | 252 → 87 | 260 → 98 | 303 → 256 | 240 → 73 | 0 → 0 | — | 131 → 107 |
| 50 fallbacks | warm | 10 | 254 → 251 | 265 → 264 | 298 → 296 | 244 → 238 | 0 → 0 | 245 → 274 | 232 → 194 |
| 50 fallbacks | cold | 10 | 260 → 257 | 267 → 276 | 322 → 301 | 247 → 246 | 0 → 0 | — | 108 → 100 |
| 129 scripts | warm | 10 | 258 → 263 | 266 → 267 | 317 → 317 | 241 → 247 | 0 → 0 | 252 → 257 | 212 → 233 |
| 129 scripts | cold | 10 | 261 → 266 | 274 → 295 | 320 → 328 | 246 → 249 | 0 → 0 | — | 137 → 297 |
| Repair | warm | 10 | 246 → 112 | 308 → 126 | 294 → 270 | 240 → 105 | 0 → 0 | 264 → 252 | 214 → 205 |
| Repair | cold | 10 | 265 → 112 | 314 → 119 | 295 → 275 | 259 → 106 | 0 → 0 | — | 113 → 116 |
| Web | warm | 10 | 213 → 204 | 243 → 246 | 430 → 430 | 202 → 197 | 40 → 40 | 266 → 248 | 464 → 221 |
| Web | cold | 10 | 352 → 351 | 431 → 495 | 812 → 789 | 213 → 227 | 344 → 345 | — | 184 → 191 |
| Vue core | warm | 4 | 1438 → 1432 | 1557 → 1493 | 3475 → 3323 | 1335 → 1328 | 113 → 128 | 279 → 266 | 447 → 435 |
| Vue core | cold | 4 | 1520 → 1536 | 1604 → 2021 | 3846 → 3742 | 1421 → 1437 | 701 → 683 | — | 331 → 359 |
| Query | warm | 4 | 2609 → 2542 | 2697 → 2604 | 6227 → 6136 | 2232 → 2158 | 641 → 622 | 266 → 271 | 715 → 638 |
| Query | cold | 4 | 3028 → 2975 | 3084 → 3229 | 7371 → 7420 | 2612 → 2559 | 1467 → 1387 | — | 605 → 601 |

The 100-script warm median fell from 250 to 90 ms, or 248 to 86 ms
with one alias. The latter used 18 MiB more peak memory. With 50 aliases
wall time barely changed. The 129-script control was 5 ms slower in both
modes; its cold peak rose from 137 to 297 MiB despite taking the same
fallback. Web and both public snapshots also had higher cold p95s. Vue and
Query remain outside the file limit. These samples do not demonstrate a
speedup on large repositories.

All 312 timed scans completed and JSON and SARIF digests matched per input
across builds, one-shot runs and workers. Separately, a malformed TypeScript
file alongside six supported scripts kept the same partial status and
findings on both builds. It was not timed.

A separate one-shot probe forced one Opengrep job instead of three on
these tiny files (six interleaved runs per setting, all complete, equal
JSON and SARIF). Median SAST stage time fell from 187 to 70 ms with 50
fallbacks and 244 to 106 ms with 129 scripts. These are stage times, not
end-to-end gains. File count alone does not distinguish these inputs from
large files, so that change left the production threshold unchanged.

## Adaptive Opengrep parallelism

The scanner now schedules one Opengrep job for up to 192 remaining targets
and 64 KiB of weighted input. JS/TS, Ruby, C# and Java count twice. The
existing one- and two-file shortcut still applies regardless of size. The
estimate uses file sizes, not a second read or a prediction of which files
will match. It subtracts only scripts fully handled in Rust.

Calibration: standalone Opengrep 2.1, one versus three jobs, two runs per
setting in reverse order on the second pair. Dense TypeScript (one dynamic
constructor followed by short calls) took 148 vs 222 ms at 32 KiB and
420 vs 300 ms at 128 KiB. Ruby already took 285 vs 274 ms at 64 KiB, C#
218 vs 219 ms. At 64 KiB, Python, Go, Rust, Terraform, PHP, Dockerfile and
workflow YAML still favored one job. The 192-file probes (JS, TS, Python, Go,
Terraform, Rust and YAML, each under 16 KiB total) favored one job. The
limits are conservative scheduling estimates, not universal crossover points.

Baseline `4cebf8a`, same offline interleaved Linux arm64 setup with 3 CPUs
and 3 GiB per container. Reused the 50-alias, 129-script, eight-repair,
Web, Hello Git World, Vue and Query bundles above. New one-commit bundles:

- Python: 32 files with a requests call and 90 assignments each.
- Small and large TS: 32 files with a dynamic constructor followed by
  120 or 480 short calls each. Only the smaller case switched to one job.
- Native + Python: six tiny Python files and a 50 KB TypeScript literal
  handled in Rust. The 193-file control contains tiny Python files only.

Before → after, job medians in ms except p95 (sample maximum), separate
worker startup and whole-cgroup peak MiB including file cache, not RSS.
Cold means one-shot.

| Input | Mode | Jobs/build | Wall | p95 | CPU | SAST | IaC | Startup | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 50 aliases | warm | 10 | 237 → 87 | 247 → 119 | 269 → 262 | 226 → 71 | 0 → 0 | 278 → 257 | 205 → 349 |
| 50 aliases | cold | 10 | 241 → 91 | 245 → 99 | 287 → 273 | 231 → 77 | 0 → 0 | — | 130 → 110 |
| 129 scripts | warm | 10 | 243 → 105 | 256 → 118 | 327 → 292 | 231 → 92 | 0 → 0 | 262 → 280 | 220 → 197 |
| 129 scripts | cold | 10 | 236 → 104 | 250 → 120 | 316 → 293 | 225 → 93 | 0 → 0 | — | 131 → 154 |
| Python | warm | 10 | 237 → 132 | 245 → 144 | 320 → 313 | 226 → 124 | 0 → 0 | 308 → 281 | 249 → 198 |
| Python | cold | 10 | 232 → 132 | 245 → 168 | 321 → 323 | 224 → 124 | 0 → 0 | — | 176 → 112 |
| Small TS | warm | 10 | 238 → 179 | 245 → 185 | 322 → 362 | 229 → 170 | 0 → 0 | 282 → 273 | 233 → 205 |
| Small TS | cold | 10 | 250 → 166 | 257 → 175 | 328 → 339 | 240 → 155 | 0 → 0 | — | 151 → 110 |
| Large TS | warm | 10 | 377 → 373 | 381 → 381 | 589 → 590 | 364 → 361 | 0 → 0 | 254 → 248 | 252 → 301 |
| Large TS | cold | 10 | 376 → 384 | 400 → 404 | 594 → 587 | 361 → 371 | 0 → 0 | — | 168 → 189 |
| Native + Python | warm | 10 | 195 → 81 | 245 → 100 | 240 → 228 | 183 → 57 | 0 → 0 | 248 → 242 | 201 → 187 |
| Native + Python | cold | 10 | 200 → 82 | 250 → 89 | 244 → 233 | 191 → 60 | 0 → 0 | — | 108 → 99 |
| 8 repairs | warm | 10 | 281 → 119 | 317 → 131 | 306 → 280 | 273 → 110 | 0 → 0 | 249 → 250 | 213 → 226 |
| 8 repairs | cold | 10 | 248 → 116 | 310 → 118 | 293 → 276 | 242 → 109 | 0 → 0 | — | 127 → 115 |
| 193 files | warm | 10 | 263 → 269 | 273 → 273 | 338 → 343 | 247 → 249 | 0 → 0 | 247 → 249 | 234 → 200 |
| 193 files | cold | 10 | 266 → 264 | 269 → 271 | 340 → 339 | 249 → 248 | 0 → 0 | — | 113 → 115 |
| Web | warm | 10 | 232 → 151 | 245 → 187 | 424 → 421 | 225 → 60 | 39 → 41 | 246 → 247 | 246 → 269 |
| Web | cold | 10 | 328 → 336 | 369 → 355 | 764 → 756 | 180 → 62 | 322 → 329 | — | 553 → 159 |
| Hello Git World | warm | 10 | 112 → 110 | 157 → 142 | 340 → 336 | 64 → 57 | 38 → 39 | 248 → 265 | 225 → 263 |
| Hello Git World | cold | 10 | 343 → 319 | 401 → 334 | 678 → 667 | 65 → 59 | 332 → 308 | — | 148 → 152 |
| Vue core | warm | 4 | 1345 → 1324 | 1370 → 1354 | 3156 → 3117 | 1247 → 1227 | 78 → 110 | 256 → 258 | 483 → 482 |
| Vue core | cold | 4 | 1436 → 1479 | 1480 → 1496 | 3516 → 3500 | 1342 → 1380 | 618 → 628 | — | 333 → 342 |
| Query | warm | 4 | 2468 → 2465 | 2639 → 2486 | 5941 → 5952 | 2088 → 2095 | 593 → 576 | 248 → 246 | 1124 → 644 |
| Query | cold | 4 | 2543 → 2607 | 2566 → 2740 | 6282 → 6343 | 2169 → 2233 | 1182 → 1222 | — | 613 → 602 |
| 50 aliases | warm, reversed | 10 | 244 → 83 | 269 → 103 | 267 → 247 | 232 → 68 | 0 → 0 | 243 → 251 | 210 → 210 |
| 129 scripts | warm, reversed | 10 | 254 → 98 | 270 → 108 | 299 → 267 | 240 → 84 | 0 → 0 | 242 → 245 | 284 → 229 |
| Small TS | warm, reversed | 10 | 260 → 158 | 267 → 171 | 309 → 327 | 248 → 148 | 0 → 0 | 243 → 248 | 225 → 194 |

With 50 aliases the warm median fell from 237 to 87 ms, but CPU fell by
only 7 ms and the cgroup peak rose from 205 to 349 MiB. Reversing which
build went first reproduced the latency gain (244 to 83 ms) with equal
peaks. Small TS took less wall time but 40 ms more CPU warm (18 ms more
on repeat). With 193 files the warm median rose by 6 ms. One-shot Vue and
Query medians rose by 43 and 64 ms respectively. Both retained parallel
scans. These four-sample comparisons do not show a large-repository gain.

All 492 timed scans completed. JSON and SARIF digests matched per input
across builds, one-shot runs and workers. Separate local scans matched
across builds. The malformed TypeScript and nine-file overload controls
remained incomplete and were excluded from timings.

## Bounded native script selection

Baseline `46b2547`, same offline interleaved Linux arm64 setup with 3 CPUs
and 3 GiB per container. Vue core and Query use the same public snapshots
as above. Reused the 100-script and 129-match bundles from the per-file
experiment. The other synthetic bundles have one commit, alternating JS
and TS under `src/`: every tenth file has one dynamic constructor, the rest
are direct HTTPS requests with verification enabled. Mixed inputs replace
one request per ten files with an aliased namespace call. The byte-budget
case pads each of 160 scripts with 7,950 spaces.

Rust counts all scripts independently of the 1,024 paths it can keep.
Files are evaluated smallest first. Partial groups retain at most 128
literal exclusions, or 16 above 320 scripts. In a separate Opengrep probe
on 1,200 tiny scripts, one run with 1,024 exclusions took 1,091 ms versus
109 ms with none. The cost of comparing the scan tree against long lists
can outweigh the parsing avoided. Above 320 scripts even 128 exclusions
would still leave more than 192 targets for Opengrep.

Before → after, job medians in ms except p95 (sample maximum), separate
worker startup and whole-cgroup peak MiB including file cache, not RSS.
Cold means one-shot.

| Input | Mode | Jobs/build | Wall | p95 | CPU | SAST | IaC | Startup | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 scripts | warm | 10 | 82 → 80 | 87 → 101 | 180 → 177 | 2 → 2 | 0 → 0 | 264 → 269 | 193 → 187 |
| 100 scripts | cold | 10 | 81 → 81 | 91 → 86 | 174 → 174 | 2 → 2 | 0 → 0 | — | 96 → 84 |
| 129 matches | warm | 10 | 95 → 87 | 125 → 93 | 270 → 256 | 85 → 77 | 0 → 0 | 252 → 256 | 202 → 205 |
| 129 matches | cold | 10 | 100 → 89 | 107 → 106 | 281 → 264 | 89 → 79 | 0 → 0 | — | 108 → 111 |
| 129 scripts | warm | 10 | 113 → 100 | 551 → 156 | 320 → 213 | 99 → 2 | 0 → 0 | 440 → 345 | 203 → 178 |
| 129 scripts | cold | 10 | 131 → 121 | 143 → 127 | 367 → 250 | 108 → 2 | 0 → 0 | — | 113 → 75 |
| 256 scripts | warm | 10 | 283 → 127 | 331 → 157 | 426 → 272 | 263 → 4 | 0 → 1 | 310 → 411 | 222 → 188 |
| 256 scripts | cold | 10 | 245 → 101 | 312 → 134 | 346 → 216 | 232 → 3 | 0 → 0 | — | 121 → 80 |
| 1,000 scripts | warm | 10 | 375 → 130 | 388 → 152 | 573 → 273 | 345 → 12 | 0 → 2 | 272 → 272 | 282 → 207 |
| 1,000 scripts | cold | 10 | 310 → 113 | 363 → 116 | 486 → 240 | 285 → 9 | 0 → 1 | — | 180 → 86 |
| 1,025 scripts | warm | 10 | 342 → 346 | 386 → 387 | 519 → 531 | 314 → 317 | 0 → 2 | 246 → 280 | 435 → 290 |
| 1,025 scripts | cold | 10 | 364 → 368 | 383 → 374 | 544 → 555 | 339 → 340 | 0 → 2 | — | 181 → 178 |
| 250 mixed | warm | 10 | 247 → 113 | 256 → 120 | 321 → 299 | 232 → 100 | 0 → 0 | 274 → 262 | 254 → 200 |
| 250 mixed | cold | 10 | 245 → 108 | 254 → 122 | 312 → 286 | 231 → 97 | 0 → 0 | — | 123 → 109 |
| 500 mixed | warm | 10 | 247 → 254 | 251 → 257 | 368 → 373 | 227 → 236 | 0 → 1 | 248 → 250 | 252 → 233 |
| 500 mixed | cold | 10 | 246 → 255 | 271 → 313 | 371 → 373 | 228 → 237 | 0 → 1 | — | 156 → 151 |
| Byte budget | warm | 10 | 298 → 293 | 316 → 299 | 457 → 359 | 284 → 275 | 0 → 0 | 241 → 256 | 351 → 193 |
| Byte budget | cold | 10 | 296 → 285 | 351 → 296 | 457 → 358 | 283 → 270 | 0 → 0 | — | 235 → 224 |
| Vue core | warm | 4 | 1290 → 1243 | 1441 → 1283 | 3019 → 2956 | 1197 → 1148 | 93 → 96 | 249 → 255 | 530 → 461 |
| Vue core | cold | 4 | 1504 → 1561 | 1633 → 2288 | 3752 → 3809 | 1407 → 1462 | 666 → 690 | — | 350 → 337 |
| Query | warm | 4 | 2663 → 2756 | 3170 → 3309 | 6527 → 6634 | 2245 → 2351 | 659 → 654 | 286 → 285 | 684 → 800 |
| Query | cold | 4 | 3254 → 3207 | 3308 → 3770 | 7940 → 8110 | 2763 → 2749 | 1485 → 1598 | — | 611 → 631 |

The 1,000-script warm median fell from 375 to 130 ms. Opengrep did not
launch. With 250 mixed scripts it parsed 122 instead of 250 and the job
fell from 247 to 113 ms. The crossover remains visible: 1,025 scripts
kept 16 native exclusions, but warm latency rose 4 ms and CPU rose 12 ms.
The 500-script mixed case was 7 ms slower warm. On 100 scripts the median
was similar but p95 rose from 87 to 101 ms.

In separate `--time` runs the sets of scripts Opengrep parsed were identical
on both public snapshots. Vue had three exclusions, but Opengrep already
skipped parsing those files (131 parsed before and after). Query has links
and kept full fallback (185 parsed). Vue's cold median rose 57 ms. Query's
warm median rose 93 ms and peak memory rose 116 MiB. The synthetic gains
do not demonstrate faster parsing on these repositories.

All 392 timed scans completed with identical JSON and SARIF digests per
input across builds, one-shot runs and workers. Separate local scans matched
across builds. A malformed script kept the same partial report alongside
150 supported scripts. The repair control completed without excluding
temporary copies from the retry. Neither control was timed.

## Nested script evaluation

Compared with `93be666` (bounded selection), same offline interleaved Linux
arm64 setup with 3 CPUs and 3 GiB per container. All inputs are single
commits. Reused the shallow 100-script fixture and the Vue and Query
snapshots above. The new fixtures alternate JS and TS under
`packages/group-N/src/api` across five groups. Cases include typed
declarations, simple wrappers, ternaries, arrays, default parameters,
HTTPS calls and a dynamic constructor in the first of each ten files. Mixed bundles
replace every tenth file, starting at the second, with an aliased
namespace call.

Before → after, job medians in ms except p95 (sample maximum), separate
worker startup and whole-cgroup peak MiB including file cache, not RSS.
Cold means one-shot.

| Input | Mode | Jobs/build | Wall | p95 | CPU | SAST | IaC | Startup | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 shallow | warm | 10 | 89 → 94 | 105 → 98 | 201 → 196 | 2 → 2 | 0 → 0 | 283 → 289 | 202 → 176 |
| 100 shallow | cold | 10 | 90 → 94 | 102 → 102 | 196 → 210 | 2 → 2 | 0 → 0 | — | 85 → 81 |
| 4 nested | warm | 10 | 87 → 88 | 97 → 92 | 256 → 193 | 64 → 0 | 0 → 0 | 293 → 291 | 214 → 205 |
| 4 nested | cold | 10 | 89 → 85 | 98 → 93 | 259 → 187 | 66 → 0 | 0 → 0 | — | 109 → 80 |
| 100 nested | warm | 10 | 102 → 88 | 116 → 94 | 308 → 198 | 90 → 2 | 0 → 0 | 260 → 268 | 235 → 201 |
| 100 nested | cold | 10 | 105 → 94 | 113 → 107 | 312 → 215 | 94 → 2 | 0 → 0 | — | 109 → 86 |
| 250 nested | warm | 10 | 250 → 95 | 312 → 113 | 355 → 206 | 236 → 5 | 0 → 0 | 363 → 341 | 230 → 171 |
| 250 nested | cold | 10 | 248 → 94 | 260 → 100 | 352 → 209 | 233 → 4 | 0 → 0 | — | 141 → 86 |
| 500 nested | warm | 10 | 307 → 105 | 330 → 141 | 422 → 226 | 287 → 9 | 1 → 1 | 259 → 252 | 279 → 173 |
| 500 nested | cold | 10 | 309 → 99 | 316 → 110 | 416 → 219 | 284 → 8 | 1 → 1 | — | 166 → 86 |
| 250 mixed | warm | 10 | 254 → 138 | 260 → 169 | 367 → 336 | 239 → 123 | 1 → 0 | 259 → 285 | 250 → 230 |
| 250 mixed | cold | 10 | 252 → 128 | 258 → 142 | 357 → 321 | 237 → 115 | 0 → 0 | — | 139 → 105 |
| 500 mixed | warm | 10 | 308 → 313 | 326 → 319 | 420 → 425 | 286 → 290 | 1 → 1 | 256 → 247 | 256 → 246 |
| 500 mixed | cold | 10 | 310 → 308 | 315 → 320 | 414 → 413 | 287 → 289 | 1 → 1 | — | 216 → 160 |
| Vue core | warm | 4 | 1330 → 1333 | 1343 → 1453 | 3137 → 3224 | 1235 → 1228 | 117 → 81 | 256 → 258 | 509 → 456 |
| Vue core | cold | 4 | 1414 → 1438 | 1456 → 1468 | 3600 → 3604 | 1317 → 1342 | 646 → 649 | — | 336 → 362 |
| Query | warm | 4 | 2505 → 2442 | 2565 → 2450 | 6036 → 5981 | 2112 → 2051 | 608 → 589 | 272 → 259 | 734 → 650 |
| Query | cold | 4 | 2574 → 2630 | 2609 → 2729 | 6368 → 6459 | 2182 → 2246 | 1210 → 1261 | — | 611 → 944 |

Rust handled all 500 supported nested scripts without Opengrep. Warm
median wall time fell from 307 to 105 ms and CPU from 422 to 226 ms.
With 250 mixed scripts Opengrep parsed 122 instead of 250. At 500 mixed
scripts the 16-exclusion cap left 484 to parse and warm latency rose 5 ms.
The shallow control also cost 5 ms more warm despite unchanged SAST time.

Neither public snapshot showed a reduction in parsing. In separate
`--time` runs Vue dropped three exclusions for files Opengrep already
prefiltered, leaving the same 131 scripts parsed. Query retained full
fallback due to links and the same 185 parsed scripts. Vue used 87 ms
more CPU warm. Query's warm median fell 63 ms but the cold median rose
56 ms and the cold cgroup peak rose 333 MiB. Four samples per mode do
not establish a speedup on either repository.

All 312 timed scans completed with identical JSON and SARIF digests per
input across builds, one-shot runs and workers. Separate local comparisons
matched across builds. Forced full Opengrep matched on both public
snapshots and on nested controls, including malformed TypeScript (still
incomplete) and a successful overload repair. Neither control was timed.

## Opengrep parser heap

Compared with `8bd1c8a` using the same offline interleaved Linux arm64
setup, 3 CPUs and 3 GiB per container. Reused the single-commit Vue and
Query snapshots, the shallow 100-script native control, the two mixed
nested bundles and the 32-file Python control. Opengrep parsed the same
scripts; the change avoids duplicate parsing in Rust and changes when
Opengrep allocates its minor heap.

[Opengrep 2.1.0](https://github.com/opengrep/opengrep/blob/v2.1.0/libs/parallelism/Domainslib_.ml)
sets a 4,000,000-word minor heap when each domain starts work. Minor
collections pause all domains. Starting the parallel process at that size
(`OCAMLRUNPARAM=s=4000000`, about 30.5 MiB per domain on 64-bit machines)
also covers setup. No change to major heap policy. An earlier trial with
`s=1M,o=300` reduced collection counts but increased median warm job time
by 100 ms on Vue and 98 ms on Query (10 jobs per build). We discarded it.

In three separately instrumented Vue runs per build, SAST in Rust
previously built 57 syntax trees per run before falling back on every
one of those files. All contained `import {`. Checking for those
imports before parsing eliminated all 57 attempts (14.5–22.0 ms in the
parser per run). The native control still built 100 trees and never
launched Opengrep. Query's links already caused full fallback.

Before → after, job medians in ms except p95 (sample maximum), separate
worker startup and whole-cgroup peak MiB including file cache, not RSS.
Cold means one-shot.

| Input | Mode | Jobs/build | Wall | p95 | CPU | SAST | IaC | Startup | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 native | warm | 10 | 80 → 82 | 84 → 88 | 171 → 175 | 2 → 2 | 0 → 0 | 243 → 251 | 212 → 167 |
| 100 native | cold | 10 | 78 → 82 | 81 → 91 | 172 → 176 | 2 → 2 | 0 → 0 | — | 78 → 89 |
| 250 mixed | warm | 10 | 123 → 124 | 147 → 136 | 303 → 308 | 109 → 112 | 0 → 0 | 262 → 246 | 206 → 236 |
| 250 mixed | cold | 10 | 129 → 126 | 135 → 136 | 320 → 315 | 117 → 114 | 0 → 0 | — | 114 → 106 |
| 500 mixed | warm | 10 | 266 → 285 | 330 → 341 | 412 → 408 | 244 → 258 | 1 → 1 | 246 → 251 | 278 → 528 |
| 500 mixed | cold | 10 | 265 → 254 | 325 → 319 | 403 → 389 | 245 → 234 | 1 → 1 | — | 151 → 177 |
| Python | warm | 10 | 123 → 122 | 131 → 137 | 292 → 291 | 114 → 114 | 0 → 0 | 249 → 256 | 205 → 206 |
| Python | cold | 10 | 120 → 120 | 125 → 138 | 288 → 290 | 113 → 113 | 0 → 0 | — | 116 → 104 |
| Vue core | warm | 10 | 1316 → 1305 | 1409 → 1358 | 3126 → 3089 | 1214 → 1203 | 111 → 113 | 293 → 261 | 706 → 470 |
| Vue core | cold | 10 | 1449 → 1405 | 1490 → 1454 | 3553 → 3495 | 1347 → 1298 | 627 → 618 | — | 393 → 445 |
| Query | warm | 10 | 2469 → 2498 | 2970 → 3063 | 6004 → 5954 | 2081 → 2109 | 611 → 616 | 246 → 246 | 1131 → 674 |
| Query | cold | 10 | 2677 → 2649 | 2786 → 2738 | 6553 → 6527 | 2278 → 2247 | 1244 → 1266 | — | 618 → 626 |

A separate instrumented set of 10 one-shot jobs per build and snapshot
used Opengrep `--time` and OCaml's exit statistics (`v=0x400`). Medians
below are for the Opengrep process. Parse time sums JS/TS target times
across parallel jobs, not CPU time. The parsed path sets matched exactly.

| Input | Parsed | Minor collections | Major collections | Parse ms | CPU ms | Wall ms | Max RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Vue core | 131 | 200 → 153.5 | 34 → 25 | 2738 → 2798 | 2210 → 2186 | 1315 → 1309 | 329 → 322 |
| Query | 185 | 299.5 → 199.5 | 40.5 → 31.5 | 4176 → 4139 | 3205 → 3148 | 2200 → 2171 | 370 → 370 |

The drop in collections is clearer than the change in latency. Opengrep
used slightly less CPU on both inputs but summed parser time rose 60 ms
on Vue. Query's warm job median rose 29 ms and p95 rose 93 ms. The
500-script mixed case took 19 ms longer warm and peaked 250 MiB higher;
sampled file cache rose from 9 to 249 MiB while sampled anonymous memory
fell from 270 to 252 MiB. The native control's warm median rose 2 ms
without starting Opengrep. These small samples don't establish a general
speedup or memory reduction.

All 240 timed jobs and 40 Opengrep profiles completed. JSON and SARIF
digests matched across builds per input, including between one-shot and
worker runs in the timing set.

## Large TypeScript files

Compared with `e9dedf8` on the same single-commit Vue core and TanStack
Query snapshots and synthetic controls as the [heap experiment](#opengrep-parser-heap).
We alternated jobs between builds, reversing order each round. Each Linux
arm64 container had 3 CPUs, 3 GiB and the same read-only offline snapshots.
All 240 jobs completed with byte-identical JSON and SARIF across builds and
modes for each input.

Before → after, job medians in ms except p95 (sample maximum), separate
worker startup and whole-cgroup peak MiB including file cache. Cold means
one-shot, not an empty database or filesystem cache.

| Input | Mode | Jobs/build | Wall | p95 | CPU | SAST | IaC | Startup | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 native | warm | 10 | 78 → 77 | 80 → 89 | 168 → 168 | 2 → 2 | 0 → 0 | 242 → 247 | 176 → 183 |
| 100 native | cold | 10 | 76 → 78 | 79 → 85 | 169 → 169 | 2 → 2 | 0 → 0 | — | 87 → 90 |
| 250 mixed | warm | 10 | 118 → 118 | 121 → 123 | 293 → 292 | 106 → 106 | 0 → 0 | 248 → 248 | 202 → 216 |
| 250 mixed | cold | 10 | 118 → 118 | 134 → 126 | 295 → 295 | 106 → 106 | 0 → 0 | — | 109 → 109 |
| 500 mixed | warm | 10 | 256 → 250 | 313 → 302 | 389 → 387 | 234 → 230 | 1 → 1 | 249 → 243 | 266 → 276 |
| 500 mixed | cold | 10 | 258 → 252 | 318 → 311 | 388 → 385 | 234 → 232 | 1 → 1 | — | 183 → 181 |
| Python | warm | 10 | 117 → 117 | 122 → 122 | 278 → 276 | 110 → 109 | 0 → 0 | 249 → 251 | 239 → 237 |
| Python | cold | 10 | 116 → 117 | 119 → 121 | 278 → 280 | 109 → 109 | 0 → 0 | — | 106 → 108 |
| Vue core | warm | 10 | 1290 → 1050 | 1371 → 1153 | 3036 → 2463 | 1192 → 953 | 111 → 113 | 338 → 316 | 663 → 463 |
| Vue core | cold | 10 | 1392 → 1164 | 1463 → 1241 | 3439 → 2842 | 1297 → 1066 | 602 → 602 | — | 535 → 574 |
| Query | warm | 10 | 2394 → 1779 | 2432 → 1893 | 5755 → 4168 | 2019 → 1399 | 579 → 605 | 247 → 255 | 724 → 618 |
| Query | cold | 10 | 2473 → 1866 | 2704 → 1933 | 6165 → 4502 | 2103 → 1488 | 1154 → 1058 | — | 817 → 619 |

Warm medians fell 19% on Vue and 26% on Query. Job CPU fell 19% and
28% respectively. The 100-script native control took 2 ms longer cold
and its warm p95 rose 9 ms without using the helper. Vue's cold peak
rose 39 MiB. Sampled file cache rose from 171 to 236 MiB and sampled
anonymous memory from 331 to 340 MiB; these peaks need not coincide.
The arm64 image grew about 7 MiB including the grammar sources.

To distinguish actual parses from targets, a separate one-shot profile
wrapped Opengrep with `--time` and compared the sets of relative JS/TS
paths with positive `parse_time`. The helper received the original bytes,
not a simplified copy. Only paths excluded by the helper disappeared from
the parsed set. Query had 34 exclusions but one target already skipped
parsing. All 40 profiles completed with identical report digests across
builds. Medians of 10 profiles per input and build:

| Input | Helper files | Excluded | Scripts Opengrep parsed | Opengrep parse ms | Opengrep CPU ms | Opengrep wall ms | Opengrep max RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Vue core | 30 | 19 | 131 → 112 | 2721 → 1654 | 2109 → 1464 | 1319 → 979 | 328 → 313 |
| Query | 38 | 34 | 185 → 152 | 3931 → 1188 | 3034 → 1221 | 2108 → 1190 | 372 → 253 |

Parse ms sums times over parallel script targets; it is not CPU or
end-to-end time. The separate helper cost 109 ms CPU, 85 ms wall and
14 MiB max RSS on Vue, and 265 ms CPU, 240 ms wall and 24 MiB max RSS
on Query. The first table includes that cost. These snapshots exercise
large files containing `Function` in types, call arguments and longer
identifiers. The results don't predict gains on other source mixes.

## Returning idle Trivy memory after a request

On Linux arm64 with two CPUs, 2 GiB and no network, compared the previous
helper (`71cdd7e`), the shared executable with a one-shot memory trim after
one second idle, and closing the shared helper at the start of the idle gap
and restarting it on demand. Each fresh container sent two requests, paused
1.7 seconds, then sent two more. All four replies matched byte for byte
across runs on the `bucket.tf` input from the first [worker fixture](worker.py).
The direct helper used the worker's Go settings and the same read-only Trivy
snapshot. Medians of six runs per strategy in rotating order after one
warm-up each:

| Direct helper | Previous | Trim | Retire |
| --- | ---: | ---: | ---: |
| Idle helper RSS (MiB) | 179.42 | 154.01 | 0 |
| Idle cgroup (MiB) | 115.75 | 98.16 | 8.67 |
| Peak cgroup (MiB) | 115.75 | 118.33 | 115.69 |
| First request after gap, including any restart (ms) | 10.18 | 11.47 | 478.01 |
| Total CPU (ms) | 731.84 | 746.84 | 1191.74 |

Retirement gave back more memory but added 467.83 ms to the next request.
The worker keeps the compiled policies and trims once per idle period.

For the end-to-end comparison, each fresh container ran three `--metrics`
worker jobs with distinct IDs, the same full one-commit README and `bucket.tf`
bundle, identical read-only Trivy and OSV snapshots and the same gap after
job two. All jobs completed with byte-identical JSON and SARIF. Medians of
seven alternating pairs after one warm-up pair:

| Worker | Previous | Shared executable + trim |
| --- | ---: | ---: |
| Worker ready (ms) | 2.48 | 2.50 |
| First request (ms) | 352.42 | 330.87 |
| Second request (ms) | 77.12 | 69.76 |
| Request after gap (ms) | 69.09 | 72.30 |
| Idle interval CPU (ms) | 0.80 | 29.55 |
| Total CPU (ms) | 933.26 | 944.00 |
| Idle worker RSS (MiB) | 12.94 | 12.88 |
| Idle helper RSS (MiB) | 180.89 | 154.76 |
| Idle anonymous memory (MiB) | 109.05 | 81.77 |
| Idle cgroup (MiB) | 112.76 | 97.84 |
| Peak cgroup (MiB) | 191.16 | 189.85 |

CPU covers launch through retirement, including the driver. Request wall
time excludes worker readiness. Idle samples are at the end of the gap.
RSS includes shared mappings. Cgroup memory includes the driver and charged
file cache. The tradeoff is less idle memory for more CPU, not a general
speedup or a reliable reduction in peak memory.

### Skipping low-yield idle collections

On `6fe5848` the helper forced a Go collection after every one-second
idle interval, even when it had little new work. In a separate instrumented
arm64 run, one warm request for the worker's single-bucket fixture allocated
about 2.7 MiB. A forced collection reduced Go's `Sys - HeapReleased` estimate
by about 1 MiB, versus 21 MiB after startup and 18 MiB after 50 buckets.
These are Go runtime estimates, not RSS.

The helper still trims on the first idle interval. After that it checks
`/gc/heap/allocs:bytes` only when the idle timer fires. A 4 MiB threshold
lets one small request skip collection but counts its allocations toward
the next interval. This counter measures cumulative allocation, not live
memory or bytes guaranteed to be reclaimable.

Linux arm64, two CPUs, 2 GiB, `--metrics`, no network, identical read-only
snapshots. Each worker received seven full one-commit bundles with distinct
IDs. Each bundle had a README and one `bucket.tf` with one bucket except
job five, which had 50. The first two jobs ran back to back, then a 1.7 s
gap followed each reply except the last. Medians of seven alternating pairs
after one warm-up pair. All 98 measured jobs completed with byte-identical
JSON and SARIF per input and the same helper PID within each worker.

| Before / after | Gap CPU (ms) | Idle helper RSS (MiB) | Idle cgroup anon (MiB) |
| --- | ---: | ---: | ---: |
| First gap | 40.74 / 43.54 | 151.89 / 152.70 | 78.00 / 78.80 |
| One small request | 36.95 / 0.94 | 151.32 / 153.19 | 78.43 / 79.29 |
| Another small request | 36.06 / 38.95 | 151.27 / 152.68 | 78.00 / 79.09 |
| 50 buckets | 37.41 / 39.48 | 154.34 / 154.82 | 80.41 / 80.93 |
| One small request after 50 | 37.98 / 0.40 | 151.54 / 155.51 | 77.59 / 81.61 |

Across the five gaps median cumulative cgroup CPU fell from 202.70 to
124.83 ms. The two skipped gaps together saved CPU in every pair. The
last gap retained 4.02 MiB more anonymous memory. Across the 50-bucket
gap helper RSS fell from 173.67 to 154.82 MiB on the new build.

First, second and first post-gap request wall times were 449.32 / 489.36,
100.26 / 102.62 and 96.38 / 96.30 ms. Total request wall went from 1,109.26
to 1,121.47 ms. Cgroup CPU from worker launch through exit, including the
driver, was 1,676.21 / 1,625.66 ms. Whole-container peak including charged
file cache rose from 147.93 to 154.90 MiB. This saves CPU during low-allocation
idle gaps, not necessarily total job time or peak memory.

A control with three back-to-back small jobs and no inserted gap (seven
pairs after warm-up) also matched all 42 reports. Total request wall went
from 611.37 to 626.04 ms, CPU from 819.85 to 842.67 ms and peak from 149.07
to 151.71 MiB. A separate six-job check per build with `GOGC=80` and
`GOMEMLIMIT=144MiB` matched reports and equivalent inventories. The Trivy
binary remained 163,840,160 bytes. Gzip layer totals in `docker image save`
rose by 1,922 bytes.

## Sharing the Trivy CLI and worker executable

Compared Linux arm64 images against `71cdd7e` with the same base images,
Go module and Terraform patches. The old CLI and helper were 164,036,768
and 160,039,072 bytes. The shared executable is 163,840,160 bytes, saving
160,235,680 bytes before compression. The sum of gzip layer sizes in the
OCI manifest from `docker image save` fell from 529,296,784 to 483,128,979
bytes (46,167,805 fewer bytes). This is not a pull-time measurement.

The shared executable included all dependency module versions from both
old binaries. Compared with the pinned CLI, `--version`, help for `fs`,
`convert`, `sbom`, `image`, `config` and `k8s`, and the configured nonzero
exit code matched. The generated rule metadata matched the old helper.
Forcing the previous and new binaries on the same offline fixtures gave
byte-identical JSON and SARIF for `scan`, `run`, directory `sbom` and the
saved inventory recheck. The image archive reports also matched, including
the incomplete offline lifecycle check. The CLI now shares the helper's
patched Terraform packages; it isn't a stock Terraform reference.

## Offline ZAP report imports

### Selecting one site

Compared with `f08096e` (same Rust binary sources as `e272a31`), the Rust
reader no longer collects every site's name and alert array reference. It
borrows unescaped names, discards unrelated sites as it reads them and
holds the selected alert array as a slice of the input. It still reads the
whole file and checks the rest of the report before emitting findings.

Linux arm64 release binaries, two CPUs, 256 MiB, network off, Java and ZAP
directories masked, empty executable search path. One excluded warm-up
pair and nine measured pairs per input, alternating order. Fresh process
and output directory per import. Medians before / after; wall from fork
to exit, process CPU and peak RSS from `wait4`.

| Input | Wall ms | CPU ms | Peak RSS MiB |
| --- | ---: | ---: | ---: |
| `fixtures/json/web.json` | 0.91 / 0.95 | 0.84 / 0.90 | 8.50 / 8.68 |
| 1,000 unrelated sites before the fixture site | 0.76 / 0.75 | 0.73 / 0.72 | 8.50 / 8.69 |
| 300,000 unrelated sites (13.80 MB) | 21.04 / 15.69 | 21.00 / 15.61 | 40.92 / 20.67 |
| One unrelated site with 5,500,001 zero alerts (11.00 MB) | 41.21 / 41.12 | 41.02 / 41.01 | 17.81 / 18.00 |
| 9,500 synthetic instances in the first alert (10.26 MB) | 7.60 / 7.72 | 7.52 / 7.66 | 17.11 / 17.30 |

Prepending 300,000 copies of `{"@name":"https://other.invalid","alerts":[]}`
is a synthetic memory stress test, not a typical export. It saved 20.25 MiB
peak RSS, 5.33 ms wall and 5.38 ms CPU by paired median. The other cases
used about 0.19 MiB more peak RSS. JSON and SARIF matched byte for byte
across all 16 inputs, including duplicate sites, a duplicate `site` field,
malformed trailing data, partial results and the alert limit. No live web
or worker performance was measured.

### Limiting alert references

Compared with `ae3ca46`, which collected a reference for every alert in
all sites before checking the selected site's 4,096-entry limit. That
revision borrowed each site's JSON array and only collected references
for the selected site, up to that limit. It still read the entire file
(up to 16 MiB) and stored site metadata. A large selected array required
an additional parsing pass.

Linux arm64, two CPUs, 256 MiB, network disabled, Java and ZAP directories
masked. One warm-up pair and seven measured pairs, alternating build order.
Each container ran `paikata web http://127.0.0.1:8081 --zap-report FILE`
in a fresh process for each input with output on tmpfs. Medians before /
after, wall from fork to exit, process CPU and peak RSS from `wait4`:

| Input | Wall ms | CPU ms | Peak RSS MiB |
| --- | ---: | ---: | ---: |
| `fixtures/json/web.json` | 1.66 / 1.60 | 1.54 / 1.53 | 12.23 / 10.35 |
| Same with 9,500 synthetic instances in the first alert (10.12 MB) | 6.74 / 9.09 | 6.69 / 9.00 | 20.33 / 19.07 |
| Same small fixture with an unrelated site's oversized array (11.00 MB) | 90.81 / 45.79 | 90.69 / 45.65 | 104.66 / 19.91 |

The oversized array contains 5,500,001 zeros to stress allocation, not
representative alert records. It saved 84.75 MiB peak RSS to skip indexing
that array. The instance-heavy import took 2.35 ms longer. As a rejection
control, using the oversized array on the selected site marked the scope
incomplete on both builds (104.72 / 19.36 MiB peak RSS). JSON and SARIF
were byte-identical across builds for each case. These measurements cover
file imports only, not live checks or JVM startup.

## Headless scanner image

### Native code in the Rust executable

Audit the **packaged** release, not a local debug build. The `build` stage
has the same executable before stripping, its dependency archives and the
linker's tools. Run for each platform, for example:

```sh
docker build --platform linux/arm64 --target build -t paikata-local:link-audit .
docker run --rm --platform linux/arm64 --network none --read-only \
  --entrypoint sh paikata-local:link-audit -ec '
  readelf -d /out/paikata | grep NEEDED
  stat -c %s /out/paikata
  find target/release/build -name "*.a" -printf "%f\n" | sort
  nm -S --defined-only target/release/paikata |
    grep -E " (ts_(small_)?parse_table|pm_parser_init|hs_scan|aws_lc_.*init|sha256_compress|_?blake3_.*)$"
  '
```

On `4b010b9` the stripped Linux binary was 51,197,200 bytes on arm64 and
61,878,480 on amd64. Both need OpenSSL 3 (`libssl` and `libcrypto`),
`libgcc_s`, `libm`, `libc` and the platform loader. Removing the OpenSSL
CLI did not remove the libraries used for signature verification.

- Both builds embed Tree-sitter, Prism, AWS-LC and the Hyperscan (amd64)
  or Vectorscan (arm64) runtime. `ldd` alone misses these. RE2 in the
  separate Gitleaks executable is not a Paikata shared library.
- The 20 `ts_parse_table` and `ts_small_parse_table` symbols total
  **15,505,306 bytes** on each architecture. That is read-only table data
  for ten grammars, not resident memory or the cost of a single parser.
  Concatenating just those ranges in file order from the stripped arm64
  executable gave 1,042,255 bytes at gzip level 6. This is not a prediction
  of layer savings: the replacement needs its own parser data.
- Cargo produced BLAKE3 native archives on both platforms and
  `libsha256.a` from `sha2-asm` on arm64. Neither BLAKE3 symbols nor that
  archive's `sha256_compress` entry were present in the linked executable.
  The arm64 `sha2` implementation has its own Rust symbol. Removing build
  inputs alone would not demonstrate runtime savings.

Across seven separate Linux arm64 starts of the inventory change, median
worker RSS at readiness was 9,844 KiB (`/proc/<pid>/smaps`). The executable
accounted for 6,412 KiB, `libcrypto` for 1,400 KiB and `libssl` for 248 KiB.
These are resident mappings including shared pages, not additive private
savings per worker. No helper ran at readiness. The stripped binary stayed
at 51,197,200 bytes. For startup, measure the cost of loading the signature
verification libraries before prioritizing grammar rewrites by file size.
Retain support for all key types. No runtime library was removed here.

### Loading the OpenSSL verifier on demand

Compared with `52f890b`, Linux arm64, two CPUs, 2 GiB, no network, identical
read-only advisory snapshots. One warm-up pair and nine alternating measured
pairs of fresh containers per experiment. Medians of per-container medians.

Each container started 12 fresh workers and closed stdin after readiness
(108 measured starts per image, no jobs). Wall time and cgroup CPU include
launch and reading the ready message. Memory from `/proc/<pid>/smaps_rollup`
at readiness, before retirement. The cgroup peak includes all launches,
the driver and charged file cache.

| Worker | Before | After |
| --- | ---: | ---: |
| Ready (ms) | 2.779 | 1.897 |
| CPU (ms) | 2.919 | 2.015 |
| RSS (KiB) | 9,392 | 7,608 |
| Private dirty (KiB) | 1,744 | 1,304 |
| Anonymous (KiB) | 1,744 | 1,304 |
| Container peak (KiB) | 11,916 | 11,508 |

Neither `libcrypto` nor `libssl` appeared in the candidate's worker mappings.
The 1,784 KiB RSS difference includes shared pages; only 440 KiB was private
dirty memory. This measures startup, not job latency or capacity.

A separate run launched `verify` ten times per key type per container (90
measured invocations per image and key type). The artifact was seven bytes.
Fresh test keys and valid signatures were generated outside the timed region.
Wall time and cgroup CPU are per command. Peak RSS is from `wait4`.

| Before / after | Wall ms | CPU ms | Peak RSS MiB |
| --- | ---: | ---: | ---: |
| RSA 2048 | 1.542 / 1.040 | 1.587 / 1.148 | 15.76 / 15.75 |
| P-256 | 2.343 / 2.410 | 2.437 / 2.502 | 15.76 / 15.75 |
| RSA-PSS 2048 | 2.388 / 2.163 | 2.495 / 2.240 | 15.77 / 15.76 |

P-256 cost an additional 0.067 ms per invocation. With identical inputs,
JSON and SARIF matched for all three key types on valid statements, changed
statements and empty signatures. Hiding the packaged EVP library left
standard RSA PEM verification working and correctly made RSA DER verification
incomplete. An explicit `OPENSSL_BIN` still worked.

The stripped binary grew by 65,528 bytes and `evp.so` adds 332,416 bytes.
Gzip layer totals in `docker image save` increased from 466,789,894 to
466,962,113 bytes (+172,219). Both images still ship OpenSSL. The package
loads the Rust EVP library in the calling process instead of linking OpenSSL
into every command. This does not retire a library or change the signature
algorithms.

### Comparing transport compression

Compare two **local** Buildx OCI exports of the same revision and platform.
Force both codecs: an ordinary gzip export can reuse cached zstd layers.
Name the local image so Buildx includes subjects in the in-toto statements.
`tests/image-compression.py` uses Python 3.14's standard library on the
build host, not in the runtime image. It checks every compressed digest and
expanded layer digest, ordered root filesystem and runtime configuration.
Each export must bind both its SPDX SBOM and SLSA provenance to its own
runtime manifest digest. This checks attachments, not the signer's
identity. It excludes attestations, configs and metadata from layer sizes.

```sh
for codec in gzip zstd; do
  compression=$codec
  if [ "$codec" = zstd ]; then compression=zstd,compression-level=10; fi
  docker buildx build --platform linux/arm64 --tag paikata-local:transport --provenance=mode=max \
    --sbom=generator=docker/buildkit-syft-scanner@sha256:a190379321cf51fba8c284a1834555b55e7bf58d577d574db23370461defc430 \
    --output "type=oci,compression=$compression,force-compression=true,dest=/tmp/paikata-$codec.tar" .
done
python3.14 tests/image-compression.py /tmp/paikata-gzip.tar /tmp/paikata-zstd.tar
```

One export pair per platform on the `7a0de7d` base with the inventory and
checkout changes above. Docker 29.8.2, Buildx 0.37.2, native arm64 and
emulated amd64. The same 26 uncompressed layers and runtime configuration
were verified within each pair.

| Linux platform | gzip bytes | Zstandard bytes | Saved bytes |
| --- | ---: | ---: | ---: |
| arm64 | 477,592,121 | 411,949,767 | 65,642,354 |
| amd64 | 484,802,388 | 420,184,166 | 64,618,222 |

A separate loopback registry test checked both SPDX and provenance subjects
against the runtime manifest digest, assembled both multi-platform indexes
and pulled and launched all four variants with `--version`. An unnamed
export left both subject lists empty and was excluded. After a warm-up,
five alternating download pairs into empty client directories took a median
720 / 693 ms on arm64 and 375 / 336 ms on amd64 (gzip / Zstandard). This
includes hashing and saving blobs, not extraction or Docker launch. Warm
clients downloaded no blobs. No compressed layer was reusable across codecs:
switching from a gzip-only cache required the full Zstandard layer payload.
Installed bytes do not change. Keep gzip for releases pending target
registry, signer, runtime and deployment-cache checks.

Repeating with the inventory changes on `cd3bcad`, one pair per platform,
produced 26 matching expanded layers per pair and no shared compressed
blobs. The [index step](../scripts/publish.sh) assembled each pair of
platforms in a loopback registry. For both codecs the returned digest
matched the downloaded index bytes, Buildx reported SBOM and provenance
for both platforms, and Docker pulled by digest and ran `--version` on
both. This exercised index assembly, not signing or tag promotion.

| Linux platform | gzip bytes | Zstandard bytes | Saved bytes |
| --- | ---: | ---: | ---: |
| arm64 | 477,601,724 | 411,900,876 | 65,700,848 |
| amd64 | 484,796,625 | 420,177,031 | 64,619,594 |

Read-only GHCR control: `v0.20.0`, `0.20.0` and
`sha-45bf6a66c097a53403e16252b04a49e264ecc602` resolved to the same
index, `sha256:b6c070402b749fd3bc3f5e8e5ee569f7acba02cd13fa85a2656e8c16ee379196`.
The [release verification command](../README.md#published-scanner-images)
verified the signed index against that full source revision, workflow and
`refs/heads/main`. Both architectures had 23 gzip layers. This establishes
the existing release path, not acceptance of Zstandard by GHCR or deployed
workers.

### Java runtime modules

Compared with `e0107f7`, the runtime goes from 40 to 25 modules on
Debian OpenJDK 17.0.21.1. The build lists the modules to keep and checks
that `jlink` did not pull in any others. Drop `java.management.rmi` (remote JMX over
RMI), `jdk.naming.rmi` (JNDI's RMI provider) and the `java.se` aggregate
that requires `java.management.rmi`. Remove the standalone `rmiregistry`
launcher and its Debian registration. Keep `java.rmi` and `java.sql.rowset`:
the bundled Log4j Core and SQLite JDBC module descriptors require them.

Drop `jdk.internal.vm.ci` and `jdk.internal.vm.compiler`. This removes the
experimental JVMCI modules, not HotSpot's standard JIT. JVMCI was off by
default. The pinned Truffle libraries reference JVMCI, so separate arm64
and emulated amd64 checks used the JARs in `graaljs-alpha-0.14.0.zap` to
evaluate a sum of squares. Both builds used `DefaultTruffleRuntime` and
returned 38 for 2, 3 and 5. The arm64 baseline and candidate both warned
that optimized Truffle was unavailable. Both builds also evaluated the same
expression with Groovy, matched character sets, time zones and locale tags,
and created a cached row set.

Drop Java Flight Recorder (`jdk.jfr`). The pinned Truffle runtime declares
it with `requires static`. Its recording provider returned an event factory
on the baseline and `null` on the candidate as expected on both architectures.
JFR profiling is no longer available. Keep
`java.instrument`: in a separate test without it, inspecting the methods
of `JDOHelper` from the pinned database add-on failed to resolve
`java.lang.instrument.ClassFileTransformer`.

#### Compatibility limits of the 25-module image

The last nine removals narrow Java's service and API coverage. They are
not equivalent to lossless compression:

- `java.smartcardio`, `java.xml.crypto`, `jdk.crypto.cryptoki` and
  `jdk.security.jgss` supplied SunPCSC, XMLDSig, SunPKCS11 and JdkSASL.
  Those four providers are absent. On arm64 and emulated amd64, the default
  SSL context still reported the same enabled and supported TLS protocols
  and cipher suites, and the same 148 accepted issuer fingerprints. This
  does not test external devices, login mechanisms or a live TLS connection.
- `jdk.security.auth` and `jdk.naming.dns` provided extra login modules
  (including `Krb5LoginModule`) and the JNDI DNS provider. These are
  distinct from core GSS and hostname lookup. Keep `jdk.net`: the bundled
  Apache HTTP client initializes extended socket options through it.
- `jdk.random` supplied the implementation of `RandomGenerator.getDefault()`.
  This factory now throws. `SecureRandom` and `getInstanceStrong()` still
  selected the same algorithms. Without `jdk.zipfs`, Java cannot mount a
  JAR as a filesystem. Ordinary class loading and ZIP reads are separate.
- `jdk.xml.dom` supplied extended browser DOM interfaces. The bundled
  reports and AJAX add-ons each contain HTML, CSS, XPath and stylesheet
  interfaces. Four representative interfaces loaded from each archive
  in isolation. This does not replace the module for other class loaders:
  the Selenium add-on's HtmlUnit and Neko descriptors explicitly require it.
  Browser automation is not part of the headless command.

#### Resource compression and image size

`jlink --compress=1` shares strings. The second compression option uses ZIP
for `jdk.localedata`, properties files, color profiles, sound samples and
Unicode data. Holding the 25 modules fixed on arm64, all 19,042 extracted
resources matched byte for byte across the following filters. Compressing
more than locales saves another 1,494,686 installed bytes at a cost of
49,979 extra gzip bytes on the module file alone, not the whole image.

| ZIP filter after constant sharing | `lib/modules` bytes | `gzip -6` bytes |
| --- | ---: | ---: |
| None | 56,172,179 | 24,498,395 |
| Locales only | 49,662,572 | 24,489,893 |
| Selected resources | 48,167,886 | 24,539,872 |

Both architectures produced identical display names, currency and full
date/time formatting for all 1,017 available locales using a fixed amount
and timestamp. The 178 retained assets selected by extension matched on each
architecture, as did a PYCC color profile, Unicode normalization and XML
parser messages in four locales. Comparing arm64 `jimage extract` hashes
by path for retained modules showed only generated module metadata changes:
`SystemModules$all.class` and `SystemModulesMap.class` changed, and the
separate `SystemModules$default.class` disappeared.

One local arm64 image pair, same inputs apart from the packaging change.
Installed regular-file bytes from `docker export` and `tests/runtime-footprint.py`;
gzip bytes from OCI layer descriptors in `docker image save`.

| Bytes | Before | After | Saved |
| --- | ---: | ---: | ---: |
| `lib/modules` | 58,812,147 | 48,167,886 | 10,644,261 |
| `/usr/lib/jvm` regular files | 110,800,551 | 99,470,142 | 11,330,409 |
| All regular files | 982,866,609 | 971,536,201 | 11,330,408 |
| Package layer, gzip | 54,956,460 | 53,724,228 | 1,232,232 |
| All 28 layers, gzip | 458,225,471 | 456,993,167 | 1,232,304 |

Compared with the 34-module build (`cf4cb26`), dropping nine modules and
three native libraries saved 1,842,750 installed bytes and 701,880 gzip
bytes. A cache containing only `e0107f7` would lack 119,944,683 gzip bytes.
This does not measure pull latency. All 147 files under `/zap` matched by
SHA-256. Java and the JVM are still required for live web jobs.

One emulated amd64 pair through the Debian package layer only: JRE files
fell from 110,179,554 to 99,221,450 bytes (10,958,104 saved), and the package
layer from 55,774,138 to 54,536,064 gzip bytes (1,238,074 saved). Both
architectures kept the same 25 modules, passed `java --validate-modules`
and both class-sharing modes, and matched 148 baseline certificate
fingerprints. No native amd64 timings.

Fresh arm64 containers with two CPUs, 2 GiB, no network, read-only root
and a temporary home. Alternate order after one excluded warm-up pair per
command. Medians before / after, from command launch to exit, `cpu.stat`,
largest child RSS from `getrusage` and `memory.peak` (includes the driver,
tmpfs and charged file cache).

| Command | Pairs | Wall ms | CPU ms | RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| `java -Xshare:on -version` | 9 | 15.76 / 16.19 | 13.11 / 13.29 | 32.34 / 31.93 | 24.13 / 23.78 |
| `zap.sh -cmd -silent -notel -dir <fresh-dir> -addonlist` | 7 | 10,377 / 10,420 | 5,142 / 5,403 | 432 / 442 | 600 / 654 |

All 49 add-on IDs, versions and statuses matched. Listing was slower in
four of seven pairs. Median paired changes were +74 ms wall, +282 ms CPU,
+38 MiB RSS and +20 MiB cgroup peak. JVM startup alone was 1.01 ms slower
by paired median. Neither command measures live web jobs or idle workers.
A separate `-Xlog:class+load=info` run listed 19 `jrt:` module sources
instead of 24, dropping `jdk.jfr` and the four security provider modules
listed above. Registration does not exercise every add-on or application
path.

### Earlier 40-module runtime

Compared with `7a17924` after debug stripping, OpenJDK 17.0.21.1. The
runtime kept 40 modules and dropped these 30 JDK modules:

- Tools: `jdk.compiler`, `jdk.editpad`, `jdk.hotspot.agent`, `jdk.internal.ed`,
  `jdk.internal.le`, `jdk.internal.opt`, `jdk.javadoc`, `jdk.jcmd`,
  `jdk.jconsole`, `jdk.jdeps`, `jdk.jlink`, `jdk.jpackage`, `jdk.jshell`,
  `jdk.jstatd` and `jdk.jartool`.
- Debugging: `jdk.attach`, `jdk.internal.jvmstat`, `jdk.jdi` and `jdk.jdwp.agent`.
- Optional APIs: `jdk.accessibility`, `jdk.httpserver`, `jdk.incubator.foreign`,
  `jdk.incubator.vector`, `jdk.jsobject`, `jdk.nio.mapmode`, `jdk.sctp`
  and `jdk.unsupported.desktop`.
- Management extensions: `jdk.internal.vm.compiler.management`,
  `jdk.management.agent` and `jdk.management.jfr`.

Also remove the `jpackage` launcher and its Debian registration, plus
`libattach.so`, `libdt_socket.so`, `libjdwp.so`, `libsaproc.so`,
`libmanagement_agent.so`, `libsctp.so` and `libsyslookup.so`.
The build verifies the linked image with `jimage verify` before purging
the JDK, checks the exact module list and regenerates both class-sharing
archives. Live web jobs still require Java.

For the dependency review, `jdeps --multi-release 17 --ignore-missing-deps
--list-deps` on class-path copies of 171 pinned archives (including nested
JARs, omitting module descriptors) identified `jdk.jdi` and `jdk.attach`.
Repeating without Javassist's `HotSwapAgent`, `HotSwapper` and `HotSwapper$1`
removed exactly those two dependencies. No other bundled class referenced
these helpers by name. Paikata does not use debugger attachment or class
hot swapping. They are unavailable in this runtime. The shipped JARs are
unchanged.

Keep `java.compiler` for the standard APIs used by bundled classes.
Only Groovy's `JavaShell` and `JavacJavaCompiler` referenced
`ToolProvider.getSystemJavaCompiler()` in these archives. The image does
not support compiling Java source or joint Java/Groovy compilation. Without
`jdk.compiler`, that lookup returns `null`. A local arm64 check using
`GroovyShell` from `soap-beta-32.zap` (Groovy 4.0.27) evaluated
`[2, 3, 5].collect { it * it }.sum()` to 38 with and without the provider.

The 40-module build kept JVMCI because Truffle references it and checks
for `jdk.internal.vm.compiler` dynamically. It also kept `jdk.management`
and `jdk.jfr`, not the remote JMX agent or the JFR management interface.
A Netty string comparison against an SCTP class name and Commons Lang
lookups of HTTP server properties do not load those modules. Missing optional dependencies, split XML packages
and dynamic loading mean `jdeps` alone cannot define a minimal runtime.
Keep Java SE, locale, charset, security and filesystem providers. The
image is not a general-purpose JDK.

A separate arm64 add-on listing with `-Xlog:class+load=info` showed 25
baseline modules as `jrt:` sources, versus 24 after trimming. The only
missing source was `jdk.management.jfr`, which exposes the Flight Recorder
MXBean. That management interface is no longer available. This trace does
not include classes loaded from the shared archive or prove which modules
all application paths require.

#### 40-module configuration

One local arm64 image pair, including both module selection and constant
sharing. Regular files from `docker export` through `tests/runtime-footprint.py`;
gzip layer sizes from the OCI manifest in `docker image save`. These are
neither pull times nor peak RAM.

| Bytes | Before | After | Saved |
| --- | ---: | ---: | ---: |
| `lib/modules` | 105,405,320 | 58,812,147 | 46,593,173 |
| `/usr/lib/jvm` regular files | 158,337,149 | 110,800,551 | 47,536,598 |
| All regular files | 1,030,468,740 | 982,932,145 | 47,536,595 |
| Package layer, gzip | 63,675,963 | 54,956,460 | 8,719,503 |
| All 28 layers, gzip | 466,955,478 | 458,235,965 | 8,719,513 |

An existing cache containing only the baseline would lack 169,089,757
bytes of compressed blobs in this build. All 147 files under `/zap`,
Java configuration files and 148 trust certificate fingerprints matched.
Of 20,482 retained resources from `jimage extract`, only the generated
`SystemModules$all.class` and `SystemModules$default.class` differed.

The four largest retained modules account for 39,635,698 of 45,473,121
stored resource bytes: `jdk.localedata`, `java.base`, `java.desktop`
and `java.xml`. Sum the compressed size when nonzero and
otherwise the uncompressed size in `jimage list --verbose`. This excludes
shared strings and indexes and is not a prediction of removable bytes.
The headless application still uses desktop classes and locale data.

One emulated amd64 pair through the Debian package layer only: JRE files
fell from 157,446,872 to 110,179,554 bytes (47,267,318 saved), and the
package layer from 64,465,407 to 55,774,138 gzip bytes (8,691,269 saved).
Both architectures retained the same 40 modules, matched their baseline
certificate sets and passed module validation and `-Xshare:on` with and
without compressed object pointers. No amd64 application or timing results.

Fresh arm64 containers, two CPUs, 2 GiB, no network, read-only root and
temporary home. Alternate build order and exclude one warm-up pair per
command. Medians before / after, from command launch to exit, `cpu.stat`,
largest child RSS from `getrusage` and `memory.peak` (includes the driver,
tmpfs and charged file cache). All 49 add-on IDs, versions and statuses
matched for `zap.sh -cmd -silent -notel -dir <fresh-dir> -addonlist`.

| Command | Pairs | Wall ms | CPU ms | RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| `java -Xshare:on -version` | 9 | 31.23 / 32.64 | 26.65 / 27.68 | 31.86 / 32.46 | 23.63 / 23.58 |
| Add-on list | 7 | 13,290 / 13,521 | 9,673 / 10,273 | 398 / 387 | 708 / 644 |

The add-on list was faster in five pairs. Median paired changes were
−211 ms wall, −374 ms CPU, +8 MiB RSS and −45 MiB cgroup peak. Those
are medians of differences within pairs, not differences between the
column medians above. JVM startup alone was 2.45 ms slower by the same
measure. Neither command measures a web job or idle worker. These results
do not establish a general startup or memory improvement.

#### Constant sharing in isolation

`jlink --compress=1` stores repeated constant strings once. It does not
change OCI compression. Measure this separately before removing modules.

One local arm64 trial per `jlink` level, all 70 modules, same debug strip.
The last column is `gzip -6c` on the module file alone, not an image layer.
ZIP saved more installed bytes but increased the gzip payload. Extracting
each module file with `jimage extract` and comparing SHA-256 by relative
path matched all 27,292 files against the packaged baseline.

| `jlink` compression | `lib/modules` bytes | gzip bytes |
| --- | ---: | ---: |
| 0 (baseline) | 105,405,320 | 34,259,395 |
| 1 (constant sharing) | 73,046,811 | 31,646,514 |
| 2 (ZIP) | 46,950,167 | 44,489,637 |

With constant sharing alone, `/usr/lib/jvm` shrank by 32,358,509 bytes
and the full arm64 image by 2,449,389 gzip bytes. Removing 30 modules
and associated files saved another 15,178,089 installed JRE bytes and
6,270,124 gzip bytes. Of that, dropping `jdk.compiler` from the 41-module
build (`bcc687d`) saved 3,639,099 installed JRE bytes and 1,719,176 gzip
bytes.

### Java module debug attributes

Compared with `dccb055` on Linux arm64, one local build pair with the same
Debian base and OpenJDK 17.0.21.1. The build downloads an additional 71.1 MB
headless JDK package, runs `jlink` with `--add-modules ALL-MODULE-PATH`
and `--strip-java-debug-attributes`, then purges the JDK in that layer. Only
`lib/modules` comes from the linked image. Regenerating both class-sharing
archives keeps them usable with the replacement module file. JDK stack
traces can lose source names and line numbers. No JVM dependency was retired.

| Bytes | Before | After | Saved |
| --- | ---: | ---: | ---: |
| `lib/modules` | 129,204,315 | 105,405,320 | 23,798,995 |
| `/usr/lib/jvm` regular files | 185,019,728 | 158,337,149 | 26,682,579 |
| All regular files | 1,056,766,387 | 1,030,135,596 | 26,630,791 |
| Package layer, gzip | 74,493,295 | 63,675,963 | 10,817,332 |
| All 26 layers, gzip | 477,595,188 | 466,777,805 | 10,817,383 |

Regular files measured with `docker export` and `tests/runtime-footprint.py`;
gzip totals from the manifest in `docker image save`. A cache with only the
old image would lack 23 new compressed blobs totaling 192,689,476 bytes.
This is not a measurement of actual pull times or incremental downloads.

Both images had identical installed package versions, 70 Java modules and
148 trust certificate fingerprints. The `jimage list` entries matched. All
147 files under `/zap`, the Java configuration and the remaining JRE files
matched by SHA-256. `java --validate-modules` and `java -Xshare:on -version`
with and without compressed object pointers passed.

Measured `zap.sh -cmd -silent -notel -addonlist` in fresh containers with two
CPUs, 2 GiB and no network. All 49 add-on IDs, versions and statuses matched.
Each batch excluded one warm-up pair and alternated build order for seven
measured pairs. Medians before / after, wall from launch to exit, CPU from
`cpu.stat`, largest child RSS from `getrusage` and peak from `memory.peak`
(includes the driver and charged file cache):

| Batch | Wall ms | CPU ms | RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Overlap with other checks | 9,444 / 10,303 | 6,326 / 6,166 | 430 / 437 | 655 / 621 |
| Run separately | 9,148 / 9,052 | 5,825 / 5,662 | 438 / 439 | 656 / 612 |

The candidate was slower in five pairs in the first batch and two in the
second. The median paired wall-time changes were +105 and −55 ms. This
measures add-on listing, not a live web job. The repeat did not establish
a consistent latency or memory improvement. The saving is in image size.

### Java compiler symbols

Compared with `71cdd7e`, omitting `lib/ct.sym` during Debian's JRE install
removed 8,264,052 regular-file bytes on each architecture. On Linux arm64,
`docker export` through `tests/runtime-footprint.py` measured `/usr/lib/jvm`
at 193,283,780 → 185,019,728 bytes. All 147 files in `/zap` and all remaining
JRE files matched by SHA-256. `java --validate-modules` passed, the same
70 modules were listed and `java -Xshare:on -version` worked with and
without compressed object pointers.

BuildKit gzip layer bytes, one local build pair per architecture, same
Debian base and OpenJDK 17.0.21.1. The package layer includes the JRE and
its dependencies. Regenerating logs, caches and the Java trust store also
changes layer contents; all 148 public trust certificates matched.

| Linux platform | Package layer before | After | Saved |
| --- | ---: | ---: | ---: |
| arm64 | 80,262,414 | 74,493,295 | 5,769,119 |
| amd64 | 81,064,324 | 75,281,143 | 5,783,181 |

For the full arm64 image the 26 compressed layers in `docker save` totaled
529,296,788 → 523,527,607 bytes. The base and ZAP layers were reusable,
but 23 compressed digests changed. A cache containing only the baseline
would lack 249,439,278 bytes of candidate blobs. This measures neither
registry latency nor runtime memory. The amd64 comparison stops at the
package layer.

### Headless packaging

Local Linux arm64 builds against `31dd08a`, same scanner and grammar
versions. Docker's `image ls --tree` reports **4.49 → 2.02 GB** disk usage.
The sum of gzip layer sizes in the arm64 OCI manifest from `docker image
save` fell from 1,362 to 589 MB (33 → 16 layers). Neither is a measured
pull time or the incremental download on a host with shared layers.

Most of the saving comes from not inheriting the desktop ZAP image.
`zap.sh -cmd -silent -notel -addonlist` reported the same 49 add-on IDs,
versions and release statuses. The static loopback fixture produced four
passive alerts with byte-identical JSON and SARIF in three pairs of runs.
On a separate fixture serving empty HTML on secondary URLs, alert 10020-1
varied on **both** builds. Three consecutive pairs matched on all four
alerts, but the cause of the variation is unknown. No external site was
scanned.

The Go binaries still overlap. Comparing module path/version pairs from
`go version -m`, the 160 MB Paikata Trivy helper shares 373 of 374
dependencies with the 164 MB upstream CLI. The CLI stays unmodified;
the helper carries the offline parser and Terraform patches. All 166
dependencies of the 89 MB decoder also occur in the helper. Module counts
don't measure duplicate bytes.

A discarded build dispatched the decoder by executable name in the same
binary, still as a fresh process. It saved another 115 MB of Docker disk
usage but slowed a single-file Terraform decode. In two batches of 20
invocations per build (3 CPUs, 3 GiB), median wall time went from 17 to
27 ms, median process CPU from 16–18 to 29–31 ms and peak RSS from
60 to 98 MiB. Keep the smaller, separate per-job decoder.

## TypeScript candidate selection

Compared both changes (headless image and parser) to `31dd08a` with
the same single-commit Vue core and Query snapshots and synthetic
controls as [above](#large-typescript-files). Same offline data, Linux
arm64, 3 CPUs and 3 GiB per container. Alternated jobs, reversing the
order each round. Other scanner jobs ran on this shared host during the
first batch. Compare builds within each row, not against earlier runs.

The helper checks the tree for constructors before classifying individual
`Function` occurrences. Tracking depth as the cursor moves avoids walking
the parent stack at every node. The pass now reaches 8 KiB files and skips
known ignored directories. We stopped at 64 candidates: trying 128 down
to 4 KiB reduced Query's parsed script count further, but the larger
helper batch and longer exclusion list cost more wall time in a short trial.

Before → after, job medians in ms except p95 (sample maximum), separate
worker startup and whole-cgroup peak MiB including file cache. Cold means
one-shot with the same snapshots, not a cold pull.

| Input | Mode | Jobs/build | Wall | p95 | CPU | SAST | IaC | Startup | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 native | warm | 10 | 89 → 88 | 121 → 122 | 197 → 196 | 2 → 2 | 0 → 0 | 504 → 444 | 175 → 190 |
| 100 native | cold | 10 | 98 → 100 | 108 → 116 | 213 → 227 | 2 → 2 | 0 → 0 | — | 80 → 89 |
| 250 mixed | warm | 10 | 197 → 216 | 538 → 236 | 461 → 482 | 179 → 195 | 1 → 1 | 288 → 290 | 506 → 395 |
| 250 mixed | cold | 10 | 193 → 198 | 218 → 207 | 473 → 447 | 173 → 177 | 1 → 1 | — | 103 → 105 |
| 500 mixed | warm | 10 | 375 → 359 | 570 → 464 | 608 → 596 | 343 → 332 | 1 → 1 | 397 → 410 | 292 → 280 |
| 500 mixed | cold | 10 | 314 → 320 | 398 → 424 | 441 → 451 | 288 → 292 | 1 → 1 | — | 182 → 177 |
| Python | warm | 10 | 157 → 158 | 216 → 177 | 375 → 368 | 147 → 148 | 0 → 0 | 459 → 382 | 217 → 194 |
| Python | cold | 10 | 203 → 197 | 222 → 231 | 446 → 450 | 191 → 184 | 0 → 0 | — | 101 → 101 |
| Vue core | warm | 10 | 1860 → 1738 | 3484 → 2306 | 4426 → 4118 | 1671 → 1568 | 281 → 245 | 523 → 346 | 714 → 967 |
| Vue core | cold | 10 | 2072 → 1916 | 2522 → 2391 | 5037 → 4814 | 1894 → 1739 | 1100 → 1122 | — | 402 → 483 |
| Query | warm | 10 | 3172 → 2526 | 3944 → 3489 | 7609 → 5886 | 2429 → 1928 | 1083 → 888 | 593 → 607 | 697 → 923 |
| Query | cold | 10 | 2167 → 2262 | 2759 → 4677 | 5277 → 5494 | 1725 → 1778 | 1304 → 1457 | — | 717 → 706 |
| Vue core | repeat warm | 10 | 1143 → 1110 | 1727 → 1256 | 2739 → 2548 | 1033 → 994 | 127 → 147 | 287 → 291 | 613 → 643 |
| Query | repeat warm | 10 | 2401 → 2385 | 2846 → 4683 | 5699 → 5755 | 1854 → 1873 | 779 → 865 | 258 → 252 | 660 → 905 |
| 250 mixed | third warm | 10 | 189 → 193 | 227 → 211 | 452 → 437 | 167 → 171 | 1 → 1 | 327 → 340 | 230 → 389 |
| Vue core | third warm | 10 | 1940 → 1662 | 2140 → 2226 | 4544 → 3991 | 1759 → 1487 | 255 → 256 | 516 → 748 | 585 → 1035 |
| Query | third warm | 10 | 4140 → 3913 | 6968 → 6324 | 9724 → 9324 | 3081 → 2908 | 1459 → 1501 | 687 → 812 | 894 → 966 |

The second batch started with the other build. The third waited up to
a minute per input for a quiet host, but other scanner containers were
still running. Vue's warm median fell by 122, 33 and 278 ms. Query's fell
by 646, 16 and 227 ms; in the second batch CPU rose 56 ms and p95 rose
1,837 ms. Query's cold median rose 95 ms. The 250-script control also
regressed 19 and 4 ms warm. Neither the
subsecond Vue nor the 1.5 s Query target was met. These samples do not
establish a general speedup.

Peak memory includes file cache. For example, on the Query repeat sampled
file cache rose from 157 to 398 MiB while sampled anonymous memory rose
from 481 to 484 MiB. The samples need not coincide with each other or
the cgroup peak.

### Parser profile

In separate one-shot runs we compared the actual JS/TS paths with positive
Opengrep `parse_time` as above. Every removed path was excluded by the
helper; there were no newly parsed scripts. Query dropped one previously
excluded file under `tests/` that Opengrep already ignored. Medians of
10 profiles per input and build:

| Input | Helper files | Excluded | Scripts Opengrep parsed | Opengrep parse ms | Opengrep CPU ms | Opengrep wall ms | Opengrep max RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Vue core | 30 → 64 | 19 → 47 | 112 → 84 | 2694 → 2098 | 2290 → 1828 | 1378 → 1197 | 305 → 327 |
| Query | 38 → 64 | 34 → 59 | 152 → 126 | 1560 → 1001 | 1963 → 1693 | 1793 → 1801 | 252 → 244 |

Summed parallel parse time fell 22% on Vue and 36% on Query. The latter
didn't reduce Opengrep wall time. The separate helper used 157 → 172 ms
CPU, 145 → 131 ms wall and 14 → 16 MiB peak RSS on Vue. On Query it used
367 → 319 ms CPU, 347 → 245 ms wall and 24 → 28 MiB peak RSS. All 340
timed jobs and 40 profiles completed with byte-identical JSON and SARIF
across builds per input.

## Opengrep target selection

Compared to `c56742e` (#62), the [same offline setup](#typescript-candidate-selection)
on Linux arm64 with 3 CPUs and 3 GiB per container. Alternating order per
round, the same single-commit Vue core and Query bundles, no full history.
This host ran other scanner jobs concurrently. Timings include checkout
but not pulling the image. Cold means a new process; worker startup is
separate. Before → after, job medians in ms except p95 (sample maximum)
and whole-cgroup peak MiB including file cache.

| Input | Mode | Jobs/build | Wall | p95 | CPU | SAST | IaC | Startup | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 native | warm | 10 | 113 → 113 | 125 → 124 | 241 → 245 | 2 → 3 | 0 → 0 | 440 → 382 | 176 → 181 |
| 100 native | cold | 10 | 148 → 143 | 234 → 175 | 322 → 323 | 3 → 3 | 0 → 0 | — | 78 → 76 |
| 250 mixed | warm | 10 | 247 → 204 | 350 → 237 | 560 → 516 | 222 → 178 | 1 → 1 | 512 → 448 | 406 → 222 |
| 250 mixed | cold | 10 | 191 → 158 | 224 → 218 | 461 → 428 | 173 → 136 | 1 → 1 | — | 104 → 109 |
| 500 mixed | warm | 10 | 403 → 390 | 501 → 456 | 652 → 659 | 368 → 354 | 2 → 1 | 340 → 355 | 282 → 282 |
| 500 mixed | cold | 10 | 334 → 340 | 383 → 410 | 564 → 565 | 308 → 313 | 1 → 1 | — | 180 → 178 |
| Python | warm | 10 | 163 → 160 | 181 → 170 | 380 → 375 | 149 → 151 | 0 → 0 | 395 → 444 | 184 → 219 |
| Python | cold | 10 | 175 → 170 | 189 → 203 | 398 → 400 | 164 → 159 | 0 → 0 | — | 123 → 163 |
| Vue core | warm | 10 | 1605 → 1509 | 2045 → 2088 | 3818 → 3658 | 1443 → 1349 | 196 → 249 | 717 → 936 | 542 → 754 |
| Vue core | cold | 10 | 1933 → 1901 | 2195 → 5179 | 4823 → 4778 | 1759 → 1717 | 1123 → 1150 | — | 375 → 524 |
| Query | warm | 10 | 4109 → 3637 | 5597 → 4533 | 9531 → 8666 | 3039 → 2266 | 1458 → 1586 | 739 → 672 | 761 → 834 |
| Query | cold | 10 | 3239 → 3200 | 4657 → 5136 | 7643 → 7772 | 2425 → 2151 | 1976 → 2361 | — | 595 → 997 |
| Vue core | repeat warm | 10 | 1165 → 1098 | 1699 → 1596 | 2703 → 2641 | 1052 → 980 | 151 → 154 | 302 → 306 | 497 → 487 |
| Query | repeat warm | 10 | 2084 → 1804 | 2663 → 2012 | 4943 → 4423 | 1581 → 1275 | 710 → 760 | 365 → 276 | 905 → 752 |

The repeat reversed the initial order. Warm medians fell by 96 and 67 ms
on Vue, 472 and 280 ms on Query. The best batch still missed the targets
of 1 s and 1.5 s respectively. Cold gains were smaller. Vue's cold p95
rose by 2,984 ms, Query's by 479 ms. Query cold CPU rose 129 ms and peak
memory rose 402 MiB. The 250-script mixed control improved, but 500 mixed
scripts took 6 ms longer cold. Worker startup varied in both directions.
These numbers don't establish an improvement on other source mixes.

### Files handed to Opengrep

The scanner used to walk the tree once to select rules and then have
Opengrep walk it again, matching up to 128 exclusion patterns. It can
now pass the [remaining files](../README.md#static-policy-coverage) to
Opengrep with its normal filters enabled. This made a larger TypeScript
batch practical. We kept Opengrep's own substring prefilter rather than
dropping script targets based on text alone.

Separate one-shot profiles, medians of five runs per build. As above, we
recorded `--time` via a PATH wrapper, checked the actual paths with
positive parse time and compared helper decisions by content digest.
Every removed target was a script Opengrep previously parsed and the
helper cleared. No new targets or parses appeared. The 280 timed jobs
and 20 profiles completed with identical JSON and SARIF across builds
for each input.

| Input | Helper files | Cleared | Opengrep targets | Scripts parsed | Opengrep parse ms | Opengrep CPU ms | Opengrep wall ms | Opengrep max RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Vue core | 64 → 105 | 47 → 84 | 518 → 481 | 84 → 47 | 1623 → 1389 | 1490 → 1187 | 937 → 777 | 319 → 316 |
| Query | 64 → 156 | 59 → 144 | 2473 → 2388 | 126 → 41 | 776 → 387 | 1186 → 580 | 1319 → 798 | 248 → 243 |

The helper itself used 136 → 150 ms CPU, 111 → 95 ms wall and 16 → 17 MiB
peak RSS on Vue. Query used 240 → 290 ms CPU, 180 → 268 ms wall and
28 → 29 MiB peak RSS. The Opengrep wall reduction on Query was larger
than the additional helper time. Process measurements are separate from
the end-to-end job timings above.

## TypeScript constructor parsing

Compared against `2c4ae58` with the [same offline setup](#opengrep-target-selection).
Linux arm64, 3 CPUs and 3 GiB per container. The Vue core and TanStack
Query bundles contain one commit, not full history. We interleaved jobs,
reversing the order each round. The repeat started with the other build.
The host was shared with other scanner jobs, particularly during the
repeat. Cold means a new process, not a cold pull.

Before → after, job medians in ms except p95 (sample maximum), separate
worker startup and whole-cgroup peak MiB including file cache.

| Input | Mode | Jobs/build | Wall | p95 | CPU | SAST | IaC | Startup | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 native | warm | 10 | 97 → 96 | 112 → 105 | 211 → 214 | 2 → 2 | 0 → 0 | 298 → 304 | 171 → 183 |
| 100 native | cold | 10 | 130 → 132 | 170 → 166 | 269 → 267 | 2 → 2 | 0 → 0 | — | 80 → 76 |
| 250 mixed | warm | 10 | 165 → 179 | 202 → 197 | 430 → 437 | 146 → 159 | 1 → 1 | 299 → 307 | 199 → 199 |
| 250 mixed | cold | 10 | 200 → 200 | 369 → 378 | 518 → 518 | 176 → 175 | 1 → 1 | — | 104 → 107 |
| 500 mixed | warm | 10 | 393 → 357 | 426 → 422 | 608 → 605 | 365 → 328 | 1 → 1 | 492 → 436 | 280 → 268 |
| 500 mixed | cold | 10 | 332 → 333 | 398 → 426 | 566 → 567 | 305 → 310 | 1 → 1 | — | 175 → 184 |
| Python | warm | 10 | 170 → 165 | 195 → 193 | 390 → 388 | 159 → 155 | 0 → 0 | 422 → 384 | 201 → 210 |
| Python | cold | 10 | 159 → 157 | 168 → 164 | 373 → 364 | 148 → 148 | 0 → 0 | — | 105 → 105 |
| Vue core | warm | 10 | 1229 → 897 | 1701 → 1046 | 2888 → 2128 | 1093 → 760 | 217 → 203 | 343 → 313 | 760 → 442 |
| Vue core | cold | 10 | 1206 → 999 | 1261 → 1032 | 3029 → 2454 | 1088 → 887 | 731 → 716 | — | 402 → 445 |
| Query | warm | 10 | 1691 → 1649 | 1992 → 1769 | 4192 → 4006 | 1188 → 1069 | 766 → 783 | 315 → 332 | 718 → 609 |
| Query | cold | 10 | 1785 → 1750 | 1970 → 1819 | 4469 → 4306 | 1253 → 1116 | 1327 → 1293 | — | 619 → 657 |
| Vue core | repeat warm | 10 | 1494 → 1103 | 1870 → 1288 | 3468 → 2682 | 1294 → 960 | 227 → 241 | 379 → 392 | 619 → 548 |
| Query | repeat warm | 10 | 2386 → 2463 | 3391 → 4207 | 5422 → 5909 | 1521 → 1544 | 980 → 1049 | 294 → 288 | 750 → 914 |

Vue's warm median fell 27% and 26% in the two batches, with lower CPU
and p95 in both. It finished under 1 s in the first batch but not the
second. Its cold median fell 207 ms while peak memory rose 43 MiB.
Query missed 1.5 s in both batches. Its first warm median fell 42 ms,
but the repeat took 77 ms longer with 487 ms more CPU, 816 ms higher
p95 and 164 MiB more peak memory. The 250-script mixed control regressed
14 ms warm. Neither the Query nor the control timings show a consistent
speedup.

### Where the parsing went

Separate profiles used the same `--time` wrapper and helper content checks
as above. The helper can now return verified constructor lines or rule out
a match when `Function` occurs inside a longer name in literal text. On
Vue it handled 18 additional scripts, including 11 with matches. On Query
it ruled out nine more with no matches. Every removed target was previously
parsed. No new targets or parses appeared. The 280 timed jobs and 20
profiles produced byte-identical JSON and SARIF across builds per input.

Medians of five one-shot profiles per input and build. Script parse time
sums parallel tasks. CPU, wall time and maximum RSS are per process, not
for the whole container.

| Input | Helper files | Scripts Opengrep parsed | Opengrep parse ms | Opengrep CPU ms | Opengrep wall ms | Opengrep max RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Vue core | 105 → 119 | 47 → 29 | 1612 → 862 | 1461 → 828 | 942 → 605 | 316 → 274 |
| Query | 156 → 156 | 41 → 32 | 591 → 144 | 716 → 504 | 972 → 808 | 245 → 216 |

The helper used 167 → 212 ms CPU, 127 → 201 ms wall and 17 → 21 MiB
peak RSS on Vue. On Query it used 329 → 317 ms CPU, 277 → 301 ms wall
and 29 MiB peak RSS on both builds. The reduction in Query's summed
parse time did not translate into a reliable end-to-end gain.

## Opengrep prefilter anchors

Adding 30 JavaScript and TypeScript policies (#78) raised Opengrep from
1.0–1.3 to 7.0–9.7 s per warm job on the 8,192-file synthetic history
root. Query's one-shot `sast` stage went from 3.7 s on 14 December to 13.7 s.
The files weren't matched: `opengrep --core -prefilter_of_rules` showed
that the nine request-taint policies kept only sink words such as `query`,
`send` or `end`, so 1,864 of Query's 2,344 JavaScript and TypeScript files
passed some policy's prefilter. Whole-file anchors on request sources,
logged secrets and `Function` reduce that to 562 by the same evaluation.
Splitting the taint policies into a second Opengrep run over files with
request words was slower on Query (13.4 against 11.9 s): parsing and the
other policies dominate once a file is read.

Same pinned image and snapshots, two CPUs, 2–3 GiB, no network, on a
shared host with load average 7–17. Opengrep CPU is the median of six
interleaved runs of the JavaScript policies alone; jobs are warm
`bundles.py` medians in ms with CPU seconds per job.

| Input | Before | After |
| --- | ---: | ---: |
| Query, Opengrep CPU | 29.4 s | 23.1 s |
| History root, Opengrep CPU | 11.6 s | 6.3 s |
| History root, warm job (5 jobs, two pairs) | 8740 / 13126 ms, 15.1 / 20.5 CPU | 5468 / 7617 ms, 9.1 / 11.8 CPU |
| Tiny web, warm job (20 jobs, four pairs) | 503 / 332 / 374 / 402 ms | 387 / 308 / 408 / 373 ms |
| Juice Shop, `sast` stage (two scans) | 8.9 / 9.1 s | 7.5 / 7.8 s |

Results were identical across the repository fixtures, the Query snapshot,
Juice Shop (73 findings with fingerprints) and an edge file with escaped
identifiers, comments inside decorators and after `new`, and files holding a
single match. Anchors placed in the same block as a bare `pattern: $P`
selector lost decorator matches, which [anchors.ts](sast/javascript/anchors.ts)
now covers. It fails if the decorator anchor stops allowing comments or
the secret or `Function` anchor starts at its word instead of `\A`. Tiny service and web jobs moved within noise.

### Java, Kotlin and Python

`python-legacy-tls-default`, `java-open-redirect`, `kotlin-path-traversal`
and `kotlin-open-redirect` had no prefilter, so every Python, Java and
Kotlin file was parsed; the Java and Kotlin taint policies also dropped
their source side because Spring and JAX-RS parameter annotations are
matched by metavariable regex. Anchors on the protocol constants and the
annotation names reduced the files that pass some policy's prefilter, by
the same evaluation, on pinned snapshots (tarballs, no history):

| Snapshot | Language | Files | Before | After |
| --- | --- | ---: | ---: | ---: |
| android/nowinandroid@2982e63c | Kotlin | 350 | 350 | 56 |
| halo-dev/halo@5d7a825c | Java | 1,498 | 1,498 | 460 |
| netbox-community/netbox@006e26d5 | Python | 1,310 | 1,310 | 841 |

The `sast` stage of `paikata scan` (two CPUs, 3 GiB, offline, shared host
with load average 5–8; medians of two interleaved pairs of three scans,
then one scan each) took 1.6–2.2 → 1.0–1.25 s on NowInAndroid and
8.3–10.0 → 7.5–8.4 s on Halo, where TypeScript dominates. NetBox stayed at
7.1–7.7 s with both: Python parsing is cheap next to matching. Findings and fingerprints were identical on all three,
on the repository fixtures, on edge files with qualified and commented
annotations, and in every held-out suite of `tests/sast_heldout.py`
(byte-identical output). Opengrep reported fewer parse errors on
NowInAndroid (8 → 6) and Halo (11 → 10), all in files that no policy could
match; both scans stay incomplete on the remaining errors.

At this point C#, PHP and Ruby still parsed every file. Their unfiltered policies
(`csharp-hardcoded-secret`, `csharp-cors-any-origin-credentials`,
`php-tls-verification-disabled`) match string contents, which constant
folding can assemble from pieces, and `ruby-command-injection` matches
backtick commands and built strings. Anchors on Python's FastAPI and Lambda
sources would skip 14 more of NetBox's 1,310 files, so they were left out.


## Native JavaScript taint policies

The ten JavaScript and TypeScript taint policies (the nine request-taint
`node-*` policies and `dom-xss`) took about 31 of Outline's 37 Opengrep CPU
seconds, and Koa's `ctx` let 1,500 of its 2,629 files through their
prefilters. [The former taint pass](https://github.com/Mokto/paikata/blob/052d356f9eb8be93dda61f4c80e2a4f5e11ab719/engine/src/scanners/opengrep/javascript/taint.rs)
now evaluates them in Rust, in one pass per file, on the tree-sitter parse
and repairs that dependency reachability uses. The other policies stay in
Opengrep. Their rules.yaml definitions remain the reference: a scanned file
that the native pass can't parse without errors or finish within its work
budget gets them from Opengrep, together with any parse errors and repairs.
Only files in Opengrep's `paths.scanned` keep native matches, so its ignore
list, size limit and language selection decide the files. A root
`.semgrepignore` or `.opengrepignore` keeps the policies in Opengrep.

The engine follows Opengrep 2.1's semantics, read from probe files run
through both. Those include taint inside a sanitizer's argument range,
callback results of method calls, writes from callbacks passed as
arguments, field-sensitive assignments, `this` fields across methods,
`typeof` side effects for NoSQL, and imports that apply only to the code
after them in the same block. They also include alias resolution, the
arguments of a source call, `?.` (which no member pattern matches),
branches that end in `return` or `throw`, and the lone callback of
`find`-style methods. `matches_opengrep_taint_semantics` and
`exits_and_lone_callbacks_follow_opengrep` keep files whose expected lines
came from Opengrep. A digest test fails when the matching part of one of
these policies changes: update the engine, repeat the comparison below,
then the digest.

Comparison with the image of `8fb9deb`, both on the same snapshots. The
policies alone over 14 trees found 153 matches in both. The trees were the
fixtures, Outline (above), Excalidraw `0d012180`, Vite `c88b7c42`, Koel
`071385a7`, Halo `5d7a825c`, Mastodon `ddd10dbb`, Juice Shop v20.5.0,
NodeGoat `c5cb68a7`, DVNA `9ba473ad`, DVWS-node `4221c04f`, vulnerable-node
`d68f2a3c`, Express `43fca52d` and Nest `06394bbc`. On the same trees,
`paikata scan`'s 978 `sast` findings, their fingerprints, SARIF results,
failed scopes and diagnostics were identical in order. The fixtures (also in
worker mode), `tests/sast_heldout.py` (byte-identical) and
`tests/docker-parity.sh` passed too. Only the 2 malformed fixtures and 24
Juice Shop code-fix snippets that Opengrep also rejects fell back.

A broader probe policy, the same sources with a sink at every call's first
argument, shows where the engine could still diverge on a real sink. Over
ten of the trees, 717 matches agreed, 48 were native only and 24 Opengrep
only. They sit mostly in and around callbacks, `delete` operands and a few
functions taking a request context. None is at a sink of the real policies
on these trees, and the probe policy is not part of the scanner.

Warm `bundles.py` jobs, five per row, interleaved, 2 CPUs, 2 GiB, no
network, shared host with load average 5–6 (rough). Times are medians.

| Input | Job s | `sast` stage s | Job CPU s |
| --- | ---: | ---: | ---: |
| Outline, before | 12.69 | 12.51 | 23.5 |
| Outline, after | 4.67 | 4.51 | 8.9 |
| History root, before | 4.60 | 3.76 | 8.3 |
| History root, after | 3.88 | 3.03 | 7.0 |
| Service, before | 0.190 | 0.130 | 0.355 |
| Service, after | 0.193 | 0.133 | 0.362 |

The service moved within noise: an earlier pair showed +17 ms at the median
and a lower p95. Outline's cgroup peak, including file cache, varied between
runs: 550–691 MiB before and 561–898 MiB after, in four runs each. The
native pass itself peaked at 19 MiB RSS on Outline with one thread. A tree
whose JavaScript fails to parse natively starts Opengrep a second time for
those files.

## All 36 JavaScript and TypeScript policies

The [JavaScript provider at the time](https://github.com/Mokto/paikata/blob/052d356f9eb8be93dda61f4c80e2a4f5e11ab719/engine/src/scanners/opengrep/javascript.rs)
now selects JS/TS targets and shares one parse between the structural and
taint checks. It leaves files to Opengrep when the parse, literal flow,
matching scope or analysis budget is uncertain. Custom ignores, oversized
files and uncertain shebang targeting keep Opengrep's target selection. A
syntax error still takes the existing Opengrep recovery path; it does not
become a clean check. A cheap syntax check for possible sources and sinks
avoids running the taint evaluator on files that cannot reach a sink.

The 26 remaining policies took 2.45 s of Opengrep core wall time on a
second Outline snapshot (`df653dd`), with two CPUs and 2 GiB. Individual
runs ranked CORS (0.875 s), JWT `none` (0.662 s), insecure random (0.610 s)
and sensitive logging (0.506 s) highest. Those times are not additive:
removing the four plus weak hash and JWT hardcoded secret from the combined
run saved about 1.17 s of core time. A follow-up single-threaded local
profile of the 2,601 Outline targets timed reads, parsing, structural
checks and taint separately. Reusing the traversal's scope stack and
reading each object's fields once cut median structural time from 825 to
553 ms (eight warmed runs per build). Parse time was 793–907 ms across
the two medians and was unchanged by design. Reusing parser instances in
a separate trial did not produce a repeatable gain. The provider still
parses clean files to preserve syntax coverage.

### Parity and the broad taint probe

Opengrep 2.1 and Rust matched policy IDs and byte ranges on 11,627 files
across the pinned panel above and two additional trees: tRPC `5f78df5`
and Hono `aa9467b`. The comparison left 103 files to Opengrep, all because
Tree-sitter rejected the syntax, and set aside 28 with reference parser
errors. No compared file fell back for ambiguity or budget. Outline
completed all 2,601 JS/TS files natively. Full Outline still needed one
Opengrep call for other languages. The JS/TS-only Outline snapshot and
tiny job needed none. Excalidraw's TypeScript setup file needed one
fallback call. The synthetic shadowing control falls back because
Opengrep can propagate a constant past a standalone block.

Full-report comparisons check ordering, occurrence fingerprints and SARIF,
not just the policy counts. Outline, Excalidraw's JS/TS snapshot, the tiny
job, and the fixture reports were byte-identical to the previous scanner.
Two differences from the previous scanner matched the all-Opengrep
reference: tRPC reports the path sink inside a callback and no XSS on the
imported file-read result; Hono retains a parser diagnostic for
`src/types.ts`. A changed ordinal for a later tRPC path finding follows
Opengrep's ordering. Against the full Opengrep run, Hono's JSON and SARIF
were identical. tRPC's SAST findings, SARIF results and diagnostics
matched; non-SAST findings differed and are outside the byte-range panel.
A failed Opengrep process or a timed-out fallback keeps completed native
matches without marking the SAST scope complete.

The diagnostic `$F($X, ...)` probe is broader than any shipped policy. On
a fresh run over ten pinned trees, the previous evaluator agreed on 729
file/line pairs, produced 49 native-only and missed 29 Opengrep pairs.
The callback changes closed two misses. Four more were `delete` operands:
Opengrep treats the operator as a call for this probe. Teaching the probe
runner, not the production scanner, to count those operands reproduced
**72 discrepancies**: 49 native-only and 23 Opengrep-only, with 735 pairs
in agreement. Shipped rules have no `delete` sink. Controls verify that
deleting a property neither clears its existing taint nor creates a new
source. Other probe differences remain in callbacks and contextual
function summaries. The regression corpus checks captured writes, array
and call-expression receivers, request-context copies, imported sanitizers
and parenthesized sources and sinks against the actual policies.

### Warm bundle measurements

`tests/bundles.py --mode warm --repeat 3`, two batches per build and
input (six jobs). Runs interleaved baseline, initial port, tuned port,
tuned port, initial port, baseline. Baseline was `3bb7ede`, with Opengrep
2.1. All runs used the same two pinned CPUs and 2 GiB on a shared Linux
arm64 host, offline, with identical snapshots. Inputs were single-commit
bundles: full Outline `805537b`, the JS/TS targets Opengrep selected from
that snapshot and Excalidraw `0d01218`, and one synthetic JS file. All
jobs completed. Times are medians of batch medians; cgroup peak includes
file cache and is a range across the two batches, not process RSS.

| Input | Job wall s, baseline → tuned | SAST wall s, baseline → tuned | Job CPU s, baseline → tuned | Cgroup peak MiB, baseline → tuned |
| --- | ---: | ---: | ---: | ---: |
| Outline, full tree | 10.08 → 5.71 | 9.84 → 4.26 | 9.95 → 5.68 | 620–626 → 524–645 |
| Outline, JS/TS | 7.84 → 2.63 | 7.67 → 2.45 | 7.71 → 2.60 | 386–493 → 307–320 |
| Excalidraw, JS/TS | 3.57 → 1.22 | 3.47 → 1.13 | 3.42 → 1.20 | 361–389 → 239–252 |
| Tiny | 0.262 → 0.215 | 0.216 → 0.007 | 0.232 → 0.170 | 203–236 → 179–216 |

Outline SAST was 2.3× faster on the full tree and 3.1× on JS/TS, short
of 5×. An earlier unpinned run of the initial port measured 2.6× and 3.3×;
its wall times are not comparable with the pinned-core runs. Against the
initial port within the pinned run, tuning reduced SAST wall time by 7%
on full Outline, 2% on JS/TS-only Outline and 10% on Excalidraw. Tiny SAST
rose from 5.8 to 6.9 ms, with essentially unchanged job wall and CPU time.
The tuned full-tree anonymous cgroup sample fell from 531 to 474 MiB
versus baseline, even though its peak including cache was higher in one
batch. Worker startup per batch ranged from 0.30 to 0.53 s and is not
included in job latency. These samples do not measure full-history costs
or production capacity.

### Oxc screening for JavaScript and TypeScript

Compared with `eb44911` on a shared Linux arm64 host. The bounded Oxc
parse ruled out all 36 policies on 2,187 of 2,601 Outline JS/TS files
(8.08 of 12.28 MB) and 231 of 282 Jasmine JS files (0.80 of 1.84 MB).
The other files kept the existing evaluator. The screen does not change
target selection or npm reachability.

`tests/native-parity.sh` compared 5,971 files across 15 source trees
against Opengrep 2.1: 217 matching ranges and no differences. It excluded
13 files left to the tool and 11 with tool errors. Inputs were Outline
`805537b`, Jasmine `ae32926`, Excalidraw `0d01218`, Vue `c38f697`, Leaflet
`2ffcca6`, Axios `08b84b5`, Express Local Library `a95e1e0`, Marked
`763f729`, Mocha `43c3157`, nyc `41f4476`, Hono `aa9467b`, tRPC `5f78df5`,
Fastify `87b14fe`, Ky `1feef4d` and Redux `82edd72`. Separately, Opengrep
reported errors on three synthetic corpus files in the combined run.
Rerunning the corpus alone compared all 222 files and 4,312 ranges without
errors or differences. Worker JSON and SARIF matched byte for byte on
all timed inputs, Excalidraw and Express Local Library, plus five partial
controls (Fastify, Hono, Ky, Redux, tRPC). Partial jobs are not timed.

The release `parity` example timed the native providers alone on the
source subsets below, nine runs per build, two CPUs and 2 GiB. Median
wall times went from 140 to 110 ms on JS, 550 to 260 ms on TS and 740 to
350 ms on JS/TS. No files needed fallback. The slowest JS/TS run with Oxc
took 910 ms. These measurements exclude the rest of the scanner.

Warm offline worker jobs used the same single-commit bundles and read-only
advisory snapshots, 2 GiB, and matching CPU quotas and worker budgets.
Three batches of three jobs per row and build, alternating build order at
two CPUs. The four-CPU runs used Oxc only. Times in ms are medians of batch
medians. Startup (247–364 ms) is separate. Memory in MiB is the median of
batch peaks: sampled job process RSS, then cgroup peak including helpers
and file cache. The TS subset has 2,515 TS/TSX/MTS files. JS/TS adds 86
JS/MJS files. Only the full Outline row includes manifests and other languages.

| Input | CPUs | SAST wall | Job wall | Job CPU | RSS | Cgroup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Jasmine JS | 2 | 172 → 122 | 218 → 212 | 450 → 392 | 21 → 22 | 191 → 219 |
| Outline TS | 2 | 974 → 611 | 1,117 → 823 | 2,114 → 1,535 | 29 → 32 | 254 → 263 |
| Outline JS/TS | 2 | 971 → 571 | 1,119 → 797 | 2,074 → 1,462 | 29 → 32 | 253 → 267 |
| Full Outline | 2 | 1,841 → 1,666 | 3,202 → 2,778 | 5,260 → 4,428 | 61 → 63 | 595 → 499 |
| Jasmine JS | 4 | 72 | 158 | 405 | 27 | 223 |
| Outline TS | 4 | 216 | 492 | 1,572 | 39 | 282 |
| Outline JS/TS | 4 | 219 | 499 | 1,569 | 40 | 269 |

The two-CPU worker still missed 500 ms on TypeScript. SAST competes with
history and working-tree secret scanning for the same CPU budget. At four
CPUs all three subsets finished below 500 ms at the median, but the slowest
TS and JS/TS jobs both took 521 ms. These are not full-history measurements
or a latency guarantee.

## Python SQL prefilter

The first iteration (`7951051`) only ruled out files for SQL. The
[shared provider](#shared-python-analysis) below supersedes it.

Opengrep 2.1's `python-sql-injection` prefilter admits substrings such as
`text` in `context`. On NetBox `006e26d5`, 638 of 1,104 scanned Python files
contained a sink substring. The Rust provider checks the Python syntax of
these candidates and leaves 36 files to Opengrep, including all five SQL
matches. It never emits a finding. Aliased imports, parenthesized calls and
ambiguous parses stay with Opengrep. A second invocation cost 54 ms on a
one-file SQL job in an initial five-job warm sample, so single-job trees
keep SQL in the main invocation.

Compared with `269808a`, the 14 trees above (now 1,008 SAST findings),
NetBox (86) and synthetic edge cases (11) had identical SAST records,
fingerprints, SARIF results, failed scopes and diagnostics in order. The
full NetBox snapshot had a SAST resource-limit failure on both builds. Its
JSON and SARIF were byte-identical; its timings are excluded below.

`tests/bundles.py`, offline, two CPUs, 2 GiB, same snapshots, shared host
(load average 5–7, rough). Single-commit bundles: just the 1,104 Python
files Opengrep scanned on that snapshot, and one synthetic Python file
with a SQL match. All jobs completed. Each pair is a batch median before
and after, in seconds. Job wall excludes worker startup (0.25–0.42 s).

| Input and mode | Jobs per build | SAST wall | Job wall | Job CPU |
| --- | ---: | ---: | ---: | ---: |
| Python warm, before first | 3 | 5.308 → 4.477 | 5.404 → 4.581 | 9.980 → 8.149 |
| Python warm, after first | 3 | 4.913 → 4.477 | 5.013 → 4.573 | 9.276 → 8.250 |
| Python cold | 2 | 5.005 → 4.787 | 5.100 → 4.897 | 9.449 → 8.869 |
| Python warm after cold | 2 | 5.116 → 5.160 | 5.196 → 5.249 | 9.650 → 9.456 |
| Tiny cold, two pairs | 2 × 15 | 0.120 → 0.104 / 0.114 → 0.131 | 0.156 → 0.153 / 0.155 → 0.155 | 0.280 → 0.254 / 0.272 → 0.303 |
| Tiny warm, two pairs | 2 × 15 | 0.102 → 0.081 / 0.115 → 0.142 | 0.125 → 0.107 / 0.157 → 0.183 | 0.259 → 0.245 / 0.279 → 0.324 |

Across the three Python containers per build, cgroup peak including file
cache was 320–345 → 325–348 MiB; sampled anonymous peak was 299–303 →
291–320 MiB. On the tiny runs these were 703–704 → 191–227 MiB and
178–186 → 174–191 MiB respectively. These are container peaks, not process
RSS. The tiny runs use the same one-invocation path; the timings vary in
both directions.

## Shared Python analysis

The six-policy version (`4d354e6`) shared a syntax walk across five request-taint
policies and sensitive logging. The [full provider](#all-python-policies)
supersedes it. Both can resolve direct request fields, subscripts and
`get` calls through consecutive local assignments in plain functions. It
checks simple logging arguments and f-string interpolations by name, not
by taint. An unresolved candidate, including flows through guards, helpers
or aliased sinks, sends the whole file back to Opengrep. A file without
request sources still needs the SQL formatting and logging checks.

On the same 1,104-file Python bundle, Rust completed 1,036 files. Opengrep
handled the other 68, including all 20 matches of these six policies. The
speedup here comes from avoiding unnecessary work, not from resolving
those positive flows in Rust. `tests/native-parity.sh` matched the
[recorded corpus](../engine/tests/python/) and a separate synthetic matrix
of 1,152 native matches (16 call forms × 24 fields × 3 access forms, each
through two assignments). The 1,105 SAST records across the 14 trees,
NetBox and edge cases matched `269808a` in order, as did their SARIF,
failed scopes and diagnostics. Held-out scores were byte-identical. Full
NetBox still hit its SAST resource limit and is excluded from timings.

`tests/bundles.py` on the same single-commit bundles, offline, two CPUs,
2 GiB, shared host (load average 5–7, rough). Three interleaved batches of
three complete warm jobs per build, rotating which ran first. Seconds are
medians of batch medians; job wall excludes worker startup (0.25–0.41 s).
Memory ranges are per container, not process RSS. Total peak includes file
cache; anonymous memory is sampled.

| Python build | SAST wall s | Job wall s | Job CPU s | Peak MiB | Anonymous MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| `269808a` | 4.967 | 5.061 | 9.500 | 307–850 | 288–322 |
| SQL only `7951051` | 4.493 | 4.605 | 8.174 | 338–341 | 299–316 |
| Six policies | 3.718 | 3.795 | 6.861 | 340–357 | 319–330 |

On the one-file bundle (same order, nine jobs per batch), job wall rose
from 107 ms on `269808a` and 108 ms on SQL only to 155 ms. CPU was
242 / 242 / 254 ms respectively. Two longer batches of 33 jobs per build
in opposite order gave 107 / 107–108 / 107–116 ms job wall and
241 / 234–238 / 239–248 ms CPU. The one-file job still makes one Opengrep
call. Neither the short-run regression nor its size was consistent across
batch sizes.

## All Python policies

The first full provider (`2492938`) checks all 45 policies in one Rust pass.
The [view-method measurements](#python-view-methods) below supersede these
results. Opengrep selects Python targets in parallel without running the
original rules on every file.
Of the 1,104 Python files, Rust completed 1,015 (11 unsafe-markup findings).
The other 89 went back to Opengrep for all Python rules, yielding the other
57 findings. The earlier six-policy version delegated fewer files because it
had fewer checks to resolve. All 20 taint matches here still need Opengrep.

Same single-commit NetBox Python-only bundle, offline snapshots, two CPUs,
2 GiB and rotating order. Rough local `tests/bundles.py` measurements on a
shared host (load average 4–6). Each row is the median of three batch medians,
three complete warm jobs per batch. Job wall excludes worker startup
(0.26–0.30 s). Memory ranges are container peaks across batches, not process
RSS. Cgroup peak includes file cache; anonymous memory is sampled.

| Build | SAST wall s | Job wall s | Job CPU s | Cgroup peak MiB | Anonymous MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Main `269808a` | 4.789 | 4.891 | 9.079 | 320–322 | 290–303 |
| Six policies `4d354e6` | 3.705 | 3.779 | 6.760 | 335–344 | 309–313 |
| All 45 | 2.418 | 2.496 | 4.299 | 296–792 | 263–284 |

On the one-file bundle (three batches of 17 complete jobs per build), job
wall was 108 / 108 / 107 ms and CPU was 240 / 239 / 244 ms respectively.
SAST took 91 / 95 / 95 ms. The candidate had a higher worst batch p95
(178 vs 164 ms on main); the one-file path still uses one Opengrep run.

In a separate instrumented build, five complete warm jobs gave a median
0.675 s for native analysis and 0.384 s for overlapping target selection.
Fallback and merging took another 1.850 s of the 2.485 s SAST median. The
separate medians need not sum to the total. Parsing used 0.380 CPU seconds
of the native threads' 0.555. This bundle has no PyPI reachability work, so
these times do not measure syntax tree reuse.

All 1,105 ordered SAST records, SARIF results, failed scopes and diagnostics
matched main across the same 14 trees, NetBox and edge cases. The Python and
one-file bundles, full NetBox, the 1,152-flow matrix, 790 additional development
cases and a synthetic PyPI package-call fixture had byte-identical JSON and
SARIF. Full NetBox remained incomplete and is excluded from the timing table.
The [recorded corpus](../engine/tests/python/) at that revision had 46 native
matches covering all 45 rules. Held-out scorecards were unchanged.

## Python view methods

View-method tracing (`f48c2fe`) resolved 14 more files: 1,029 of 1,104 files
and 23 of 68 findings (19 unsafe markup, four open redirects). Opengrep
handled the other 75 files and 45 findings, including 16 of 20 taint findings.
The two most expensive fallback files moved to Rust. The [view fixture](../engine/tests/python/views.py)
checks the same kinds of flows through fields, calls and formatted strings,
plus escapes, overwrites and a source-free helper.

Fresh local comparison on the same single-commit Python bundle, offline
snapshots, two CPUs and 2 GiB. Three rotating batches of three complete warm
jobs per build, median of batch medians. Rough results on a shared host
(load average 4–5). Startup was 0.26–0.30 s, outside job wall time. Memory
ranges are per container across batches, including file cache in the cgroup
peak. Anonymous memory is sampled, not process RSS.

| Build | SAST wall s | Job wall s | Job CPU s | Cgroup peak MiB | Anonymous MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Main `269808a` | 4.754 | 4.866 | 9.057 | 311–697 | 289–296 |
| First full provider `2492938` | 2.357 | 2.469 | 4.181 | 325–336 | 301–310 |
| View methods | 1.591 | 1.708 | 2.955 | 282–321 | 267–268 |

On the one-file bundle (three batches of 17 complete warm jobs per build),
median wall time was 112 / 113 / 111 ms, CPU 243 / 239 / 240 ms and the
worst batch p95 wall 172 / 173 / 173 ms. Sampled anonymous peaks were
193–200 / 190–206 / 180–221 MiB. No clear small-job speedup.

Five separate complete instrumented jobs put native analysis at 0.605 s wall
(0.508 CPU seconds, including 0.346 parsing) and overlapping target selection
at 0.371 s wall. Fallback and merging still took 0.988 s of the 1.600 s SAST
median. Instrumented and ordinary hosted runs produced byte-identical JSON
and SARIF. The subsecond target remains unmet.

All 1,105 ordered SAST records, failed scopes, diagnostics and SARIF results
matched main on the same trees. JSON and SARIF matched byte for byte on the
previous eight inputs and five additional synthetic development sets (1,031
files, 663 completed natively). These include ambiguous branch, mutation,
caller and overwrite cases that must go back to Opengrep. Full NetBox remained
incomplete and was not timed. The recorded corpus covered 52 native matches
and the held-out scorecards were unchanged.

## Python expressions

Rust now completes 1,070 of the 1,104 Python files. Distinguishing Django
imports, receiver expressions, literal arguments and formatted logging calls
from ambiguous cases cut fallback from 75 files to 34. Rust reports 29 unsafe
markup findings and four open redirects. Opengrep reports the other 35
findings, including 16 of 20 taint findings. Its nonmatching Python selector
now checks only the start of the file instead of trying every position.

Same single-commit NetBox Python bundle, offline snapshots, two CPUs, 2 GiB.
Rough timings on a shared host (load average 4–6). Each row is the median of
three rotating batch medians, three complete warm jobs per batch. Job wall
excludes worker startup (0.25–0.30 s). Memory ranges span the three containers
per build. Cgroup peaks include file cache; anonymous peaks are sampled.
Neither measures process RSS.

| Build | SAST wall s | Job wall s | Job CPU s | Cgroup peak MiB | Anonymous MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Main `269808a` | 4.752 | 4.858 | 8.951 | 308–574 | 291–303 |
| View methods `f48c2fe` | 1.590 | 1.685 | 2.919 | 278–295 | 245–262 |
| Expressions | 1.108 | 1.211 | 2.079 | 284–766 | 237–249 |

On the one-file bundle (three batches of 17 complete warm jobs per build),
median job wall was 111 / 111 / 112 ms, CPU 235 / 236 / 236 ms and worst
batch p95 wall 173 / 173 / 172 ms. Cgroup peaks were 199–216 / 195–217 /
210–218 MiB and sampled anonymous peaks 172–184 / 170–201 / 196–211 MiB.
There was no small-job speedup.

Five separate complete instrumented jobs gave a median 1.130 s SAST wall,
still above the subsecond target. Native analysis took 0.541 s wall (0.478 CPU
seconds, 0.339 parsing), overlapping 0.219 s of target selection. Fallback
and merging took another 0.573 s. This bundle has no PyPI reachability work.

Against main, all 1,105 ordered SAST records, failed scopes, diagnostics and
SARIF results matched on the same 16 trees. JSON and SARIF were byte-identical
on the previous 13 inputs plus three development sets (1,148 files, 664
completed natively). Full NetBox remained incomplete and is excluded from
timings. The new cases exposed one false positive in `f48c2fe`: Python's
`False` is not a match for the HSTS policy's literal `0` in Opengrep. The
[recorded corpus](../engine/tests/python/) now checks that distinction and
57 native matches. Held-out scorecards were byte-identical to main.

## Python fallback batches

The same 34 files still need Opengrep. Ten now run together with four
original rules (SQL injection, path traversal, open redirect and reflected
XSS) instead of all 45. The provider finished every other check on those
files without a match. The batch includes rules with positive flows as well
as unresolved ones: a file gets its findings from one engine, not both. The
remaining 24 files still get all 45 rules. The two processes share the job
budget. The scanner keeps a single fallback run if it cannot form two
roughly balanced batches, and uses one job for Python-only target selection.

On the single-commit NetBox Python bundle the three SAST batch medians were
0.996, 0.964 and 0.990 s. All three are below a second, but the margin is
small and the whole job took longer. Rough local results on a shared host
(load average 4–7), offline, two CPUs, 2 GiB. Three rotating batches of five
complete warm jobs per build, median of batch medians. Worker startup
(0.25–0.31 s) is outside job wall time. Memory ranges are container peaks
across batches, not process RSS. Cgroup peaks include file cache; sampled
anonymous peaks increased compared with `a07a64a`.

| Build | SAST wall s | Job wall s | Job CPU s | Cgroup peak MiB | Anonymous MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Main `269808a` | 4.754 | 4.833 | 8.943 | 312–571 | 288–293 |
| Expressions `a07a64a` | 1.116 | 1.223 | 2.088 | 283–292 | 244–255 |
| Fallback batches | 0.990 | 1.082 | 2.032 | 309–807 | 264–285 |

On the one-file bundle (three batches of 17 complete warm jobs per build),
median job wall was 111 / 108 / 112 ms, CPU 237 / 238 / 237 ms and worst
batch p95 wall 171 / 171 / 173 ms. Cgroup peaks were 216–288 / 207–214 /
200–220 MiB and sampled anonymous peaks 178–199 / 192–206 / 178–206 MiB.
This path still makes one Opengrep call; no small-job speedup.

Seven separate complete instrumented jobs gave a median 0.985 s SAST wall.
Native analysis took 0.538 s wall (0.469 CPU seconds, 0.338 parsing),
overlapping 0.236 s of target selection. Fallback and merging took 0.450 s.
This bundle has no PyPI reachability work.

A separate development check paired 710 synthetic flow cases with 710
ambiguous import controls across 30 trees, padding them with comments to
exercise the split. All 30 used both batches. Opengrep received 708 files
in reduced batches. JSON and SARIF were byte-identical to main, with 437
SAST findings and no failed SAST scopes. These are not held-out scores.

A probe confirmed one 34-file fallback at one CPU and the 10/24 split at
two and four CPUs, with byte-identical JSON and SARIF in each case. The
instrumented and ordinary hosted runs also matched. All 1,105 SAST records,
failed scopes, diagnostics and SARIF results matched main in order on the
same 16 trees. Full reports matched byte for byte on the 16 comparison
inputs, including full NetBox, which remained incomplete and was not timed.

## Native Python target selection

On the same single-commit NetBox Python bundle, Rust selected all 1,104
files and completed 1,095, up from 1,070 at `7827acd`. The selector process
is gone. At two and four CPUs, Opengrep checked six files with all 45 rules
and three with the redirect and reflected XSS rules. At one CPU it checked
all nine together. The one-file bundle needed no Opengrep process. This
is not an Opengrep-free scanner: uncertain targeting, custom ignores and
unresolved checks still need the tool.

JSON and SARIF were byte-identical to main at each CPU setting and on 22
comparison inputs. That includes six new development sets covering argument
binding, request sources, SQL, markup and flow controls. A separate target
selection check matched all 187 findings. The selector kept the oversized
file diagnostic above 1,000,000 bytes. All 1,105 ordered SAST findings,
failed scopes, diagnostics and SARIF results matched on the 16-tree corpus.
The held-out scorecards were byte-identical. Full NetBox remained incomplete
and is excluded from timings.

Rough local results on a shared host (load average 5–8), offline snapshots,
two CPUs and 2 GiB. Three rotating batches of five complete warm jobs per
build, median of batch medians. Worker startup (0.26–0.33 s) is separate.
Memory ranges are batch cgroup peaks including file cache and sampled
anonymous peaks, not process RSS. The highest cgroup peak increased from
322 to 454 MiB versus the previous build.

| Build | SAST wall s | Job wall s | Job CPU s | Cgroup peak MiB | Anonymous MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Main `269808a` | 4.695 | 4.806 | 8.953 | 310–557 | 287–304 |
| Fallback batches `7827acd` | 0.974 | 1.067 | 2.030 | 305–322 | 271–287 |
| Native selection | 0.815 | 0.911 | 1.719 | 312–454 | 256–280 |

The three native-selection job medians were 0.929, 0.911 and 0.897 s. In
seven separate complete instrumented jobs, median SAST wall was 0.769 s:
0.464 s for native analysis (0.458 CPU seconds, 0.327 parsing) and 0.290 s
for fallback and merging. This bundle has no PyPI reachability work.

On the one-file bundle (three batches of 17 complete warm jobs per build,
same build order as the table), SAST fell from 103 / 85 to 1.3 ms. Job
wall was 135 / 107 / 106 ms and CPU 249 / 236 / 164 ms. Removing the last
Opengrep process saved CPU but barely changed wall time versus `7827acd`.
Cgroup peaks were 198–460 / 199–221 / 184–213 MiB, sampled anonymous peaks
184–199 / 185–206 / 173–206 MiB.

## Python without fallback on the benchmark

On the single-commit NetBox Python snapshot, Rust finished all 45 policies
on all 1,104 files, up from 1,095 at `a277d94`. A wrapper around the actual
Opengrep executable recorded **zero calls** with one, two and four CPUs.
Each offline scan had 68 findings, no failed scopes and byte-identical JSON
and SARIF to main. The complete hosted bundle reports also matched. Full
NetBox still had incomplete scopes and is not included in the timings.

The nine files needed more than target selection. They included redirects
with conditional rewrites, an XSS finding in a dictionary returned by a view
helper, template fields and SQL built from loop variables. A conditional
write does not necessarily replace an earlier request value. Conversely,
taint on one dictionary field does not imply taint on every field. Rust
leaves uncertain cases to the original rules.

The 26 JSON/SARIF comparisons included four new development sets covering
5,103 synthetic variations. Rust completed 2,062 of those files and deferred
3,041. The complete scanner matched main on all four sets, including the
fallback results. All 1,105 ordered findings, failed scopes, diagnostics and
SARIF results also matched across the 16-tree SAST comparison. These are
regression checks, not independent estimates of detection accuracy. The
held-out scorecards were byte-identical to main.

Rough local results on a shared host (load average 2.8–3.2), offline,
two CPUs and 2 GiB. Three rotating batches of five complete warm jobs per
build, median of batch medians. Startup was 0.25–0.29 s, separate from job
latency. Memory ranges are cgroup peaks including file cache and sampled
anonymous peaks, not process RSS.

| Build | SAST wall s | Job wall s | Job CPU s | Cgroup peak MiB | Anonymous MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Main `269808a` | 4.642 | 4.725 | 8.763 | 304–339 | 283–304 |
| Native selection `a277d94` | 0.769 | 0.861 | 1.610 | 295–622 | 273–281 |
| All files native | 0.476 | 0.584 | 1.077 | 246–372 | 218–255 |

The three SAST medians were 476, 476 and 499 ms, not an upper bound on
individual jobs. In seven additional instrumented jobs SAST took 483 ms
wall. Parsing used 333 of 459 native CPU ms. Reusing the parser across
files did not consistently help in two seven-job trials, so each new parse
still gets a fresh parser. Traversal now reuses the tree cursor and retains
call targets. Its effect was small compared with eliminating fallback.

On the one-file bundle (three batches of 17 complete warm jobs per build,
same build order), SAST was 77 / 1.4 / 1.4 ms, wall 111 / 110 / 110 ms and
CPU 232 / 158 / 158 ms. Cgroup peaks were 200–206 / 183–207 / 177–192 MiB.
Sampled anonymous peaks were 175–191 / 160–170 / 153–177 MiB: the highest
sample increased by 7 MiB versus `a277d94`.

## Native C# policies

See [step 2: no C# fallback](#step-2-no-c-fallback) for end-to-end timings.

### Before step 2: file comparison and isolated timings

The reference is Opengrep 2.1.0 with the 33 C# rules from `rules.yaml`, run
with the scanner's flags (`--no-git-ignore --disable-nosem
--max-target-bytes=1000000`). No new policies. [The Rust test](../engine/tests/csharp.rs)
compares all 85 matches on the [annotated files](sast/csharp/) by rule and byte
range and rejects fallback; every policy matches at least once.

`engine/examples/parity` compared each tree with the Opengrep report, file by
file and by rule and byte range. Files with Opengrep errors are excluded.
"Left" counts files the native provider declined, including `.ashx` and
`.asmx` handlers, syntax errors and unresolved flows. The comparison predates
removal of the fallback. These files now leave SAST incomplete rather than
going to Opengrep. Every compared file matched exactly: no
native-only and no Opengrep-only findings. The first ten rows were used
during development; the last nine were cloned afterwards and first checked
before the fixes they prompted (primary-constructor bases,
collection `Add`, call resolution, ternary values, lambda sinks, named
tuples and interpolated focus ends), then again.

| Tree | Revision | Compared | Left | Matches |
| --- | --- | ---: | ---: | ---: |
| [fixtures](sast/csharp/) | | 9 | 0 | 85 |
| OWASP/WebGoat.NET | `e9603b9d5f` | 149 | 2 | 38 |
| dotnet/eShop | `f75cb1d7f5` | 497 | 0 | 6 |
| jbogard/ContosoUniversityDotNetCore-Pages | `abb4c08bd4` | 70 | 0 | 0 |
| jellyfin/jellyfin | `4ed6ac128a` | 1,941 | 21 | 13 |
| nopSolutions/nopCommerce | `ecfce2a680` | 3,668 | 17 | 21 |
| bitwarden/server | `416c90ae0a` | 4,917 | 24 | 2 |
| dnnsoftware/Dnn.Platform | `3c87236fc5` | 3,912 | 65 | 79 |
| OrchardCMS/OrchardCore | `892fe5b552` | 6,074 | 18 | 56 |
| NIST Juliet C# 1.3 | | 46,191 | 406 | 4,794 |
| appsecco/dvcsharp-api | `76c1de3c9d` | 23 | 1 | 5 |
| ardalis/CleanArchitecture | `8956739b6f` | 298 | 4 | 0 |
| btcpayserver/btcpayserver | `d77917cc4d` | 1,313 | 14 | 23 |
| ShareX/ShareX | `9a806cad31` | 1,412 | 66 | 9 |
| Squidex/squidex | `fc37ffd2ba` | 2,332 | 20 | 13 |
| smartstore/Smartstore | `19997477b0` | 3,205 | 30 | 36 |
| umbraco/Umbraco-CMS | `5e7ff547ce` | 6,259 | 34 | 35 |
| dotnet/aspnetcore | `22a1ca58d9` | 6,523 | 190 | 72 |
| abpframework/abp | `a01d51aab2` | 6,367 | 20 | 17 |

The provider declined 932 of 96,092 files (1.0%) after excluding 98 paths
with reference errors. This is not a measurement of complete scans. The
largest groups are files Tree-sitter does not parse cleanly, unresolved
constants (mostly Juliet's hard-coded credential cases), generic calls with
named tuple arguments in positions not modelled, and sink calls the provider
cannot classify.

Timing is indicative only: one run each on an Apple M5 Max (18 cores, 64 GiB)
under macOS. Opengrep ran in Docker (OrbStack, 18 CPUs, `--jobs 8`) over the
whole tree with only the C# rules; the native figure is the parity probe's
analysis of all native providers over the same tree with 18 threads, which
excludes report assembly and the former Opengrep fallback.

| Tree | Opengrep s | Native s |
| --- | ---: | ---: |
| btcpayserver | 18 | 0.18 |
| ShareX | 26 | 0.26 |
| squidex | 30 | 1.98 |
| Smartstore | 25 | 0.64 |
| Umbraco-CMS | 25 | 0.61 |
| aspnetcore | 33 | 0.48 |
| abp | 23 | 0.46 |

### Step 2: no C# fallback

Compared `b2197fc` (fallback enabled) with `40ed832` (native only) using
the same synthetic inputs. These are new measurements, not a rerun of the
19 trees above. The old table times the analysis stage alone and is not
a baseline for these jobs.

Build each revision's release binary from the Dockerfile's `build` stage
and run both in the same offline Linux arm64 scanner container. Apple M5
Max, OrbStack, two CPUs, 2 GiB with no swap, network disabled, Opengrep
2.1.0, same read-only Trivy and OSV snapshot (18 December 2026).
Each tree is a complete one-commit Git repository with files `C0.cs`
through `C{n-1}.cs`. Each file contains one line:
`namespace Sample; public sealed class C0 { public int Value { get; set; } }`
with the class number matching the file. No packages or findings.

Run `scan` on the working tree, `run --bundle` on a local full-history
bundle and `worker` with that same bundle. Enable metrics. Alternate build
order, discarding one warm-up per mode, input and build. Values are medians
of seven jobs **before / step 2**. Wall time includes report writes and
runs from process launch to exit or from sending the worker request to
receiving its reply. SAST time is part of wall time. Neither includes
image startup, fixture preparation or bundle creation.

CPU is the change in cgroup v2 `cpu.stat` usage, including helpers and the
driver. RSS is the largest individual process reported by Linux `wait4`,
not the sum of concurrent processes. Cgroup memory is the sampled job peak
including file cache (50 ms interval, so short spikes can be missed).
Both workers were resident in the same cgroup during the worker trials,
one idle. They were stopped before measuring the one-shot commands.
Worker startup to ready was 283 / 294 ms (one observation each), excluded
from job time. No per-request process RSS was measured for workers.

#### Complete on both builds

| Mode | Files | Wall ms | SAST ms | CPU ms | RSS MiB | Cgroup MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `scan` | 1 | 81.9 / 71.5 | 5.4 / 5.6 | 155.8 / 156.9 | 103.2 / 103.1 | 71.3 / 69.9 |
| `scan` | 100 | 83.2 / 82.4 | 6.8 / 6.8 | 166.1 / 167.1 | 103.2 / 103.3 | 97.5 / 78.3 |
| `scan` | 1,000 | 113.1 / 104.6 | 34.8 / 20.2 | 220.3 / 223.4 | 105.9 / 106.3 | 120.1 / 117.3 |
| `run` | 1 | 77.0 / 72.2 | 5.8 / 5.7 | 127.8 / 123.1 | 102.9 / 103.1 | 95.4 / 95.3 |
| `run` | 100 | 84.3 / 79.7 | 6.8 / 6.6 | 130.6 / 132.6 | 104.7 / 104.4 | 96.5 / 97.4 |
| `run` | 1,000 | 108.7 / 110.0 | 15.2 / 14.4 | 184.1 / 182.5 | 106.1 / 106.9 | 113.0 / 113.3 |
| `worker` | 1 | 69.0 / 65.2 | 5.2 / 5.2 | 111.0 / 110.2 | — | 252.4 / 252.4 |
| `worker` | 100 | 74.5 / 74.5 | 5.8 / 6.0 | 117.8 / 117.1 | — | 252.4 / 253.1 |
| `worker` | 1,000 | 102.4 / 99.0 | 13.6 / 13.0 | 164.1 / 163.0 | — | 275.8 / 277.1 |

All 63 paired jobs in this table completed with byte-identical JSON and
SARIF across builds. Neither build opened Opengrep on these inputs. There
was no consistent wall-time or CPU improvement. On 1,000 files, `scan`
was faster in four of seven pairs and the warm worker in five, but
`run` was slower in five. Even the one-file `scan` varied from 67 to 89 ms
before and 65 to 90 ms after. These small classes do not represent the
cost of analysing a production repository.

#### Coverage controls, not speed comparisons

Each control adds one file to the 100-file tree. The table shows median
wall time in ms for diagnosis only. **At least one build was incomplete**
on every pair below.

| Extra file | Coverage before / step 2 | `scan` | `run` | `worker` |
| --- | --- | ---: | ---: | ---: |
| `Extra.ashx` | Incomplete / incomplete | 239.7 / 68.4 | 243.4 / 73.3 | 215.7 / 74.2 |
| `Extra.cs` (550,015 bytes) | Complete / incomplete | 3064.3 / 72.1 | 3393.8 / 81.6 | 3041.0 / 79.2 |

The handler contained `class Extra {}` plus a newline. Both builds reported
`unparsed_source_file`. The large file added 50,000 lines of `// padding`
to that class. It exceeds the native 512 KiB limit but not the old
1,000,000-byte external limit. Step 2 reported `source_analysis_limit_reached`
instead of completing the file. Across the 105 measured jobs per build,
an inotify watch on the Opengrep executable recorded opens in all 42
control jobs before and none after. The number of complete jobs fell
from 84 to 63 on this deliberately mixed panel.

## Native PHP policies

The native provider uses Mago 1.66.3 for all 20 PHP policies. A parser-only
trial on ARM64, fresh parser per file on one thread over in-memory bytes,
took 22 ms vs Tree-sitter's 230 ms for Laravel and 1.8 vs 20 ms for
HttpFoundation (medians of three passes). These exclude targeting, the
safety limits, rule evaluation, fallback and reporting. They are not scan
speedups.

### Opengrep parity

`tests/native-parity.sh` used Opengrep 2.1 and the unchanged rules.yaml.
The trees contain regular PHP, phtml and tpl files up to 1,000,000 bytes
from the following source archives, at their original relative paths.
The last two revisions were added after the initial port and rerun during
fallback tuning. Across the nine snapshots, the provider completed 5,220
files with 140 matches. None differed by policy or byte range.

| Snapshot | Native files | Native matches | Deferred | Opengrep errors |
| --- | ---: | ---: | ---: | ---: |
| laravel/framework v12.0.0 `bd8aeb6` | 1,426 | 55 | 0 | 0 |
| symfony/http-foundation v7.3.0 `4236baf` | 115 | 1 | 0 | 0 |
| nikic/PHP-Parser v5.5.0 `ae59794` | 265 | 1 | 0 | 0 |
| sebastianbergmann/phpunit 12.0.0 `9912c83` | 920 | 7 | 2 | 3 |
| composer/composer 2.8.8 `85ff84d` | 274 | 11 | 4 | 0 |
| slimphp/Slim 4.14.0 `5943393` | 71 | 0 | 1 | 0 |
| twigphp/Twig v3.21.1 `2851238` | 254 | 1 | 3 | 0 |
| laravel/framework `c2dfbab` | 1,779 | 63 | 0 | 0 |
| symfony/http-foundation `0eabb88` | 116 | 1 | 0 | 0 |

Deferred and error files are **not** counted as native agreements. A second
panel added after the initial Laravel tuning used the same extraction and
comparison. It includes a related Laravel release, not six independent
applications. The provider completed 1,939 more files with 66 matches;
seven files deferred and none had Opengrep errors.

| Snapshot | Native files | Native matches | Deferred |
| --- | ---: | ---: | ---: |
| laravel/framework v11.44.2 `f85216c` | 1,425 | 60 | 0 |
| guzzle/guzzle 7.9.3 `7b2f29f` | 39 | 0 | 2 |
| symfony/http-kernel v7.3.0 `ac7b8e1` | 163 | 3 | 2 |
| Seldaek/monolog 3.9.0 `10d8574` | 121 | 1 | 0 |
| symfony/routing v7.3.0 `8e21382` | 70 | 1 | 0 |
| symfony/security-http v7.3.0 `8658634` | 121 | 1 | 3 |

The four native files in `tests/sast/php` cover every policy with 35 exact matches.
The guard and Symfony controller fixtures defer. On the separate DVWA
`5c41a21` panel, 13 files completed natively with no findings, and
12 went to Opengrep. This is a compatibility check, not an accuracy score.
A local 755-file expression and argument matrix compared 717 matches in
705 files, with 50 deferred. Disagreements over parentheses, array indexing,
named arguments and statement boundaries motivated conservative fallback.
A second matrix combined 400 source, method and caller arrangements.
284 finished natively; 116 deferred, including all 96 Opengrep matches.
Three more development panels exercised 2,632 combinations of arguments,
returns, reassignment, guards, callbacks and fields. Earlier prototypes
both missed matches and reported extra ones. The final comparison found
239 matching ranges in 899 native files, 1,731 deferred files and two
Opengrep errors. The [provider tests](../engine/tests/php.rs) retain
positive and negative cases. The CLI test forces a fallback failure
alongside a native finding.

### Concurrent worker results

Baseline: the ARM64 scanner built from the tree merged as `c079a1f`, with
all PHP policies in Opengrep. Each input is a single-commit bundle of the
selected files, not a full project or its history. Both images used the
same read-only advisory snapshots, offline mode, two CPUs, 2 GiB and no
swap. Other workloads shared the host. Findings JSON and SARIF were
byte-identical across builds for all 25 inputs: the 15 snapshots, DVWA,
the fixtures, five matrices, a syntax panel and two targeted panels for
method calls and static receivers. PHPUnit, the syntax panel and the
600-case flow panel kept their incomplete SAST scopes and are excluded
from timing.

Each schedule ran two batches in opposite order (baseline first, then native
first). Per image and schedule: 20 complete warm jobs per HttpFoundation
snapshot and six each for both Laravel revisions, PHP-Parser and the fixtures.
Times are median / nearest-rank p95, baseline → native. For six jobs p95 is the
maximum. Speedup compares unrounded median SAST times, not job wall time.
Job wall excludes startup. Memory shows container cgroup peaks including
file cache and sampled anonymous peaks across the two batches.

Ordinary scheduling. Worker startup: 0.55–1.23 s.

| Input | SAST wall s | Speedup | Job wall s | Job CPU s | Peak MiB | Anonymous MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| HttpFoundation 7.3 | 1.5721 / 3.4993 → 0.0186 / 0.0243 | 84.6× | 1.6200 / 3.6960 → 0.2069 / 0.2624 | 2.4668 / 4.1039 → 0.3767 / 0.4444 | 259–269 → 194–198 | 239–243 → 158–171 |
| HttpFoundation `0eabb88` | 1.2000 / 1.5550 → 0.0194 / 0.0332 | 61.8× | 1.2541 / 1.6309 → 0.2546 / 0.2692 | 2.0029 / 2.4974 → 0.4168 / 0.4576 | 254–292 → 183–195 | 241–253 → 168–183 |
| Laravel 12 | 10.2317 / 11.8199 → 0.2233 / 0.3049 | 45.8× | 10.4175 / 12.0469 → 0.6904 / 0.8009 | 17.5599 / 18.6712 → 1.1225 / 1.1932 | 282–301 → 208–238 | 247–283 → 179–211 |
| Laravel `c2dfbab` | 14.3469 / 17.6471 → 0.2589 / 0.2704 | 55.4× | 14.6107 / 17.8614 → 0.7684 / 0.9321 | 22.9812 / 25.3223 → 1.2577 / 1.4298 | 278–309 → 228 | 247–251 → 203–208 |
| PHP-Parser 5.5 | 2.9990 / 3.3037 → 0.0326 / 0.0558 | 91.9× | 3.1033 / 3.3957 → 0.2632 / 0.4345 | 4.6569 / 4.8338 → 0.4839 / 0.6227 | 289–320 → 198–199 | 269–273 → 183–190 |
| Six fixtures | 0.4725 / 0.5053 → 0.2913 / 0.3797 | 1.6× | 0.5128 / 0.5665 → 0.3336 / 0.4282 | 0.7865 / 0.8191 → 0.5593 / 0.6874 | 211–234 → 235–242 | 196–202 → 224–225 |

Pinned to two logical CPUs. Worker startup: 0.41–1.09 s.

| Input | SAST wall s | Speedup | Job wall s | Job CPU s | Peak MiB | Anonymous MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| HttpFoundation 7.3 | 1.4081 / 2.0827 → 0.0432 / 0.0583 | 32.6× | 1.4805 / 2.1484 → 0.3094 / 0.4548 | 2.1573 / 2.6842 → 0.4817 / 0.6383 | 244–259 → 196–218 | 216–246 → 189–191 |
| HttpFoundation `0eabb88` | 1.6432 / 1.9531 → 0.0409 / 0.0796 | 40.1× | 1.7038 / 2.0104 → 0.3127 / 0.4667 | 2.4212 / 2.8598 → 0.4757 / 0.6875 | 251–261 → 196–209 | 235–242 → 189–205 |
| Laravel 12 | 12.1804 / 13.1370 → 0.3336 / 0.4362 | 36.5× | 12.3791 / 13.3079 → 0.7789 / 0.8823 | 17.8127 / 20.1832 → 1.1850 / 1.2950 | 275–298 → 220–241 | 257–276 → 205–226 |
| Laravel `c2dfbab` | 14.6347 / 24.4175 → 0.3036 / 0.3593 | 48.2× | 14.8694 / 24.6307 → 0.7653 / 0.8665 | 22.5919 / 31.3128 → 1.1265 / 1.2680 | 286–369 → 209–275 | 264–287 → 186–214 |
| PHP-Parser 5.5 | 1.9863 / 2.6545 → 0.0799 / 0.0849 | 24.9× | 2.0601 / 2.7323 → 0.3075 / 0.3110 | 2.9192 / 4.1071 → 0.4637 / 0.4868 | 261–281 → 183–200 | 249–250 → 169–187 |
| Six fixtures | 0.3384 / 0.4935 → 0.3241 / 0.4007 | 1.0× | 0.3872 / 0.5573 → 0.3623 / 0.4585 | 0.5398 / 0.8217 → 0.5556 / 0.6059 | 195–239 → 237–262 | 177–186 → 231–235 |

The first native pass deferred 18 Laravel 12 files and 26 on `c2dfbab`.
Tracking arguments and returns within each file removed those launches
without skipping syntax checks. Both Laravel snapshots, both HttpFoundation
snapshots and PHP-Parser ran entirely natively. All five beat 5× and stayed
under 500 ms at p95 for SAST in both schedules. Whole Laravel jobs still
took longer: even on these single-commit bundles, native median history
time was 0.50–0.56 s. These PHP-only inputs had no Composer graph, so
they do not measure dependency reachability.

The six fixtures still started Opengrep and missed 5×. Peak memory rose
in both schedules and pinned median job CPU rose 16 ms. Host contention
varied, especially for the baseline. Compare the paired results within
each schedule, not absolute times between schedules or across experiments.

### Effect of the second PHP pass

A separate comparison used the initial native port rather than all-Opengrep
as the baseline. Three warm jobs per build, initial port first, same
single-commit bundles and limits. JSON and SARIF matched the reference.
Times are median / maximum in milliseconds. This smaller run was not
counterbalanced and had different host load from the tables above.

| Schedule and snapshot | SAST wall ms | Job wall ms | Job CPU ms | Peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Ordinary, Laravel 12 | 1195 / 1278 → 146 / 169 | 1350 / 1459 → 480 / 498 | 2139 / 2329 → 794 / 864 | 321 → 234 |
| Ordinary, Laravel `c2dfbab` | 1583 / 1651 → 200 / 215 | 1837 / 1875 → 652 / 658 | 3085 / 3512 → 1019 / 1160 | 287 → 230 |
| Pinned, Laravel 12 | 1268 / 1709 → 172 / 187 | 1434 / 1931 → 457 / 458 | 2164 / 2922 → 680 / 682 | 275 → 231 |
| Pinned, Laravel `c2dfbab` | 1611 / 1779 → 312 / 324 | 1830 / 1966 → 816 / 820 | 2828 / 2846 → 1200 / 1240 | 299 → 229 |

The six-file job regressed in this comparison (ordinary median wall
257 → 264 ms; pinned 256 → 407 ms). Both builds deferred the same two
files. A follow-up reversed build order between two ten-job batches per
schedule. Ordinary job wall was 207 / 214 → 259 / 308 ms (median / p95)
and CPU 348 / 379 → 422 / 514 ms. Pinned wall was 308 / 365 → 283 / 361 ms
and CPU 491 / 520 → 453 / 554 ms. Cgroup peaks were 228–257 → 227–244 MiB
ordinary and 232–461 → 255–296 MiB pinned. The direction varied by batch;
these runs do not establish a small-job speedup.

### Isolated PHP measurements

Separate diagnostic builds ran discovery and the SAST check without other
scanner stages. Five alternating pairs per snapshot, ordinary scheduling,
same limits, input files in tmpfs. The timer includes process startup,
fallback and local report writing. JSON and SARIF matched for every pair.
Wall and CPU are median / maximum in seconds. RSS is the median of the
largest process high-water marks from `wait4`, not summed worker memory.

| Input | Wall s | CPU s | Max RSS MiB |
| --- | ---: | ---: | ---: |
| HttpFoundation 7.3 | 0.6595 / 0.7439 → 0.0096 / 0.0243 | 1.0199 / 1.0579 → 0.0135 / 0.0292 | 180 → 15 |
| HttpFoundation `0eabb88` | 0.6852 / 0.8320 → 0.0112 / 0.0153 | 1.0721 / 1.4223 → 0.0160 / 0.0219 | 179 → 15 |
| PHP-Parser 5.5 | 1.2567 / 1.8390 → 0.0180 / 0.0267 | 2.0334 / 3.1197 → 0.0291 / 0.0431 | 214 → 35 |
| Laravel 12 | 5.1412 / 6.7024 → 0.0655 / 0.1016 | 9.3033 / 12.3679 → 0.1116 / 0.1682 | 202 → 15 |
| Laravel `c2dfbab` | 6.8411 / 11.6662 → 0.0696 / 0.1129 | 12.3372 / 18.9548 → 0.1193 / 0.1902 | 208 → 17 |
| Six fixtures | 0.1540 / 0.2058 → 0.1187 / 0.1469 | 0.1541 / 0.2059 → 0.1188 / 0.1476 | 107 → 132 |

## Native Go policies

The reference is `028141b` (Opengrep 2.1.0, 21 Go rules). No new policies.
[The Rust test](../engine/tests/go.rs) compares all 59 matches on the nine
[annotated files](sast/go/) by rule and byte range and rejects fallback.
[The image check](coverage.py) also requires no Opengrep invocation for that
tree and compares both complete reports with forced Opengrep.

The [pinned gosec samples](sast_heldout.py) are a compatibility check, not
an independent accuracy estimate. `tests/native-parity.sh` compared all
370 files natively (208 matching ranges, no differences). See the
[remaining detection limits](#go-without-fallback-on-the-pinned-gosec-samples).
Early differences involved concatenated format strings, shadowed or
compound updates, package-level state and typed constants.
The provider recognises literal string conversions and defers ambiguous
cases. Without Opengrep, all 208 findings and both JSON and SARIF
were byte-identical to the reference. A separate malformed input with a
truncated call left SAST incomplete on both builds and preserved the
finding in a neighbouring file.

For timings, use one-commit bundles of these inert Go fixtures. Tiny is
`archive.go`, medium is the nine files, and large repeats the nine ten
times, changing the package identifier in each file. The files have distinct
bytes but repeated structure. Mixed adds one Go file with an aliased import
that required fallback before the [alias changes](#go-import-aliases).
These are not measurements of production repositories.

Linux arm64, two CPUs, 2 GiB with no swap, same read-only databases and no
network. The isolated check launched either Opengrep with the 21 rules or a
release probe calling `providers::analyse` with the Go provider. One warm-up,
then five processes each, medians. Both paths checked the same file and match
counts. This excludes Paikata report assembly. Values are **Opengrep / Rust**.

| Files | Matches | Wall ms | CPU ms | Peak process RSS MiB |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 3 | 84.4 / 0.8 | 84.6 / 0.7 | 132.1 / 10.5 |
| 9 | 59 | 303.1 / 1.9 | 212.8 / 3.3 | 169.7 / 10.5 |
| 90 | 590 | 741.5 / 11.0 | 978.9 / 19.9 | 181.3 / 11.2 |

The first native build still spent 164 ms in SAST on the 90-file input.
For each match, metadata lookup split the embedded policy file and searched
from the beginning. An index over the compiled rules avoids that repeated
work. It holds no source, matches or job data.

Whole jobs before the helper changes below: **Opengrep / native / native
with metadata index**. For
`tests/bundles.py --mode warm --repeat 5` the build order was indexed,
Opengrep, native, native, Opengrep, indexed. No other scanner container was
observed at the 24 batch starts. Median of the two batch medians per build,
10 jobs per cell. All 120 jobs completed with the same JSON and SARIF hashes
per input. Idle worker RSS was 6.3 MiB on all three builds. Startup is
separate from job latency. Peak is the container's cgroup peak including file
cache, not process RSS. Anon is sampled anonymous memory.

| Files | Startup ms | SAST ms | Warm wall ms | Job CPU ms | Peak MiB | Anon MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 349 / 323 / 317 | 131 / 4 / 4 | 158 / 103 / 103 | 294 / 195 / 190 | 222 / 185 / 309 | 210 / 156 / 155 |
| 9 | 273 / 267 / 270 | 198 / 19 / 5 | 236 / 106 / 107 | 363 / 185 / 181 | 255 / 184 / 194 | 188 / 144 / 166 |
| 90 | 283 / 273 / 286 | 734 / 164 / 16 | 774 / 207 / 106 | 1201 / 346 / 209 | 240 / 194 / 198 | 228 / 179 / 169 |
| 90 + 1 fallback | 268 / 266 / 262 | 719 / 235 / 126 | 757 / 270 / 158 | 1169 / 405 / 282 | 250 / 192 / 205 | 236 / 165 / 196 |

The single-file cgroup peak increased. The two indexed runs peaked at 220
and 398 MiB; sampled file memory reached 34 and 211 MiB respectively.
A repeat under contention (4–7 other scanner containers, reference / indexed
/ indexed / reference, five jobs per batch) did not reproduce that increase.
All 40 reports matched. For one file, peak was 211 / 184 MiB, startup
673 / 735 ms, warm wall 328 / 205 ms and CPU 564 / 366 ms. For nine files,
peak was 196 / 187 MiB, startup 629 / 766 ms, warm wall 556 / 229 ms and CPU
799 / 389 ms. Startup was slower in both repeats; neither batch establishes
a consistent memory or startup improvement.

### Go helper calls and configuration

The indexed build initially deferred 134 of 370 gosec files. Fifty stopped
at the same-file call check. Treating every helper as passing its arguments
through would have flagged constant returns and dropped path- and HTML-specific
sanitizers. Instead the provider visits bounded straight-line callees with
their own bindings and preserves sink locations in the callee. It also checks
literal TLS and cookie options structurally and looks for later writes to a
server's read timeouts, including conditional writes. Ambiguous aggregates
stay with Opengrep: in G112/21, one of two nested servers gets a timeout
but the reference excludes both. This is a compatibility limitation.

The new build handled 56 more files natively (31 G701, 15 G402, seven G124,
three G112); none moved the other way. A separate 66-file synthetic control
set frozen before implementation had 51 matching ranges and no fallback.
It combined returns, constants and sanitizers with TLS, cookie and nested
server settings. This is not a production false-positive estimate.

Same setup, **indexed before / after helper and configuration changes**,
after–before–before–after, five warm jobs per batch. One other scanner
container was active at every batch start. All 60 jobs matched by JSON
and SARIF hash. The helper input is 118 generated Go files exercising direct
and wrapped calls, with 113 / 0 files sent to Opengrep. The gosec input
still needs Opengrep, so avoiding fallback entirely on the synthetic tree
overstates the benefit for mixed workloads.

| Input | Startup ms | SAST ms | Warm wall ms | Job CPU ms | Peak MiB | Anon MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Tiny | 353 / 437 | 4 / 4 | 103 / 105 | 207 / 214 | 189 / 297 | 156 / 142 |
| Helpers | 276 / 331 | 311 / 8 | 340 / 106 | 498 / 214 | 290 / 193 | 210 / 165 |
| gosec | 323 / 296 | 464 / 387 | 518 / 438 | 683 / 557 | 244 / 250 | 232 / 229 |

Idle worker RSS was 6.3 / 6.6 MiB. The two new tiny batches peaked at 401
and 193 MiB, with 231 and 0 MiB of sampled file memory respectively.
A reverse-order repeat (zero or one other scanner at batch starts, 40 jobs,
all reports identical) did not reproduce that peak. Idle RSS was 6.3 / 6.5
MiB. Neither small input showed a warm latency benefit.

| Input | Startup ms | SAST ms | Warm wall ms | Job CPU ms | Peak MiB | Anon MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Tiny | 312 / 297 | 4 / 4 | 105 / 105 | 185 / 189 | 191 / 186 | 154 / 163 |
| Nine files | 298 / 306 | 6 / 6 | 104 / 105 | 187 / 188 | 185 / 179 | 146 / 130 |

### Go import aliases

Explicit aliases no longer force a second scan of the file. The provider
uses the package name for calls, types and guards, keeping original nodes
for ranges. Replacing every alias with the import's last component failed:
Opengrep can match both the written qualifier and the resolved name. For
example, `md5` as an alias of a different package still matched the hash
policy. The provider defers collisions and shadowing. It also defers
ambiguous token generation when both crypto/rand and math/rand are imported.

Native gosec coverage rose from 292 to 299 of 370 files. All seven additional
files (one G402 and six G404) had no matches; no previously native file
moved to fallback. This is a coverage improvement, not seven new detections.
In a separate 59-file synthetic set frozen before the changes, 44 files
matched natively (56 ranges). The 15 deferred files used `net` for `net/http`,
colliding with another policy receiver. [The image check](coverage.py)
requires native handling of typed requests, a versioned import, a path
sanitizer, response formatting, TLS and hashing in the same file.

Same two-CPU warm setup as above, **before / after alias resolution**.
The alias development tree has 147 generated files (99 / 12 deferred).
Mixed is the original 91-file bundle (one / zero deferred). Each pass
ran 10 jobs per build and input, in two batches of five. All 160 reports
matched. Idle worker RSS was 6.6 / 6.4 MiB in both passes. No other scanner
container was active at the first 16 batch starts; one was active at five
of the 16 reverse-order starts.

| Order | Input | Startup ms | SAST ms | Warm wall ms | Job CPU ms | Peak MiB | Anon MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| New first | Tiny | 324 / 392 | 4 / 4 | 103 / 103 | 195 / 201 | 186 / 382 | 167 / 147 |
| New first | Mixed | 268 / 312 | 123 / 16 | 157 / 132 | 285 / 222 | 258 / 194 | 196 / 162 |
| New first | gosec | 346 / 377 | 446 / 404 | 485 / 464 | 701 / 618 | 249 / 247 | 238 / 216 |
| New first | Aliases | 367 / 377 | 313 / 169 | 351 / 209 | 536 / 377 | 252 / 242 | 222 / 214 |
| Old first | Tiny | 274 / 291 | 3 / 4 | 106 / 105 | 180 / 189 | 239 / 174 | 157 / 155 |
| Old first | Mixed | 285 / 348 | 132 / 18 | 181 / 156 | 339 / 268 | 234 / 201 | 193 / 171 |
| Old first | gosec | 398 / 332 | 424 / 425 | 465 / 467 | 669 / 653 | 245 / 245 | 230 / 231 |
| Old first | Aliases | 308 / 334 | 257 / 149 | 308 / 182 | 447 / 329 | 243 / 241 | 232 / 220 |

Only Mixed and Aliases consistently got faster. Tiny CPU increased slightly
in both passes. Its first new container peaked at 578 MiB with 402 MiB of
sampled file memory, versus 186 MiB for the other new container in that pass.
Startup was slower in seven of eight comparisons. A separate check with
12 fresh workers per build, one tiny job each, no other scanner at batch
starts, did not reproduce a median regression: startup 327 / 313 ms (ranges
257–453 / 273–543), job wall 110 / 104 ms, job CPU 212 / 201 ms, peak
179 / 179 MiB, sampled anon 139 / 147 MiB. All 24 jobs matched. These
samples do not establish a general startup or memory improvement.

### Go on real repositories

The gosec samples and the nine annotated files undersell how often the provider
defers on production code. On the non-test `.go` files of four public
repositories, the first reason each file went to Opengrep was a conversion
or generic call (`(*T)(nil)`, `f[T](x)`), a call to a same-file method name on
a typed receiver with nothing flowing in or out, a branch merge of a typed and
an untyped value (`""` against `bool`, `error`, `*slog.Logger`), an import alias
whose last path segment is not a Go identifier (`go-radix`, `go-toml/v2`), and an
`&&`/`||` condition that reads no flowing value but names `Contains`, `HasPrefix`
or `[`. Those now run natively. A receiver chain rooted at an imported package
or a request cannot be a same-file type, so its method names no longer collide
with local methods.

Files finished natively, **before / after**, with Opengrep 2.1.0 (21 Go rules)
as the reference. `tests/native-parity.sh` compared every one of them by rule
and byte range: no differences on any repository or on the 370 gosec files.

| Repository | Go files | Native before | Native after |
| --- | ---: | ---: | ---: |
| gohugoio/hugo | 566 | 187 | 288 |
| gin-gonic/gin | 59 | 34 | 38 |
| caddyserver/caddy | 230 | 57 | 103 |
| prometheus/prometheus | 470 | 141 | 228 |

[coverage.go](sast/go/coverage.go) holds one case for each change, with a
finding after it, and its Opengrep ranges are in [go.tsv](../engine/tests/go.tsv).
It went to Opengrep before the change.

SAST stage, scanner v0.17.1 against this build, Docker with two CPUs, medians of
three single runs on a loaded machine: caddy 7.5 to 2.5 s, prometheus
7.2 to 6.9 s, gin 0.7 to 0.6 s, hugo unchanged at 6.5 s. Hugo still defers 278
files, above `MAX_EXPLICIT_TARGETS` (256), so Opengrep rescans the whole tree.
Still deferred, by file count over the four repositories: writes to a variable
declared in an enclosing scope while a value flows (55), tainted package-level
declarations (54), switches with an initializer or an untainted identifier tag (47), calls to a same-file
function with flowing arguments (45) and `for` loops that append (22).

### Go branches and archive extraction

Compared with the alias build, 23 more gosec files ran natively (two G201,
two G202, twelve G701 and seven G305). That moved 24 existing match ranges
from Opengrep to Rust. All seven previously deferred archive files now
complete natively. No file moved the other way. The 48 remaining fallbacks
are SQL (38), HTTP server timeouts (8) and SSRF (2).

The provider tracks writes to outer bindings separately from declarations
inside each arm. It joins the possible values at the end of the conditional,
including the original value for a missing arm. A return contributes to
the helper's result, not the values visible after the conditional. Applying
the same rule to `panic` and process exits lost reference matches in
synthetic controls. Their special treatment stays limited to guard rules.
Opengrep can retain a short initializer's binding beyond the `if`; a later
read of an ambiguous value requires fallback.

A separate frozen synthetic set combined conditional SQL, paths and HTTP
requests with archive copy and error-handling variants. All 65 files and
29 ranges matched natively, versus 25 files handled natively before. This
tests compatibility, not how often these constructs occur in production.

Two CPUs, same one-commit bundles and limits as above, **alias build /
branch build**. In the isolated release probe, 20 alternating process pairs
per input after one warm-up pair, medians:

| Files | Wall ms | CPU ms | Peak process RSS MiB |
| ---: | ---: | ---: | ---: |
| 1 | 0.74 / 0.75 | 0.69 / 0.69 | 10.1 / 10.1 |
| 9 | 1.85 / 1.86 | 3.21 / 3.20 | 10.1 / 10.1 |
| 90 | 10.41 / 10.44 | 19.85 / 19.78 | 10.1 / 10.1 |

Warm jobs, two batches of five per build and input in each pass. All 160
completed with identical JSON and SARIF hashes per input. Idle worker RSS
was 6.4 MiB on both builds. The first pass had one or two other scanner
containers at 10 of 16 batch starts. The reverse pass and isolated probe
had none at any batch start.

| Pass | Input | Startup ms | SAST ms | Warm wall ms | Job CPU ms | Peak MiB | Anon MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Contended | Tiny | 591 / 739 | 7 / 6 | 206 / 206 | 358 / 332 | 196 / 280 | 175 / 154 |
| Contended | Nine files | 414 / 533 | 7 / 8 | 131 / 182 | 253 / 297 | 171 / 174 | 148 / 157 |
| Contended | gosec | 521 / 611 | 695 / 471 | 766 / 513 | 1224 / 734 | 252 / 233 | 236 / 219 |
| Contended | Frozen 65 | 486 / 516 | 307 / 8 | 359 / 154 | 557 / 282 | 234 / 185 | 216 / 153 |
| Reverse | Tiny | 290 / 286 | 4 / 4 | 107 / 106 | 180 / 174 | 190 / 187 | 148 / 166 |
| Reverse | Nine files | 264 / 262 | 5 / 5 | 106 / 108 | 171 / 171 | 195 / 192 | 169 / 161 |
| Reverse | gosec | 257 / 255 | 355 / 337 | 412 / 373 | 490 / 458 | 242 / 232 | 223 / 217 |
| Reverse | Frozen 65 | 271 / 267 | 177 / 5 | 213 / 107 | 345 / 182 | 314 / 188 | 204 / 143 |

The nine-file job slowed by 51 ms in the first pass, only 1 ms of that in
SAST. The quiet repeat was 2 ms slower with unchanged job CPU. The first
pass's startup and tiny cgroup peak regressions did not repeat. The main
win was avoiding the fallback process on the synthetic 65-file tree. The
gosec tree still needs Opengrep.

### Go grouped expressions and HTTP wrappers

Compared with the branch build, 14 more gosec files ran natively (seven
G112, five G701 and both remaining G704). Eight existing matches moved
to Rust. None moved back. The remaining 34 fallbacks are SQL (33) and
the ambiguous two-server example G112/21.

Matching the syntax node for `(*ptr).Text` gave the right rule and line
but a different start byte. Opengrep starts at the first expression token
(`*` here), omitting opening grouping parentheses. The provider follows
the edges of the expression to preserve that range. The image check
compares reports for grouped fields and calls, a variadic join, HTTP
forwarding, a duration parameter, a zero timeout and nested server options.

Treating every return ending in a same-named method call as a forwarder
missed flows through early and multiple results. The native case requires
a single request parameter passed directly to a member, a single result
expression and no incoming taint. Mixed variadic flows also stay with
Opengrep: selecting the first and second arguments can give different
results. A separate 53-file synthetic set frozen before the changes moved
from zero to 30 native files (20 matching ranges). The 23 deferred cases
covered multiple servers, an unresolved timeout and mixed arguments.
This is not a production accuracy estimate.

Same two-CPU setup as above, **branch build / grouped build**. In the
isolated probe (20 alternating process pairs per input after warm-up),
median wall / CPU times in ms were 0.74 / 0.69 → 0.73 / 0.69 on one file,
2.01 / 3.42 → 1.99 / 3.35 on nine, and 10.96 / 20.14 → 10.79 / 20.34 on
90. Peak process RSS was 10.3 MiB throughout. No meaningful isolated win.

Warm jobs, two batches of five per build and input in each pass. All 200
completed with identical JSON and SARIF hashes per input. The grouped input
is the single `grouped.go` regression from [the image check](coverage.py),
previously deferred. One other scanner container was present at six of 20
first-pass batch starts, none at the reversed batch starts or isolated probe.

| Pass | Input | Startup ms | SAST ms | Warm wall ms | Job CPU ms | Peak MiB | Anon MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First | Tiny | 302 / 317 | 4 / 4 | 103 / 102 | 203 / 189 | 186 / 386 | 157 / 170 |
| First | Nine files | 292 / 312 | 6 / 6 | 108 / 104 | 201 / 199 | 189 / 180 | 158 / 157 |
| First | gosec | 268 / 275 | 354 / 335 | 399 / 390 | 472 / 469 | 237 / 284 | 219 / 224 |
| First | Frozen 53 | 368 / 323 | 244 / 188 | 282 / 207 | 438 / 391 | 243 / 229 | 230 / 215 |
| First | Grouped | 500 / 411 | 171 / 5 | 206 / 130 | 357 / 226 | 216 / 181 | 192 / 154 |
| Reverse | Tiny | 277 / 265 | 4 / 4 | 107 / 107 | 167 / 167 | 201 / 179 | 171 / 137 |
| Reverse | Nine files | 270 / 275 | 5 / 5 | 108 / 106 | 173 / 174 | 177 / 176 | 156 / 166 |
| Reverse | gosec | 272 / 272 | 353 / 303 | 396 / 365 | 457 / 424 | 268 / 259 | 234 / 250 |
| Reverse | Frozen 53 | 268 / 275 | 171 / 143 | 210 / 184 | 347 / 299 | 243 / 244 | 211 / 204 |
| Reverse | Grouped | 305 / 265 | 114 / 4 | 157 / 106 | 264 / 168 | 210 / 188 | 185 / 152 |

Idle worker RSS rose from 6.4 to 6.7 MiB in both passes. Tiny's first new
container peaked at 587 MiB with 398 MiB sampled file memory, versus 186 MiB
with less than 1 MiB sampled file memory on its repeat. The peak regression
did not recur in reverse order. Startup was mixed. The largest repeatable
wall-time reduction came from avoiding Opengrep entirely on Grouped.

### Go member writes and switches

Ten more existing gosec matches moved to Rust: six G701 samples with field
or index writes, three G701 switches and one G202 compound assignment.
A folded prefix no longer forces fallback at a SQL sink when the value
already carries SQL flow. None of the previously native files moved back.
The 24 remaining fallbacks include 23 SQL samples and G112/21.

Tainting an entire struct on a field write would report clean siblings.
Instead the value carries one affected member, including across a helper
return. A second tainted member needs fallback. Taking the address of a
partially tainted object and returning it alongside another result both
changed which members Opengrep matched, so these also defer. For switches,
joining every arm over-reported on constant tags, and shadowed declarations
could change how the reference handled an outer binding. The provider
defers these ambiguous cases and includes the pre-switch value if no
default exists.

A separate synthetic set frozen before the changes covered field writes,
overwrites, fixed and dynamic index reads, helper returns and switches.
Native coverage went from 2 to 67 of 67 files with all 32 ranges matching.
This measures compatibility, not production accuracy.

Same two-CPU limits and one-commit bundles as above, **grouped build /
member build**. Warm jobs, two batches of five per build and input per
pass. All 300 jobs completed with matching JSON and SARIF hashes. Members
is `members.go` from [the image check](coverage.py). Idle worker RSS was
6.6 / 6.3 MiB throughout. Other scanner containers were active at zero,
three and fifteen of 20 batch starts respectively; the last two passes
reversed the build order. The repeat had high host load even before other
scanner containers appeared.

| Pass | Input | Startup ms | SAST ms | Warm wall ms | Job CPU ms | Peak MiB | Anon MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First | Tiny | 347 / 357 | 4 / 4 | 103 / 102 | 198 / 202 | 179 / 372 | 135 / 164 |
| First | Nine files | 330 / 303 | 6 / 6 | 107 / 105 | 199 / 200 | 184 / 177 | 165 / 163 |
| First | gosec | 278 / 288 | 336 / 308 | 389 / 347 | 441 / 424 | 256 / 306 | 241 / 240 |
| First | Frozen 67 | 374 / 318 | 283 / 7 | 317 / 104 | 493 / 210 | 250 / 178 | 241 / 149 |
| First | Members | 304 / 310 | 136 / 4 | 159 / 105 | 299 / 200 | 202 / 182 | 178 / 154 |
| Reverse | Tiny | 358 / 386 | 4 / 5 | 106 / 134 | 194 / 235 | 211 / 186 | 175 / 172 |
| Reverse | Nine files | 357 / 365 | 7 / 7 | 132 / 156 | 233 / 242 | 189 / 174 | 170 / 151 |
| Reverse | gosec | 729 / 464 | 634 / 455 | 688 / 528 | 1100 / 727 | 259 / 387 | 230 / 231 |
| Reverse | Frozen 67 | 580 / 565 | 532 / 10 | 572 / 185 | 844 / 330 | 234 / 170 | 222 / 147 |
| Reverse | Members | 902 / 1230 | 302 / 13 | 337 / 444 | 599 / 769 | 224 / 188 | 207 / 183 |
| Repeat | Tiny | 889 / 728 | 10 / 7 | 291 / 242 | 513 / 402 | 188 / 183 | 179 / 174 |
| Repeat | Nine files | 629 / 637 | 10 / 10 | 211 / 206 | 364 / 372 | 199 / 173 | 153 / 161 |
| Repeat | gosec | 671 / 539 | 581 / 475 | 615 / 520 | 912 / 743 | 257 / 244 | 224 / 218 |
| Repeat | Frozen 67 | 591 / 806 | 1031 / 24 | 1139 / 414 | 1391 / 679 | 225 / 196 | 212 / 190 |
| Repeat | Members | 872 / 806 | 366 / 10 | 418 / 284 | 751 / 480 | 226 / 182 | 197 / 175 |

Only gosec and Frozen 67 consistently improved whole-job latency. Tiny's
first new container peaked at 565 MiB with 397 MiB sampled file memory;
the next peaked at 179 MiB with less than 1 MiB sampled file memory. The
reverse gosec peak included a 491 MiB container with 253 MiB sampled file
memory. Neither peak regression was consistent across all three passes.

The isolated release probe ran twice under load (20 alternating pairs per
input per run). Tiny was slightly slower in both: wall 1.21 / 1.26 and
1.64 / 1.76 ms, CPU 1.14 / 1.18 and 1.55 / 1.67 ms. Nine-file wall was
2.97 / 2.98 and 4.66 / 4.70 ms, CPU 5.05 / 5.08 and 7.65 / 7.64 ms.
On 90 files wall was 16.86 / 17.38 and 31.32 / 30.54 ms, CPU 32.02 /
32.31 and 58.41 / 56.76 ms. Peak process RSS was identical within each
run (10.4 then 10.2 MiB). This change avoids some Opengrep work; it does
not make already-native scans faster.

### Go loops, method calls and string prefixes

Another 11 gosec files and 11 existing SQL ranges moved to Rust, with no
previously native files lost. Four use loops (G701/17, 39, 44 and 77),
two call methods (G701/82 and 86), and one converts a string pointer
(G701/63). Four more involve a concatenated format, prefix or compound
update (G201/20 and G202/6, 44 and 57).

The loop join includes zero iterations and only accepts a single outer
target with simple assignments or concatenations. A one-pass walk of a
more general body missed sinks reading the previous iteration's result.
Keeping a variable's initial literal inside a loop also missed URL and
shell flows and produced extra SQL matches. A separate 120-file check
combined these sinks, prefixes and loop shapes. Methods need a known
receiver and unambiguous declaration: matching the method name alone
would also pass arguments into unrelated types.

On a synthetic panel frozen before implementation, native coverage rose
from 13 to 44 of 72 files, with 40 matching ranges. The 28 deferred
cases included conversions and sanitizer calls inside the loop. The
[image check](coverage.py) also compares `loops.go` against forced
Opengrep. These are compatibility tests, not independent accuracy data.

At this point the remaining gosec fallbacks were:

- G112/21: a timeout on one nested server excludes both in the reference.
- G201/27, G202/20 and G701/69, 73, 79: package state. A write in one
  function is not evidence that it reaches every read in another.
- G201/35 and G202/62: Opengrep omitted the deferred SQL calls.
  Blanket skipping would also lose syntactic matches.
- G202/18, 45, 49: a shadowed update, dot import and local method named
  like a standard conversion. Lexical scope and reference matches differ.
- G701/72 and 85: a helper mutates a pointer argument, or a jump skips
  a write. Neither is a simple return or branch join.

Across 62 complete Go fixture trees, the reference and candidate produced
byte-identical JSON and SARIF (5,773 findings). The malformed tree again
preserved the neighbouring match and failed only SAST.

Same two-CPU limits and one-commit bundles as above, **member build /
loop build**. Two batches of five warm jobs per build, input and pass.
All 240 jobs completed with matching reports. Idle worker RSS was 6.3 /
6.2 MiB. Other scanner containers were active at seven of 20 first-pass
batch starts and all 28 reverse and repeat starts. Loops is the single
`loops.go` regression.

| Pass | Input | Startup ms | SAST ms | Warm wall ms | Job CPU ms | Peak MiB | Anon MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First | Tiny | 653 / 647 | 8 / 8 | 230 / 204 | 365 / 315 | 184 / 347 | 162 / 154 |
| First | Nine files | 863 / 704 | 18 / 11 | 307 / 204 | 471 / 341 | 405 / 187 | 184 / 163 |
| First | gosec | 594 / 466 | 505 / 391 | 563 / 437 | 817 / 610 | 241 / 285 | 233 / 220 |
| First | Frozen 72 | 946 / 520 | 970 / 396 | 1016 / 420 | 1201 / 638 | 250 / 235 | 239 / 225 |
| First | Loops | 654 / 609 | 340 / 9 | 380 / 231 | 651 / 370 | 195 / 184 | 188 / 163 |
| Reverse | Tiny | 869 / 909 | 8 / 10 | 283 / 291 | 448 / 464 | 183 / 188 | 168 / 174 |
| Reverse | Nine files | 848 / 680 | 13 / 13 | 259 / 233 | 458 / 417 | 196 / 208 | 156 / 176 |
| Reverse | gosec | 684 / 900 | 526 / 700 | 565 / 816 | 884 / 1159 | 256 / 257 | 236 / 234 |
| Reverse | Frozen 72 | 817 / 841 | 715 / 547 | 763 / 591 | 1071 / 854 | 246 / 242 | 228 / 231 |
| Reverse | Loops | 964 / 668 | 370 / 8 | 423 / 206 | 730 / 381 | 202 / 169 | 194 / 159 |
| Repeat | Tiny | 918 / 941 | 8 / 8 | 283 / 260 | 452 / 464 | 297 / 189 | 172 / 165 |
| Repeat | gosec | 814 / 759 | 668 / 565 | 740 / 632 | 1202 / 973 | 262 / 242 | 242 / 228 |

The reverse pass regressed on Tiny and gosec. Neither wall regression
repeated, but Tiny CPU was higher twice. The first new Tiny worker peaked
at 525 MiB with 361 MiB sampled file memory. Peak memory and startup
varied in both directions. Only the two synthetic inputs that exercise
the new paths consistently reduced SAST and whole-job wall time. Loops
avoids Opengrep entirely; gosec still pays for the fallback process.

Two isolated release probes under contention (20 alternating pairs per
input per run) measured Tiny wall 5.05 / 7.42 and 2.38 / 2.51 ms, CPU
3.31 / 3.21 and 2.19 / 2.29 ms. Nine-file wall was 11.56 / 8.69 and
7.86 / 8.20 ms, CPU 11.71 / 10.48 and 10.81 / 10.59 ms. On 90 files
wall was 36.71 / 37.57 and 34.03 / 32.40 ms, CPU 62.58 / 61.09 and
55.22 / 57.10 ms. Process peak RSS was equal within each run (10.1 then
10.3 MiB). These measurements do not establish a general speedup.

### Go package variables, setters and forward jumps

Of the last 13 gosec fallbacks, seven now run natively: G202/18, 20 and
45 and G701/72, 73, 79 and 85. They account for the last six existing
matches. None of the previous native files went back to Opengrep.

- Package variables are visible throughout the file, but Opengrep only
  folds constants after their declaration. Treating package variables
  like constants missed SQL, SSRF and redirect matches. A write in one
  function still cannot establish a flow into another. This build
  recorded potential package writes and unresolved sink reads by policy,
  independent of declaration order. If those overlapped, it deferred the
  file, sometimes for unrelated variables. A query already matched by
  its SQL prefix does not depend on resolving the package value.
- A single field assignment through a helper's first pointer parameter
  can reach the caller and another helper. Tainting the entire argument
  would also report reads of unrelated fields. Previously tainted
  destinations and unsupported argument shapes stay with the tool.
- A forward jump over one assignment to an immediately following label
  can be checked as two branches. Treating arbitrary guards this way
  lost path sanitization. Backward jumps and unsupported guards defer.
- Opengrep can carry a shadowed name past a bare block. The provider
  defers when doing so would lose existing flow. With a dot import of
  `strconv`, an unqualified conversion does not match the reference's
  qualified SQL exclusions.

Six files still required fallback. The reference omits the deferred SQL
calls in G201/35 and G202/62, the package-dependent sinks in G201/27 and
G701/69 and the second server in G112/21. G202/49 uses a local method
spelled like `strconv.Itoa`. Treating it as a trusted conversion or
suppressing unresolved flows would not establish safety.

Before implementation, a mixed synthetic panel had 6 of 78 files native.
The first candidate handled 33, missing numeric comparisons in forward
jumps. After that adjustment it handled 60 with 42 matching ranges; the
18 nested-server cases deferred. Separate frozen panels for setters and
forward jumps went from zero native to 48 and 54 files respectively
(20 and 90 matching ranges). These are compatibility checks, not estimates
of real-world precision.

All 91 complete Go fixture trees produced byte-identical JSON and SARIF
against the original tool (7,520 findings). The malformed tree matched
too, including its failed scope and neighbouring finding.

Same two-CPU limits and one-commit bundles, **loop build / package and
setter build**. Setters is the 48-file panel. Flow is `flow.go` from
[the image check](coverage.py). Two batches of five warm jobs per build,
input and pass. All 200 jobs completed with matching reports. Idle worker
RSS rose from 6.2 to 6.4 MiB. No other scanner was active at the first
20 batch starts; one to three were active at all 20 reverse starts.

| Pass | Input | Startup ms | SAST ms | Warm wall ms | Job CPU ms | Peak MiB | Anon MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First | Tiny | 545 / 525 | 6 / 4 | 154 / 128 | 282 / 226 | 220 / 300 | 161 / 140 |
| First | Nine files | 310 / 361 | 6 / 6 | 107 / 113 | 203 / 188 | 193 / 188 | 144 / 160 |
| First | gosec | 326 / 334 | 316 / 312 | 369 / 352 | 444 / 406 | 234 / 286 | 217 / 213 |
| First | Setters | 283 / 263 | 218 / 6 | 262 / 107 | 366 / 182 | 240 / 180 | 217 / 153 |
| First | Flow | 262 / 268 | 102 / 4 | 138 / 109 | 262 / 164 | 207 / 191 | 182 / 160 |
| Reverse | Tiny | 512 / 487 | 5 / 5 | 182 / 157 | 304 / 264 | 208 / 185 | 175 / 159 |
| Reverse | Nine files | 495 / 471 | 7 / 8 | 160 / 155 | 276 / 283 | 180 / 183 | 170 / 160 |
| Reverse | gosec | 480 / 438 | 350 / 368 | 414 / 417 | 558 / 509 | 251 / 239 | 227 / 225 |
| Reverse | Setters | 436 / 471 | 285 / 9 | 333 / 157 | 486 / 283 | 252 / 299 | 230 / 169 |
| Reverse | Flow | 337 / 355 | 159 / 5 | 205 / 126 | 323 / 224 | 197 / 182 | 181 / 152 |

Avoiding the last Opengrep invocation consistently reduced SAST and job
time for Setters and Flow. The gosec job still needed Opengrep and had
no consistent wall-time gain. The nine-file job was 6 ms slower in the
first pass, 5 ms faster in reverse. The first new Tiny worker peaked at
418 MiB with 245 MiB of sampled file memory. Its peak regression did not
repeat. Startup was mixed.

Three isolated release probes under contention (two other scanners at
each start, 20 alternating pairs per input per run) showed a small cost
on already-native inputs. On 90 files, median wall was 18.01 / 18.26,
29.96 / 32.79 and 20.18 / 20.67 ms; CPU was 31.38 / 32.40, 52.47 /
55.70 and 36.69 / 38.11 ms. Tiny wall was 1.04 / 1.09, 1.86 / 2.01 and
1.77 / 1.73 ms; CPU 0.97 / 1.01, 1.67 / 1.65 and 1.55 / 1.60 ms.
Nine-file wall was 2.98 / 3.18, 10.83 / 10.45 and 4.67 / 4.75 ms; CPU
4.86 / 5.18, 8.66 / 8.52 and 7.12 / 7.06 ms. Peak process RSS matched
within each run (10.5, 10.6 and 10.3 MiB).

### Go without fallback on the pinned gosec samples

The last six files have no Opengrep matches. That does **not** make them
six true negatives. At gosec `6c70f4080af78ff259d58e42f1793c3db67900a3`,
five are labelled positive and G701/69 negative. Across 366 labelled
cases (370 files), both builds have 178 true positives, 100 true negatives,
66 false negatives and 22 false positives against the rule mapping in
[sast_heldout.py](sast_heldout.py). These are reviewed samples, not a
production accuracy estimate.

- G201/27 and G701/69: an initializer or a write in another function
  does not feed the reference flow graph through package storage. A
  write followed by a read in the same function still works. This
  replaces the file-wide write and sink masks.
- G201/35 and G202/62: direct deferred calls are not taint sinks in
  the reference. The provider still visits arguments, checks syntactic
  patterns and distinguishes ordinary and goroutine calls. A deferred
  closure with a potential finding still requires Opengrep.
- G112/21: the timeout rule's `pattern-not-inside` covers the enclosing
  declaration. A later assignment must match a server field and the
  rule's pointer or value form. It can exclude a sibling, but not a
  separate explicit zero timeout match. Deeper nesting stays with the tool.
- G202/49: the reference SQL exclusion matches the written qualifier,
  even for a local method. Checking only explicitly typed variables
  missed six ranges on four composite-literal controls. Both forms now
  require a matching receiver and a checked method body for supported
  string conversions. An unresolved return flow defers the file.

The [image regression](coverage.py) compares `boundaries.go` against
forced Opengrep. A separate 84-file synthetic panel had 80 native files
and 74 matching ranges. A second 99-file panel had 75 native files and
66 matching ranges; all 24 cases returning request data through a local
method deferred. Fallback files are not counted as native matches.

All 105 complete fixture trees matched the original JSON and SARIF
byte for byte (8,936 findings). The malformed tree preserved its failed
scope and neighbouring match. Setting `OPENGREP_BIN` to a nonexistent
path on the pinned gosec tree left SAST incomplete on the previous build.
This build completed with identical reports to the original tool.

Isolated gosec SAST on two CPUs (ten alternating pairs after warmup,
two other scanners active at start): the original 21-rule Opengrep
process took 1,182.7 ms wall and 1,356.4 ms CPU with 179.4 MiB process
peak RSS. The native provider took 45.0 ms wall and 65.9 ms CPU with
17.0 MiB peak RSS. Both scanned all 370 files and returned 208 matches.
This includes process launch, not worker startup.

For whole jobs, **previous build with six fallbacks / current build**,
same two-CPU limits and one-commit bundles. Servers has 192 combinations
of sibling servers, pointer and value forms and timeout writes.
Boundaries is the single image regression. Two batches of five warm
jobs per input, build and pass; all 260 jobs completed with matching
report hashes. Idle worker RSS was 6.5 / 6.2 MiB. Other scanner
containers were active at 20/20 first, 19/20 reverse and 11/12 repeat
batch starts.

| Pass | Input | Startup ms | SAST ms | Warm wall ms | Job CPU ms | Peak MiB | Anon MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First | Tiny | 935 / 947 | 12 / 6 | 286 / 205 | 420 / 328 | 191 / 385 | 174 / 160 |
| First | Nine files | 575 / 556 | 12 / 9 | 179 / 180 | 314 / 308 | 184 / 190 | 159 / 181 |
| First | gosec | 975 / 630 | 618 / 28 | 719 / 231 | 1030 / 413 | 264 / 204 | 250 / 184 |
| First | Servers | 558 / 501 | 631 / 12 | 662 / 179 | 929 / 303 | 229 / 186 | 211 / 162 |
| First | Boundaries | 425 / 672 | 182 / 14 | 209 / 286 | 386 / 424 | 207 / 185 | 190 / 174 |
| Reverse | Tiny | 552 / 628 | 6 / 7 | 182 / 206 | 313 / 340 | 188 / 180 | 171 / 166 |
| Reverse | Nine files | 663 / 643 | 12 / 14 | 207 / 393 | 368 / 480 | 177 / 298 | 164 / 179 |
| Reverse | gosec | 917 / 686 | 443 / 42 | 489 / 315 | 707 / 573 | 255 / 193 | 235 / 178 |
| Reverse | Servers | 522 / 724 | 566 / 17 | 612 / 231 | 861 / 387 | 325 / 180 | 226 / 172 |
| Reverse | Boundaries | 626 / 661 | 254 / 8 | 287 / 204 | 516 / 356 | 194 / 177 | 179 / 165 |
| Repeat | Tiny | 352 / 352 | 4 / 4 | 107 / 106 | 227 / 215 | 176 / 184 | 158 / 171 |
| Repeat | Nine files | 339 / 321 | 6 / 6 | 105 / 105 | 217 / 216 | 189 / 183 | 166 / 162 |
| Repeat | Boundaries | 327 / 351 | 158 / 5 | 183 / 105 | 320 / 209 | 224 / 173 | 190 / 147 |

Removing the last fallback reduced gosec and Servers SAST, job wall and
CPU in both orders. Startup varied. Boundaries regressed on whole-job
wall in the first pass despite faster SAST. Tiny and Nine files regressed
in reverse. Those regressions did not repeat. The two new Tiny workers
in the first pass peaked at 374 and 396 MiB with 205 and 218 MiB sampled
file memory; one new Nine files worker in reverse peaked at 429 MiB
with 221 MiB of file memory.

Two isolated native probes on already supported inputs (20 alternating
pairs each, two then one other scanner at start) measured Tiny wall
1.27 / 1.35 and 0.89 / 0.87 ms, CPU 1.16 / 1.26 and 0.83 / 0.83 ms.
Nine-file wall was 3.77 / 3.88 and 2.56 / 2.49 ms, CPU 6.13 / 5.94 and
4.28 / 4.25 ms. On 90 files wall was 20.70 / 20.84 and 14.44 / 14.37 ms,
CPU 38.58 / 38.27 and 26.53 / 26.45 ms. Peak process RSS matched within
each run (10.3 then 10.5 MiB).

## Git history secrets

`gitleaks git` spent most of its time in `git log -p`: on Excalidraw that
command alone took 5.3 s of a 7–8 s scan. Git inflated and diffed 2.4 GB of
blob pairs (Outline 4.3 GB) to produce 42 MB (55 MB) of added lines; 1.0 GB
(Outline 2.8 GB) were allowlisted lockfiles. Listing the same changes with
`git log --raw` took 0.26 s (1.05 s). Fewer than 3% of commits had a
candidate after screening.

The native path resolves each blob once from the pack, screens only changed
bytes of deltas and has Gitleaks verify candidate file sections from
`git log -p` (see the [README](../README.md#checks-and-third-party-software)).
Checking whole candidate commits with unmodified Gitleaks cost 0.8 s on
Excalidraw and 2.8 s on Outline, mostly translation syncs that touch dozens
of large files; pathspec verification cost 0.01 s and 0.25 s. Reading
versions through `git cat-file` took 2 s (6.5 s), and `git index-pack` 4.6 s
on Excalidraw. Starting history earlier without making IaC and SAST wait did
not shorten the stage: they contend for the same two CPUs.

Warm `paikata run` jobs from bundles, offline, 2 CPUs, 2 GiB, no swap, same
Trivy and OSV snapshots, alternating `main` (`158beff`) and this change one
job at a time on a shared Apple M5 Max (OrbStack Linux arm64, load 6–14).
Median / p95 seconds; CPU is cgroup usage per container, peak is
`memory.peak` including file cache. Every job completed, and history
findings were identical between builds in every run. For one job per input,
JSON and SARIF were byte-identical.

| Input | Jobs/build | History | Job | CPU s | IaC | SAST | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Excalidraw `0d01218`, 4,211 commits | 6 | 4.63 / 4.66 → 0.44 / 0.48 | 7.04 / 7.14 → 4.16 / 4.37 | 10.8 → 6.9 | 1.88 → 1.16 | 1.88 → 1.27 | 1,314 → 1,119 |
| Outline `805537b`, 11,428 commits | 5 | 7.40 / 7.68 → 0.85 / 0.87 | 11.36 / 11.85 → 6.54 / 6.59 | 17.0 → 10.8 | 1.77 → 1.14 | 1.69 → 1.12 | 1,123 → 1,006 |
| Excalidraw, two jobs per container | 6 | 8.43 / 8.74 → 1.01 / 1.10 | 12.69 / 13.00 → 7.90 / 8.36 | 25.4 → 15.7 | 4.37 → 2.95 | 4.26 → 2.97 | 1,518 → 1,491 |
| Excalidraw, last 30 commits (`--diff-base`) | 4 | 0.43 / 0.56 → 0.06 / 0.06 | 3.87 / 5.15 → 3.83 / 4.62 | 6.2 → 6.2 | 1.19 → 1.29 | 0.65 → 0.64 | 904 → 532 |
| [`fixtures/repo`](../fixtures/repo), one commit | 20 | 0.07 / 0.10 → 0.01 / 0.02 | 0.46 / 0.55 → 0.43 / 0.54 | 0.74 → 0.70 | 0.41 → 0.39 | 0.10 → 0.09 | 547 → 541 |

An earlier batch of the same comparison on `c079a1f` gave 5.05 → 0.48 s
(Excalidraw) and 7.78 → 0.96 s (Outline) for history, and 30 paired
single-commit jobs a median difference of −15 ms. In isolation (five
alternating runs, the history check alone, CPU including child processes,
peak RSS from `getrusage`), Excalidraw took 3.36 → 0.30 s wall, 4.08 →
0.56 s CPU and 252 → 116 MiB; Outline 6.48 → 0.91 s, 7.98 → 1.53 s and
259 → 212 MiB. Loading the policy and Hyperscan scratch took 2 ms.

Outline remains above 10×. Of its 0.9 s, the screen takes about 0.57 s on
two threads: zlib inflate about a quarter, Hyperscan an eighth, UTF-8
validation of translations and span building most of the rest. Half its
deltas cross between translation files and are screened whole. `git log -p`
takes about 0.25 s, nearly all for 8 commits whose added candidates may be
rename targets: only Git's rename detection can pair them exactly.
Gitleaks verifies the remaining 2.7 MB in about 0.1 s.

### Second round

Outline then spent about 590 ms screening, 130 ms in one rename-heavy
commit (`15b1069`, 671 renames, a real rename of a candidate) and 30 ms
starting Gitleaks after the logs. Changes, each kept only if parity held:

- Ref and config lookups run beside object loading; Gitleaks starts while
  Git produces sections and receives each batch as soon as it is ready.
- Wide commits are spread over parallel `git log` processes, largest first.
- A candidate Git pairs as an exact rename has no added lines and is
  dropped. The inexact size bound is `estimate_similarity`'s exact 2:1.
- UTF-8 validity is derived for each delta from its copy boundaries and
  inserts instead of revalidating every window.
- libdeflate replaced zlib-rs: whole pack streams inflated 1.4–1.6× faster
  in isolation, and native CPU fell about 10% on both repositories.

Isolated, three runs each: Outline 0.80 → 0.66 s wall, 1.32 → 1.20 s CPU
including Git and Gitleaks; Excalidraw 0.31 → 0.27 s. Warm jobs with the
same snapshots and limits, both builds on `d4d5fbc`, alternating
(median / p95 s, history findings identical in every run):

| Input | Jobs/build | History | Job | CPU s |
| --- | ---: | ---: | ---: | ---: |
| Excalidraw | 8 | 0.418 / 0.516 → 0.386 / 0.438 | 4.04 / 4.95 → 4.07 / 4.27 | 6.80 → 6.78 |
| Outline | 6 | 0.861 / 0.888 → 0.762 / 0.769 | 6.45 / 6.51 → 6.39 / 6.42 | 10.57 → 10.58 |
| Excalidraw, two per container | 8 | 0.998 / 1.165 → 0.989 / 1.159 | 9.06 / 9.57 → 9.15 / 9.62 | 18.1 → 18.2 |
| `fixtures/repo` | 16 | 0.011 / 0.014 → 0.011 / 0.014 | 0.45 / 0.48 → 0.46 / 0.48 | 0.71 → 0.70 |

In a separate three-way rotation with `main` (`d4d5fbc`), six jobs each,
median history was 4.77 → 0.50 s on Excalidraw and 7.44 → 0.75 s on
Outline (9.5× and 9.9×); host load moved Excalidraw between the two
campaigns. JSON and SARIF matched `main` byte for byte on both
repositories and the fixture.

What remains on Outline: decompression about 20% of CPU, Hyperscan 12%,
span building 11%; rename detection in `15b1069` about 130 ms on one core,
which depends on Git's pairing and is not reproduced natively. Windows
cover 412 MB of 723 MB resolved: most come from small or heavily edited
files whose four lines of context reach the whole file.

### Third round

Valgrind instruction counts, which a loaded host does not skew, guided
this round. Outline's native run fell from 11.60 billion instructions on
`main` to 9.41 billion, Excalidraw's from 6.20 to 5.37 billion. Each
percentage below is relative to the step before it:

- The `git log` of a commit that needs rename detection starts as soon as
  the screen flags one of its possible rename targets, and those blobs are
  screened first. Outline's 120 ms of rename detection in `15b1069` now
  overlaps the screen; Gitleaks also starts at the first certain candidate.
- simdutf8, already a dependency through oxc, validates UTF-8, and deltas
  carry "valid UTF-8 without a vertical tab", so such windows skip two
  scans per window (−7%).
- A delta whose changes average under 128 bytes apart is screened whole:
  its windows covered nearly all of it, and building them cost more than
  Hyperscan on the rest (−6% Outline, −8% Excalidraw; 256 and 512 were
  worse on Excalidraw).
- Each rule's overlapping keyword ranges in a window are merged and
  checked once, instead of a check per keyword and then the whole window
  after eight (−4.5%).
- The tree walk reads an unchanged prefix once and skips an identical tail
  when the old tree is already known to be well formed, so a malformed
  entry Git would reject still falls back; walkers take contiguous halves,
  oldest first (−4%).
- Smaller: one-pass mode parsing, one pack lookup per scanned blob, one
  regex for the global path allowlist, lazy rename sizes, parallel narrow
  logs and policy loading on its own thread.

Tried and dropped: exact UTF-8 tracking across split characters cost more
in delta application than it saved; `memchr` iterators in span building
saved under 0.5%.

Isolated, 12 alternating runs each against `main` (`57f93a3`): Outline
0.656 → 0.523 s wall, 0.99 → 0.82 s CPU; Excalidraw 0.267 → 0.236 s,
0.48 → 0.43 s CPU. Warm jobs, same snapshots and limits, three images
rotated, six jobs each (median / p95 s):

| Input | Before #162 | `main` | This round |
| --- | ---: | ---: | ---: |
| Outline history | 7.372 / 7.661 | 0.756 / 0.779 | 0.627 / 0.727 |
| Outline job | 11.26 / 11.50 | 6.32 / 6.38 | 6.28 / 6.37 |
| Excalidraw history | 4.545 / 4.702 | 0.393 / 0.426 | 0.331 / 0.352 |
| Excalidraw job | 6.96 / 7.05 | 3.96 / 4.04 | 3.92 / 3.99 |

Outline's history stage is now 11.8× faster than before #162 and
Excalidraw's 13.7×. Against `main` alone, two jobs per container on
Excalidraw took 0.884 → 0.804 s history and 9.41 → 9.29 s per job (12
each), and `fixtures/repo` stayed at 0.009 s history and 0.42 s per job
(20 each). History findings matched in every run, and JSON and SARIF
matched `main` byte for byte on both repositories and the fixture.

Correctness: Excalidraw (18) and Outline (37) findings matched `gitleaks git`
record for record, as did an edge-case history and 26 randomized ones in
both full and `--diff-base` scans and both checkout layouts. In the
prototype, on every delta of both repositories and 1,500 randomized ones,
the windowed screen flagged at least what a whole-blob screen flags. [`secret_history.py`](secret_history.py)
repeats the edge-case and four randomized comparisons through `paikata scan`.
Native amd64 was unavailable; only the amd64 Gitleaks build and its standard
input mode were checked under emulation.

## Native Ruby policies

All 26 policies use Prism 2.3.0. In a parser-only comparison with
Tree-sitter Ruby 0.23.1, a single thread parsed the in-memory files from
each archive three times, with a fresh parser per file. Median time on
ARM64 was 104 vs 1,498 ms on Rails (3,253 files) and 131 vs 1,846 ms on
Discourse (5,831 files). Neither parser reported errors on those two
inputs. These are not scanner timings.

### Ruby parity

The reference was Opengrep 2.1 with the unchanged Ruby group from
`rules.yaml`. The inputs were regular `.rb` files up to 1,000,000 bytes
at the original paths, excluding files Opengrep didn't select. For
Brakeman only the test applications were included. The parity example
compared 425 findings in 12,964 files with no differences by rule, path
or byte range. The last two columns are disjoint and excluded from
those agreements. The revisions added after the initial four informed
fixes, including a parse diagnostic for division across a newline.
This is compatibility testing, not an independent accuracy score.

| Archive | Native files | Native matches | Deferred | Opengrep error files |
| --- | ---: | ---: | ---: | ---: |
| sinatra/sinatra v4.1.1 `7b50a1b` | 97 | 3 | 0 | 0 |
| rails/rails v8.0.2 `3235827` | 1,491 | 50 | 0 | 0 |
| sidekiq/sidekiq v7.3.9 `bf9afa4` | 87 | 2 | 4 | 1 |
| discourse/discourse v3.4.0 `4abee26` | 5,743 | 161 | 79 | 3 |
| puma/puma v6.6.0 `5a58290` | 53 | 1 | 3 | 0 |
| jekyll/jekyll v4.4.1 `1f319fb` | 107 | 0 | 0 | 0 |
| heartcombo/devise v4.9.4 `d5a48b4` | 73 | 2 | 0 | 8 |
| ruby-grape/grape v2.2.0 `f8ca202` | 279 | 0 | 3 | 0 |
| rails/rails `e677d42` | 1,600 | 50 | 0 | 0 |
| sinatra/sinatra `2e3f791` | 97 | 3 | 0 | 0 |
| presidentbeef/brakeman `e91b901` | 297 | 124 | 12 | 1 |
| lobsters/lobsters `4c72868` | 521 | 20 | 7 | 1 |
| mastodon/mastodon v4.3.4 `c1f398a` | 2,519 | 9 | 7 | 0 |

Separately, 5,094 synthetic files agreed on 2,736 matches; 453 deferred
and 19 had Opengrep errors. The probes varied sink arguments, method
receivers, local assignments, guards, escaping, interpolation, heredocs
and malformed syntax. [Permanent checks](../engine/tests/ruby.rs)
cover a positive range and a negative control for every policy. The
existing 19-file Ruby fixture tree had 51 native matches in 16 files;
three went back to Opengrep, including allowlist guards and CORS headers.

A separate check sent the 33 error files to the provider without
filtering out errors first. It deferred all 33. The packaged scanner
still reports incomplete coverage on the unparseable inputs. An
additional stress panel of 42 generated files exercised deep expressions,
large collections, chained rescue clauses and analysis limits in both
debug and release builds. With a deliberately failing Opengrep fallback,
the packaged scanner retained a separate native control finding and
marked SAST incomplete.

A separate set of 27 single-job worker comparisons produced byte-identical
JSON and SARIF, including the incomplete reports. They covered Ruby-only
source trees, synthetic inputs, fixtures and all regular files from the
Rails, Sidekiq and Sinatra release archives. The last three had unresolved
dependencies. None of the incomplete scans contributed timings.

Discourse illustrates why partial reports are not stable benchmarks.
Both final reports retained 1,892 findings and marked three files with
source analysis limits. Two earlier candidate runs had a fourth limit
on a deferred file: Opengrep timed out on `post_spec.rb` too. Only the
configuration issues differed in JSON, not the ordered findings, failed
scope or diagnostic code. A separate Opengrep parity run under load
reported errors on 11 files instead of three. The table uses the saved
reference scan, not the union of errors from different runs.

### Concurrent Ruby measurements

Compared with `044eb53` (all Ruby policies in Opengrep) on a shared
Apple M5 Max, OrbStack Linux ARM64, no network, two CPUs, 2 GiB with
no swap, 1,200 MiB tmpfs and the same read-only advisory snapshots.
The inputs were single-commit Git bundles of the Ruby-only trees above
and `tests/sast/ruby`, not full repositories or histories. Each image
ran two fresh workers per input and scheduling mode, three jobs per
worker, in baseline/native/native/baseline order. Ordinary scheduling
used the CPU quota alone; pinned also restricted the container to CPUs
10–11. Other work ran on the host. Timings are local comparisons, not
capacity estimates.

The SAST column measures the entire concurrent stage. Job wall and
cgroup CPU include the other checks and checkout, not worker startup.
All three show median / nearest-rank p95 (the maximum of six) in ms.
Startup and cgroup peak including file cache show the two workers'
ranges. Arrows run from baseline to native. Ratios use unrounded medians.

| Scheduling | Input | SAST ms | Speedup | Job ms | Job CPU ms | Startup ms | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ordinary | Sinatra | 4148 / 4789 → 16 / 22 | 253.3× | 4225 / 4837 → 182 / 212 | 7553 / 8223 → 304 / 343 | 492–682 → 493–749 | 301–318 → 172–186 |
| ordinary | Rails | 17406 / 22272 → 182 / 214 | 95.9× | 17803 / 22602 → 1000 / 1118 | 31133 / 35396 → 1560 / 1732 | 562–756 → 481–528 | 343–354 → 261–265 |
| ordinary | Fixtures | 671 / 785 → 471 / 513 | 1.4× | 721 / 829 → 514 / 560 | 912 / 1062 → 680 / 743 | 588–608 → 528–586 | 205–226 → 203–204 |
| pinned | Sinatra | 2974 / 3775 → 25 / 48 | 116.9× | 3001 / 3828 → 153 / 207 | 5080 / 5947 → 241 / 275 | 347–447 → 321–484 | 271–307 → 190–219 |
| pinned | Rails | 13224 / 16274 → 136 / 196 | 97.4× | 13491 / 16576 → 819 / 967 | 21084 / 26695 → 1131 / 1343 | 386–443 → 345–438 | 343–387 → 266–274 |
| pinned | Fixtures | 489 / 537 → 420 / 455 | 1.2× | 535 / 605 → 461 / 510 | 647 / 729 → 582 / 691 | 478–515 → 377–435 | 216–231 → 233–298 |

All 72 jobs completed with byte-identical JSON and SARIF across both
images and scheduling modes for each input. Neither Rails nor Sinatra
needed Ruby fallback. Both beat 5× and stayed under 500 ms for SAST
even at p95. That is not a sub-500 ms Rails job: history alone took a
median 700 ms ordinary and 577 ms pinned. These inputs had no dependency
graph to follow; reachability took under 15 µs per job.

The fixtures still pay for an Opengrep process. They missed the 5×
target and exceeded 500 ms at ordinary p95. With affinity, their peak
memory increased and the CPU p95 fell less than the median. Startup
also varied between workers, with no consistent improvement.

### Isolated Ruby measurements

Diagnostic builds ran discovery and SAST alone, including process
startup, any fallback and report writing. Three alternating pairs per
input used the same limits, ordinary scheduling and a tmpfs source
tree. Wall and CPU are median / maximum in ms. RSS is the median
largest process high-water mark from `wait4`, not a cgroup total.

| Input | Wall ms | CPU ms | RSS MiB |
| --- | ---: | ---: | ---: |
| Sinatra | 2376 / 2625 → 12 / 28 | 4328 / 4751 → 16 / 34 | 212 → 15 |
| Fixtures | 457 / 474 → 361 / 375 | 464 / 473 → 364 / 377 | 119 → 145 |
| Rails | 11390 / 12329 → 56 / 99 | 21012 / 22592 → 88 / 151 | 259 → 16 |

JSON and SARIF matched in all nine pairs. The fixture run still had
to start Opengrep, and its maximum-process RSS increased even as wall
and CPU time fell.

## Pod Security Admission

Standalone `psa`, not a warm worker or live cluster test. Six alternating
pairs per row on shared Linux arm64, one fresh container per invocation,
2 CPUs, 1 GiB, no network. Run the same image with
`PAIKATA_PSA_BIN=/usr/local/bin/paikata-psa` (reference) or the helper off
PATH (Rust). Use `--offline --level restricted --minor 34` on the pinned
[fixture tree](kubernetes.py): one `fail/allowprivilegeescalation0.yaml`,
the restricted v1.34 directory, then all versions together. The last row
repeats manifests and applies **one** policy version to all of them. It
measures throughput, not the upstream pass/fail labels.

Medians, reference → Rust. Wall includes CLI startup and reports, not
container creation. CPU and maximum child RSS use Python
`getrusage(RUSAGE_CHILDREN)`; RSS is not additive and includes the pre-exec
launcher footprint, which obscures small differences. Cgroup `memory.peak`
includes the harness and file cache. Other scanner tests ran concurrently.

| Files | Wall ms | CPU ms | Max child RSS MiB | Cgroup peak MiB |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 4.3 → 1.8 | 3.9 → 1.6 | 13.9 → 13.9 | 10.7 → 7.6 |
| 96 | 14.6 → 9.9 | 13.3 → 9.6 | 13.9 → 13.9 | 14.1 → 8.2 |
| 4,093 | 488.4 → 353.2 | 527.5 → 351.1 | 26.6 → 28.8 | 50.1 → 49.5 |

All 36 scans completed with identical JSON and SARIF hashes per input.
The largest run used more process RSS. These inputs required no fallback;
ambiguous trees pay for native parsing and the subsequent full helper run.
The separate compatibility test compares all 70 level/version combinations
at their declared versions. No production fallback rate is inferred.

## Kubernetes RBAC

The [source controls](kubernetes.py) compare both report files with forced
Trivy and reject a config subprocess on supported manifests. The role
evaluator walks the rules backwards once: KSV-0051, KSV-0052 and KSV-0054
depend on a later grant in the same role. Pairing grants in either order
would disagree on all three reversed controls. Kubernetes authorization
itself is not sensitive to this order. The pinned subject policies also
miss canonical ClusterRoleBinding objects; [cluster controls](cluster.py)
include both kinds. These are compatibility limits, not security guarantees.

A separate synthetic source comparison (seed 384091, 50 files with four
roles each, varying groups, verbs, resources and named resources) exercised
all 20 grant IDs. All 6,134 findings matched, including repeated hits and
source lines. No fallback or incomplete scopes.

For a separate public-manifest check, freeze the inputs below, split on
standalone `---` lines and keep each Role, ClusterRole, RoleBinding and
ClusterRoleBinding document unchanged in its own YAML file. Scan only those
documents in a fresh inert fixture repository offline. Compare with
`TRIVY_NO_PROGRESS=true` to force config evaluation. Both reports were
byte-identical across the combined set. All 28 documents used native policy
evaluation, still with the source decoder. No incomplete scopes.

| Public install manifest | Documents | IaC findings |
| --- | ---: | ---: |
| [Argo CD](https://raw.githubusercontent.com/argoproj/argo-cd/11d6d6f07fcd194aa91d673462d711c4f0f18d9c/manifests/install.yaml) | 18 | 14 |
| [Ingress NGINX](https://raw.githubusercontent.com/kubernetes/ingress-nginx/dbb11b92ddb77bee9c35e462479129354c84f939/deploy/static/provider/cloud/deploy.yaml) | 8 | 4 |
| [Prometheus Operator](https://raw.githubusercontent.com/prometheus-operator/prometheus-operator/37f95832f8cb984510d8506c1f7b2e7f50048786/bundle.yaml) | 2 | 5 |

This measures compatibility on selected RBAC documents, not accuracy labels,
whole-repository fallback frequency or permissions on running clusters.

## Kubernetes ConfigMaps

The 27 [secret assignment cases](https://github.com/aquasecurity/trivy-checks/blob/671ed08f30d4300f972f136df7b2679f5952af85/checks/kubernetes/configMap_with_secrets_test.rego)
and two [sensitive content cases](https://github.com/aquasecurity/trivy-checks/blob/671ed08f30d4300f972f136df7b2679f5952af85/checks/kubernetes/configMap_with_sensitive_test.rego)
from the pinned Trivy checks were evaluated as inert ConfigMaps, one per
file. All 15 positive and 14 negative expectations matched for the rule
under test. Full JSON and SARIF also matched forced Trivy. This tests the
upstream labels, not the contents of Trivy's unredacted messages.

A separate synthetic source panel (seed 8227) used 574 single-document
files with varying key names, assignment delimiters, interpolation, defaults,
identifiers, Unicode and multiline values. KSV-0109 had 156 findings and
KSV-01010 had 227. The initial result had the same records but sorted
KSV-0109 first. Sorting by the rendered ID restored byte-identical JSON and
SARIF. Counts are compatibility observations, not accuracy labels. Trivy
can flag short uppercase identifiers as sensitive, and its identifier
check uses the line number as the index into colon-separated fields.

Using the [same public revisions and extraction method](#kubernetes-rbac),
the eight Argo CD ConfigMaps and one Ingress NGINX ConfigMap matched with
no findings. The Ingress NGINX document initially required fallback because
it specified null `data`. The decoder now accepts that empty field on a
ConfigMap, not null entries inside it. All nine used Rust policy evaluation.

[Source controls](kubernetes.py) check repeated identities, reference-only
values and literal defaults. [Live controls](cluster.py) check both policies
with no scanner available. Both check that synthetic sentinels stay out of
reports. These tests do not establish that a flagged value is a credential.

## Kubernetes workloads and Ingress

Compare [the pinned default checks](https://github.com/aquasecurity/trivy-checks/tree/671ed08f30d4300f972f136df7b2679f5952af85/checks/kubernetes)
with Rust using the [source harness](kubernetes.py). It rejects any Trivy
config pass in the native run and compares JSON and SARIF bytes against a
forced pass. The source decoder still runs. All panels below were complete
with identical reports.

* Upstream labels: extract the input objects and expected denial counts
  from the tests for the 43 default control-plane policies and KCV-0093,
  one YAML file per input. The rule under test matched all 82 positive and
  104 negative expectations. This excludes the CIS-only KCV-0013 and node
  checks. The 12 Ingress examples originally fell back because they use
  `v1` instead of `networking.k8s.io/v1`. Both versions matched forced Trivy
  before accepting the short form with strict networking v1 decoding.
* Generated compatibility cases: 60 combinations of executable, options
  and flag placement, plus 90 sampled flag mixes (seed 92077), produced
  3,609 findings. A separate panel of 115 files covered Tiller, Ingress,
  ephemeral containers, image registries, inherited root UID and Windows
  host process settings, including 65 sampled combinations (seed 82605).
  It produced 4,183 findings. These are counts across all checks, not
  independent labels.
* Public manifests: use the [RBAC revisions and extraction method](#kubernetes-rbac)
  but keep Deployment, StatefulSet and Job documents instead. Seven Argo CD
  documents produced 90 findings, three Ingress NGINX documents produced
  21 and one Prometheus Operator document produced three. This is a
  compatibility check on selected workloads, not a population estimate.

Do not concatenate `command` and `args` for these checks. Trivy looks for
some flags only in `command`, and usually requires certificate pairs in the
same list. KCV-0026 instead accepts the etcd certificate alone in `args`.
The explicit plugin checks for KCV-0003 and KCV-0012 can match unrelated
executables. These compatibility limits are not security recommendations.
Similarly, KSV-0125 compares registry suffixes, not registry ownership.

Inherited UID zero without a container security context generates one
unlocated KSV-0105 message per file, not one per container. An inherited
Windows host process setting points back to the shared options object
unless the container supplies its own. [Regression controls](kubernetes.py)
exercise the resulting counts and source lines, repeated documents, legacy
workload versions, valid and suspicious annotations and fallback on malformed
fields. [Loopback controls](cluster.py) additionally compare live identities
and verify partial coverage when local fallback is unavailable.

## Kubernetes source decoding

The original source comparisons above used the Go decoder. The Rust
[decoder](../engine/src/scanners/trivy/yaml.rs) now uses the event parser
already linked by serde-saphyr. Serde values alone cannot distinguish
quoted numbers from plain scalars and retain all source marks. Record map
positions in parser order, validate the original object, then attach
locations. Nested maps start at the parent key, not the first child.
Do not partially decode a multi-document file: the decision to suppress
KSV-0012 depends on every document and container, including ephemeral ones.

[Regression checks](kubernetes.py) replace both `paikata-decode` and
`paikata-psa` with failing, call-recording wrappers in the ordinary offline
source scan. The 370 distinct upstream PSA fixtures and a smaller panel
with CRLF, multiple documents, mixed kinds, RBAC, UID overrides and
private namespaces needed neither process. Both reports matched the full
Trivy and PSA helper path. Ambiguous numbers, aliases, tags, duplicate keys
and unknown fields exercise failed fallback with unrelated findings intact.

The first scalar guard rejected version labels, IPv4 addresses and port
ranges as possible numbers. This sent 15 of the 48 previously reviewed
public documents to Go. The narrower guard accepts these strings but
still defers ambiguous YAML numbers and timestamps. All 48 (28 RBAC,
nine ConfigMaps, 11 workloads) then matched the forced reference with
both helpers disabled.

**Fresh comparison.** Freeze these revisions before inspecting results.
Scan each file intact in a new inert Git fixture, then repeat with each
document in a separate file. All three original inputs and all 21 split
documents completed with no Kubernetes helper or config fallback. JSON
and SARIF were byte-identical to forced Trivy for the same layout.

| Input | Documents | IaC findings, intact / split |
| --- | ---: | ---: |
| [Kubernetes Dashboard v2.7.0](https://raw.githubusercontent.com/kubernetes/dashboard/42deb6b32a27296ac47d1f9839a68fab6053e5fc/aio/deploy/recommended.yaml) | 14 | 24 / 22 |
| [Flannel v0.26.7](https://raw.githubusercontent.com/flannel-io/flannel/db296e3efd5368450c67bbd6ae21f42d357e8c83/Documentation/kube-flannel.yml) | 6 | 50 / 50 |
| [Metrics Server v0.8.0](https://raw.githubusercontent.com/kubernetes-sigs/metrics-server/d66279c6426c6581d9656fe3d42bc52db7c29597/manifests/base/deployment.yaml) | 1 | 6 / 6 |

The two extra Dashboard findings were KSV-0012. A file containing other
resource kinds cannot establish the file-wide non-root guarantee that was
provable on the isolated workload documents. Both paths agreed. These
are compatibility results, not independent vulnerability labels.

**Source timing.** Use four alternating pairs per input on shared Linux
arm64, one fresh container per offline `scan --metrics`, 2 CPUs, 1 GiB,
no network, identical read-only snapshots and one synthetic commit with
full history. Compare `PAIKATA_DECODE_BIN=/usr/local/bin/paikata-decode`
(Go decoding and source non-root helper) with the default path in the same
image. Use the first Argo CD Deployment alone, all 48 development files
or those 48 plus an `extensions/v1beta1` DaemonSet needing fallback.
All 24 jobs completed and both report hashes matched per input.

Medians, Go → Rust. IaC is the overlapping stage wall time, not a separate
job. CLI wall includes startup. CPU and maximum process RSS come from
`wait4`; cgroup peak includes the harness and file cache.

| Files | IaC ms | CLI wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 26.5 → 1.5 | 169.5 → 156.7 | 317.6 → 306.9 | 103.2 → 103.5 | 99.2 → 94.9 |
| 48 | 92.4 → 6.7 | 360.6 → 310.0 | 437.5 → 407.2 | 162.9 → 162.9 | 160.4 → 142.7 |
| 49 mixed | 158.8 → 53.8 | 435.7 → 413.7 | 636.5 → 579.2 | 162.4 → 162.6 | 153.6 → 134.8 |

The mixed scan still started both Go helpers for one legacy file. Maximum
process RSS rose by 0.3 MiB on the small job and 0.2 MiB on the mixed job.
These samples do not predict production fallback rates or throughput.

**Bundle check.** Package the 48 files in one full-history, single-commit
bundle. Compare the image before the Rust decoder with the new image using
[bundles.py](bundles.py), the same snapshots and limits, and reversed
build order for the second pair. Each container ran five offline `run`
jobs and five `worker` jobs against that same bundle. All 40 jobs completed
with one JSON/SARIF hash pair across builds and modes. The worker's resident
Trivy process still starts for other coverage; this is not a scanner-free
worker. Each entry below shows the two batch medians in milliseconds.

| Mode | IaC, before → after | Job wall, before → after | Cgroup CPU, before → after |
| --- | ---: | ---: | ---: |
| One-shot | 101/107 → 6/6 | 360/308 → 314/357 | 460/433 → 421/413 |
| Warm | 88/100 → 7/6 | 311/394 → 375/308 | 410/495 → 420/378 |

Worker startup was 337/469 → 422/400 ms, separate from job latency. Median
idle worker RSS was 7.7/7.7 → 7.9/7.9 MiB, excluding the helper. Container
peaks across both modes were 305/268 → 244/236 MiB including file cache.
IaC got faster in both pairs, but total latency regressed in one pair per
mode. The concurrent stages and shared host make the whole-job result
inconclusive.

## Kubernetes JSON and legacy APIs

**Compatibility.** Re-encode the 370 distinct upstream PSA fixtures and
48 public documents above as both indented and compact JSON. These are
new layouts of known inputs, not new labels. Compare complete offline
reports with forced Trivy, recording calls to the decoder, PSA helper,
manifest reviewer and config scanner. The default path used none of those
processes for any of the four sets. JSON and SARIF matched byte for byte
within each layout. The 370-file scans produced 10,258 / 9,717 findings
(indented / compact); the 48-file scans produced 137 / 134.

Do not deduplicate by rule and line alone. On one line Trivy collapses
identical RBAC messages, but distinguishes messages naming different
containers. The first compact pass also overcounted KSV-0024 on ten Pods
with one host-port user and two containers. The named offender, not every
container at the same location, determines the remaining multiplicity.
[Controls](kubernetes.py) contrast compact and indented rules, distinct
containers, CRLF, JSON in a YAML file, malformed and ambiguous JSON,
private user namespaces and UID overrides. A JSON syntax check is necessary:
the shared event parser also accepts non-JSON YAML flow syntax.

Ten legacy workload API/kind pairs rendered in both YAML and JSON matched
all 318 reference findings without Kubernetes subprocesses. Repeating the
JSON half compactly matched 159. Another 26 documents generated by changing
only the API of the nine public Deployment/StatefulSet inputs matched 296.
The stable schema is a validation aid, not an API rewrite. Beta CronJobs
qualify for private-namespace evidence but not the non-root exception;
the older apps and extensions workloads qualify for neither. Unknown
fields and incompatible Ingress backends still use the reference path.

**Separate upstream JSON panel.** Freeze the paths and Git blob IDs before
reading results. Scan only inert JSON files, not project code. All 11 files
under `_archived/{meteor,phabricator,storm,persistent-volume-provisioning}`
in [kubernetes/examples](https://github.com/kubernetes/examples/tree/22934a040acbb0c0aa103023ccbd871507bf17f6/_archived)
ran natively (94 findings). In [kubernetes/kubernetes v1.34.0](https://github.com/kubernetes/kubernetes/tree/f28b4c9efbca5c5c0af716d9f2d5702667ee8a45),
the two namespace examples, claim-03 and agnhost-primary-service ran natively.
Two files went to Trivy and were rechecked separately:

- `test/fixtures/doc-yaml/user-guide/walkthrough/podtemplate.json` is a
  standalone PodTemplate. Trivy returned zero findings; this is not evidence
  of template coverage.
- `pkg/api/testing/replication_controller_example.json` combines null volume
  sources with an obsolete container-level capabilities field. Preserve
  the 18 reference findings rather than dropping fields to pass validation.

Both full reports matched for each repository. The 15/17 native rate on
these examples does not measure production coverage.

**Offline timing.** Compare the preceding YAML-only image to the new one
on shared Linux arm64 with the same snapshots, 2 CPUs and 1 GiB. Four
alternating pairs per input, one fresh container per `scan --metrics`, no
network, one synthetic commit with full history. Medians in milliseconds
and MiB, before → after. IaC overlaps other stages. CLI wall includes
startup; CPU and maximum process RSS come from `wait4`, and cgroup peak
includes the harness and file cache. The mixed case adds an unrelated
JSON object to the 48 indented files, so full config fallback still runs.

| Files | IaC ms | CLI wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| One Deployment JSON | 966.8 → 2.4 | 1,023 → 209 | 1,426 → 403 | 191.5 → 103.4 | 165.6 → 92.8 |
| 48 JSON | 884.5 → 5.9 | 929 → 154 | 1,230 → 277 | 247.6 → 124.1 | 181.9 → 133.3 |
| 49 mixed | 771.5 → 524.9 | 785 → 573 | 1,104 → 831 | 253.6 → 177.2 | 186.5 → 160.5 |
| 20 legacy YAML/JSON | 662.1 → 2.1 | 701 → 154 | 961 → 275 | 194.4 → 103.8 | 131.1 → 98.0 |
| Unrelated JSON | 664.1 → 613.9 | 692 → 640 | 999 → 939 | 183.2 → 184.5 | 122.8 → 122.5 |
| One Deployment YAML | 3.7 → 2.5 | 130 → 161 | 310 → 314 | 103.5 → 103.4 | 93.5 → 94.5 |

The small YAML control regressed in total time despite faster IaC. In 12
more alternating pairs after our parity run, median wall was 153.5 →
153.9 ms, IaC 1.55 → 1.63 ms, CPU 312 → 292 ms, maximum process RSS
103.2 → 103.3 MiB and cgroup peak 96.3 → 96.6 MiB. Two other scanner
containers were running at the start. The initial 31 ms difference did not
repeat, but this was not a quiet-host test. All 72 CLI jobs completed;
both report hashes matched per input and comparison.

**Repeated bundle.** Same limits and snapshots, [bundles.py](bundles.py),
48 distinct indented JSON files in a single full-history commit. Two pairs
in reverse build order, five jobs per mode per container. All 40 jobs had
the same JSON/SARIF digest pair. Batch medians in milliseconds:

| Mode | IaC, before → after | Job wall, before → after | Cgroup CPU, before → after |
| --- | ---: | ---: | ---: |
| One-shot | 951/749 → 6/6 | 976/785 → 108/172 | 1,317/1,088 → 256/294 |
| Warm | 378/437 → 6/6 | 436/482 → 162/159 | 644/710 → 264/275 |

Worker startup was slower in both pairs, 300/311 → 318/371 ms. This is
separate from job latency. Median idle worker RSS excluding the helper was
7.8/7.8 → 7.7/7.7 MiB. Container peaks across both modes were 323/325 →
230/244 MiB. These are small, contended samples, not capacity estimates.

## Removing the Go Kubernetes and Dockerfile helpers

**PSA without a helper.** The image no longer ships `paikata-psa`;
`psa` and source non-root checks have no runtime fallback. The Go helper
remains a test oracle, mounted read-only from the `reference` build stage.
Differential cases fix the decoder rules before removal: 57 scalar spellings
in 9 policy-relevant positions plus 56 structural documents (570 per profile).
Profiles: restricted and baseline at v1.34, restricted v1.18 and baseline
v1.10. Each case ran through Rust and through the pinned Go helper.

| Result per profile | Cases |
| --- | ---: |
| Same, complete | 202 |
| Same, incomplete | 350 |
| Rust incomplete, Go complete | 18 |
| Go incomplete, Rust complete | 0 |
| Both complete, different findings | 0 |

All four profiles gave the same table. Before the final decoder rules, Rust
accepted tab separators and mixed-case booleans that Go rejects; both are now
incomplete. The 18 remaining cases are invalid octal integers (`08`,
`0128`), mixed-case words that Go keeps as strings (`tRue`, `yEs`, `oN` in
string fields) and null list entries. All are reported as incomplete scopes, not
clean results. Merge keys, YAML 1.1 octal, integral floats, numeric
quantities, case-insensitive envelopes and null annotations now match. The
4,093 upstream PSA labels still pass, and representative cases are in
[kubernetes.py](kubernetes.py).

**Source manifests.** Against all 264 YAML and JSON files of
[kubernetes/examples](https://github.com/kubernetes/examples/tree/22934a040acbb0c0aa103023ccbd871507bf17f6),
YAML files deferred to the Go decoder fell from 40 to 13 with byte-identical
JSON and SARIF. Numeric quantities (`cpu: 0.5`), LimitRange items,
monitoring and admission extension kinds and legacy volume plugin options no
longer defer. Remaining cases need Trivy's lenient parser or contain no
manifest: duplicate keys (5), `{{...}}` placeholders that YAML reads as maps
(5), a comment-only file (1) and non-Kubernetes YAML (2). One mutable
index added an empty `spec` to kinds without one; a unit control covers it.
A JSON number check also briefly rejected `true` and `false`; the suite
caught that before measurement.

**Dockerfiles.** A conservative Rust port of BuildKit's parser and Trivy's
strict instruction checks replaces the Go decoder for supported files.
Freeze 396 Dockerfiles by blob ID before comparing: 10 docker-library
repositories, the NGINX, Node.js and Rust images, kubernetes/kubernetes
v1.34.0 and kubernetes/examples. Compare reduced commands with the Go
decoder file by file:

| Result | Files |
| --- | ---: |
| Identical commands | 188 |
| Go rejects; Rust defers | 186 |
| Go decodes; Rust defers | 22 |
| Rust decodes; Go rejects or differs | 0 |

The 22 use `RUN --mount`, `FROM --platform`, multiple `COPY` flags or
`ONBUILD`. The evaluator does not support these with Go's output either.
Most corpus files still need Trivy config, because the native evaluator
accepts only simple `RUN` shells. Full scans of the corpus matched forced Trivy byte for byte.

One simple Dockerfile, 6 alternating pairs, 2 CPUs, 1 GiB, shared host:
median IaC 17.7 → 0.6 ms, scan wall 106.8 → 104.3 ms, CPU 227 → 217 ms,
maximum RSS 102.8 → 103.1 MiB. The whole-job difference is within noise.

## Terraform without the Go decoder

`paikata-decode` ran Trivy's HCL parser, evaluator and provider adapters and
sent the resulting state to the Rust checks. Rust now does all of it:
[`hcl.rs`](../engine/src/scanners/trivy/terraform/hcl.rs) parses HCL as
`hclsyntax` v2.25 does, [`eval.rs`](../engine/src/scanners/trivy/terraform/eval.rs)
reproduces Trivy's module evaluation, [`gate.rs`](../engine/src/scanners/trivy/terraform/gate.rs)
is the same admission gate, and [`adapt/`](../engine/src/scanners/trivy/terraform/adapt.rs)
ports the adapters for the 185 admitted resource types and 8 data sources,
including iamgo documents, ECS container definitions, Nifcloud certificate
expiry and Squealer's 48 default string rules. `paikata-decode` no longer
receives Terraform. Its Go Terraform code remains the reference, selected by
an explicit `PAIKATA_DECODE_BIN`.

Where Rust can't vouch for Trivy's exact result it declines, so the input goes
to Trivy: a file it can't parse sends every Terraform file to Trivy, as a
syntax error did before; an uncertain value is unknown, which the gate's
resolution check turns into a fallback for that configuration; an adapter
input outside the reproduced cases sends its configuration to Trivy.

**Comparisons**, each against the Go oracle built from the pinned Trivy:

| Check | Inputs | Result |
| --- | --- | --- |
| File syntax review | 2,859 `.tf`/`.tofu`/`.tfvars` files from 21 public repositories | Same verdict for 2,855; Rust declines 4 Go parses (template directives, provider functions); never accepts a file Go rejects |
| Gate verdict and fallback reason | the 21 repositories, 14 fixture configurations, 621 roots from Trivy's adapter and parser tests | Identical, except the repositories with declined files, where Go also left everything to Trivy |
| Evaluated attribute values | fixtures (1,150 attributes) | Identical |
| Adapted state, every leaf | 13 fixture and 1 registry configuration (19,094 leaves), 8 public configurations (1,428), 343 test-snippet configurations (65,885) | Identical after one fix |
| Squealer | 18,204 corpus strings and edge cases, 57 positive | Identical |

Order-independent comparison was needed because Trivy builds several lists by
iterating Go maps. The snippet comparison found one adapter difference, an
ECS cluster setting's default metadata line, now fixed. Evaluating every root
of the real repositories regardless of the gate also showed where Rust knows
less than Go (calls, loops, splats it doesn't evaluate). One pattern made Rust
know *more*: Trivy drops a `for_each` block it can't expand, which leaves a
sibling's stale value in place. Rust now rejects such a configuration rather
than dropping the block.

**Scans.** Full scans of the `fail` and `expressions` fixtures ran no helper
or Trivy process and matched forced Trivy byte for byte (362 and 59 IaC
findings). Two public repositories with native and Trivy configurations ran
one Trivy config process each and matched as well.

**Intended differences.**
- Rust declines a few files Go parses (template directives, provider
  functions). As with a syntax error, that sends every Terraform file in the
  scan to Trivy. In the corpus this affected only repositories Go also left
  to Trivy for other reasons.
- With Terraform present, the Go decoder used to read the whole batch. Now
  Rust decodes the YAML, JSON and Dockerfiles in it as in trees without
  Terraform, and only files Rust declines go to Go. A mixed tree that falls
  back then runs the Go manifest review for Rust-decoded manifests, as trees
  without Terraform already did. Reports are unchanged.
- Certificates with keys other than RSA, ECDSA (P-256/384/521) or Ed25519
  leave their configuration to Trivy.

**Timing.** Alternating builds of `main` at #182 (`a290f20`) and this change,
6 pairs, 2 CPUs, 1 GiB, offline, shared host (load 4–6), medians:

| Input | IaC ms | Job wall ms | CPU ms | Maximum RSS MiB |
| --- | ---: | ---: | ---: | ---: |
| `fail` fixture, 11 files, all native | 120 → 12 | 154 → 146 | 349 → 264 | 103 → 103 |
| `expressions` fixture, 13 files, modules | 30 → 8 | 87 → 87 | 258 → 228 | 104 → 103 |
| learn-terraform-dynamic-credentials, 48 files, 2 native | 392 → 373 | 395 → 376 | 639 → 626 | 192 → 204 |
| terraform-google-network, 255 files, 4 native | 745 → 709 | 750 → 714 | 1,311 → 1,280 | 269 → 270 |

JSON and SARIF were byte-identical between the builds. Where most files still
need Trivy, its process dominates and the saving is the decoder start and
evaluation. The 11 MiB higher peak on the credentials repository was not
investigated. Not measured: a quiet host and worker jobs.

## Declined files without the Go decoder

After #182 and #185, `paikata-decode` still received every Dockerfile, YAML and
JSON file the Rust decoders declined. It decoded some of them and classified
the rest: **inert** (Trivy's built-in checks ignore it), a possible Ansible
playbook, and whether Paikata's manifest review would find nothing. Rust now
does all of it, and the image no longer contains the helper; it is built in the
`reference` stage as a test oracle next to `paikata-psa`, and
`PAIKATA_DECODE_BIN` selects it explicitly.

**Design.** Every classification is one-sided. Rust marks a file inert, rules
out a playbook or attests a no-op review only when it can prove the Go result
would be the same; otherwise the file stays unhandled and Trivy reads it,
which costs time but never findings.

- Dockerfiles: Trivy reads only the names its detector accepts, and skips a
  file BuildKit's lenient parser rejects. Rust proves the second only for an
  unknown instruction on a logical line, such as a template's `{{` or
  `CROSS_BUILD_COPY`.
- YAML: Trivy's Kubernetes and CloudFormation detectors need `apiVersion`,
  `kind` and `metadata`, or `Resources`. Without a `---` line Trivy reads one
  document, so Rust checks its top-level keys. With one, Trivy parses each part
  on its own, so Rust requires each word to appear in some scalar of the whole
  stream: a key in any part is text the stream holds in a scalar, not a
  comment. Tags, merge keys, aliases at the top level and YAML Granit can't
  parse fall back to the raw text.
- JSON: parsed with serde and matched like `encoding/json`, including
  case-insensitive struct fields with `ſ` and Kelvin folding, ARM resources
  and CloudFormation's `map[string]map[string]any`. JSON with comments is
  invalid for every detector except ARM's, which needs a `$schema` key.
- Playbooks: a root that starts with anything but a list, alias or node
  property can't be one, parseable or not; a list is parsed.
- Review: files without both markers and Helm templates are skipped, as in Go.
  Otherwise Rust walks the YAML and rejects what yaml.v3 or `ManifestNode`
  could fail on (duplicate or merge keys, anchors, tags, numbers in other
  bases, special floats, exponents, long integers, dates) and kinds whose pod
  spec the review inspects.

BuildKit flags no longer need Go either: the Rust parser applies `BFlags.Parse`
for `FROM`, `COPY`, `ADD` and `RUN` and the parse-time `--mount`, `--network`
and `--security` checks. On the 396-file Dockerfile corpus Rust now decodes
267 files exactly as the Go decoder and declines 129; Go decoded two of those
(`ONBUILD`, a quoted flag). Of the 20 files that newly parse, each compared
alone with Trivy, 2 matched and 18 reach Trivy anyway, through the shell
tokenizer's deferral.

**Differential.** Each file ran alone through the Go decoder, frozen before any
comparison (`classification_matches_go`, ignored; `parser_matches_go_decoder`).

| Corpus | Files | Rust decoded | Inert, both | Missed inert | Missed review | Go decoded, now Trivy | Rust unsafe |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Development: 8 repositories | 4,352 | 410 | 1,711 | 96 | 147 | 45 | 0 |
| Held-out: 8 other repositories | 3,929 | 890 | 2,058 | 125 | 42 | 103 | 0 |
| Dockerfile corpus | 396 | 267 | 20 | 0 | – | 2 | 0 |

"Unsafe" means Rust claimed inert, not a playbook or a no-op review where Go
didn't. Development repositories: ansible-examples, aws-cloudformation-templates,
todo-nodejs-mongo, argo-cd, helm/examples, prometheus, ingress-nginx and
super-linter. Held-out: microservices-demo, kustomize, ansible-lint,
opentelemetry-helm-charts, azd-starter-bicep, aws-cdk-examples, traefik and
docusaurus, all shallow clones whose revisions and blob IDs were recorded
first. The held-out run first gave 146 missed inert files with 0 unsafe; it
then motivated the single-document rule (a workflow embedding a manifest in a
block scalar), so the second held-out row isn't independent for that rule.

Most remaining misses are Helm templates inside charts, which Trivy scans
anyway because of `Chart.yaml`, invalid YAML and manifests Rust declines.
Files Go decoded but Rust declines go to Trivy now: unquoted timestamps from
`kubectl get -o yaml` dumps, and kinds the Rust decoder doesn't validate yet
(IngressClass, HorizontalPodAutoscaler v1, admission webhooks, `List`).

**Scans.** kubernetes/examples, the Dockerfile corpus and four Terraform inputs
gave byte-identical JSON and SARIF to forced Trivy with no decoder process.
Full offline scans of all 16 repositories gave identical IaC findings, failed
scopes and Trivy fallback reasons with `main` (#185) and this change; those
repositories fall back for other reasons, so their wall times show only noise.

**Timing.** A small tree with a workflow, `tsconfig.json` with comments, a
kustomization, a Deployment and a Dockerfile using `RUN --mount` sent four
files to `paikata-decode` on `main` and now none. Six alternating pairs, 2 CPUs,
1 GiB, offline, shared host (load about 11), medians: IaC stage 15.9 → 1.1 ms,
CPU 219 → 197 ms, maximum RSS 103 MiB both; job wall 80 → 75 ms, within the
62–99 ms spread. Reports were identical. Not measured: a quiet host, worker
jobs and image build time.

## Helm template rendering

Four complete scans that stopped starting Trivy because
[Rust renders their charts](stateless.md#rendering-helm-templates-in-rust), by
median paired saving:

| Complete scan | Wall ms | CPU ms | Peak RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| FusionAuth/charts `e74b34f7ffd2` | 675.6 | 802.4 | 141.3 | 106.6 |
| goauthentik/helm `69e8dc899bdc` | 648.1 | 801.3 | 150.9 | 115.4 |
| PrivateBin/helm-chart `28857011ca3b` | 511.1 | 612.1 | 145.5 | 103.9 |
| SchwarzIT/node-red-chart `e1ac3ebd1391` | 489.5 | 595.1 | 145.0 | 110.4 |

All 80 pairs were faster. Express, an unchanged control, took 0.4 ms more wall
time and 0.8 ms less CPU by paired median, with 0.3 MiB more cgroup memory. It
was faster in 8 of 20 pairs. Medians per build:

| Complete scan | Wall ms | CPU ms | Peak RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| FusionAuth/charts | 703.1 → 24.9 | 869.4 → 62.1 | 185.4 → 43.9 | 137.3 → 29.9 |
| goauthentik/helm | 679.8 → 33.2 | 866.1 → 69.4 | 193.3 → 41.4 | 142.1 → 26.5 |
| PrivateBin/helm-chart | 527.0 → 17.0 | 647.4 → 33.6 | 182.2 → 36.9 | 124.7 → 20.9 |
| SchwarzIT/node-red-chart | 509.5 → 20.0 | 645.7 → 49.8 | 187.2 → 42.2 | 136.0 → 25.7 |
| express (control) | 28.9 → 28.6 | 65.2 → 63.6 | 57.8 → 57.7 | 44.0 → 44.4 |

Before is `2a0fbfe`. Each input ran in 20 alternating pairs of fresh offline
processes, and JSON, SARIF and normalized CycloneDX graphs matched in every
pair. The host was busy (load average 16 at the start, 27 at the end), so rely
on the paired savings. These are not warm worker measurements.

All four are development inputs chosen because Trivy is gone. They don't
estimate a typical Helm repository: on 42 unseen ones, only one more scan
stopped using Trivy, and scans that still do weren't timed.

## Skipped chart and manifest review timings

On the [42 unseen repositories](stateless.md#skipped-helm-charts-and-manifest-reviews),
only one complete scan stopped starting Trivy. On `quickwit-oss/helm-charts`
that saved 419 ms wall time, 527 ms CPU and 165 MiB peak process RSS by
paired median. The next four scans dropped a manifest review but kept
`config`. Their wall savings were less consistent, especially under load.
No incomplete scan contributed a timing.

The first column of numbers gives separate wall medians for `96f7771` and
`14a8ef4`. Savings are medians of **within-pair differences**, not differences
of those medians. Negative savings mean regressions.

| Complete scan | Wall ms before → after | Wall saved ms | CPU saved ms | RSS saved MiB | Cgroup peak saved MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| quickwit-oss/helm-charts `4c00299777e8` | 432 → 14 | 418.6 | 527.1 | 164.9 | 125.1 | 10/10 |
| ckotzbauer/helm-charts `8d729a4d098d` | 952 → 748 | 205.7 | 270.7 | 23.0 | 19.2 | 9/10 |
| penpot/penpot-helm `3177ee0bd62e` | 668 → 619 | 51.5 | 85.0 | 3.5 | 1.5 | 8/10 |
| stcox/gke-wordpress `c5aad63821ac` | 665 → 700 | 43.9 | 81.2 | 14.2 | 12.7 | 7/10 |
| OpstimizeIcarus/cubejs-helm-charts-kubernetes `9c56d2ab254b` | 472 → 456 | 24.3 | 27.1 | −0.3 | −0.5 | 7/10 |
| Earlier: dirsigler/uptime-kuma-helm `09928909cc30` | 476 → 18 | 461.4 | 589.7 | 165.5 | 127.5 | 10/10 |
| Earlier: ricoberger/vault-secrets-operator `fe0806bf74ec` | 751 → 57 | 674.4 | 900.5 | 134.1 | 112.4 | 10/10 |
| Earlier: dexidp/helm-charts `bafe9258e234` | 657 → 24 | 634.6 | 786.6 | 152.8 | 117.5 | 10/10 |
| Earlier: agabani/tor-operator `2f49d96caecd` | 1,061 → 142 | 907.6 | 1,242.9 | 147.9 | 146.7 | 10/10 |
| Earlier: fluent/helm-charts `58c8419a70ed` | 1,903 → 1,038 | 855.9 | 1,098.7 | 31.6 | 33.3 | 10/10 |
| Express control `4d9352bb2213` | 61 → 63 | 0.6 | −11.9 | 0.6 | 0.6 | 6/10 |

The first four earlier scans stopped starting Trivy. Fluent kept `config`.
The host was busy (one-minute load averages of 72 and 71 at the start and
end). On `stcox` seven pairs were faster but the separate wall median rose
35 ms. The unchanged Express control used 12 ms more CPU by paired median.
Don't extrapolate these selected, contended runs to other scans or workers.

Build order alternated. Each scan used a fresh offline process in a fresh
4 GiB Linux arm64 container with the same read-only databases. Timing began
after the one-commit checkout, excluding Docker startup. CPU includes child
processes. Peak RSS is the largest child process, not a sum; the cgroup
peak includes setup and file cache. All 110 pairs matched on JSON, SARIF
and normalized CycloneDX graphs.

## Independent chart timings

On the [new 42-repository set](stateless.md#independent-charts-and-npm-installation-paths),
the two complete scans that stopped starting Trivy saved 383 and 451 ms wall
time. Of the four complete scans that still ran Trivy but excluded charts,
three saved 23–164 ms and one cost 4 ms more. These are **paired median
savings** from `977d228` to `7019936`; negatives are regressions.

| Complete scan | Charts excluded | Wall ms | CPU ms | Peak RSS MiB | Cgroup peak MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| irahardianto/multitenant-microservices-demo `d4e0e389a6b0` | No Trivy | 451.4 | 567.2 | 190.9 | 143.3 | 20/20 |
| evryfs/helm-charts `eb9a2ad29bdc` | No Trivy | 383.3 | 500.1 | 156.0 | 127.6 | 20/20 |
| mintel/dex-k8s-authenticator `2cbcf28dc25e` | 1 | 23.4 | 27.0 | −0.2 | −1.3 | 18/20 |
| rimusz/charts `2e068e975167` | 4 | 99.0 | 118.1 | 24.2 | 24.8 | 20/20 |
| t3n/helm-charts `53c584dfd364` | 11 | 163.6 | 196.4 | 11.2 | 10.5 | 20/20 |
| pascaliske/helm-charts `a204863eebc2` | 2 | −4.0 | −16.4 | −5.2 | −4.9 | 9/20 |
| Express control `4d9352bb2213` | — | 0.5 | −2.4 | 0.2 | 0.0 | 11/20 |

Each pair alternated build order. Each scan used a fresh offline process in a
fresh 4 GiB Linux arm64 container, with the same read-only databases. Timing
started after setting up the one-commit checkout. Wall and CPU cover the
scanner and its children, not Docker startup. Peak RSS is the largest child
process, not a sum; the cgroup peak includes setup and file cache. JSON,
SARIF and normalized inventories matched in all 140 pairs. Host load average
went from 6 to 8. These are selected complete scans, not warm worker timings
or a speed estimate for the other 36 repositories.

## Kubernetes kinds and Helm function timings

Five unseen repositories stopped starting Trivy
[with these two changes](stateless.md#kubernetes-kinds-and-more-helm-functions-on-unseen-repositories).
All five are complete scans. Median paired savings:

| Complete scan | Wall ms | CPU ms | Peak RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Prismer-AI/k8s4claw `513849e404e2` | 501.5 | 682.7 | 145.1 | 130.4 |
| alcounit/selenosis-deploy `0071772246e9` | 676.9 | 808.0 | 191.7 | 148.5 |
| ekristen/dockit `bb55a0196b86` | 415.8 | 533.7 | 141.0 | 111.7 |
| oguzhan-yilmaz/steampipe-powerpipe-kubernetes `0ecbe216cd5a` | 512.3 | 622.9 | 156.3 | 121.7 |
| ownkube/kubernetes-events-exporter `f2ab739a0f6f` | 452.2 | 569.0 | 160.7 | 126.1 |

All 100 pairs were faster. Express, an unchanged control, was level on wall time
and used 1.6 ms more CPU and 0.2 MiB more peak RSS by paired median. It was faster
in 10 of 20 pairs. Medians per build:

| Complete scan | Wall ms | CPU ms | Peak RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Prismer-AI/k8s4claw | 753.1 → 253.6 | 1224.6 → 533.2 | 208.6 → 63.8 | 200.3 → 69.3 |
| alcounit/selenosis-deploy | 693.3 → 15.6 | 854.4 → 45.0 | 231.3 → 39.4 | 175.9 → 25.8 |
| ekristen/dockit | 487.6 → 67.1 | 701.2 → 162.7 | 186.9 → 45.8 | 141.7 → 30.1 |
| oguzhan-yilmaz/steampipe-powerpipe-kubernetes | 527.4 → 15.0 | 667.4 → 45.6 | 199.1 → 42.8 | 147.9 → 26.6 |
| ownkube/kubernetes-events-exporter | 518.5 → 67.9 | 738.6 → 167.6 | 206.0 → 46.2 | 155.2 → 30.2 |
| express (control) | 34.5 → 34.1 | 80.6 → 81.9 | 57.9 → 58.1 | 44.5 → 44.7 |

Before is the build that [renders Helm templates](#helm-template-rendering)
without these changes. Each input ran in 20 alternating pairs of fresh offline
processes, and JSON, SARIF and normalized CycloneDX graphs matched in every pair.
The host was busy (load average 10 at the start, 15 at the end), so rely on the
paired savings. These are not warm worker measurements.

These five were chosen because Trivy is gone. The other 37 unseen repositories
weren't timed, and 34 of them still start Trivy.

## Helm value substitutions

Four complete scans that stopped starting Trivy, by median paired saving:

| Complete scan | Wall ms | CPU ms | Peak RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| BorisPolonsky/dify-helm `fdb4779ac0af` | 625.6 | 754.3 | 128.4 | 108.6 |
| docker/compose `051fa5e1c71b` | 417.7 | 783.0 | 143.0 | 108.7 |
| companyinfo/helm-charts `4726fed1ed25` | 385.6 | 449.6 | 148.5 | 109.0 |
| cloudquery/helm-charts `cb0da4bc440b` | 309.0 | 387.5 | 144.9 | 101.9 |

All 80 pairs were faster. Express, an unchanged control, took 1.2 ms more wall
time and the same CPU by paired median, with 1.7 MiB more RSS and 0.1 MiB more
cgroup memory. It was faster in 6 of 20 pairs. Medians per build:

| Complete scan | Wall ms | CPU ms | Peak RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| BorisPolonsky/dify-helm | 701.1 → 51.0 | 944.4 → 161.1 | 186.9 → 58.6 | 153.8 → 45.1 |
| docker/compose | 1,159.7 → 692.8 | 2,258.5 → 1,372.1 | 218.1 → 75.3 | 210.6 → 99.3 |
| companyinfo/helm-charts | 406.0 → 20.6 | 502.7 → 45.9 | 188.7 → 39.9 | 138.5 → 27.1 |
| cloudquery/helm-charts | 328.5 → 20.0 | 419.0 → 34.5 | 180.4 → 35.1 | 124.0 → 21.8 |
| express (control) `4d9352bb2213` | 28.6 → 28.5 | 63.9 → 65.1 | 57.1 → 58.6 | 43.5 → 43.5 |

Before is `d7f13fe` with the [Ansible batch](#ansible-projects), whose timing
method applies with 20 pairs per input. JSON, SARIF and normalized CycloneDX
graphs matched in every pair. The host was busy (load average 17 at the start,
64 at the end), so rely on the paired savings, not the columns above. The
Docker Compose snapshot excludes one link.

These are fresh offline processes, not warm worker measurements. All four are
development inputs where Trivy is gone, not a speed estimate for Helm
repositories: [most still start it](stateless.md#helm-charts-on-unseen-repositories).

## Ansible projects

On the [held-out Ansible panel](stateless.md#ansible-projects-on-unseen-repositories),
14 of 23 complete scans stopped starting Trivy. Across those 14, the median
paired saving was **348.8 ms wall, 442.1 ms CPU, 148.8 MiB peak process RSS
and 101.1 MiB cgroup peak**. All 140 pairs were faster. These are the affected
complete scans, not an average over all 42 repositories. The unchanged Express
control was 0.3 ms slower by paired median (10 faster, 10 slower) and used
1.0 ms less CPU, 0.5 MiB more RSS and 0.1 MiB less cgroup memory.

Medians per build, `052d356` → `7ddd4a6`. Each pair ran `paikata scan --offline`
in fresh arm64 Linux containers with two CPUs, 3 GiB and the same read-only
advisory snapshots. Ten alternating pairs per repository, 20 for Express,
after discarding one pair per input. The timer covers the CLI through report
writing, not container startup or preparation of the single-commit snapshot.
No full history, tracing or warm workers. CPU is the cgroup usage delta;
RSS is the largest child process peak, not their sum. Cgroup `memory.peak`
includes setup, the harness and charged cache. Each pair matched on JSON and
SARIF bytes and the normalized CycloneDX graph. Paired savings above are
medians of differences, not differences of the columns below.

| Repository at revision | Wall ms | CPU ms | Peak RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| ansible-collections/ansible-consul `8e1b4d0df4d8` | 411.9 → 95.1 | 600.5 → 143.4 | 182.8 → 60.2 | 131.2 → 52.5 |
| geerlingguy/ansible-collection-mac `2c57c6883946` | 380.6 → 10.7 | 463.9 → 19.2 | 178.2 → 27.5 | 116.3 → 16.9 |
| geerlingguy/ansible-role-apache `e81915e791c3` | 322.9 → 10.3 | 389.3 → 17.7 | 178.3 → 27.7 | 120.6 → 17.0 |
| geerlingguy/ansible-role-certbot `8180fe8c1aee` | 346.6 → 12.7 | 423.4 → 18.6 | 184.5 → 28.2 | 127.4 → 17.7 |
| geerlingguy/ansible-role-docker `5daab495728f` | 338.3 → 9.2 | 413.5 → 16.0 | 175.9 → 27.4 | 115.0 → 17.0 |
| geerlingguy/ansible-role-firewall `39abac594b45` | 345.9 → 9.8 | 429.0 → 15.5 | 192.8 → 27.5 | 130.7 → 17.0 |
| geerlingguy/ansible-role-postgresql `3e6b4e683f37` | 352.3 → 11.6 | 432.3 → 18.8 | 191.9 → 27.4 | 142.2 → 17.5 |
| githubixx/ansible-role-wireguard `531b9e4e63f5` | 360.1 → 13.7 | 441.4 → 28.8 | 195.0 → 29.8 | 136.4 → 20.1 |
| lae/ansible-role-proxmox `bf0f207e5792` | 405.4 → 25.1 | 545.8 → 61.9 | 178.3 → 37.0 | 125.4 → 25.1 |
| onemarcfifty/cheat-sheets `6caebd9a8db5` | 369.7 → 20.7 | 477.0 → 43.4 | 182.4 → 35.2 | 128.3 → 22.6 |
| phansible/phansible `e86183a006df` | 426.5 → 93.4 | 665.6 → 207.4 | 188.1 → 55.8 | 154.0 → 63.7 |
| rdbreak/rhcsa8env `b523d413e0f0` | 404.7 → 8.7 | 491.7 → 14.9 | 174.9 → 25.2 | 111.9 → 14.5 |
| roots/trellis `d9b5cff854fc` | 417.4 → 88.5 | 614.8 → 146.9 | 188.9 → 54.3 | 139.0 → 49.6 |
| wazuh/wazuh-ansible `66c9a42317ef` | 436.0 → 63.1 | 639.9 → 162.6 | 191.3 → 52.0 | 155.6 → 44.8 |
| express (control) `4d9352bb2213` | 30.0 → 30.4 | 59.4 → 58.3 | 53.8 → 54.2 | 42.2 → 41.8 |

## Links and non-ASCII names in IaC discovery

Any symlink or non-ASCII file name used to send the whole tree to `trivy
config`. In 16 open-source repositories that was the most common fallback
(5 repositories). Neither rule was needed:

- Trivy's walker (`pkg/fanal/walker/fs.go`) passes only regular files to the
  analyzers, `filepath.WalkDir` doesn't follow directory links, and the
  misconfig scanners read the in-memory filesystem built from those files.
  Ansible's OS-path reads are for host configuration such as
  `/etc/ansible/hosts`, not repository files. Paikata's Go manifest review
  also skips non-regular files. A link and everything behind it is therefore
  invisible to configuration checks, and discovery now ignores it. Static
  analysis still keeps the full rule set for links.
- A path Trivy's skip list can't name was already rescanned by Trivy and its
  native findings dropped (`literal`). The only non-ASCII hazard is name
  detection. Go's case mapping and folding turn exactly four runes into ASCII
  letters (`İ`, `ı`, `ſ` and the Kelvin sign, checked over all of Unicode),
  so Trivy can detect `Doc\u{212A}erfile` as a Dockerfile. A name with one
  of them makes the tree mixed, and Dockerfiles join Trivy's batch.

macOS's filesystem treats the Kelvin sign as `K`, so that fixture is created
inside the Linux container.

**Fixtures** (Rust unit controls and container runs, compared with forced
Trivy). Links to a YAML file, a Dockerfile, a `Chart.yaml`, chart, Terraform
module and Ansible `roles` directories outside the tree, `/etc/hosts` and a
missing target; Kubernetes YAML and JSON under `æøå/`; `新.md`. Before, Trivy
ran on the whole tree. After, neither Trivy nor the review ran, and JSON and
SARIF were byte-identical to forced Trivy (31 IaC findings). With a module
behind a link, Rust's Terraform declines the configuration and Trivy reads
the remainder, as it would without the link. With `naïve/main.tf`,
`café/Dockerfile`, `ſervice.yaml` and the Kelvin-sign Dockerfile added,
Trivy rescans those and results are again byte-identical (59 findings).

**Repositories.** Full offline scans of the 16 repositories from
[declined files](#declined-files-without-the-go-decoder) gave identical IaC
findings and failed scopes before and after. Four of the five former whole-tree
fallbacks now reach a later reason: argo-cd (a possible playbook), super-linter
and kustomize (charts or project inputs), docusaurus (declined files; job wall
3.8 → 1.6 s, one run each). ansible-lint keeps it: every configuration file
sits under an Ansible project marker, so nothing is native. The remaining
reasons, not links, now decide the fallback rate.

## Declined Kubernetes kinds and timestamps

**Since then:** Rust reads any kind that no check names, without a schema. See
[Kubernetes kinds without a schema](#kubernetes-kinds-without-a-schema).

The Rust decoder used to decline IngressClasses, `autoscaling/v1` and
`v2beta2` HorizontalPodAutoscalers, admission webhook configurations, `v1`
Lists and documents with unquoted timestamps, so Trivy read them. They are
now native. `autoscaling/v2beta1` has its own metric fields and stays with
Trivy.

**Why the checks are known.** Of the pinned Kubernetes checks, only KSV-0037
(kube-system namespace) and KSV-0110 (default namespace) don't filter by
kind, and KSV-0110 lists workload kinds. No check matches kinds by substring,
so `IngressClass` can't hit an `Ingress` rule. KSV-0037 reads `input.spec`;
webhook configurations and Lists have none. Trivy matches a List itself, not
its items: a List wrapping a privileged Pod in kube-system reports nothing. A
List with a namespace or `spec` fails the strict `ListMeta` check and goes to
Trivy, as does any List outside core `v1`. The deprecated-API check (KSV-0107)
reported nothing for the beta versions in this pin.

**Timestamps.** yaml.v3 resolves a plain RFC 3339 timestamp or date to a time,
which Trivy passes to Rego in RFC 3339 without fractional seconds (`+00:00`
becomes `Z`). Rust does the same for `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`
and `YYYY-MM-DD`, validating the calendar; other layouts yaml.v3 accepts
(`t`, a space, short fields) and invalid dates stay declined. Trivy keys maps
by the raw text, so a timestamp key is declined.

**Validation.** A 21-file corpus covers each kind with and without
kube-system, the beta versions, Lists (empty, wrapping a privileged Pod, a
ClusterRole and a Service with external IPs), JSON and a multi-document file.
Forced Trivy and native reports were byte-identical (24 IaC findings), and the
call trace showed Trivy reading only the two `v2beta1` files. Unit controls
include unknown fields, `v2beta1` metrics on `v1`, Lists with a namespace,
`spec` or another API, invalid dates and other timestamp layouts.

## Kubernetes kinds without a schema

Rust used to need a strict schema for every Kubernetes manifest, so one custom
resource or CustomResourceDefinition could start Trivy. It now checks whether
one of the pinned rules names the kind before requiring a schema. The rules
name 21 kinds and match them case-insensitively.

**What can still be reported.** For any other kind, Trivy can report only
KSV-0037, use of `kube-system`, unless the manifest has `spec.containers`,
`spec.initContainers` or `spec.automountServiceAccountToken`. Those go to
Trivy, as do:

- keys that could make the file an admission review or a CloudFormation, ARM or
  Terraform document;
- a top-level string that names a checked kind, because Trivy also compares
  those under cloud providers' names;
- `annotations` that aren't a map of strings, and other header fields Helm
  can't decode, because Helm then skips the whole chart.

After parsing, Rust discards secret data and large schemas from these
manifests. It keeps the header, namespace, labels, priority class and source
locations for the remaining check.

**Empty namespaces.** `namespace:` with no value in YAML isn't the default
namespace to Trivy. In JSON, Trivy drops a null and the default applies, so
JSON with one goes to Trivy.

## CloudFormation without Trivy

Rust now ports Trivy 0.77's CloudFormation parser and the AWS adapters for
EC2, IAM, S3 (with bucket policies), Lambda, CloudWatch log groups, SNS, SQS,
Secrets Manager, EFS, DynamoDB and DAX, and Elastic Load Balancing v2, and
evaluates the existing cloud checks on the result. A template is native only
when every resource type an adapter reads is ported; ECS, CloudFront, RDS, API
Gateway, SAM and the rest send it to Trivy.

**Oracle.** A Go program built in the pinned Trivy module detects each file as
Trivy does, parses it with `parser.ParseFile` and prints
`cloudformation.Adapt(...).ToRego()`. The ignored test
`adapt::cloudformation::tests::dump_states` prints Rust's state. A comparison
checks every field Rust emits: value, start line, file, managed, unresolvable
and the outermost reference, which is what Trivy reports as the resource.

**What the oracle found.** yaml.v3 places a tagged node at its tag and a block
scalar at its indicator, one line before granit's position; a resource starts
one line above its mapping. Trivy turns timestamps and unknown tags such as
`!Rain::Embed` into nil properties, reads JSON `null` as an empty list and a
`Default` of null as no default. A nested path's last property is returned
unresolved, so a typed read resolves it, and a function failing on that first
read gives the default rather than an unresolvable value. iamgo formats a
nested list in a multi-value field with `%s`, so `!Join` in a policy resource
becomes `"[arn:aws:s3::: Bucket]"`; the shared policy reader now does that
instead of giving up, which also applies to Terraform policies.

Two Trivy behaviours are reproduced through the checks. A Lambda function
without `TracingConfig` has a zero-valued mode, and `obj_by_path` then reports
the function, so the adapter gives the mode the function's metadata. A DynamoDB
table without `SSESpecification` reads an absent property with no file, and
Trivy reports AWS-0025 unlocated, once per file however many tables. The
checks keep such causes for CloudFormation only. The S3 log-delivery exemption
for AWS-0089 and AWS-0132 now reads bucket policies, with AWS-0089 matching
`Allow` exactly and AWS-0132 ignoring case, as the Rego does.

**Results.**

| Corpus | CloudFormation files | Adapted, identical state | Different | Declined |
| --- | ---: | ---: | ---: | ---: |
| aws-cloudformation-templates (development) | 294 | 217 | 0 | 72 + 5 Go parse errors |
| aws-cdk-examples | 10 | 8 | 0 | 2 |
| synthetic intrinsic variants | 31 | 31 | 0 | 0 |
| widdix/aws-cf-templates (held out) | 67 | 41 | 0 | 26 |
| ecs-refarch-cloudformation (held out) | 8 | 5 | 0 | 3 |

The held-out repositories were cloned and their revisions and 85 blob IDs
recorded before any result was read (widdix `ff835c9`, ecs-refarch
`a257e22`); nothing changed after. The development corpus shaped the port and
is not independent.

End to end, native and forced-Trivy reports were byte-identical in JSON and
SARIF: 1,139 IaC findings on the development repository, 379 on the held-out
pair and 375 on the synthetic corpus, which includes the unlocated DynamoDB
and Lambda cases. Trivy still ran for declined templates, with the adapted ones
in its skip list. The 16 repositories from
[declined files](#declined-files-without-the-go-decoder) gave identical IaC
findings and failed scopes against `main`.

**Timing.** IaC stage medians against `main`, alternating pairs with
`--cpus=2 --memory=4g` on a contended host (load 15 to 23), so treat these as
rough: aws-cloudformation-templates 3.24 s to 1.67 s and 4.4 s to 2.6 s CPU
(4 pairs; Trivy still runs for 72 declined templates); kubernetes/examples
634 ms to 619 ms (4 pairs, unchanged). A first build regressed
opentelemetry-helm from 28.7 s to 39.2 s: every declined file mentioning
`Resources` was parsed as a template, and locating tags counted newlines from
the start of the file, quadratic on large CRDs. With a newline index and a
top-level `Resources` gate the medians were 28.2 s on `main` and 25.3 s here
(3 pairs). No quiet-host run was made.

**Declines.** A failure inside another function's arguments (Trivy marks the
failed argument, so the enclosing function resolves differently next time), a
map mixing a function name with other keys (Go picks a random first key),
`Fn::Sub` variables whose values contain `${`, `Fn::Cidr`, anchors, several
documents, inline `trivy:` or `tfsec:` ignores, another detector's markers,
`Boolean` or `Integer` parameters without a default, and policy documents that
need HTML escaping all send the template to Trivy. A function failing as a
property's own value is unresolvable, as in Trivy. In the development corpus
the remaining blockers are CloudFront (14 templates), SAM (15), ECS (12), RDS
(12) and API Gateway (5).

## Live Kubernetes

Four alternating pairs per input on shared Linux arm64 with other scanner
jobs active. One fresh container per scan, 2 CPUs, 1 GiB and no network
except loopback. Start [the mock API](../fixtures/cluster/mock.py) with
no arguments, `writer` (adds a Role with create permission), `settings`
(adds two ConfigMaps), `workloads` (adds a Pod and an Ingress), `components`
(adds four control-plane Pods) or `mixed` (adds a 65-container Pod beyond
the native limit). Run
`paikata cluster --kubeconfig /fixtures/cluster/config --offline --target fixtures`
with `TRIVY_BIN=/usr/local/bin/trivy` for the reference. For native, remove
the scanners from PATH and provide only `PAIKATA_TRIVY_BIN=/usr/local/bin/paikata-trivy`
for the mixed input. All 48 scans were complete and both report hashes
matched per input. The mixed case needed one local config pass, not a second
cluster traversal.

Medians, reference → native. Wall includes CLI startup, API calls and
reports, not container or server startup. CPU and maximum child process RSS
are from `wait4`; the small process RSS includes the launcher footprint.
Cgroup `memory.peak` includes the server, harness and charged file cache.
Shared mappings can count towards RSS without being charged to that cgroup.

| Input | Findings | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Supported | 121 | 4,655 → 21.4 | 1,936 → 10.1 | 187.7 → 15.4 | 126.3 → 20.2 |
| Writer | 122 | 4,321 → 17.8 | 1,557 → 8.7 | 183.2 → 15.5 | 121.1 → 19.9 |
| Settings | 123 | 4,179 → 17.2 | 1,397 → 10.6 | 187.1 → 15.5 | 123.5 → 20.4 |
| Workloads | 159 | 4,698 → 45.4 | 1,863 → 13.7 | 188.6 → 15.5 | 123.8 → 20.2 |
| Components | 221 | 5,679 → 116.1 | 2,628 → 25.7 | 200.9 → 15.5 | 137.0 → 20.7 |
| Mixed | 1,097 | 5,777 → 1,591 | 2,742 → 1,468 | 207.3 → 208.0 | 145.1 → 153.0 |

The mixed run increased maximum process RSS by 0.7 MiB and cgroup peak
by 7.9 MiB. This measures a small synthetic API on the same host, not
production network latency, typical RBAC complexity or cluster capacity.
The native client avoids discovery, registry-credential lookups and the
external scanner startup on supported objects.

Small-job check against the preceding native build (ConfigMap support,
before Ingress and control-plane checks): four alternating fresh-container
pairs gave 113.0 → 78.4 ms for Supported but 37.5 → 51.4 ms for Settings.
Host contention was high: Supported alone ranged from 50.9 to 469.2 ms.
To check the Settings regression, keep one server and container per input,
alternate the two executables with their own rule metadata for 25 pairs,
and start a new CLI process each time. Both reports matched throughout.
Supported medians were 46.0 → 50.1 ms wall and 17.0 → 16.7 ms CPU;
Settings 26.0 → 26.9 ms wall and 14.5 → 14.2 ms CPU. The newer build won
12/25 and 15/25 wall comparisons respectively. Median process RSS was
unchanged (16.0 and 16.3 MiB); the shared cgroup peaks (39.1 and 27.7 MiB)
cannot be attributed to one build. The larger slowdown did not repeat, but
this does not rule out a small regression on a quiet host.

## Dockerfiles that mention "ignore"

The Rust Dockerfile parser and the Go reference decoder declined any file
containing `ignore` in any case, to leave Trivy's inline ignore rules to
Trivy. Trivy's `pkg/iac/ignore` splits each line at spaces, trims `#`, `/`
and `*`, and only accepts a part starting with exactly `trivy:` or `tfsec:`.
Both decoders now decline only text containing one of those prefixes. On the
panel this was excalidraw's last configuration fallback: its Dockerfile says
"do not ignore optional dependencies".

Ten synthetic Dockerfiles (an `ignore` comment, `--ignore-scripts`,
`Trivy:ignore` and `TRIVY:IGNORE`, which Trivy doesn't honour, real
`trivy:ignore` and `tfsec:ignore` rules, `xtrivy:ignore`, a bare `ignore:`
rule) and the four corpus files mentioning `ignore` each gave identical JSON
and SARIF natively and with forced Trivy; only the `trivy:` and `tfsec:` files
still reported a fallback. `parser_matches_go_decoder` over the Dockerfiles of
the panel and corpus found the nine newly decoded files (the corpus holds four of them twice) identical to the Go
decoder's output.

## Health checks and ERB YAML after the Go decoder

After #194 three panel snapshots handed configuration to Trivy that the Go
decoder had handled: outline's Dockerfile, whose `HEALTHCHECK --interval=1m`
the Rust parser declined because it knew no `HEALTHCHECK` flags, and two ERB
YAML files in jasmine and brakeman. ERB doesn't parse as YAML, so the
classifier falls back to the raw text, and a `%` anywhere (jasmine) or a `!`
in a comment (brakeman) kept them from being inert.

- `HEALTHCHECK CMD` accepts BuildKit's `--interval`, `--timeout`,
  `--start-period`, `--start-interval` and `--retries`. Durations follow
  `parseOptInterval` for unsigned `ns` to `h` terms; a fraction needs 2 ms,
  not 1 ms, because Go rounds it through a float. Signs, `µs`, a leading `.`
  and flags on `NONE`, which BuildKit never parses, are declined.
- The raw-text fallback no longer counts `%`: a key is literal unless a
  double-quoted escape or a tag produces it, and tag URI escapes need a `!`.
  Escapes and tags on comment lines don't count either, splitting lines at
  libyaml's breaks (CR, LF, NEL, LS, PS); a comment line can only end inside
  a scalar as content that includes the `#`.

**Differential.** Every YAML, JSON and Dockerfile in the 35 panel snapshots
plus the 467-file Dockerfile corpus (1,679 files, the corpus twice) ran alone
through the Go decoder from the `reference` stage, with 27 synthetic
`HEALTHCHECK` variants. `classification_matches_go` went from 1,019 to 1,022
inert files and from 515 to 518 Rust-decoded files, with no unsafe result;
`parser_matches_go_decoder` found every Rust decoding identical to Go's. Go
also accepts `+1s`, `.5s`, `1.5ms` and flags on `NONE`, which Rust declines.
The 27 variants and outline's Dockerfile each gave identical JSON and SARIF
natively and with forced Trivy, as did full scans of outline, jasmine and
brakeman, which no longer report a configuration fallback.

## Registry image pulls

The [registry test](registry.py) serves synthetic blobs over loopback HTTPS.
It compares against pinned Trivy, not a second copy of the Rust parser. A tag,
an index digest, a manifest digest, Docker schema 2 with gzip and a repeated
layer agree on root identity, properties, package components and dependency
edges. The index puts other platforms before Linux amd64. The repeated-layer
case checks that Trivy reads the temporary directory and never resolves the
tag again. Failed TLS, corrupt manifests and blobs, an untrusted token issuer
and a plaintext redirect must not produce an inventory. `--offline` makes
no registry request. No public registry or real credentials were used.

In a separate loopback comparison, all four image scans stopped launching
`trivy image` and still launched `trivy sbom`. The three OS-only fixtures
saved 6–43 ms of wall time by paired median. The Node.js fixture **cost
299 ms more**. Negative savings mean regressions.

| Synthetic image | Findings | Wall ms before → after | Wall saved ms | CPU saved ms | Peak RSS saved MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Alpine 3.19 | 17 | 200 → 168 | 43.4 | 100.8 | 4.8 | 9/10 |
| Debian 12 | 66 | 165 → 152 | 6.4 | 56.9 | 5.3 | 8/10 |
| Ubuntu 22.04 | 164 | 150 → 137 | 12.8 | 49.0 | 3.2 | 10/10 |
| Alpine plus an installed Node.js package | 18 | 6,271 → 6,553 | −299.3 | −341.8 | −1.2 | 2/10 |

Each pair alternated `c6c3c03` and `97df4fc` in one 4 GiB Linux arm64
container. The registry served the same gzip layer over TLS after a Bearer
exchange. Fresh CLI processes used the same mounted advisory snapshots,
with wrappers disabling downloads, an in-memory Trivy cache and fixed
lifecycle replies. Timing included the scan and its children, not registry
or container startup. RSS is the largest process peak from `wait4`, not
cgroup memory. The two wall medians are separate; savings are medians of
paired differences. Host load averages were 26 and 24 at the endpoints.
All 40 pairs had complete scopes, byte-identical JSON and SARIF and matching
normalized inventories. These small fixtures don't estimate performance
on real networks, large layers or warm workers.

Six further Node.js pairs with `--metrics` did not reproduce a consistent
slowdown: three were faster, three slower. The `sbom` stage (pull and
inventory) saved 79 ms by paired median. The dominant `osv_inventory` stage
had separate medians of 9,135 and 8,465 ms, compared with 185 and 101 ms for
`sbom`. That run can't explain the earlier uninstrumented regression or
establish an end-to-end speedup for language packages.

The 35 standard source snapshots still avoided Trivy on all ordinary scans.
All 35 normalized CycloneDX graphs and 207/210 JSON and SARIF pairs matched
`c6c3c03`. The remaining pairs were `marked`'s forced scan and both rechecks
of that forced inventory. Both builds reproduced both original variants in
20 further forced scans each. Only dependency paths and remediation varied.

## Native image archives

`paikata image --archive` now inventories and checks Debian, Ubuntu and
Alpine `docker save` archives in one Rust pass
([native image checks](../README.md#native-image-checks)). Before, it ran
`trivy image --format cyclonedx` and then `trivy sbom` on the result.

**Panel.** 27 archives, outside the checkout: 21 public images pulled by
digest on arm64 (`debian` 10, 11, 12 and 12-slim; `ubuntu` 18.04 to 24.04;
`alpine` 3.16, 3.19, 3.21 and 3.22; `nginx` 1.27 and 1.27-alpine; `httpd` 2.4;
`redis` 7; `node` 20-slim and 22-alpine; `python` 3.12-slim and 3.12-alpine;
`postgres` 16-alpine) and three local builds that add compilers, git and
OpenSSL headers to `debian:12`, `ubuntu:22.04` and `alpine:3.21`, and the
amd64 `debian:12`, `ubuntu:24.04` and `alpine:3.21`. Each ran natively and
with Trivy forced by `TRIVY_BIN`, in the same image.

- 21 archives ran natively. All gave byte-identical `findings.json` and
  `findings.sarif`, and CycloneDX inventories equal once serial numbers,
  timestamps, tool metadata and random references are normalized. Up to
  4,601 findings per image, multi-layer images included.
- Six fell back to Trivy. Their JSON and SARIF matched. Both Python images
  and `postgres:16-alpine` also matched on normalized inventories. On both
  Node images, Trivy can select a different `FilePath` for identical npm
  packages installed in multiple directories. Forced runs reproduced this
  variation on `node:22-alpine`. Neither path produced an inventory for
  `nginx:1.27` without the Java database; the scopes stayed incomplete.
- `trivy sbom` on three of the native inventories, with the original target,
  reproduced the native findings in the same order.

**Differentials.** Every licence the panel's `copyright` files and apk
databases declare, plus 7,916 synthetic spellings built from Trivy's mapping
keys, SPDX IDs and exceptions, went through Trivy's dpkg licence parser,
`LaxSplitLicenses`, the CycloneDX marshaler, the decoder and the licence
scanner in Go, and through the Rust port: 16,455 results, no difference,
34 declined for text outside ASCII. 89,292 Debian and Alpine version pairs
from the advisory buckets, the panel's packages and edge cases gave the same
validity and order as go-deb-version and go-apk-version.
[tests/images.py](images.py) originally built five synthetic archives (whiteouts,
updated status files, epochs, source versions, `available` digests, an
Ubuntu `lsb-release`, apk provides and checksums, a `package.json` and a Go
binary) and compares native and forced runs in the parity shard.

**Initial experiment.** Medians of five fresh containers per image and path,
interleaved (forced Trivy, whole, hybrid) on an Apple M-series laptop under
Docker with other services running. Times cover one instrumented
`paikata image --archive --offline --metrics` process inside the container,
not Docker startup. RSS is the largest process. The trivy.db pages were warm.
The offline lifecycle scope was incomplete, so these are observations of the
archive workload, not complete-scan speedups. “Whole” inflated each tested
layer in one call. The initial hybrid streamed layers over 256 MiB.

| Image | Largest layer | Wall: Trivy / whole / hybrid | CPU: Trivy / hybrid | Largest RSS: Trivy / whole / hybrid |
| --- | --- | --- | --- | --- |
| debian:12 | 137 MiB | 0.63 / 0.16 / 0.16 s | 0.67 / 0.16 s | 119 / 190 / 190 MiB |
| debian:12-slim | | 0.45 / 0.11 / 0.11 s | 0.50 / 0.11 s | 119 / 130 / 130 MiB |
| ubuntu:22.04 | | 0.43 / 0.10 / 0.10 s | 0.46 / 0.10 s | 118 / 103 / 103 MiB |
| ubuntu:24.04 | | 0.42 / 0.10 / 0.11 s | 0.46 / 0.11 s | 121 / 133 / 133 MiB |
| alpine:3.21 | | 0.11 / 0.01 / 0.01 s | 0.13 / 0.01 s | 112 / 19 / 19 MiB |
| httpd:2.4 | | 0.53 / 0.20 / 0.20 s | 0.89 / 0.20 s | 128 / 156 / 155 MiB |
| redis:7 | | 0.47 / 0.17 / 0.16 s | 0.67 / 0.16 s | 158 / 132 / 132 MiB |
| nginx:1.27-alpine | | 0.29 / 0.07 / 0.07 s | 0.41 / 0.07 s | 134 / 59 / 59 MiB |
| Debian with build tools | 396 MiB | 1.73 / 0.67 / 0.84 s | 2.31 / 0.84 s | 182 / 542 / 193 MiB |
| Ubuntu with build tools | 277 MiB | 1.38 / 0.48 / 0.61 s | 1.77 / 0.61 s | 228 / 385 / 105 MiB |
| Alpine with build tools | 244 MiB | 1.04 / 0.28 / 0.28 s | 1.11 / 0.28 s | 223 / 338 / 338 MiB |
| node:20-slim (declined) | | 0.71 / 0.66 / 0.67 s | 1.17 / 1.11 s | 306 / 303 / 304 MiB |
| python:3.12-slim (declined) | | 0.55 / 0.57 / 0.55 s | 0.78 / 0.78 s | 130 / 134 / 134 MiB |
| postgres:16-alpine (declined) | 279 MiB | 1.66 / 1.81 / 2.00 s | 1.93 / 2.22 s | 164 / 392 / 136 MiB |

Reading and decompressing layers dominated the native timings. In a separate
host microbenchmark, libdeflate inflated Debian 12's 137 MiB layer in 0.19 s
and zlib-rs streamed it in 0.33 to 0.39 s. Streaming every layer kept peak
process RSS under 45 MiB on the native cases but cost time on small images.
The initial hybrid still used 338 MiB RSS on Alpine with build tools.
Fallback also costs time: PostgreSQL read much of a 279 MiB layer before
handing the archive to Trivy. These development runs do not estimate
production capacity.

**Bounded reader.** The current reader budgets 192 MiB for the compressed
and expanded buffers together, rather than 256 MiB each. This keeps the
137 MiB Debian base layer on libdeflate but streams the 244 MiB Alpine build
layer. The 2 GiB expanded-image budget includes the bytes drained after the
tar end marker. Stream reads check the deadline even between tar headers.

The 27 archives were compared again with the initial hybrid and forced Trivy.
All JSON and SARIF files matched both references byte for byte. The same 21
archives ran natively with equal normalized inventories. The fallback
exceptions above were unchanged.

Medians of five paired runs per archive, alternating which build ran first
(70 fresh containers, same offline command, warm database and host as above).
Arrows compare **initial hybrid → bounded reader**, not Trivy → Rust. Wall
and CPU cover the CLI and its children. RSS is the largest process, not the
sum; cgroup peak includes charged file cache. All 70 runs lacked offline
lifecycle data. These timings describe the resource trade-off for this
workload, not a speedup for complete scans.

| Image | Wall (ms) | CPU (ms) | Max RSS (MiB) | Cgroup peak (MiB) |
| --- | --- | --- | --- | --- |
| alpine:3.21 | 15 → 16 | 14 → 14 | 19 → 21 | 20 → 20 |
| debian:12 | 180 → 152 | 176 → 148 | 190 → 193 | 191 → 192 |
| ubuntu:24.04 | 108 → 111 | 107 → 107 | 133 → 136 | 134 → 135 |
| Debian with build tools | 831 → 781 | 828 → 781 | 193 → 194 | 191 → 192 |
| Ubuntu with build tools | 605 → 571 | 601 → 570 | 106 → 106 | 104 → 104 |
| Alpine with build tools | 291 → 380 | 288 → 376 | 338 → 22 | 338 → 20 |
| postgres:16-alpine (declined) | 1,804 → 1,780 | 1,991 → 1,995 | 137 → 136 | 214 → 213 |

Streaming the Alpine build layer saved 316 MiB of peak process RSS at a cost
of 89 ms wall time. The 192 MiB budget excludes package records and other
allocations. The PostgreSQL fallback still spent 444 ms in the native layer
reader before invoking Trivy, versus 459 ms before the change.

**Multi-member gzip.** libdeflate stops after the first gzip member, and a
second member whose length trailer matches the first passes its size check,
so the whole-layer path would have dropped the rest of the layer. It now
requires libdeflate to consume the entire blob and otherwise streams it;
[archive.rs](../engine/src/image/archive.rs) tests a two-member layer with
equal halves.

## Saved image inventories

The [saved image decoder](../engine/src/image/saved.rs) takes an existing
CycloneDX document, not a layer archive. The OS-only path accepts a single
OS component, unambiguous package IDs and purls, and a complete graph with
at most 50,000 packages and 100,000 edges. It rebuilds package relationships
by reference, not component position. Unsupported input keeps the generic
CycloneDX path. These decoder measurements predate the
[saved image licence rechecks](#saved-image-licence-rechecks); both checks
still used the original file in the runs below.

**Round trips.** Of the 27 archives above, 26 had inventories. The Java
database was unavailable for `nginx:1.27`; neither writer produced a file.
The 21 OS-only images each had a native and a forced-Trivy inventory. All
42 decoded and re-encoded with matching components, properties, hashes,
licence choices and edges after sorting. The test reuses the two original
root and OS references; it does not rewrite the document envelope. The first
attempt treated licence names like SPDX identifiers and changed a licence
choice. Preserving free text separately fixed that mismatch. The other ten
files (five mixed images, two runs each) declined. Across all 52 files,
`sbom` and single-digest `deployed` produced byte-identical JSON and SARIF
against main at `c03e61e` (104 command pairs).

To repeat the graph comparison, put the OS-only JSON files in one directory
and the mixed inventories in another. No layer archives or database needed:

```sh
PAIKATA_IMAGE_INVENTORIES=/path/to/os-only PAIKATA_MIXED_INVENTORIES=/path/to/mixed \
  cargo test --locked --lib saved_image_panel -- --ignored --nocapture
```

**Repeated reads.** In a release-mode host microbenchmark, the 42 OS-only
files contained 3,318 package records in 7,593,870 bytes. After one warm-up,
the median of five full passes was 8.31 ms from parsed JSON, or 22.23 ms
from in-memory bytes including JSON parsing. These are batch wall times,
not CLI timings. No I/O, graph re-encoding or external checks were timed.

**CLI resource observations.** Five pairs per row (70 fresh containers),
alternating which build ran first on the same host with warm databases.
Arrows compare main at `c03e61e` with the decoder. Wall time excludes Docker
startup. CPU covers the command and children, RSS the largest process, and
cgroup peak includes charged file cache. Each command used `--offline` and
`--metrics`. The index-only case passed all 26 inventories with an empty
PodList to isolate reading identity metadata; it ran no image checks. All
other rows had an incomplete offline lifecycle scope. They do not measure
complete-scan speedups.

| Command and input | Wall (ms) | CPU (ms) | Max RSS (MiB) | Cgroup peak (MiB) |
| --- | --- | --- | --- | --- |
| deployed, index only | 18.6 → 9.5 | 15.2 → 4.7 | 14.1 → 14.1 | 11.5 → 8.9 |
| sbom, Alpine 3.21 | 40.6 → 39.8 | 48.5 → 49.0 | 106.3 → 108.5 | 37.6 → 40.0 |
| deployed, Alpine 3.21 | 37.8 → 39.7 | 48.3 → 43.4 | 107.3 → 108.0 | 39.0 → 39.1 |
| sbom, Debian 12 | 61.2 → 59.2 | 66.8 → 67.6 | 114.1 → 115.1 | 45.3 → 46.8 |
| deployed, Debian 12 | 55.2 → 56.1 | 69.2 → 68.7 | 114.8 → 113.7 | 48.0 → 46.5 |
| sbom, Ubuntu with build tools | 142.9 → 150.9 | 187.2 → 183.6 | 164.3 → 165.8 | 74.9 → 77.6 |
| deployed, Ubuntu with build tools | 152.5 → 142.1 | 183.1 → 181.5 | 166.2 → 166.4 | 78.4 → 80.1 |

Indexing benefits from skipping the component trees. The lifecycle stage now
pays for reconstructing package records and checking the graph: on the
Ubuntu `sbom` case it went from 0.012 to 0.511 ms. Overall recheck times
moved in both directions. The decoder does not remove a Trivy process.

## Saved PodList memory

`deployed` used to keep the entire parsed PodList while building the
report's deployment map. It now parses each Pod in full and keeps the
validated container names and digest pairs, whether the Pod kind
was implicit and whether the entry was complete. This lets `kind` follow
`items` without treating a generic `List` as a `PodList`. The input bytes,
top-level metadata, one Pod and accumulated identities still take memory.

The first version retried with the full document reader on any extra or
repeated top-level field, even one after `items`. The final reader validates
and discards each unused value, including any strings, and keeps the last
occurrence of `kind`, `metadata` and `items`. A single large extension can
still take substantial memory. Reserved `$serde_json::` keys and non-array
`items` values retain the full reader for compatibility.

Against `e0107f7` and forced Trivy, all 124 synthetic PodList cases agreed:
102 byte-identical JSON and SARIF pairs (27 complete, 75 partial) and 22
rejections with the same exit status and diagnostics. Deployment mappings,
fingerprints, failed scopes and scanner calls matched main. Controls included
malformed strings in unused or overwritten fields, escaped and reserved
keys, positional arrays, mixed `List` entries, continuation markers, missing
statuses, duplicate names and repeated Pods.
Two replicas of a single digest still triggered only one recheck. The 54
[image indexing controls](#large-deployed-inventory-indexes) also matched.

On the [35-snapshot panel](stateless.md#reference-file-coverage), 207 of
210 JSON and SARIF pairs matched. Both builds reproduced both original
`marked` variants in the forced scan and its two saved rechecks. Dependency
paths and remediation varied, not fingerprints. All 27 ordinary `marked`
scan replays matched.

Each `deployed --offline --metrics` ran in a fresh Linux arm64 container
with two CPUs, 3 GiB, no network and the same read-only snapshots, without
a repository or history. Wall excludes container startup, CPU includes
children, RSS is the largest individual process peak and cgroup peak
includes the driver and charged file cache. All 150 measured reports
matched (126 complete, 24 incomplete).

The first table shows medians for main → final reader, six alternating
pairs per input after one excluded warm-up pair. The first six cases
supplied an empty component inventory to isolate PodList cost. Apart from
the empty list, each matched one digest. The final two used the
[image fixture](../fixtures/json/image.cdx.json) with 31 findings and
incomplete offline `eol`. Minimal Pods had one container. The mixed list
added one init and one ephemeral container per Pod. The detailed list
added synthetic annotations, labels, managed fields, mounts and status
conditions (14.5 MiB). The `kind`-last case changed only top-level order.

| PodList | Wall ms | CPU ms | RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Empty | 4.3 → 4.2 | 1.5 → 1.7 | 14.1 → 14.1 | 8.7 → 8.6 |
| One Pod | 47.6 → 45.3 | 49.0 → 45.8 | 102.0 → 100.5 | 34.0 → 32.8 |
| 10,000 minimal | 83.2 → 58.1 | 85.8 → 61.6 | 101.4 → 100.6 | 68.8 → 37.0 |
| 5,000 detailed | 144.4 → 105.9 | 148.4 → 110.5 | 142.2 → 101.4 | 155.3 → 35.8 |
| 5,000 mixed | 73.0 → 60.7 | 73.8 → 63.2 | 101.0 → 100.9 | 67.7 → 37.0 |
| 5,000 detailed, `kind` last | 145.2 → 104.5 | 145.9 → 103.1 | 142.2 → 100.9 | 155.5 → 34.8 |
| 10,000 minimal, incomplete | 73.6 → 66.1 | 73.7 → 69.1 | 102.4 → 102.2 | 69.4 → 37.7 |
| 5,000 detailed, incomplete | 126.8 → 110.9 | 127.5 → 109.5 | 142.2 → 102.2 | 155.5 → 35.4 |

Cgroup peak fell in 35 of these 36 large-list pairs. For 5,000 detailed
Pods with an empty component inventory, median savings were 119.5 MiB
cgroup peak, 40.8 MiB peak RSS, 38.5 ms wall and 38.0 ms CPU. One pair
went the other way: 157.9 → 160.2 MiB cgroup peak and 158.1 → 284.5 ms
wall despite lower RSS. The empty list cost 0.2 ms more CPU. One Pod
took longer in five pairs despite a lower median (one main run took
167.1 ms). These synthetic inputs do not establish a small-job or
complete image scan speedup.

For the same 5,000 detailed Pods with an empty component inventory, the
second table shows main → first reader (`fe0e7f7`) → final reader. Each
case ran once in each of the six possible orders after one excluded
warm-up round. The extra field was a small object before or after the
standard fields. The repeated-fields case prepended an earlier `items`
array with a null entry and a continuation marker in `metadata`.

| Top-level change | Wall ms | CPU ms | RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Extra field first | 138.4 → 136.0 → 101.9 | 139.2 → 137.3 → 105.5 | 142.2 → 143.4 → 101.5 | 154.7 → 154.7 → 35.4 |
| Extra field last | 131.8 → 179.4 → 105.0 | 129.2 → 181.3 → 104.5 | 142.2 → 143.6 → 101.4 | 154.4 → 154.4 → 35.4 |
| Repeated fields | 130.2 → 129.4 → 102.7 | 136.9 → 129.7 → 105.0 | 142.3 → 143.6 → 101.7 | 154.8 → 154.3 → 35.2 |

The final reader used less cgroup peak and RSS than both alternatives
in all 18 rounds. An extra field at the end cost the first reader a
second parse of all 5,000 Pods. Avoiding that retry saved 119.0 MiB of
median cgroup peak and 74.4 ms wall compared with the first reader.

## Large deployed inventory indexes

`deployed` indexes every supplied inventory before checking the ones that
match observed image digests. Up to 16 MiB it still reads the header as
before. Larger files used to keep the full JSON tree just to get `metadata`.
The large-file reader now parses one `components` or `dependencies` entry
at a time and drops it immediately. Skipping those entries without parsing
could accept invalid strings. Input bytes, other fields and the largest
individual row still occupy memory. Cases such as a duplicate `components`
key with a non-array first value can still require the full parser to
preserve the last value. The separate recheck reads the original file.

All 54 `deployed` cases matched `6c4c2f6` and forced Trivy on JSON, SARIF,
fingerprints, deployment mappings and failed scopes. These included 12
image inventories before and after padding past 16 MiB. An invalid string
in a component, dependency or unrelated field still made the index
incomplete. Two files claiming the same digest were ambiguous, unlike a
repeated path. Two replicas shared one recheck. An independent match still
kept its 31 findings alongside an invalid inventory.

The shared reader also matched main on 45 standalone cases, seven worker
jobs per build and eight normalized `brakeman` graphs. On the [35-snapshot
panel](stateless.md#reference-file-coverage), 207 of 210 report pairs
matched. Both builds reproduced both original `marked` variants in the
forced scan and its two saved rechecks. Dependency paths and remediation
varied, not fingerprints. All 19 ordinary scan replays matched.

One warm-up pair then six pairs per input, alternating build order in
fresh Linux arm64 containers with two CPUs, 3 GiB, no network and the
same read-only snapshots. Each ran `deployed --offline --metrics` with
one local inventory and no repository or history. All 96 measured reports
matched. Medians before → after. Wall excludes container startup, CPU
includes children, RSS is the largest individual process peak and cgroup
peak includes the harness and charged file cache.

The first five rows used an empty PodList to isolate indexing, **not an
image scan**. We used the [image fixture](../fixtures/json/image.cdx.json)
unchanged, padded with whitespace to 16 MiB plus one byte, or extended
with synthetic rows: 25,000 libraries with seven documentation references
each (17.0 MiB), 9,000 with 6,000-byte descriptions (52.8 MiB), or 150,000
dependency rows with four edges each (23.4 MiB). The last three rows
matched one digest, kept 31 findings and had incomplete offline `eol`.

| Inventory | Wall ms | CPU ms | RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Index, small | 5.5 → 3.0 | 1.9 → 2.3 | 14.2 → 14.1 | 8.8 → 8.9 |
| Index, padded | 16.9 → 14.7 | 14.2 → 13.4 | 23.0 → 23.3 | 24.4 → 24.4 |
| Index, references | 174.1 → 80.6 | 172.0 → 77.9 | 176.7 → 24.1 | 178.3 → 25.5 |
| Index, descriptions | 59.5 → 34.2 | 59.2 → 30.9 | 122.3 → 60.0 | 123.9 → 61.2 |
| Index, dependencies | 132.1 → 69.3 | 131.7 → 66.7 | 181.7 → 30.6 | 183.6 → 32.2 |
| Matched, small | 60.6 → 58.0 | 66.1 → 64.0 | 101.3 → 102.1 | 33.3 → 35.1 |
| Matched, padded | 85.5 → 85.8 | 92.0 → 89.5 | 102.0 → 101.9 | 50.0 → 49.9 |
| Matched, references | 2835.2 → 2382.1 | 3094.4 → 2615.2 | 278.4 → 284.4 | 363.9 → 301.7 |

All 18 index-only pairs with added rows took less CPU and wall time and
used less memory. Indexing the references saved 93.5 ms wall and 152.8 MiB
cgroup peak at the median. Padding alone showed no comparable saving.
With a matching digest, the references still saved 62.2 MiB cgroup peak
but largest-process RSS rose 6.0 MiB. The small matched control used
1.8 MiB more cgroup peak and the padded match took 0.3 ms longer. Matched
latency varied in both directions. These incomplete runs do not establish
a complete-scan speedup.

## OCI and zstd archives

**Reference.** Trivy 0.77.0 reads `manifest.json` from Docker tars but
expects `index.json` in a directory for OCI. Running it directly on the same
OCI-only tar produced no inventory. The reference for the new format is the
corresponding OCI directory, not that failed tar read. A tar containing both
formats still uses the Docker manifest. The OCI inventory has no Docker tags
or repository digests; even a plain OCI layer carries its blob digest.

**Controls.** [tests/images.py](images.py) compares ordinary and forced runs
for Docker zstd, plain OCI, nested OCI indexes, two zstd layers with a whiteout,
and an OCI image that requires the reference reader. It checks which reader
ran, archive identity, the normalized inventory, JSON and SARIF. Six invalid
cases cover an ambiguous index, incorrect size, invalid digest syntax and
altered manifest, config and layer bytes. They must leave the SBOM scope
incomplete and no inventory on disk. Rust tests also cover compressed and
concatenated zstd frames, a truncated second frame, expanded-byte limits and
expired deadlines.

Reusing the same Trivy cache between formats initially returned a previous
layer digest for the same uncompressed diff ID. The forced tests and OCI
fallback use an in-memory cache to isolate each run. Changing the digest in
the expected inventory would have hidden the error.

**Development panel.** Repacked the 27 archives above as OCI with gzip,
OCI with zstd and Docker with zstd, plus one plain OCI Alpine 3.21 tar
(82 pairs). The config and uncompressed bytes were unchanged. Each pair
ran offline with the same archive path and fresh layer caches. All JSON
and SARIF reports matched forced Trivy byte for byte. Of these:

- 64 ran natively. All normalized inventories matched, including layer
  attribution. For the 43 native OCI cases the comparison also ran Trivy
  directly on the corresponding directory, normalizing the input name.
  Against the original Docker inventories, package components and dependency
  graphs agreed after mapping the root reference and allowing the layer
  digest to change with the blob encoding.
- 15 used the reference reader and produced inventories. Six Node.js pairs
  differed only in Trivy's `FilePath` choice for duplicate npm installs.
  All 65 differing selections were checked against the package names and
  versions in the original layers. These are not byte-identical SBOMs.
- Three `nginx:1.27` runs still lacked the Java database and produced no
  inventory. The other 79 runs had an incomplete offline lifecycle scope.
  This is a format comparison, not a complete-scan performance result.

## Streaming and fallback

The PostgreSQL 16 Alpine fixture has a 0.81 MiB compressed layer that makes
Rust hand off to Trivy. Reading from the top down reached that layer only
**after** expanding another layer to 279 MiB. The reader now visits smaller
upper blobs first, breaking size ties from the top down and leaving the base
until last. It stores each result at its original index. Only after every
layer succeeds does it apply whiteouts, resolve package origins and merge
files, in manifest order. A three-layer regression checks that visiting
layers 1, 2, 0 still leaves the package version and origin from layer 2.

Skipping unused tar bytes directly in the reader's buffer instead of copying
them to a sink did not address the late fallback on its own. In a separate
five-pair trial the PostgreSQL native stage stayed at 444 ms. Sorting all
layers by size brought it down to 2 ms, but would read the 27 MiB nginx
base before a 39 MiB upper layer that requires Trivy. Keeping the base last
avoids that work. In another trial, combining this order with buffer-based
skips and buffered OCI staging produced mixed results: the median Debian 12
wall time rose from 185 to 206 ms and the Alpine build image fell from 438 to
421 ms. The host timings varied widely, including for the unchanged build.
Neither buffer change was retained.

**Layer order alone.** Five pairs per archive on the local development
panel, alternating the order of the two builds each round (130 fresh
processes). Both ran `image --archive --offline --metrics` with the same
read-only database snapshot and fresh writable scratch. Values are medians,
top-down → smaller upper layers first. Wall time excludes container startup.
CPU includes child processes. RSS is the largest process peak, not their sum;
the container's cgroup peak includes charged file cache. The last column is
`image_packages`, not the cost of the subsequent reference scan.

| Image | Wall (ms) | CPU (ms) | Max RSS (MiB) | Cgroup (MiB) | Native stage (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Alpine 3.21 | 19 → 18 | 14 → 14 | 22 → 21 | 21 → 20 | 11 → 11 |
| Debian 12 | 155 → 155 | 150 → 150 | 194 → 193 | 192 → 193 | 140 → 139 |
| Debian build tools | 777 → 782 | 772 → 778 | 195 → 194 | 193 → 192 | 697 → 703 |
| Ubuntu build tools | 567 → 568 | 563 → 564 | 107 → 106 | 105 → 105 | 499 → 501 |
| Alpine build tools | 375 → 377 | 372 → 373 | 22 → 22 | 20 → 20 | 367 → 368 |
| Alpine build tools, OCI zstd | 205 → 204 | 200 → 199 | 17 → 16 | 12 → 12 | 195 → 194 |
| PostgreSQL 16 Alpine | 1744 → 1308 | 1935 → 1480 | 135 → 135 | 215 → 215 | 437 → 2 |
| PostgreSQL 16 Alpine, OCI zstd | 744 → 516 | 828 → 597 | 158 → 152 | 362 → 351 | 234 → 2 |
| nginx 1.27 | 617 → 614 | 961 → 964 | 146 → 145 | 144 → 144 | 101 → 101 |
| Python 3.12 Alpine | 269 → 265 | 332 → 332 | 133 → 132 | 65 → 65 | 36 → 38 |
| Python 3.12 slim | 485 → 489 | 660 → 669 | 134 → 133 | 66 → 64 | 31 → 35 |
| Node 22 Alpine | 685 → 668 | 780 → 761 | 129 → 130 | 181 → 181 | 4 → 4 |
| Node 20 slim | 582 → 587 | 957 → 945 | 305 → 305 | 237 → 236 | 5 → 5 |

Only PostgreSQL consistently avoided a large inflation. The heuristic can
also do extra work: on Python slim it visited a smaller layer before reaching
the one that forced fallback, adding 4 ms to the median native stage. There
was no consistent gain on native-only archives. JSON and SARIF hashes were
stable across runs and builds for each input. All runs lacked offline lifecycle
coverage; the ten nginx runs also lacked SBOM, image and licence coverage.
These are not complete-scan timings.

**Archive parity.** Across the 27 original Docker archives and 82 format
variants, layer ordering preserved the reader choice and byte-identical JSON
and SARIF in all 109 pairs. Normalized inventories matched on all 85 native
inputs and 12 fallback inputs. For eight Node.js fallback pairs the only
difference was Trivy's choice of duplicate npm paths. All 87 differing
selections were verified against names and versions in the original layers.
The four nginx 1.27 inputs still had no inventory on either build because
the Java database was unavailable.

## Saved image licence rechecks

The 42 OS-only inventories from [saved image inventories](#saved-image-inventories)
contained 16,666 licence entries. Rust matched Trivy 0.77.0 on package, licence
spelling, category and severity for each one. An initial comparison as multisets
missed an ordering difference: CycloneDX component order placed
`alpine-baselayout-data` before `alpine-baselayout`. Trivy orders packages by
name and retains licence order within each package. The first implementation
changed JSON and SARIF in 84 command pairs. The retained implementation checks
ordered rows, rejects repeated package names and preserves the spelling of
licence names, identifiers and expressions.

To repeat the ordered comparison, set `PAIKATA_IMAGE_LICENSES` in the panel
command above to a JSON object keyed by inventory filename. Each value is the
array of `[PkgName, Name, Category, Severity]` tuples from `Results[].Licenses[]`
in `trivy sbom --offline-scan --skip-db-update --skip-java-db-update --scanners
license --list-all-pkgs=false --format json`, in output order. The ordinary
[image tests](images.py) also compare saved Debian, Alpine and mixed Node.js
reports with forced Trivy and verify fallback for an inconsistent npm package URL.

Against `dbccad0`, all 104 pairs (42 OS-only and ten mixed inventories,
each through `sbom` and single-digest `deployed`) produced byte-identical
JSON and SARIF. The Rust licence path does not remove a process: Trivy still
reads the original inventory for advisories. Lifecycle now reads the original
component names and versions, which the decoder checks against the package
records, rather than rebuilding the package graph a second time.

**Resource observations.** Medians of five pairs per row (70 fresh containers),
alternating which build ran first. Same local host and read-only database
snapshot, `--offline --metrics`, main → native licences. Wall time excludes
container startup; CPU includes children. RSS is the largest process peak;
cgroup peak includes charged file cache. The 60 actual rechecks lacked
lifecycle coverage. The index-only control used an empty PodList and all 26
inventories and ran no rechecks. These are not complete-scan speedups.

| Command and input | Wall (ms) | CPU (ms) | Max RSS (MiB) | Cgroup peak (MiB) |
| --- | ---: | ---: | ---: | ---: |
| deployed, index only | 4.8 → 9.5 | 4.7 → 4.7 | 14.1 → 14.1 | 9.0 → 8.8 |
| sbom, Alpine 3.21 | 38.4 → 34.9 | 43.0 → 45.0 | 108.1 → 107.1 | 39.5 → 38.5 |
| deployed, Alpine 3.21 | 36.3 → 36.2 | 46.0 → 41.7 | 104.9 → 107.0 | 35.9 → 39.5 |
| sbom, Debian 12 | 55.4 → 52.9 | 67.3 → 56.5 | 111.4 → 111.6 | 44.2 → 44.0 |
| deployed, Debian 12 | 49.2 → 50.6 | 65.2 → 56.5 | 114.0 → 108.4 | 46.3 → 42.4 |
| sbom, Ubuntu build tools | 143.0 → 133.4 | 172.5 → 163.8 | 166.3 → 157.2 | 77.1 → 68.9 |
| deployed, Ubuntu build tools | 142.1 → 129.1 | 174.5 → 163.0 | 166.4 → 158.7 | 79.1 → 72.0 |

The larger Ubuntu fixture used less CPU and memory in both modes. Small
cases were mixed: Debian `deployed` took 1.4 ms longer and Alpine `sbom`
used 2 ms more CPU. The index-only control took 4.7 ms longer despite
unchanged median CPU; the licence code did not run in that control.

### Compact saved image inventories

Re-encode the same 52 files with `json.dumps(bom, ensure_ascii=False,
separators=(',', ':'))`, adding a final newline to half of each group.
Against `0baa671`, all 208 command pairs (original and compact files, each
through `sbom` and single-digest `deployed`) produced byte-identical JSON
and SARIF. Each build also produced the same reports for both layouts.

On the compact files, all 42 OS-only inventories moved from combined Trivy
checks to native licensing, with the same 16,666 ordered licence rows. All
ten mixed inventories kept the combined check. The image reader ignores
layout outside strings but still compares the serialized tokens against the
original bytes: parsing into a JSON object alone would hide duplicate keys.
Source inventories still require the exact saved representation.

Of 210 records across 35 source snapshots, 207 matched exactly. The three
`marked` differences (forced scan and both saved rechecks) matched the two
variants replayed on both builds for #216, including the full JSON and SARIF
hashes. Those variants differ in two dependency paths per report, not in
fingerprints. The ordinary scan was identical.

### Mixed Node.js image licence rechecks

Four of the ten mixed files above came from `node:20-slim` and
`node:22-alpine` (two inventories per image). For these files, extend the
`PAIKATA_IMAGE_LICENSES` object with the same ordered rows prefixed by
`Results[].Target`: `[Target, PkgName, Name, Category, Severity]`. Include
both targets. At this stage the six other mixed files (Python and Go) still
used the combined Trivy check. The next comparison includes them.

Rust matched all 2,028 rows in the four files, including 800 `Node.js` rows,
for both original and compact JSON. This counts repeated installations, not
unique packages. The root links to installed npm libraries directly, not via
an application component. Each one is a leaf with its own `package.json`
path. Some copies share a package URL but have different UUID references.
The decoder keeps their rows separate, using Trivy's lexical version order
and install path to break ties. It reads the saved inventory only; archive
extraction and advisory checks are unchanged.

A free-text `license.name` beginning with `text://` exposed an ambiguity in
the shared reader. Trivy treats the suffix as licence text, not an ordinary
name. Such names now keep the whole check on Trivy, as IDs and expressions
with the same prefix already did.

Against `63ea0c2`, all 208 command pairs matched byte for byte in JSON and
SARIF (52 inventories × two layouts × `sbom` and single-digest `deployed`).
The test wrapper recorded the first `trivy sbom` invocation; later calls can
otherwise overwrite the scanner selection. A separate forced-Trivy comparison
on 16 variations of the Alpine Node.js inventory matched in all cases. Five
kept native licensing (repeated installs, path and version ordering, multiple
licences, shuffled components and edges). Eleven declined, including malformed
coordinates, graph and hash mismatches, duplicate paths and the `text://` case.

**Resource observations.** Medians of five alternating pairs per row (80 fresh
containers), original layout, `--offline --metrics`, main → native Node.js
licences. Wall time excludes container startup. CPU includes children, RSS is
the largest process peak and cgroup peak includes charged file cache. All 80
runs lacked lifecycle coverage, so these are not complete-scan speedups.

| Command and input | Wall (ms) | CPU (ms) | Max RSS (MiB) | Cgroup peak (MiB) |
| --- | ---: | ---: | ---: | ---: |
| sbom, Node 20 slim | 74.1 → 67.1 | 92.0 → 78.8 | 117.1 → 112.4 | 53.1 → 45.9 |
| deployed, Node 20 slim | 72.6 → 68.4 | 95.3 → 81.1 | 115.6 → 112.5 | 49.8 → 47.5 |
| sbom, Node 22 Alpine | 60.0 → 50.4 | 72.4 → 67.0 | 112.5 → 110.6 | 44.4 → 47.5 |
| deployed, Node 22 Alpine | 57.7 → 54.2 | 68.9 → 71.4 | 113.9 → 110.5 | 48.3 → 47.0 |
| sbom, Alpine 3.21 | 41.2 → 40.7 | 46.0 → 48.3 | 107.0 → 106.9 | 39.6 → 38.3 |
| deployed, Alpine 3.21 | 39.9 → 39.0 | 41.5 → 46.0 | 107.1 → 106.2 | 39.5 → 38.4 |
| sbom, Python 3.12 slim | 56.3 → 59.1 | 69.8 → 73.5 | 117.0 → 113.6 | 48.7 → 48.2 |
| deployed, Python 3.12 slim | 57.5 → 60.4 | 69.0 → 69.9 | 114.7 → 113.8 | 47.3 → 46.4 |

Wall time fell on both Node.js fixtures, but Node 22 `deployed` used 2.5 ms
more CPU and `sbom` charged 3.1 MiB more at cgroup peak. The OS-only Alpine
control used more CPU in both modes. The Python fallback control took about
3 ms longer in both modes.

### Python and Go image licence rechecks

Extend the mixed inventory oracle above with the same five-field tuples for
`python:3.12-alpine`, `python:3.12-slim` and `postgres:16-alpine`, two files
per image. The first attempt declined both Alpine images: their unlicensed
virtual `noarch` packages had neither `SrcName` nor `SrcVersion`. Preserve
both as absent for dot-prefixed Alpine virtual packages rather than inventing
a source identity. Partial source data still declines.

The four Python files contain 1,346 OS rows and four `Python` rows, all for
`pip`. The two PostgreSQL files contain 120 OS rows and a Go binary with
four modules but **no declared Go licences**. They exercise graph ownership,
not positive Go classification. The [image tests](images.py) use separate
synthetic declarations to verify the binary target, plus a cyclic control
that must fall back. The Python control changes the distribution version in
the metadata path without changing the saved package.

The first Go implementation emitted licence rows in dependency traversal
order. A licence-only Trivy run with `--list-all-pkgs=false` did the same,
but the actual combined check sorts each application's packages before
collecting licences. The synthetic binary exposed the difference. Compare
against the combined invocation for modules with declarations: rows sort
by name and lexical version within the binary, not by graph depth.

Of 24 synthetic variations, seven took the native path and 17 kept the
combined Trivy check. The seven (including repeated Python installations,
nested Go modules and two binaries) and 14 stable fallback cases matched
forced Trivy byte for byte in JSON and SARIF. The other three always fell
back but Trivy itself returned two different reports per input:

- Identical Python install paths with conflicting licence declarations
  swapped the order of those rows.
- Two binaries sharing a module reference could each receive that module.
- Two binaries with the same path retained one or the other module tree.

For each ambiguous input, 24 ordinary and 24 forced runs on each build
produced the same two pairs of full report hashes in all four groups.
These are fallback checks, not deterministic parity cases.

Against `main` (`a19e1d4`), Rust matched all 20,164 ordered
licence rows across the 52 development inventories in each layout. All 208
command pairs matched byte for byte in JSON and SARIF: 52 inventories × two
layouts × `sbom` and single-digest `deployed`. The first Trivy call still
checked advisories in every case. Only the six additional inventories moved
licence classification to Rust. This does not measure archive extraction.

The 35-snapshot audit against `a19e1d4` matched 207 of 210 records exactly.
Only the forced `marked` scan and its two saved rechecks differed. Both builds
reproduced both original sets of JSON and SARIF hashes in all three modes.
Each produced six forced-scan variants, differing only in dependency paths
and remediation text in JSON, with identical finding fingerprints. Ordinary
scans matched throughout (16 baseline and 22 candidate replays).

**Resource observations.** Five alternating pairs per row (80 fresh
containers), original layout, `--offline --metrics`, `a19e1d4` → added
Python and Go support. Medians exclude container startup. CPU includes
children, RSS is the largest process peak and cgroup peak includes charged
file cache. All 80 runs lacked lifecycle coverage.

| Command and input | Wall (ms) | CPU (ms) | Max RSS (MiB) | Cgroup peak (MiB) |
| --- | ---: | ---: | ---: | ---: |
| sbom, Python 3.12 Alpine | 40.3 → 42.8 | 48.9 → 49.2 | 110.3 → 107.5 | 42.3 → 40.3 |
| deployed, Python 3.12 Alpine | 42.5 → 40.0 | 47.4 → 49.6 | 109.3 → 108.4 | 41.7 → 41.4 |
| sbom, Python 3.12 slim | 57.4 → 49.8 | 71.2 → 60.2 | 114.9 → 111.0 | 48.2 → 44.0 |
| deployed, Python 3.12 slim | 54.1 → 49.2 | 70.8 → 57.7 | 113.2 → 109.1 | 45.8 → 41.9 |
| sbom, PostgreSQL 16 Alpine | 131.3 → 136.0 | 196.2 → 198.8 | 112.5 → 110.6 | 66.6 → 65.6 |
| deployed, PostgreSQL 16 Alpine | 135.6 → 128.1 | 202.8 → 190.2 | 112.8 → 109.6 | 66.3 → 64.9 |
| sbom, Alpine 3.21 | 38.7 → 38.6 | 42.5 → 43.3 | 106.5 → 107.3 | 37.8 → 38.8 |
| deployed, Alpine 3.21 | 39.6 → 35.8 | 44.3 → 45.5 | 107.0 → 106.8 | 38.9 → 38.5 |

Python slim saved 7.6 ms of wall time and 11.0 ms of CPU in `sbom`, with
4.2 MiB less at cgroup peak. Python Alpine and PostgreSQL took longer in
`sbom` (2.5 ms and 4.7 ms) but less time in `deployed`. Median RSS and
cgroup peak fell on all three mixed images. The OS-only Alpine control
used more CPU in both commands. These small samples show no consistent
latency improvement and do not measure complete scans.

## Installed Node.js packages in image archives

The saved-inventory checks above start with CycloneDX. This comparison
starts with layers. On the pinned development archives, `node:20-slim`
contains 230 `package.json` files and `node:22-alpine` contains 234. Of
those, 26 and 36 respectively declare only the module type. Trivy 0.77.0
skips them. The other 204 and 198 files produce 193 and 187 distinct npm
package URLs. Counting only distinct URLs would lose 22 installations.

For each Node.js image, compare Docker and OCI with both gzip and zstd.
Normalize the random references using **both** the package URL and the
manifest path, including in the dependency graph. Sorting copies by their
random UUID instead can pair the wrong paths. Check every installation's
package ID and SHA-1 against the actual manifest bytes from the original
tar. Compare all component properties, licences and graph edges, not just
package counts. Record `trivy` calls to distinguish native extraction with
an external SBOM recheck from an image fallback.

The [image tests](images.py) include a same-version replacement with a new
licence, a changed version, two installations of one package, a whiteout,
an opaque directory and a type-only manifest. The same-version replacement
keeps the first matching layer and the latest manifest digest. A declared
range does not create an edge to an uninstalled package. A conflicting
`Version` key forces fallback because Go matches JSON fields without regard
to case.

Against main `67adb2e` and forced Trivy, all 109 archives matched on exit
status, incomplete scopes and byte-for-byte JSON and SARIF. All 105 available
inventories matched after normalization. Rust handled 85 OS-only archives
and built the inventory for all eight Node.js archives. The latter ran
`trivy sbom` but not `trivy image`. Twelve others kept the external inventory
path. Four variants of `nginx:1.27` still lacked a Java database offline and
produced no inventory. No duplicate-path exception was needed. In a separate
24-case synthetic comparison, all 12 supported inputs and 12 fallbacks
matched, including reinstalls, workspace declarations, licence expressions,
malformed dependency maps, duplicate keys and an oversized manifest.

Separately, 207 of 210 records in the 35-snapshot source audit matched
exactly. Only `marked` varied, in its forced source scan and both rechecks
of that saved inventory. Each build reproduced both original JSON and SARIF
variants. Only dependency paths and remediation varied in the JSON; the
fingerprint multisets matched. All 32 ordinary source replays were identical.
This source variation does not apply to the archive comparisons.

Five alternating-order pairs per archive on the same local offline snapshot,
main → native extraction. Medians for `paikata image --archive` with
`--offline --metrics`, fresh container per run, excluding container startup.
The Python measurement harness was mounted only for tests. CPU includes
child processes. RSS is the largest process peak, not their sum. The cgroup
peak includes the harness and charged file cache. All 60 runs had incomplete
`eol` coverage. These are development measurements, not complete-scan or
warm-worker speedups.

| Archive | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Node 20 slim, Docker gzip | 691.3 → 307.3 | 1119.6 → 333.8 | 304.8 → 165.4 | 238.9 → 162.9 |
| Node 22 Alpine, Docker gzip | 772.3 → 307.5 | 888.1 → 319.5 | 130.3 → 113.3 | 182.6 → 54.4 |
| Node 20 slim, OCI zstd | 304.2 → 252.5 | 452.9 → 268.7 | 306.5 → 120.6 | 295.3 → 57.0 |
| Node 22 Alpine, OCI zstd | 320.1 → 210.8 | 371.3 → 229.5 | 149.4 → 112.8 | 252.6 → 48.8 |
| Alpine 3.21, OS-only control | 19.6 → 16.6 | 15.3 → 15.4 | 21.1 → 21.4 | 20.4 → 20.1 |
| Python 3.12 slim, fallback control | 543.5 → 530.9 | 756.3 → 742.8 | 131.8 → 133.5 | 63.6 → 63.9 |

Median wall time fell by 384.0 and 464.8 ms on the two Docker archives and
51.7 and 109.3 ms on OCI. All 20 Node.js pairs took less wall time. The
`image_packages` stage alone took longer: on Node 20 slim Docker it went
from 5.3 ms to 235.5 ms because the baseline stopped at fallback, before
Trivy did the extraction. Both controls had slower individual runs. Alpine
used 0.1 ms more median CPU and 0.3 MiB more RSS. Python used 1.7 MiB more
RSS and 0.3 MiB more at cgroup peak. No runtime dependency was removed.

## Installed Python packages in image archives

The pinned `python:3.12-slim` and `python:3.12-alpine` development images
each contain just one installed distribution, `pip` 25.0.1. The first
implementation matched the reports but still ran `trivy image` on all eight
Docker and OCI variants. Each image also contains six Windows launchers
under `pip/_vendor/distlib`. Trivy treats `.exe` files as executables even
without execute bits. Applying the existing streaming build-information
check, rather than exempting specific files or paths, lets these launchers
pass. Current and legacy Rust section names and Go build information still
force a full inventory fallback.

The [image fixtures](images.py) include a Python distribution installed in
two locations, a Node.js package, a whiteout, a licence change at the same
version and a declared but absent dependency. Compare the package URL **and**
path when resolving random component references. Check the digest against
the entire metadata file, including the body, even though only the headers
supply package details. Python components have no `PkgID` property.

Splitting licence classifiers from the right incorrectly read
`License :: A :: :: MIT` as `MIT`. Trivy splits non-overlapping separators
from the left. The reader now follows that order and the regression check
retains `:: MIT` before CycloneDX encoding.

Against main `e7fd359` and forced Trivy, all 109 archives matched on exit
status, incomplete scopes and byte-for-byte JSON and SARIF. All 105 available
CycloneDX inventories matched after normalizing random references, including
all component properties and dependency edges. Each Python variant changed
from `trivy image` plus `trivy sbom` to `trivy sbom` alone. The 85 OS-only
and eight Node.js variants kept their native inventory paths. Four other
archives still used Trivy for inventory and the four `nginx:1.27` variants
without a Java database still returned no inventory. In 33 additional synthetic
comparisons, all 17 native inventories and 16 fallbacks matched the reference
reports and normalized inventories. These included a 120-distribution layer,
reinstalls, multiple classifiers and metadata that requires licence-file review.
All 210 records in the separate 35-snapshot source audit matched exactly.

Five alternating-order pairs per archive on the same local offline snapshot,
main → native extraction. Medians for `paikata image --archive` with
`--offline --metrics`, fresh container per run, excluding container startup.
Both builds used the same zlib-rs gzip reader. CPU includes child processes.
RSS is the largest process peak; cgroup peak includes the test-only Python
harness and charged file cache. All 60 runs had incomplete `eol` coverage.
These are development measurements, not complete-scan or worker timings.

| Archive | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Python 3.12 slim, Docker gzip | 604.2 → 276.4 | 823.0 → 298.1 | 133.7 → 142.5 | 66.8 → 136.9 |
| Python 3.12 Alpine, Docker gzip | 338.2 → 130.3 | 416.4 → 137.8 | 131.7 → 109.3 | 65.6 → 65.6 |
| Python 3.12 slim, OCI zstd | 301.8 → 168.8 | 367.3 → 184.8 | 161.2 → 113.6 | 130.1 → 47.9 |
| Python 3.12 Alpine, OCI zstd | 203.3 → 101.4 | 240.2 → 108.1 | 145.2 → 107.5 | 96.3 → 43.3 |
| Alpine 3.21, OS-only control | 26.0 → 23.3 | 20.9 → 20.7 | 24.1 → 25.6 | 20.9 → 21.1 |
| Node 20 slim, Docker gzip control | 441.3 → 419.5 | 467.5 → 442.9 | 168.3 → 169.9 | 163.8 → 163.6 |

Wall time fell in all 20 Python pairs. The median fell by 327.8 and 207.9 ms
on Docker and 133.0 and 101.9 ms on OCI. Docker slim used **70.1 MiB more**
at cgroup peak and 8.8 MiB more RSS. Rust now reaches the base layer instead
of handing off early. Its 28.8 MiB compressed and 98.4 MiB expanded buffers
fit within the existing 192 MiB budget. The `image_packages` stage rose from
58.7 to 212.7 ms there because the old timing excluded Trivy's extraction.
The streaming OCI variants used 82.2 and 53.0 MiB less at cgroup peak. Both
controls had slower individual runs and slightly higher median RSS. The
external recheck remains; no runtime dependency was removed.

## Go binaries in image archives

The pinned `postgres:16-alpine` development image contains one Go application,
`usr/local/bin/gosu`. Its main module is `github.com/tianon/gosu` v1.20.0.
Trivy 0.77.0 connects it to `stdlib` v1.24.6, `github.com/moby/sys/user`
v0.4.1 and `golang.org/x/sys` v0.1.0. Only the latter two carry `h1:` sums.
Both decoded SHA-256 values matched the inline build record. All four modules
had the original layer digest and diff ID. Searching the file for module names
alone would find the same strings twice. The reader uses the mapped ELF
section and never executes the binary.

The [image fixtures](images.py) use inert ELF records. Compare repeated module
URLs within the owning application, not by random component reference or URL
alone. On replacement, compare the first layer for each path, module and
version: the main module can change while the standard library stays put.
An early comparison preserved mixed case in the package URL. Trivy preserves
it in the component name and package ID but lowercases the module path for
the URL. Only the URL path now changes case.

We compared against main and forced Trivy at `75a47d2`, the 0.21.0 release
(`8316706`) and the Rust Zstandard decoder change (`71cdd7e`). In each
comparison all 109 archives matched on exit status, incomplete scopes and
byte-for-byte JSON and SARIF. All 105 available CycloneDX inventories matched
after normalizing serial numbers, timestamps, generator metadata and random
references. Paikata identifies itself as the producer instead of Trivy.
The four PostgreSQL variants (Docker and OCI, gzip and zstd) dropped
`trivy image` and retained `trivy sbom`. The 85 OS-only, eight Node.js and
eight Python archives kept their native inventory paths. Four `nginx:1.27`
variants still returned no inventory without the offline Java database.
An additional 34 synthetic comparisons with forced Trivy matched on reports
and graphs. Thirteen took the native path, including a non-executable control,
and 21 used fallback, including truncated records, duplicate modules,
replacements and unsupported ELF layouts.

The 35-source audit against `71cdd7e` matched 207 of 210 records exactly.
Only the forced `marked` scan and its two saved rechecks differed. Both
builds reproduced all five observed report variants. Only dependency paths
and remediation differed; fingerprints matched. All 15 ordinary replay scans
were identical. No such variation was accepted for image archives.

Five alternating-order pairs per archive, main `71cdd7e` → Rust extraction.
Medians for `paikata image --archive --offline --metrics`, fresh container
per run, excluding startup. CPU includes child processes. RSS is the largest
process peak. Cgroup peak includes the test harness and charged file cache.
All 60 runs had incomplete `eol` coverage. These are development measurements
on one Go image in three formats, not complete-scan or worker timings.

| Archive | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| PostgreSQL 16 Alpine, Docker gzip | 1857.7 → 835.6 | 2129.4 → 928.4 | 135.1 → 110.3 | 215.8 → 65.2 |
| PostgreSQL 16 Alpine, OCI gzip | 1678.0 → 701.9 | 1896.1 → 786.5 | 134.6 → 109.4 | 330.8 → 63.8 |
| PostgreSQL 16 Alpine, OCI zstd | 698.1 → 447.1 | 849.4 → 535.2 | 156.6 → 110.6 | 367.8 → 67.7 |
| Alpine 3.21, OS-only control | 28.5 → 25.9 | 27.0 → 24.0 | 23.9 → 24.1 | 21.0 → 20.9 |
| Node 20 slim, Docker gzip control | 565.1 → 554.4 | 600.8 → 587.3 | 167.9 → 168.3 | 163.7 → 163.6 |
| Python 3.12 slim, Docker gzip control | 371.3 → 356.7 | 387.2 → 384.0 | 140.7 → 141.0 | 136.8 → 136.8 |

Wall time fell in all 15 PostgreSQL pairs. Median savings were 1022.1 ms on
Docker and 976.1 and 251.0 ms on OCI. Cgroup peaks fell by 150.6, 267.0 and
300.1 MiB respectively. The old `image_packages` stage excluded the external
extraction, so its increase from 5.3 to 659.4 ms on Docker reflects where
that work runs. No runtime dependency was removed.

All three controls had slower individual runs and 0.2–0.4 MiB higher median
RSS. In an earlier five-pair comparison against `75a47d2` the Node and Python
control medians rose by 29.1 and 13.6 ms. PostgreSQL wall medians fell by
961.3, 881.7 and 208.9 ms in that run.

## SQLite RPM image inventories

Three Linux arm64 development images, not a held-out sample. The pins are
Docker Hub index digests. We checked the selected arm64 manifest, config,
compressed layer digests and uncompressed diff IDs before repacking.

| Image | Index SHA-256 | RPMs | Package edges | Licence IDs / expressions / names |
| --- | --- | ---: | ---: | ---: |
| `fedora:43` | `f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5` | 142 | 504 | 73 / 51 / 18 |
| `rockylinux/rockylinux:9` | `bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4` | 147 | 533 | 90 / 35 / 22 |
| `almalinux:9` | `02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047` | 159 | 596 | 95 / 41 / 23 |

Each image has one `gpg-pubkey` record. Its package ID ends in a dot, its
URL has `arch=None`, and it carries no signature digest. For other packages,
the component version includes any nonzero epoch. The URL puts the epoch in
a qualifier. The package ID omits the epoch and includes the architecture.

Parsing every Python manifest before checking RPM ownership initially sent
AlmaLinux to Trivy: one installed distribution uses a post-release version.
The reader now waits for the layer's RPM file list before deciding whether
that metadata needs an independent component. The [fixtures](images.py)
compare the same `.egg-info` path under vendor ownership, a third-party
vendor and a later layer. They also exercise SQLite overflow pages, a
truncated database, a nonempty write-ahead log and an OCI Zstandard layer.

Against main `d5d3f7d` and forced Trivy 0.77.0, all 12 RPM archives (Docker
and OCI, gzip and Zstandard) matched on exit status, incomplete scopes and
byte-identical JSON and SARIF. Components, properties, hashes, licences and
graphs matched after normalizing generator metadata, timestamps, serial
numbers and random references. All 12 dropped `trivy image` but retained
`trivy sbom`. The previous 109 archives kept their reports and routing,
including four `nginx:1.27` variants without an inventory because the offline
Java database was unavailable. No runtime dependency was removed.

The 35-snapshot source audit matched 207 of 210 records exactly. Only the
forced `marked` scan and its two saved-inventory checks differed. Both builds
reproduced both original JSON and SARIF variants in 15 replays on main and
11 on the RPM branch.
The differences were dependency paths and remediation, not fingerprints.
All ordinary `marked` scans matched. This source-lock variation does not
apply to the archive comparisons, which required exact dependency edges.

Medians for five alternating-order pairs per archive on Linux arm64, main →
Rust extraction. Each `paikata image --archive --offline --metrics` ran in
a fresh container. Wall time excludes container startup. CPU includes child
processes, RSS is the largest process peak and cgroup peak includes the test
harness and charged file cache. Only the 20 Fedora runs had complete coverage;
the other 80 lacked `eol`. These are development results, not worker timings.

| Archive | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Fedora 43, Docker gzip | 854.9 → 310.6 | 920.2 → 318.7 | 155.5 → 107.2 | 89.1 → 44.8 |
| Fedora 43, OCI zstd | 346.0 → 171.2 | 383.3 → 177.8 | 184.5 → 105.5 | 178.3 → 44.2 |
| Rocky 9, Docker gzip | 810.2 → 312.6 | 869.0 → 323.4 | 148.6 → 111.1 | 78.3 → 47.1 |
| Rocky 9, OCI zstd | 351.3 → 182.3 | 380.0 → 186.1 | 154.9 → 111.2 | 145.1 → 45.8 |
| AlmaLinux 9, Docker gzip | 876.5 → 328.0 | 931.8 → 336.7 | 148.5 → 110.7 | 82.0 → 47.9 |
| AlmaLinux 9, OCI zstd | 373.3 → 196.1 | 397.0 → 199.8 | 157.8 → 112.6 | 155.7 → 48.0 |
| Alpine 3.21 control | 22.9 → 22.5 | 20.5 → 18.8 | 24.1 → 24.2 | 21.1 → 21.1 |
| Node 20 slim control | 394.0 → 377.4 | 419.6 → 399.1 | 168.3 → 168.3 | 163.7 → 163.5 |
| Python 3.12 slim control | 238.1 → 240.6 | 250.2 → 247.6 | 141.4 → 141.2 | 137.0 → 137.2 |
| PostgreSQL 16 Alpine control | 565.6 → 559.3 | 627.6 → 621.6 | 109.6 → 111.8 | 63.4 → 63.1 |

Fedora median wall time fell by 544.3 ms on Docker and 174.8 ms on OCI.
Cgroup peak fell by 44.3 and 134.1 MiB respectively. The `image_packages`
stage on Docker rose from 52.7 to 259.0 ms because the baseline excluded
Trivy's extraction from that stage. The Python control took 2.5 ms longer
by median wall time and its cgroup peak rose by 0.2 MiB. Peak RSS rose by
0.1 MiB for Alpine and 2.2 MiB for PostgreSQL.

## RPM advisory matching

The [RPM version comparator](../engine/src/image/rpm/version.rs) matched
`knqyf263/go-rpm-version` at `1815e1f1b790` on 264,099 pairs. The inputs were
14,009 distinct fixes from 617,920 records in the Rocky Linux and AlmaLinux
8, 9 and 10 buckets of a local Trivy DB v2 snapshot, plus 10,000 generated
strings. Each input was paired with itself, the next input, an input chosen
by a seeded generator and eight variants of epoch, punctuation, suffix and
case. We compared the ordering and both normalized strings byte for byte.
This tests compatibility with Trivy's comparer, not vendor advisory accuracy.

The matcher uses binary package names. Rocky filters entries by architecture
before comparing fixes. When several fixes still match the same package and
advisory, Trivy's result filter keeps the lexically largest normalized fix,
not the latest by RPM order. The [regression checks](../engine/src/image/rpm.rs)
cover that distinction, older records without architecture entries, nonmatching
architectures, equal versions and higher installed epochs.

A separate synthetic sweep selected 64 distinct binary names per bucket by
a fixed hash order (327 names across six buckets). Each fixture used a
different source name. We tried an old version, one recorded fix, an unknown
architecture, the recorded version plus ten epochs and an unlabelled
`.module_el` release. One advisory's fix is not a guarantee against other
advisories. For example, two Rocky 10 findings remained after raising epochs.
All 30 archive and 30 saved-inventory checks matched `9de5861` and forced
Trivy 0.77.0 on JSON and SARIF, with matching normalized CycloneDX graphs
for the archives. The candidate made no Trivy calls. Four checks still lacked
offline `eol` results. A missing database, an oversized or conflicting image
size and malformed tool metadata kept both image and licence scopes incomplete
on both distributions.

We also replayed the [three pinned arm64 images](#sqlite-rpm-image-inventories)
as Docker and OCI archives with gzip and Zstandard. Each archive ran with
and without `--ignore-unfixed`. Both producers' original and compact SBOMs
ran through `sbom` and `deployed` with a matching image ID. All 120 checks
matched main and forced Trivy on exit status, JSON, SARIF and incomplete
scopes, with matching normalized graphs for archive scans. An executable
wrapper recorded zero `trivy` calls in the 80 Rocky Linux and AlmaLinux
checks, down from one `trivy sbom` each on main. Fedora kept that call.

| Development image | OS advisories | Licences | Missing offline scopes |
| --- | ---: | ---: | --- |
| Rocky Linux 9.9 | 103 | 147 | `eol` |
| AlmaLinux 9.9 | 104 | 159 | `eol` |
| Fedora 43 | No standard Trivy driver | 142 | None reported |

All 35 standard source snapshots kept their normalized graphs and ordinary
scan reports. Across six modes, 207 of 210 JSON and SARIF pairs matched
exactly. Only `marked`'s forced scan and the two rechecks of that inventory
differed. Both builds reproduced both original variants in 20 forced replays
each, with only dependency paths and remediation changing. No RPM comparison
used that source-lock exception.

### RPM scan costs

We timed fresh CLI processes in one Linux arm64 container with a 4 GiB
limit, the same offline advisory snapshots and alternating order within
pairs. Wall time excludes container startup. CPU includes child processes.
RSS is the largest process peak from `wait4`, not aggregate or cgroup memory.
Each pair checked exit status and byte-identical JSON and SARIF. No warm
worker, customer workloads or registry traffic were measured.

The first run used the default CPU allocation, with the old scanner mounted
and the new one in the image. Host load averages rose from 44 to 69 and the
run overlapped native parity. Across ten pairs per command on each two-RPM
fixture, median paired wall savings ranged from 131 to 293 ms and peak RSS
fell by 80–81 MiB. The pinned images had five pairs per command. Fedora
still ran Trivy and cost 50 ms more for `image` and 26 ms more for `sbom`.
The Rocky archive cost 135 ms more wall time and 97 ms more CPU despite
using 81 MiB less peak RSS. Neither Rocky nor AlmaLinux had complete `eol`
coverage, so their timings are diagnostics only.

We repeated with both binaries on the same tmpfs, a two-CPU quota and ten
pairs per command. Host load averages were 78 and 45 at the endpoints. The
following are medians of **paired differences** (`9de5861` minus `f333358`),
not differences between the two separate wall medians. Negative savings
mean regressions. Only the two synthetic fixtures and the Fedora control
reported complete scopes.

| Image | Command | Wall ms before → after | Wall saved ms | CPU saved ms | Peak RSS saved MiB | Faster pairs |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Rocky fixture | `image` | 423 → 28 | 395 | 329 | 83.8 | 10/10 |
| Rocky fixture | `sbom` | 311 → 16 | 291 | 271 | 82.9 | 10/10 |
| Rocky fixture | `deployed` | 271 → 35 | 230 | 211 | 83.0 | 10/10 |
| Alma fixture | `image` | 251 → 13 | 221 | 206 | 83.4 | 10/10 |
| Alma fixture | `sbom` | 280 → 15 | 250 | 219 | 82.3 | 10/10 |
| Alma fixture | `deployed` | 297 → 11 | 286 | 259 | 83.1 | 10/10 |
| Rocky 9.9 | `image` | 1,780 → 1,337 | 237 | 250 | 88.4 | 7/10 |
| Rocky 9.9 | `sbom` | 258 → 34 | 227 | 217 | 87.4 | 10/10 |
| Rocky 9.9 | `deployed` | 441 → 53 | 388 | 382 | 88.0 | 10/10 |
| AlmaLinux 9.9 | `image` | 1,881 → 2,048 | −385 | −322 | 87.8 | 4/10 |
| AlmaLinux 9.9 | `sbom` | 244 → 49 | 199 | 217 | 88.6 | 10/10 |
| AlmaLinux 9.9 | `deployed` | 383 → 51 | 321 | 352 | 86.6 | 10/10 |
| Fedora 43 | `image` | 1,258 → 1,381 | 113 | 127 | 0.6 | 6/10 |
| Fedora 43 | `sbom` | 387 → 419 | 110 | 82 | 0.0 | 7/10 |
| Fedora 43 | `deployed` | 265 → 171 | 66 | 52 | 0.5 | 9/10 |

Both pinned RPM archive wall-time differences changed sign between runs.
Even the unchanged Fedora control varied substantially. These runs show a
lower largest-process RSS for the native checks, not a reliable latency
improvement on full distribution archives.

## Go images and split Debian databases

**Held-out images.** We froze the reader before testing 17 additional public
Linux arm64 images, distinct by digest and configuration from the earlier
panels. Against main (`67dfaaf`), archives requiring `trivy image` fell from
**14 to 6**. Checks invoking Trivy fell from **80 of 204 to 12**, or 108 to
24 subprocess calls. Every saved and deployed recheck ran without Trivy.
Each image had two archive scans, six `sbom` and four `deployed` checks.
With a fresh layer cache all 204 matched main and forced Trivy 0.77.0 on
exit status and byte-for-byte JSON and SARIF. Normalized CycloneDX components
and edges matched on both archive scans of each image.

| Images | What changed |
| --- | --- |
| `grafana/grafana` 10.3.4 and 10.4.3, `golang` 1.22-alpine, 1.24-alpine, 1.25-alpine and 1.23-bookworm, `grafana/loki` 3.3.2 and 3.4.2 | Archive scans stopped invoking Trivy. Rechecks were already native. |
| `gogs/gogs:0.13.3` | Extraction was already native. Archive scans and rechecks no longer call `trivy sbom`. |
| `prom/prometheus:v2.54.1`, `prom/alertmanager:v0.28.1`, `drone/drone-runner-docker:1.8.3`, `containrrr/watchtower:1.7.1` | Rechecks stopped invoking Trivy. Archive scans still require it. |
| `grafana/grafana` 11.0.0 and 11.6.1 | Both builds still require Trivy for archives, neither for rechecks. |
| `traefik:v3.4`, `grafana/loki:3.1.1` | Neither build needed Trivy. |

The six remaining archive fallbacks have different limits. Grafana 11.0.0
and 11.6.1 have 35,079,768 and 81,846,672 bytes from the build marker to
the end of the executable, outside the 32 MiB tail budget. Drone Runner
1.8.3 uses the older pointer-based Go build information format. Prometheus,
Alertmanager and Watchtower contain additional files such as account or
time zone data, outside the supported Go-only archive layout. We did not
expand the reader on these results.

Only Prometheus, Alertmanager, Drone Runner and Watchtower were complete.
The other 13 images lacked `eol` coverage offline. This panel deliberately
includes more variants of the development applications; it does not measure
production fallback frequency.

**Timings.** On the four complete held-out images, saved checks took
46.5–60.8 ms less wall time and deployed checks took 44.2–62.5 ms less.
All 80 pairs favored the native recheck. Archive scans still invoked Trivy
and took 8.1–61.4 ms longer with a fresh layer cache. There was no consistent
archive gain on complete held-out scans.

Median paired savings below are main minus candidate; negative means a
regression. Archive columns give **wall ms / CPU ms / peak RSS MiB**.
Rechecks give **wall ms / CPU ms**; median paired RSS differences were zero.

| Complete image | Fresh archive | Primed archive | Saved | Deployed |
| --- | ---: | ---: | ---: | ---: |
| Prometheus | −55.3 / −107.4 / 1.1 | 5.0 / 14.0 / 1.1 | 60.8 / 76.3 | 62.5 / 84.9 |
| Alertmanager | −61.4 / −85.6 / −0.2 | −1.2 / −0.3 / 0.0 | 46.5 / 54.5 | 46.1 / 56.0 |
| Drone Runner 1.8.3 | −22.0 / −20.5 / 0.0 | 2.0 / 2.0 / 0.0 | 51.5 / 61.7 | 44.7 / 57.2 |
| Watchtower | −8.1 / −10.0 / 0.0 | 3.7 / 5.6 / 0.0 | 50.6 / 64.1 | 44.2 / 52.3 |
| Drone Runner `1` (development) | 161.9 / 193.8 / 0.0 | 80.2 / 92.1 / 0.0 | 40.9 / 48.6 | 47.4 / 59.1 |

**Partial scans only.** On the nine held-out images that stopped invoking
Trivy for archives, all 90 fresh-cache pairs favored Rust. A primed Trivy
cache reverses that result on Go and Loki: Rust reads the archive again
rather than sharing customer data between jobs. The worst regression was
507.2 ms on Go Bookworm, despite a 132 MiB drop in peak process RSS.

| Held-out image without `eol` | Fresh archive | Primed archive |
| --- | ---: | ---: |
| Grafana 10.3.4 | 1502.2 / 2737.8 / 78.5 | 70.2 / 98.9 / 11.5 |
| Grafana 10.4.3 | 1202.6 / 2299.2 / 79.8 | 62.6 / 99.6 / 10.2 |
| Grafana 11.0.0 | 11.0 / 14.3 / 1.6 | −10.3 / −10.0 / −1.6 |
| Grafana 11.6.1 | 12.3 / −13.1 / −0.1 | −6.8 / −12.1 / 2.1 |
| Go 1.22 Alpine | 1021.4 / 1140.3 / 118.5 | −79.7 / −51.0 / 72.3 |
| Go 1.24 Alpine | 1173.1 / 1287.3 / 119.2 | −108.0 / −85.0 / 69.9 |
| Go 1.25 Alpine | 1209.5 / 1372.9 / 119.2 | −92.9 / −79.7 / 70.1 |
| Go 1.23 Bookworm | 2604.5 / 5610.4 / 116.2 | −507.2 / −411.7 / 132.0 |
| Gogs 0.13.3 | 109.0 / 136.8 / 0.0 | 57.0 / 71.6 / 0.0 |
| Loki 3.3.2 | 1292.7 / 1436.0 / 38.8 | −70.9 / −58.7 / 0.0 |
| Loki 3.4.2 | 540.3 / 604.8 / 0.0 | −85.1 / −69.5 / 0.0 |
| Loki 3.1.1 | −84.5 / −83.5 / 0.0 | not measured |
| Traefik | −10.3 / −10.7 / 0.0 | not measured |

Gogs 0.13.3 saved 55.6 ms on saved and 56.6 ms on deployed checks. Neither
Loki 3.1.1 nor Traefik changed routes. Only four and three fresh pairs,
respectively, favored the candidate; the independent wall medians were
506.6 → 507.1 ms and 427.7 → 430.7 ms. The partial development images saved
56.0–1042.4 ms fresh. Primed, Go and Loki took 92.6 and 100.8 ms longer;
Grafana and Gogs saved 74.0 and 67.7 ms.

Each measurement used ten alternating-order pairs of fresh offline CLI
processes on Linux arm64 with two CPUs, 6 GiB and the same read-only advisory
snapshot. Timing includes report writing and the Trivy call recorder, not
container startup or clearing the layer cache. Primed runs first scanned the
same archive on main. Rechecks used main's inventory. CPU includes children;
RSS is the largest process peak, not cgroup memory or file cache. One-minute
host load was 13.70 at the start and 9.81 at the end. These are local results,
not warm-worker measurements.

**Earlier images.** All 1,056 checks on the 88 earlier images matched
`67dfaaf` and forced Trivy 0.77.0, including normalized archive graphs.
Checks invoking Trivy fell from 30 to zero (38 fewer subprocess calls).
Only Drone Runner was complete; the other 87 images lacked `eol` results.

**Development images.** These five accounted for all remaining calls after
[#316](https://github.com/Mokto/paikata/pull/316). We traced the calls
separately: matching output alone would not show which reader ran.

- `golang:1.23-alpine` has 20 Go binaries. The linker's literal marker is at
  byte 2,954,143, before the actual build record at 4,980,736. Rust still
  verifies that the named section and mapped address identify the record.
- `grafana/grafana:10.4.0` has three Go binaries. The main executable's
  `main.version.str` starts at byte 33,216,368. Its build record starts at
  164,189,600 and the section table at 196,225,832. The bounded prefix and
  tail recover version `10.4.0` without retaining the whole file. Neither
  companion executable inherits that version.
- `gogs/gogs:0.13` already had native extraction but needed `trivy sbom` for
  `gogs.io/gogs` at `v0.13.4+dirty`. We compared 40,800 version and constraint
  pairs with the pinned `aquasecurity/go-version` comparer, using versions
  derived from advisory bounds plus release, prerelease and pseudo-version
  controls. All agreed. Build metadata stays in the inventory and findings.
- `grafana/loki:3.2.0` uses four separate dpkg status files. The Debian
  packages are `base-files`, `libc6`, `netbase` and `tzdata`. Trivy resolves
  dependencies within each file, so these packages have no outgoing edges
  even when another file supplies a named dependency.
- `drone/drone-runner-docker:1` has a Go application with 45 libraries and
  no OS component. Its archive, saved and deployed checks were complete.
  The other four images lacked `eol` results offline.

**Generated checks.** All 248 comparisons on 56 additional Docker and OCI
archives matched both references. The 24 split dpkg and 24 Go-only cases
ran natively, including saved and deployed checks of both inventories. Eight
controls retained archive fallback: additional OS, repository or other file
evidence, and ambiguous or unsupported dpkg layouts. The [archive fixtures](images.py)
also require an empty licence result for the Go-only image, not a fabricated
OS package licence.

A separate 40 generated archives with 480 synthetic ELF files varied build
records, versions, linker flags, local replacements, section positions and
symbols. All matched both references and avoided `trivy image`. Fourteen ran
without Trivy; 26 still invoked `trivy sbom`.

**Source controls.** All 35 standard source graphs and 207 of 210 report
pairs matched main exactly. Only `marked` varied, in its forced scan and the
two rechecks of that inventory. In 21 forced scans and rechecks per build,
both reproduced the same four JSON and SARIF variants for each operation.
Only duplicate npm lock paths and the resulting remediation varied. Both
ordinary scans reproduced the same original report. This source variation
does not apply to the image comparisons.

## Python eggs and wheel metadata

**Final held-out panel.** After freezing the Airflow changes we compared 12
more public Linux arm64 images, including variants of both development
applications. Compared with main (`ce9eb3f`), archives requiring `trivy image`
fell from **6 to 0**. Checks invoking Trivy fell from **72 of 144 to 0**.
All 144 checks matched both main and forced Trivy 0.77.0 on exit status and
byte-for-byte JSON and SARIF. The normalized CycloneDX components and edges
matched on both archive scans of each image. Each image also had six `sbom`
and four `deployed` checks. Every run used a fresh layer cache and reported
an incomplete `eol` scope offline. This panel is not representative of the
frequency of these packages in production.

| Images | What changed from main |
| --- | --- |
| `apache/airflow` slim 2.10.4 and 3.0.3 on Python 3.11, 2.11.0 and 3.1.0 on Python 3.12 | Both archive scans and all ten rechecks per image no longer need Trivy. |
| `dpage/pgadmin4` 8.11 and 9.5 | Both archive scans and all ten rechecks per image no longer need Trivy. |
| `python:3.10-slim-bookworm`, `python:3.12-alpine3.21`, `memcached:1.6-alpine`, `nginx:1.29-alpine`, `ubuntu:22.04`, `alpine:3.19` | Neither build needed Trivy. |

We also ran this same panel against the first revision (`af738dd`). It needed
Trivy for all 48 checks of the four Airflow variants, not for the two pgAdmin
variants. The 48 checks made 56 calls: eight archive scans ran both `image`
and `sbom`, and 40 rechecks each ran `sbom`. All 144 comparisons and the 24
checks of the two Airflow development images matched that revision and forced
Trivy.

**Final costs against main.** We alternated ten pairs per case, each invocation
a fresh offline CLI process in a Linux arm64 container with two CPUs and 6 GiB.
Cold runs started with an empty Trivy layer cache, not an empty OS file cache.
Repeat runs primed the layer cache with the same archive. The host's one-minute
load fell from 18 to 9 during cold runs and stayed near 9 at the end of repeats.
Each entry is a median paired difference (main minus candidate). CPU includes
children. RSS is the largest process peak, not the container peak. Negative
savings mean a regression. All timed reports matched. These are partial
offline runs, not complete scans, warm workers or production estimates.

| Held-out archive | Cold wall saved ms | Cold CPU saved ms | Cold peak RSS saved MiB | Repeat wall saved ms |
| --- | ---: | ---: | ---: | ---: |
| Airflow 2.10.4 | 2127 | 4096 | 114 | −361 |
| Airflow 2.11.0 | 2157 | 4298 | 140 | −417 |
| Airflow 3.0.3 | 2107 | 4190 | 145 | −651 |
| Airflow 3.1.0 | 2773 | 5272 | 168 | −370 |
| pgAdmin 8.11 | 2160 | 3064 | 32 | −54 |
| pgAdmin 9.5 | 1729 | 2654 | 26 | −533 |

All six were faster in every cold pair and slower in every repeat pair. Rust
rereads layers rather than retaining customer data. On repeats CPU rose by
35–599 ms and peak RSS rose by 3–6 MiB on Airflow but fell by 11 MiB on both
pgAdmin images. Cold wall time on the six already-native controls ranged
from 5.4 ms slower to 2.6 ms faster. On the six newly native images, saved
`sbom` and `deployed` rechecks saved 44–85 ms wall, 59–133 ms CPU and
55–87 MiB peak RSS, each faster in all ten pairs.

**Earlier images, final reader.** Across 76 previously tested images all 912
checks matched both references. Checks invoking Trivy fell from 126 to 30.
Only the six pgAdmin and two Airflow images changed routes. Four images still
needed `trivy image`, and one more used `trivy sbom` after native extraction.
Only one image had no incomplete scopes; the other 75 lacked `eol` coverage.
Across the eight changed images the final reader saved 1255–2019 ms wall
cold. With a primed layer cache only pgAdmin 8.10 was faster (70 ms);
the other seven took 40–651 ms longer.

**Airflow development cases.** Both `apache/airflow:slim-2.10.5-python3.12`
and `slim-3.0.4-python3.12` required Trivy on the first revision of this
reader. We then used them as development cases, not as held-out evidence.
The final reader scans both archives and rechecks their saved and deployed
inventories without Trivy. It retains 141 and 159 Python components,
respectively, alongside the OS packages, Node.js packages and Go standard
library. Three details mattered:

- `opentelemetry-semantic-conventions` has version `0.48b0`. Rust keeps the
  exact prerelease for the existing PyPI advisory comparer, not `0.48`.
- `python-daemon` 3.1.2 has a form feed inside a folded `License` field.
  Trivy 0.77.0 keeps the earlier name and version but stops before that
  field. Using the later licence classifier would add a licence Trivy never
  reported. The component hash still covers the full metadata.
- Airflow 3.0.4 includes a pre-commit template ending in `.gemspec` outside
  `specifications/`. Trivy does not list it as an installed Ruby package.
  Conversely, the reference matches `.gemspec` inside a file name under
  `specifications/`, not just at the end. Such files go to Trivy.

**Generated comparisons.** All 156 additional checks matched forced Trivy:
48 archives with prereleases and varied licence headers, 96 rechecks of
native and reference inventories and 12 gemspec path controls. The only two
differences from main were deliberate corrections. In both Debian and Alpine
fixtures, main missed `rack` 2.0.0 in `specifications/default/rack.gemspec.bak`.
Trivy and Paikata reported 43 additional findings for that package on each
image, with no change to unrelated findings. The [archive tests](images.py)
check the template, installed gem and backup cases separately.

### pgAdmin development cases

The [first panel](https://github.com/Mokto/paikata/blob/af738dd30ecdd6e21d37ef6c0cf1eeb44a337242/tests/small-jobs.md#python-eggs-and-wheel-metadata)
tested the egg reader before Airflow support. Four additional pgAdmin
versions no longer required Trivy, but both Airflow images did. In particular,
Airflow 3.0.4 was slower than main before this follow-up. We kept those
images in the earlier panel for all subsequent comparisons.

- pgAdmin 8 has 135 Python components. The same test distribution appears
  both as a ZIP and as an unpacked directory. The components share a package
  URL and a SHA-1 over `PKG-INFO`, but their paths and references differ.
  The installed tree also contains seven Cargo manifests without a lockfile.
  Trivy 0.77.0 uses them to interpret a lockfile, not to list installed crates.
- pgAdmin 9 has 139 Python components, including 18 from pip's vendoring
  inventory. The bundled copy of `requests` 2.34.2 keeps its package ID and
  reference. The installed copy keeps its metadata path, hash and licence
  and gets a different reference. The four CycloneDX files inside wheel
  `sboms/` directories are not independent inventories in Trivy 0.77.0.
- Both have post-releases and folded `License` fields. The latter are only
  skipped when a licence expression or classifier takes precedence.

Both archives, saved inventories and deployed rechecks ran without Trivy.
All 24 checks matched `ce9eb3f` and forced Trivy, including the incomplete
`eol` scope. The first attempt still used Trivy for the compressed egg and
for a saved inventory with a bundled and an installed copy. Matching output
alone did not catch either fallback. Tracing subprocesses did.

**Overlapping installations.** We generated 28 archives with one bundled
and two installed copies of the same version, varying capitalization and
layer order. We checked each archive and rechecked both the resulting and
forced Trivy inventories. All 84 checks ran without Trivy and matched both
references, including the paths and occurrence order in the reports.

Another 70 generated Debian and Alpine archives matched both references.
Rust handled 62, including stored and deflated eggs, exact OS ownership,
whiteouts and post-releases. The other eight went to Trivy as expected:
two kinds of competing egg metadata, a separate licence file and a non-wheel
SBOM on each OS. The [archive fixtures](images.py) also compare an OCI egg,
a mismatched package name, a folded licence without a classifier and a
Cargo lockfile with the pinned scanner.

## OS-owned Python metadata and pip inventories

**Held-out images.** We froze the reader before testing 12 additional public
Linux arm64 images, including variants of the development images. Archives
requiring `trivy image` fell from **6 to 1**. Checks invoking Trivy fell from
**52 to 12**. All 144 checks matched main (`0db38a1`) and forced Trivy 0.77.0
on exit status and byte-for-byte JSON and SARIF. The normalized CycloneDX
components and edges matched on both archive scans per image. We also ran
six `sbom` and four `deployed` checks per image. Each run used a fresh layer
cache. All reported an incomplete `eol` scope offline.

| Images | What changed |
| --- | --- |
| `python:3.13-slim`, `python:3.14-alpine`, `python:3.14-slim-bookworm` | Archive scans and saved rechecks no longer invoke Trivy. |
| `louislam/uptime-kuma:1.23.13`, `louislam/uptime-kuma:2` | Archive scans no longer invoke Trivy. Saved checks were already native. |
| `dpage/pgadmin4:9` | Archive scans and saved rechecks still use Trivy. |
| `python:3.11-alpine`, `python:3.12-slim-bookworm`, `python:3.13-alpine3.22`, `buildpack-deps:bookworm-curl`, `ubuntu:24.04`, `alpine:3.22` | Neither build needed Trivy. |

**Costs.** We alternated ten pairs per case, each invocation a fresh offline
CLI process in a Linux arm64 container with two CPUs and 6 GiB. We cleared
Trivy's layer cache before each cold run, not the OS file cache or advisory
snapshot. For repeat scans we primed the cache with the same archive. The
host's one-minute load fell from 19 to 11 during cold runs and to 8 during
repeat runs. Each table entry is the median paired difference (main minus
candidate). CPU includes children. RSS is the largest process peak, not the
container peak. Negative savings mean a regression. All timed reports matched.
These are partial offline runs, not complete-scan or production timings.

| Held-out archive newly scanned without Trivy | Cold wall saved ms | Cold CPU saved ms | Cold peak RSS saved MiB | Repeat wall saved ms |
| --- | ---: | ---: | ---: | ---: |
| Python 3.13 slim | 622 | 939 | −17 | −73 |
| Python 3.14 Alpine | 416 | 547 | 59 | 55 |
| Python 3.14 slim Bookworm | 682 | 1098 | −13 | −64 |
| Uptime Kuma 1.23.13 | 1467 | 3112 | 186 | −378 |
| Uptime Kuma 2 | 4662 | 7217 | −28 | −2331 |

All five were faster in every cold pair. Only Python 3.14 Alpine was faster
with a primed cache. Rust rereads the layers rather than caching customer
data between jobs. On the other six already-native images cold wall time
ranged from 3 ms slower to 12 ms faster. The remaining fallback, pgAdmin 9,
was 144 ms slower (100 ms more CPU). On the earlier pgAdmin 8 image, Rust
now gets past the OS-owned metadata before declining the archive. It took
439 ms longer cold and 505 ms longer on repeat. On the three newly native
Python images, saved `sbom` and `deployed` rechecks saved 37–49 ms wall,
42–60 ms CPU and 87–92 MiB peak RSS, each faster in all ten pairs.

**Development cases.** All 624 checks on 52 earlier images matched both
references. Checks invoking Trivy fell from 68 to 42. Of the three Python
fallbacks left on the [#312](https://github.com/Mokto/paikata/pull/312)
panel after [#313](https://github.com/Mokto/paikata/pull/313), two no longer
need Trivy:

- Uptime Kuma 1 has 17 egg metadata files and 45 adjacent files listed in
  Debian package checksums in the same layer. The entries establish which
  files came from the OS, not the integrity of their contents. The separately
  installed `apprise` wheel stays in the inventory.
- Python 3.13 Alpine has one installed pip wheel but 19 Python components.
  The other 18 come from pip's vendoring inventory. Trivy 0.77.0 keeps each
  package ID and original reference (including the case of `CacheControl`),
  normalizes the PyPI URL and links the library directly to the image. It
  does not add a second pip or use the inventory path as a package path.
  Python 3.14 slim from the next panel has the same graph shape.
- pgAdmin 8 still requires Trivy. Alpine owns setuptools egg metadata there,
  but the image also contains a zipped egg and Python post releases. Treating
  every egg as OS-owned would lose a package.

**Ownership correction.** On each of two synthetic images, main (`0db38a1`)
reported ten extra findings for Jinja2 2.0. It treated an OS-owned wheel as
an independent installation. With a matching dpkg checksum list or Alpine
file record, Rust now agrees with forced Trivy on the exact inventory and
reports. Neither the OS package nor its advisories are removed. A wheel added
in another layer still contributes its own findings. The [fixtures](images.py)
also cover a third-party maintainer, an architecture-qualified list, a
nested pip graph and a saved component with a conflicting ID.

Across 48 generated archives, these were the only two differences from
main. All 48 matched forced Trivy. Another 60 randomized Debian and Alpine
layers matched both references: 30 ran natively and 30 with an unowned egg
required Trivy. In four separate duplicate-reference controls, all three
routes used Trivy and the reports and Python component multisets matched.
The references were not unique, so we did not count those as graph matches.

## Local Go modules and ELF symbols

**Held-out images.** We pinned 16 more public Linux arm64 images, including
other versions of several development images. We froze the reader before
running them. With fresh layer caches the number of archives that needed
`trivy image` fell from **9 to 4**, and checks that invoked Trivy from
**78 to 28**. All 192 checks matched main (`2ce6a28`) and forced Trivy 0.77.0
on exit status and byte-for-byte JSON and SARIF. The normalized CycloneDX
components and edges matched for every archive. As in the previous panel,
we compared two archive scans per image, six `sbom` and four `deployed`
checks, using inventories from both producers. All but Drone Runner reported
an incomplete `eol` scope. We repeated the panel after the OSV runtime change
in [#311](https://github.com/Mokto/paikata/pull/311).

| Held-out images | Archive needs Trivy | Saved rechecks need Trivy |
| --- | --- | --- |
| `docker:27-cli`, `docker:24-dind` | yes → no | no → no |
| `hashicorp/vault:1.17`, `hashicorp/consul:1.20`, `grafana/promtail:2.9.4` | yes → no | yes → no |
| `grafana/loki:3.2.0` | yes → yes | yes → no |
| `golang:1.23-alpine` | yes → yes | no → no |
| `python:3.14-slim`, `drone/drone-runner-docker:1` | yes → yes | yes → yes |
| `traefik:v3.3`, `caddy:2.8-alpine`, `telegraf:1.31-alpine`, `registry:3`, `python:3.12-alpine`, `node:21-alpine`, `gitea/gitea:1.22-rootless` | no → no | no → no |

**Costs.** Ten alternating pairs per command and image, fresh offline CLI
processes on the same tmpfs in a Linux arm64 container with two CPUs and
6 GiB. We removed Trivy's layer cache before each run, not the advisory
snapshot or the OS file cache. Host load fell from 12 to 9. Savings are
medians of paired differences. CPU includes children. RSS is the largest
process peak, not the container peak. All five images below lacked `eol`
results: these are not complete-scan, warm-worker or production timings.

| Held-out archive newly read without Trivy | Median wall ms before → after | Wall saved ms | CPU saved ms | Peak RSS saved MiB |
| --- | ---: | ---: | ---: | ---: |
| Docker 27 CLI | 786 → 384 | 407 | 859 | 203 |
| Docker 24 DinD | 1573 → 671 | 908 | 1516 | 192 |
| Vault 1.17 | 1844 → 535 | 1302 | 1430 | 234 |
| Consul 1.20 | 763 → 318 | 454 | 681 | 118 |
| Promtail 2.9.4 | 1036 → 482 | 559 | 1073 | 155 |

Each was faster in 10 of 10 pairs. On the other 11 held-out archives,
paired wall differences ranged from 9 ms slower (Gitea) to 11 ms faster
(Python 3.14). Drone Runner, the only complete scan, was 6 ms slower and
still needed Trivy. For the four images that no longer run `trivy sbom`
on saved inventories, `sbom` and `deployed` saved 45–69 ms wall, 54–86 ms
CPU and 88–95 MiB peak RSS across eight cases, each faster in all ten pairs.
Those checks also lacked `eol` results. Reports matched in every pair.

**Layer cache control.** The first comparison reused Trivy's layer cache
between archives. On Consul 1.20, with and without `--ignore-unfixed`, the
reports matched but the inventory differed from main. Docker 27 CLI and
Consul share the same uncompressed layer (`sha256:a16e9872…`) with different
compressed blobs. Replaying in that order on `2ce6a28` showed that Trivy
reused Docker's `LayerDigest` (`sha256:6e771e1569…`) for 15 components instead
of Consul's `sha256:99cf8ab899…`. No other field or edge differed. With a
fresh layer cache, main, forced Trivy and the new reader all agreed. The
Rust reader takes the digest from the archive and keeps no layer cache.

**Development images.** All 432 checks on the two earlier panels (36 images)
matched both references. Checks invoking Trivy fell from 90 to 40. On the
most recent panel, four of the seven archives that still needed `trivy image`
after [#312](https://github.com/Mokto/paikata/pull/312) now run without it:

- Loki 2.9.0 replaces a Go dependency with `./pkg/push`. Consul 1.17 has five
  local replacements. Trivy assigns them UUIDs but no package URLs. The Rust
  reader preserves their edges without treating the paths as installed versions.
- Consul also has two copies of the same 32-byte gzip blob. Both inflate to
  1,024 zero bytes. Counting only one would understate the size Trivy reports.
  The Docker fixture changes one gzip header without changing the expanded
  bytes and checks that Rust declines the conflicting copies.
- Docker 25 CLI has section names outside the streaming reader's window. Its
  Compose plugin stores the main version in an ELF symbol. Drone 2 has a late
  section table and no version symbol, so its pseudo-version survives. All
  these executables already fit in the layer decoder's buffer. Reading them
  there avoids retaining a second copy or writing executables to disk.

Python 3.13 Alpine still requires Trivy for pip's bundled CycloneDX file.
Uptime Kuma 1 and pgAdmin 8 contain Python egg metadata whose ownership the
reader cannot establish. Of two earlier fallbacks, Vault now runs without
Trivy and Grafana still needs it for extraction: the streamed executable's
section names and version bytes have already passed. Rust can recheck both
saved inventories.

**Synthetic checks.** All 40 generated archives (480 Go executables with
randomized build records, linker flags, ELF layouts, symbol names, values
and local replacement paths) matched both references. All avoided
`trivy image`; 28 still called `trivy sbom`. The [image fixtures](images.py)
also check out-of-bounds symbols, a streamed symbol whose value has already
passed, and local modules with unexpected fields or multiple incoming edges.

## Package files in real image archives

After [native advisory matching](#language-packages-in-images), 14 of 16
public image archives still ran `trivy image` because of one or more package
files. Listing every declined file, not just the first, showed these causes:

| Cause | Images |
| --- | ---: |
| Go executables: section names before the build record, more than 8 MiB after it, replacements, no main version | 7 |
| `package.json` without a name or version, usually a loader hint | 5 |
| Prerelease version, executable mode, licence object, repeated unused field, uppercase name or hard link | 5 |
| Python `License-File` without other licence evidence | 2 |

The readers now follow the pinned Trivy parsers for these, as described in
[native image checks](../README.md#native-image-checks). Of those 14 archives,
12 no longer run `trivy image` or `trivy sbom`. Grafana and Vault still do:
both have Go modules replaced with local paths, which have no package URL.
Grafana's section names also come before a section table at the end of the file.

**Held-out images.** We picked 16 more public arm64 images and froze the code
before running them. Each ran as an archive with and without
`--ignore-unfixed`, then as original and compact inventories from both
producers through `sbom` and `deployed`. All 192 checks matched main
(`5d0cc50`) and forced Trivy 0.77.0 on exit status, incomplete scopes, JSON,
SARIF and the normalized CycloneDX graph for archives. Checks that call Trivy
fell from 138 to **66**, and archives that run `trivy image` from 14 to **7**.

| Held-out images | Archive scan | Saved rechecks |
| --- | --- | --- |
| `node:23-alpine`, `timberio/vector:0.36.0-alpine` | none on either build | none on either build |
| `node:16-bullseye-slim`, `python:3.10-slim`, `registry:2` | both → none | none on either build |
| `nats:2.10-alpine`, `directus/directus:10`, `requarks/wiki:2` | both → none | `trivy sbom` → none |
| `gogs/gogs:0.13` | both → `trivy sbom` | still `trivy sbom` |
| `louislam/uptime-kuma:1`, `drone/drone:2`, `docker:25-cli` | still both | `trivy sbom` → none |
| `python:3.13-alpine`, `hashicorp/consul:1.17`, `dpage/pgadmin4:8`, `grafana/loki:2.9.0` | still both | still `trivy sbom` |

"Both" means `trivy image` and `trivy sbom`. The comparison script stopped at
the fourth image because it expected a file path on every Python component.
We fixed the script, not the scanner, and ran the other 13. All runs lacked
offline `eol` results.

**Random inputs.** We generated 120 synthetic images in three groups: 480 Go
executables with random linker flags, main versions, replacements and ELF
layouts, 1,600 `package.json` files with random field types, and 480 Python
wheels. All 120 matched forced Trivy, as did another 396 single-executable
images from the batches that differed from main. The only differences from
main were the OSV correction below.

**Archive costs.** Ten pairs per image in alternating order, fresh CLI
processes in one Linux arm64 container with two CPUs and 6 GiB, both binaries
on the same tmpfs, `--offline`. We cleared Trivy's layer cache before every
run, since hosted jobs start without one. Host load averages were 23 before
and 15 after. Savings are medians of paired differences; negative means
slower. CPU includes child processes. RSS is the largest process peak. Reports
matched in every pair. All runs lacked offline `eol` results, so these are
not complete-scan timings, and they are not production measurements.

| Held-out image | Wall ms before → after | Wall saved ms | CPU saved ms | Peak RSS saved MiB | Faster pairs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Wiki.js 2 | 3408 → 1232 | 2152 | 3449 | 68 | 10/10 |
| Directus 10 | 2357 → 1051 | 1330 | 2158 | 129 | 10/10 |
| Node 16 slim | 1090 → 509 | 566 | 1113 | 116 | 10/10 |
| Python 3.10 slim | 806 → 326 | 479 | 749 | −17 | 10/10 |
| Gogs 0.13, still `trivy sbom` | 654 → 400 | 251 | 464 | 127 | 10/10 |
| NATS 2.10 Alpine | 304 → 96 | 206 | 305 | 98 | 10/10 |
| Registry 2 | 295 → 93 | 200 | 271 | 94 | 10/10 |

The other nine take the same route on both builds. Their median differences
ranged from 3 ms slower to 30 ms faster, which is noise.

**Regressions.** An archive that Rust declines late pays for both readers.
Grafana 10.4, a development image, took 763 ms longer (1822 → 2405 ms) in a
separate run under higher host load, 66 falling to 23. Rust
reads its 187 MiB executable before finding that it can't use the record.
InfluxDB's peak RSS rose 29 MiB because Rust inflates a layer in memory.

Trivy can also reuse unpacked layers when the same archive is scanned again
with a persistent cache directory. Rust keeps no such cache, so those repeat
scans get slower where Trivy used to run: by 982 ms on Ghost 5, 235 ms on
InfluxDB, 95 ms on Node 24 slim and 73 ms on Python 3.11 slim. They got faster
on Traefik and Telegraf. A first scan of Ghost is 2246 ms faster.

Saved rechecks that no longer run `trivy sbom` saved a median 68 to 300 ms
and 60 to 75 MiB on Ghost, Telegraf, InfluxDB and Traefik, in 10 of 10 pairs
each. No runtime dependency was removed.

**OSV correction.** The OSV coverage check rejected `~` in Go module paths, so
an image with a SourceHut module such as `git.sr.ht/~mariusor/go-xsd-duration`
reported an incomplete `image` scope. It now checks those modules. Gitea 1.21
has the same findings as before and a complete `image` scope.

## Language packages in images

Installed Node.js packages, Python distributions and Go binaries now use the
advisory matcher that already checks source dependencies, in archives and
saved inventories. Saved Debian, Ubuntu and Alpine inventories use the archive
matcher for their OS packages too. Each case below ran three ways: main
(`d896bb5`), forced Trivy 0.77.0 and the native matcher. All three had to
agree on exit status, incomplete scopes and byte-for-byte JSON and SARIF, plus
the normalized CycloneDX graph for archives. A wrapper recorded every `trivy`
call.

**Held-out images.** We picked 16 public arm64 images before running any of
them and froze the code first. Each ran as an archive with and without
`--ignore-unfixed`, then as original and compact inventories from both
producers through `sbom` and `deployed`. All 192 checks matched. Of the 190
that called Trivy on main, **52 no longer do and 138 still do**:

| Held-out images | Archive scan | Saved rechecks |
| --- | --- | --- |
| `node:18-alpine` | `trivy sbom` → none | `trivy sbom` → none |
| `redis:7.2-bookworm` | none on either build | `trivy sbom` → none |
| `node:24-bookworm-slim`, `python:3.9-alpine`, `python:3.11-slim-bookworm` | still `trivy image` and `trivy sbom` | `trivy sbom` → none |
| `ghost:5-alpine`, `traefik:v2.10`, `caddy:2.7-alpine`, `telegraf:1.28-alpine`, `influxdb:2.7-alpine`, `mongo-express:1.0.2`, `grafana/grafana:10.4.0`, `gitea/gitea:1.21`, `verdaccio/verdaccio:5`, `nodered/node-red:3.1`, `hashicorp/vault:1.15` | still both | still `trivy sbom` |

Package extraction, not advisory matching, is now the limit on most real
images: 14 of the 16 archives have a file the package readers decline. Every
run lacked offline `eol` results. On Gitea the OSV package check was also
incomplete on all three builds.

**Development images.** Current arm64 builds of `node:20-slim`,
`node:22-alpine`, `python:3.12-slim` and `postgres:16-alpine` matched on all
48 checks, each dropping its one `trivy sbom` call.

**Advisory sweep.** We took 600 packages per ecosystem in a fixed hash order
from the npm, pip and Go buckets, with up to three versions each at or next
to a bound in their own advisories (5,038 versions), plus 12 Go standard
library versions. They were spread over 16 synthetic images on Debian, Ubuntu,
Alpine, Rocky Linux and Fedora, with repeated installations and shared Go
modules. All 64 checks matched. The 52 outside Fedora made no Trivy calls.

The first run showed the saved reader declining every Go binary that lists a
module with capitals in its name, because package URLs lowercase it. Findings
for two installations of one version sort by install path, as in Trivy. The
[image tests](images.py) cover both.

**Supplier builds.** Trivy checks a Debian, Ubuntu or Alpine image with any
Seal Security or Root.io OS package against that supplier's feed. The native
matcher did not. On a synthetic Debian image with one `seal-` package, main
reported 61 OS findings and Trivy 2. Such images now go to Trivy. The two
Root.io fixtures gave the same findings either way.

The 35 source snapshots kept their graphs and ordinary scan reports, with 207
of 210 records identical. The other three were again `marked`'s forced scan
and its two rechecks. Both builds reproduced each other's variants.

**Costs.** Ten pairs per row in alternating order, fresh CLI processes in one
Linux arm64 container with two CPUs and 6 GiB, both binaries on the same tmpfs,
`--offline`. Host load averages were 11 before and 10 after. Savings are
medians of paired differences; negative means slower. CPU includes child
processes. RSS is the largest process peak. Reports matched in every pair. All
runs lacked offline `eol` results, so these are not complete-scan timings.
They are also not production or warm-worker measurements. Traefik's archive
scans reused Trivy's layer cache on both builds, so a first scan takes longer.

| Image | Command | Wall ms before → after | Wall saved ms | CPU saved ms | Peak RSS saved MiB | Faster pairs |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Node 20 slim | `image` | 573 → 505 | 62 | 89 | 0.6 | 10/10 |
| Node 20 slim | `sbom` | 99 → 37 | 61 | 80 | 79.9 | 10/10 |
| Node 20 slim | `deployed` | 94 → 36 | 58 | 76 | 79.5 | 10/10 |
| Node 22 Alpine | `image` | 476 → 409 | 51 | 73 | 76.1 | 10/10 |
| Node 22 Alpine | `sbom` | 79 → 30 | 49 | 66 | 75.6 | 10/10 |
| Node 22 Alpine | `deployed` | 85 → 32 | 53 | 71 | 74.9 | 10/10 |
| Python 3.12 slim | `image` | 347 → 280 | 59 | 75 | 0.4 | 10/10 |
| Python 3.12 slim | `sbom` | 56 → 13 | 43 | 46 | 75.4 | 10/10 |
| Python 3.12 slim | `deployed` | 55 → 13 | 42 | 50 | 75.2 | 10/10 |
| PostgreSQL 16 Alpine | `image` | 643 → 600 | 41 | 51 | 78.1 | 6/10 |
| PostgreSQL 16 Alpine | `sbom` | 68 → 22 | 47 | 58 | 78.0 | 10/10 |
| PostgreSQL 16 Alpine | `deployed` | 61 → 19 | 41 | 52 | 78.4 | 10/10 |
| Traefik 2.10, fallback control | `image` | 271 → 294 | −12 | −10 | 0.2 | 3/10 |
| Traefik 2.10, fallback control | `sbom` | 100 → 101 | 2 | 0 | −0.5 | 6/10 |
| Traefik 2.10, fallback control | `deployed` | 79 → 79 | −3 | −1 | 0.4 | 4/10 |

On the two slim images, layer decompression sets the archive scan's memory
peak, so dropping Trivy barely changes it. Images that still fall back gain
nothing. No runtime dependency was removed.

## Saved RPM licence rechecks

The [three pinned RPM images](#sqlite-rpm-image-inventories) supplied 48
saved inventories: Docker and OCI, gzip and Zstandard, Paikata and Trivy
producers, original and compact JSON. These are development fixtures, not
48 independent images. Decoding and re-encoding preserved every component
and dependency edge after sorting. The combined Trivy 0.77.0 invocation and
Rust agreed on all 7,168 licence rows in order, including the package name,
licence spelling, category and severity.

We ran `sbom` and `deployed` with a matching pod image ID on those 48 files
and 104 previous saved-image controls. All 304 checks matched main `1918011`
and forced Trivy on exit status, incomplete scopes and byte-identical JSON
and SARIF. Each RPM check still ran `trivy sbom` once, with `vuln` instead
of `vuln,license`. A forced subprocess failure on Fedora produced identical
reports with incomplete image and licence scopes and no licence findings.
The [Docker fixture](images.py) changes the source epoch independently of
the component version and checks that Trivy handles both scopes.

The separate 35-snapshot source audit matched 207 of 210 records exactly.
Only the forced `marked` scan and its two saved checks differed. Seven
replays per build reproduced both original JSON and SARIF variants on both
builds, with the same fingerprints. Differences were confined to dependency
paths and remediation. All ordinary source scans matched.

Five alternating-order pairs per command and image on Linux arm64, median
main → Rust licence check. Each run used the same saved Paikata inventory,
read-only snapshots, `--offline --metrics` and a fresh container without
call tracing. Wall time excludes container startup. CPU includes children;
RSS is the largest process peak, not the sum. Cgroup peak includes the
harness and charged file cache. Only the 20 Fedora runs were complete; the
other 60 lacked `eol`.

| Image | Command | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| Fedora 43 | `sbom` | 49.2 → 48.2 | 60.0 → 56.0 | 126.2 → 123.4 | 41.7 → 40.0 |
| Fedora 43 | `deployed` | 50.6 → 43.3 | 57.6 → 54.5 | 124.7 → 123.7 | 42.0 → 41.2 |
| Rocky 9 | `sbom` | 56.0 → 46.0 | 62.7 → 59.1 | 128.6 → 130.6 | 45.0 → 46.7 |
| Rocky 9 | `deployed` | 48.7 → 45.6 | 60.9 → 57.3 | 129.6 → 127.4 | 46.2 → 43.9 |
| AlmaLinux 9 | `sbom` | 51.2 → 50.0 | 61.7 → 58.6 | 130.2 → 126.4 | 45.8 → 42.4 |
| AlmaLinux 9 | `deployed` | 51.4 → 50.7 | 62.8 → 62.5 | 129.5 → 126.6 | 46.7 → 43.4 |
| Alpine 3.21 control | `sbom` | 39.3 → 41.6 | 45.6 → 46.8 | 125.1 → 124.0 | 40.1 → 38.5 |
| Alpine 3.21 control | `deployed` | 41.3 → 43.1 | 49.0 → 53.0 | 124.9 → 123.1 | 39.6 → 38.5 |

Fedora median wall time fell by 1.0 ms for `sbom` and 7.3 ms for `deployed`.
The Rust path was slower in one `sbom` pair and two `deployed` pairs. Alpine
control medians rose by 2.3 and 1.8 ms. Rocky `sbom` peak RSS rose by 2.0 MiB
and its cgroup peak by 1.7 MiB. Moving licence classification into Rust did
not consistently reduce latency or remove a runtime dependency.

## Configuration and shell policies in Rust

The 51 Terraform, YAML, Bash, Dockerfile and JSON policies now run in Rust.
Before, one such file in a repository started Opengrep. Opengrep stays in
the image for C, C++, Java, Kotlin and the remaining fallbacks, so this
retires no dependency yet. The stripped arm64 executable grew by 3,146,160
bytes (51,131,656 to 54,277,816).

Nine alternating pairs of fresh containers per row, Linux arm64, two CPUs,
2 GiB, no network. The baseline is `3e59d74`, which differs from this
change's parent only in live web analysis. Medians, before → after. Worker
rows run ten jobs per container. CPU includes children, RSS is the largest
process peak and cgroup peak includes the harness and file cache. JSON and
SARIF were byte-identical in every pair.

| Command | Repository | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| `scan` | README only | 3.9 → 3.8 | 6.1 → 6.5 | 17.9 → 17.0 | 11.8 → 12.0 |
| `scan` | Dockerfile | 62.8 → 6.3 | 65.3 → 9.4 | 94.4 → 21.3 | 45.5 → 13.0 |
| `scan` | Workflow | 65.7 → 6.6 | 67.8 → 9.7 | 95.0 → 20.9 | 46.2 → 12.9 |
| `scan` | Terraform | 67.0 → 6.7 | 69.3 → 9.6 | 95.5 → 21.4 | 45.8 → 12.5 |
| `scan` | Shell | 60.2 → 6.7 | 61.7 → 9.2 | 95.6 → 21.9 | 44.7 → 12.3 |
| `scan` | All four | 68.3 → 9.3 | 71.5 → 15.0 | 97.2 → 24.6 | 47.2 → 14.1 |
| `run` | All four | 68.5 → 10.6 | 72.0 → 16.0 | 97.3 → 24.9 | 47.8 → 14.5 |
| `worker` | Dockerfile | 59.1 → 7.6 | 61.4 → 10.4 | 94.6 → 22.0 | 69.2 → 26.4 |
| `worker` | Workflow | 59.5 → 7.6 | 62.4 → 10.2 | 95.3 → 21.7 | 69.5 → 22.9 |
| `worker` | All four | 65.4 → 10.5 | 69.1 → 16.7 | 97.6 → 25.6 | 66.6 → 22.4 |
| `scan` | All four and Python | 217.5 → 165.3 | 225.5 → 174.5 | 133.1 → 132.7 | 84.9 → 86.6 |

The Python fixtures still open Opengrep, so that row saves less, and its
cgroup peak rose by 1.7 MiB. These repositories hold a few tiny files. On
6,762 public configuration and shell files, one run each took 41.0 s before
and 39.0 s after, with the same 6,393 findings in the same order. Issues
for files that could not be fully read fell from 242 to 222.

## C and C++ policies in Rust

The 12 C and C++ policies now run in Rust, so these files no longer start
Opengrep. It stays in the image for Java, Kotlin and the remaining
fallbacks. The stripped arm64 executable grew by 4,205,984 bytes
(54,605,784 to 58,811,768) and the compressed image layers by 413,496
bytes.

Nine alternating pairs of fresh containers per row, Linux arm64, two CPUs,
2 GiB, no network, compared with `0302935`. Medians, before → after. Worker
rows run ten jobs per container. CPU includes children, RSS is the largest
process peak and cgroup peak includes the harness and file cache. JSON and
SARIF were byte-identical in every pair. Other work was running on the
machine, so absolute times are higher than in the previous section.

| Command | Repository | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| `scan` | README only | 7.9 → 5.4 | 8.4 → 9.5 | 17.2 → 19.2 | 11.4 → 11.4 |
| `scan` | One C file | 97.9 → 15.7 | 99.5 → 18.8 | 98.0 → 24.6 | 44.9 → 12.8 |
| `scan` | C++ file and header | 84.2 → 13.4 | 87.0 → 16.5 | 98.4 → 24.8 | 45.2 → 13.2 |
| `scan` | C, C++ and configuration | 86.4 → 19.6 | 98.1 → 28.6 | 98.5 → 29.4 | 48.3 → 15.6 |
| `run` | C, C++ and configuration | 97.1 → 20.9 | 111.4 → 31.4 | 98.5 → 29.8 | 48.5 → 15.9 |
| `worker` | One C file | 91.3 → 16.0 | 94.3 → 18.8 | 98.1 → 25.2 | 47.6 → 18.1 |
| `worker` | C, C++ and configuration | 90.6 → 21.0 | 103.6 → 30.1 | 98.6 → 30.1 | 50.6 → 19.2 |
| `scan` | 454 public files | 3,571 → 869 | 6,116 → 1,755 | 302.4 → 67.6 | 277.3 → 68.7 |

A scan without C files gained nothing: its peak RSS rose by 2.0 MiB and CPU
by 1.1 ms. Private memory of the idle worker rose by 0.4 MiB. The 454 files
are ones both versions read completely.

Findings were also compared outside the benchmark. All 1,532 on 4,804
Juliet files match, and so does the result for 3,000 generated programs
that hadn't been used while writing the port. Of 1,761 public files, 1,757
match. Opengrep reports three declarations in two system headers as calls,
and misses four `EVP_md5_sha1()` calls in two other files.

## Java and Kotlin pattern policies in Rust

19 of the 31 Java and Kotlin policies now run in Rust. The 12 that follow
untrusted data still need Opengrep, so it starts for these files as before.
Small scans gain nothing yet; 531 public files took 9% less time. The stripped arm64 executable grew by
7,286,352 bytes (61,697,800 to 68,984,152) and the compressed image layers
by 601,839 bytes.

Nine alternating pairs of fresh containers per row, Linux arm64, two CPUs,
2 GiB, no network, compared with `bab5715`. Medians, before → after. Worker
rows run ten jobs per container. CPU includes children, RSS is the largest
process peak and cgroup peak includes the harness and file cache. JSON and
SARIF were byte-identical in every pair.

| Command | Repository | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| `scan` | README only | 3.5 → 3.5 | 5.6 → 5.8 | 18.2 → 19.0 | 11.8 → 12.0 |
| `scan` | One Java file | 76.3 → 76.8 | 78.3 → 82.5 | 99.7 → 98.8 | 49.3 → 49.6 |
| `scan` | Java and Kotlin fixtures | 357.9 → 355.5 | 360.6 → 360.7 | 183.3 → 188.2 | 130.8 → 137.2 |
| `run` | Java and Kotlin fixtures | 357.6 → 358.8 | 364.8 → 369.6 | 183.7 → 187.9 | 131.9 → 136.7 |
| `worker` | One Java file | 76.7 → 76.4 | 78.9 → 82.1 | 99.7 → 98.8 | 51.7 → 51.4 |
| `worker` | Java and Kotlin fixtures | 365.0 → 356.5 | 364.3 → 363.3 | 185.3 → 189.1 | 135.5 → 139.2 |
| `scan` | 531 public files | 5,986 → 5,423 | 11,169 → 9,924 | 255.5 → 254.8 | 237.0 → 250.5 |

CPU rose by up to 4.8 ms in the small rows. The cgroup peak rose by up to
6.4 MiB with the fixtures and by 13.5 MiB with the public files, which are
ones both versions read completely.

Findings were also compared outside the benchmark. All 6,304 Java and 6,408
Kotlin files from 26 public projects give the same result for these 19
policies, and whole scans of them and of 2,767 OWASP Benchmark files return
the same findings in the same order. Two Android Studio templates that
aren't valid Kotlin are newly incomplete. Of 11,000 generated programs,
10,993 match; the other seven each have one extra finding.

## Java and Kotlin taint policies in Rust

The 12 Java and Kotlin policies that follow untrusted data now run in Rust
too, so these files no longer start Opengrep. It stays in the image for the
remaining fallbacks. The stripped arm64 executable grew by 655,472 bytes
(68,984,264 to 69,639,736) and the compressed image layers by 265,776 bytes.

Nine alternating pairs of fresh containers per row, Linux arm64, two CPUs,
2 GiB, no network, compared with `70451c5`. Medians, before → after. Worker
rows run ten jobs per container. CPU includes children, RSS is the largest
process peak and cgroup peak includes the harness and file cache. JSON and
SARIF were byte-identical in every pair. Other work was running on the
machine.

| Command | Repository | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| `scan` | README only | 4.3 → 4.5 | 6.5 → 7.5 | 18.6 → 20.5 | 12.0 → 12.2 |
| `scan` | One Java file | 92.6 → 38.5 | 99.2 → 41.3 | 98.8 → 29.0 | 49.6 → 16.8 |
| `scan` | Java and Kotlin fixtures | 453.4 → 112.1 | 536.4 → 131.3 | 188.3 → 41.9 | 136.8 → 26.7 |
| `run` | Java and Kotlin fixtures | 471.5 → 121.8 | 605.5 → 142.1 | 188.1 → 41.7 | 137.5 → 25.9 |
| `worker` | One Java file | 87.4 → 38.2 | 93.8 → 40.6 | 98.8 → 29.6 | 51.9 → 19.7 |
| `worker` | Java and Kotlin fixtures | 356.7 → 85.4 | 385.3 → 100.2 | 189.2 → 42.6 | 139.8 → 29.6 |
| `scan` | 531 public files | 5,518 → 976 | 10,054 → 1,900 | 253.8 → 71.7 | 240.5 → 67.9 |

A scan without these files gained nothing: its peak RSS rose by 1.9 MiB and
CPU by 1.0 ms. Private memory of the idle worker rose by 1.1 MiB.

Whole scans of 6,304 Java and 6,408 Kotlin files from 26 public projects and
of 2,767 OWASP Benchmark files return the same findings in the same order. No
file is newly incomplete, and 123 files that were incomplete are now read.
Checked separately on 35,193 public files, the 12 policies give 1,928 of
Opengrep's 1,929 findings and two others, in two files.

Of 6,000 generated programs, 331 differ. They are denser in recursion than
real code, and about nine in ten of the differing ones have functions that
call themselves or each other. 2,000 of them hadn't been used while writing
the port; 114 of those differ, against 113 and 104 of the others.

## Go policies in Rust

All 21 Go policies now run on the matcher and taint engine that C, Java and
Kotlin use, so Go files no longer start Opengrep. They replace the separate
Go provider, which left 3,982 of 8,968 Go files (44%) in a sample of public
repositories to Opengrep. Opengrep stays in the image for the remaining
fallbacks. The stripped arm64 executable shrank by 983,408 bytes (70,688,312
to 69,704,904) and the compressed image layers by 57,954 bytes.

Nine alternating pairs of fresh containers per row, Linux arm64, two CPUs,
2 GiB, no network, compared with `16951c8`. Medians, before → after. Worker
rows run ten jobs per container. CPU includes children, RSS is the largest
process peak and cgroup peak includes the harness and file cache. JSON and
SARIF were byte-identical in every pair. Other work was running on the
machine.

| Command | Repository | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| `scan` | README only | 3.4 → 3.7 | 5.5 → 5.7 | 19.1 → 19.0 | 12.0 → 11.8 |
| `scan` | One Go file | 9.7 → 19.3 | 11.6 → 21.4 | 20.9 → 26.1 | 11.9 → 14.8 |
| `scan` | Go fixtures | 11.1 → 31.5 | 15.0 → 45.2 | 23.1 → 28.1 | 13.1 → 17.0 |
| `run` | Go fixtures | 12.8 → 33.2 | 16.8 → 46.3 | 23.5 → 28.2 | 13.8 → 16.8 |
| `worker` | One Go file | 10.8 → 20.1 | 12.3 → 21.8 | 21.7 → 26.8 | 19.6 → 17.6 |
| `worker` | Go fixtures | 13.0 → 32.2 | 16.6 → 45.5 | 23.9 → 29.2 | 19.7 → 20.2 |
| `scan` | 865 public files | 2,852 → 808 | 5,353 → 1,613 | 196.6 → 47.0 | 183.4 → 53.4 |

Small Go scans that the old provider finished without Opengrep are slower,
by 9 to 20 ms of wall time and up to 30 ms of CPU. Each process compiles the
policies it needs from `rules.yaml`; the old provider had them written in
Rust. Patterns are compiled when first needed, which halved this cost: the
single-file scan took 43 ms without it. Anonymous memory of the idle worker
stayed at 1.3 MiB.

On 7,218 public Go files, checked apart from the rest of the scanner, the
policies give 155 of Opengrep's 157 findings and no others. The two missing
ones are `go-sql-injection` in one Gitea file,
`models/unittest/fixtures_loader.go`. Opengrep reaches them by taking
`Load` on a `sync.Map` for the file's own `Load` method. The SQL there is
built from fixture names, so the report isn't baseless, and this is lost
coverage.

Whole scans of Loki, Vault, MinIO, Hugo, Traefik and Gin return the same
findings in the same order; Gitea loses those two of its 45. No file is newly
incomplete, and 33 files that Opengrep couldn't parse are now read. That
completes `sast` on Loki and Traefik. One scan each took 0.06 to 8.1 s,
against 0.5 to 17.6 s before.

Of 4,500 generated programs, 87 differ from Opengrep. 1,500 of them were
generated after the port was written; 24 of those differ.

## Python policies in Rust

All 45 Python policies now run on the matcher and taint engine that C, Go,
Java and Kotlin use. Python files and scripts selected by Rust no longer
start Opengrep.
They replace the separate Python provider, which left 1,545 of 28,696 Python
files (5.4%) in a sample of public repositories to Opengrep. The project
pass and the receiver check still run on top. Opengrep stays in the image for
the remaining fallbacks.

These measurements compare the Python port with `216cd43`, before the
package-reader changes in #286 and the final syntax validation fix for
screened files. The stripped arm64 executable grew by 1,114,848
bytes (69,704,904 to 70,819,752) and the compressed image layers by 128,519
bytes.

Nine alternating pairs of fresh containers per row, Linux arm64, two CPUs,
2 GiB, no network. Medians, before → after. The bundles contain a single
commit. Worker rows run ten jobs per container after readiness and report
per-job time. CPU includes children, RSS is the largest
process peak and cgroup peak includes the harness and file cache. JSON and
SARIF were byte-identical in every pair. Other work was running on the
machine.

| Command | Repository | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| `scan` | README only | 3.9 → 3.6 | 6.1 → 5.9 | 19.3 → 18.9 | 12.0 → 12.0 |
| `scan` | One Python file | 98.4 → 15.4 | 101.3 → 18.0 | 99.7 → 26.0 | 50.6 → 14.1 |
| `scan` | Python fixtures | 172.9 → 20.2 | 177.6 → 28.9 | 132.6 → 28.1 | 83.7 → 15.2 |
| `run` | Python fixtures | 173.9 → 22.4 | 180.0 → 30.8 | 133.1 → 28.4 | 84.1 → 15.7 |
| `worker` | One Python file | 83.1 → 16.0 | 85.4 → 17.7 | 99.9 → 26.9 | 54.5 → 18.7 |
| `worker` | Python fixtures | 164.3 → 22.1 | 169.4 → 30.3 | 132.6 → 28.8 | 86.1 → 18.8 |
| `scan` | 703 public files | 2,873 → 762 | 5,119 → 1,514 | 169.1 → 56.4 | 249.3 → 64.0 |

The name check ruled out file-local patterns on 16,986 of 28,605 public
files without changing the findings. The project pass still runs, and the
final version also checks syntax when the name check rules out a match.

On those files the policies alone give all 661 of Opengrep's findings and one
other, a `python-reflected-xss` in Superset's `semantic_layers/api.py`. Whole
scans of 12 repositories lose no finding. Superset gains that one and Home
Assistant gains four, in files that Opengrep couldn't parse completely; the
other ten are identical and in the same order. No file is newly incomplete.
Home Assistant goes from 174 reported issues to one, and `sast` completes
on Home Assistant, Ansible and Scrapy.

Saleor regressed from 0.68 to 1.01 s in a single scan. NetBox went from
0.52 to 0.90 s, but neither version completed `sast` there. These single
runs are not part of the benchmark above.

Of 4,500 generated programs, 275 differ from Opengrep. 3,000 of them were
generated after the port was written; 182 of those differ.

## Ruby policies on the shared engine

The shared matcher and flow engine run all 26 Ruby policies. Prism still
parses the source. The previous Ruby provider left 252 of 31,604 files to
Opengrep in the 48-repository sample. Opengrep is still in the image for
other languages and file selection.

In eight Ruby projects, the shipped scanner and standalone Opengrep disagreed
on 34 findings. The shipped scanner reported 975, including 11 SQL findings
absent from Opengrep. Opengrep reported 987, including 23 absent from the
scanner. The new engine reported their union, 998, by file, rule and line
including multiplicity. It reproduced all 987 Opengrep byte ranges on 31,583
Ruby files and all 107 recorded ranges on the 19 repository fixtures.

A separate byte-range comparison used the former provider directly where it
returned a result and the recorded Opengrep answer elsewhere. This is not a
replay of the packaged scanner's timeouts. Six occurrences have two reference
ends for the same start: five SQL expressions and one CSRF match. The shared
engine uses the Opengrep end in each case, 1 to 23 bytes earlier. It keeps
the former provider's focus on the inner string for two SQL matches inside
splatted blocks. It doesn't count the two alternative ends as two findings.

Packaged scans of the same projects covered 45,450 files across languages.
Of 1,022 SAST records, 1,021 stayed identical. In Spree a restored SQL
finding at line 283 took the third occurrence number for that file and rule.
The finding at line 285 moved to fourth, changing its fingerprint. The
scanner still numbers occurrences in [source order](../README.md#occurrences-and-issues).
All 23 additions were in the Opengrep results. The comparison requiring
identical records therefore failed. SAST completed
on five projects instead of four, with no new failures. Four projects still
opened Opengrep, down from seven. These comparisons cover SAST, not the
completeness of unrelated scopes.

Four generated sets (7,000 programs) reproduced all 2,420 distinct ranges
from either reference and no others. That includes 868 matches in 2,500
programs generated after the initial port. These are development checks,
not a held-out accuracy estimate. Another 4,897 targeted controls and reduced
examples retained every occurrence, using the Opengrep end for 28 disputed
ranges. They produced 15 additional `ruby-code-injection` matches: 13 in
module blocks or lambdas and two where a method assigns the result of
`require`. The latter include a bare name sharing an instance variable's
name. Neither reference reported those 15. Prism also rejected one malformed
redirect expression accepted by Opengrep.

### Ruby timings

On the 19 fixtures `scan` saved 227.7 ms of wall time, 223.5 ms of CPU and
111.7 MiB of peak process RSS. On `client.rb` alone, which the previous
provider already handled without Opengrep, `scan` cost 10.2 ms more wall
time, 10.7 ms more CPU and 4.3 MiB more peak RSS. The stripped arm64 binary
grew by 65,664 bytes (70,819,752 to 70,885,416). Compressed image layers
fell by 2,396 bytes (157,190,520 to 157,188,124). No runtime was removed.

Medians of nine alternating pairs of fresh offline Linux arm64 containers
per row, two CPUs and 2 GiB. Before is the Python port; after includes the
Ruby changes. Each bundle contains one commit. Worker times are per job
for ten jobs per container after readiness. CPU includes children. RSS is
the largest process peak, not their sum. Cgroup peak includes the harness
and file cache. All jobs completed and JSON and SARIF were byte-identical
in every pair.

| Command | Repository | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| `scan` | README only | 4.2 → 4.2 | 6.5 → 6.6 | 19.6 → 19.5 | 12.0 → 12.1 |
| `scan` | One Ruby file | 12.0 → 22.2 | 14.4 → 25.1 | 20.9 → 25.2 | 12.3 → 14.8 |
| `scan` | Ruby fixtures | 261.6 → 33.9 | 267.1 → 43.6 | 144.4 → 32.7 | 95.5 → 20.4 |
| `run` | Ruby fixtures | 287.6 → 34.9 | 293.7 → 47.3 | 144.3 → 31.7 | 96.0 → 20.1 |
| `worker` | One Ruby file | 13.7 → 23.0 | 15.6 → 25.2 | 22.0 → 25.8 | 17.7 → 17.4 |
| `worker` | Ruby fixtures | 254.7 → 33.4 | 260.1 → 45.2 | 144.6 → 32.7 | 99.8 → 24.5 |

Worker private memory sampled after the last result rose from 1.4 to
9.4 MiB on the one-file jobs and from 9.2 to 9.6 MiB on the fixtures.
These are snapshots, not steady-state measurements.

## PHP policies on the shared engine

The shared matcher and flow engine run the 12 structural and eight taint
policies. PHP analysis now uses the Tree-sitter grammar already present for
Composer reachability. This removes Mago, not Opengrep: other languages and
uncertain file selection can still start it.

The [fixture test](../engine/tests/php.rs) checks all 40 Opengrep ranges
on six files. The former provider handled four files directly and left
two, with five matches, to Opengrep. All 23 ranges in 27 earlier fallback
controls also matched. A trailing NUL after a statement now produces an
incomplete parse and retains the preceding match; standalone Opengrep
reported the match without a diagnostic.

On 21,540 PHP files from eight public projects the former provider
deferred 616 files. Counting its direct answers and the recorded Opengrep
answers on deferred files gives 761 distinct ranges. The shared engine
matched those ranges exactly with no parse or budget failures. Standalone
Opengrep reported 762: one cURL option in a closure has two ends, with
and without its semicolon. The scanner keeps the single statement range,
including the semicolon, as before. This comparison checks whole policies,
not a replay of tool timeouts.

Isolated rule parts do not agree everywhere. Across the same files,
68,888 ranges were common, 23,530 appeared only in Opengrep and 4,346
only in Rust. Of the Opengrep-only ranges, 19,673 were sinks in template
text or text interpolation. Cast expressions accounted for 3,244
Opengrep-only and 3,332 Rust-only sanitizer ranges. These are intermediate
matches, not additional complete-policy findings.

In 5,090 generated programs and focused controls the shared engine kept
all 2,923 ranges from that same before comparison. It added 24 matches
for PHP globals that standalone Opengrep also reported. An independent
seed after the port reproduced all 1,462 ranges in 2,500 programs, included
in those totals. Eight cURL cases differed from standalone Opengrep:
four duplicate statement ends, three arrow functions with a different
enclosing range and one condition inside a closure. Each kept the former
scanner's range and count. These are development controls, not a held-out
accuracy estimate.

Offline packaged scans of the eight projects covered 28,343 files across
languages. All 773 SAST records, including 761 PHP findings, were identical
in order and content, including fingerprints. SAST completed on eight
projects instead of seven. Two PHP analysis-limit diagnostics disappeared.
Three projects still opened Opengrep, down from seven, so the strict
no-open check on those mixed trees failed. A separate run recording tool
arguments confirmed one invocation per project, with JavaScript/TypeScript
rules and two, three and four JS/TS targets respectively. None used PHP
rules. These comparisons cover SAST, not the completeness of unrelated
scopes.

### PHP timings

On the six PHP fixtures, `scan` saved 929.6 ms of wall time, 916.3 ms of
CPU and 104.3 MiB of peak process RSS in this run. The wall and CPU
savings were much smaller for `run` and `worker`. On `client.php` alone,
which was already native, `scan` cost 12.9 ms more wall time, 11.1 ms more
CPU and 4.5 MiB more peak RSS. The stripped Linux arm64 binary shrank by
327,632 bytes (71,082,104 to 70,754,472). Compressed image layers shrank
by 179,008 bytes (157,266,851 to 157,087,843). No external runtime was
removed.

Medians of nine alternating pairs of fresh offline Linux arm64 containers
per row, two CPUs and 2 GiB, compared with `0b8de93`. Each bundle has one
commit. Worker times are per job for ten jobs after readiness. CPU includes
children, RSS is the largest process peak and cgroup peak includes the
harness and file cache. All jobs completed with byte-identical JSON and
SARIF in each pair. The host was shared; these timings are not capacity
estimates.

| Command | Repository | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| `scan` | README only | 6.1 → 6.5 | 10.2 → 10.4 | 19.6 → 19.5 | 11.8 → 12.1 |
| `scan` | One PHP file | 19.9 → 32.8 | 24.0 → 35.1 | 21.2 → 25.7 | 12.3 → 13.5 |
| `scan` | PHP fixtures | 1039.7 → 110.1 | 1019.3 → 103.0 | 132.0 → 27.7 | 86.0 → 16.1 |
| `run` | PHP fixtures | 336.1 → 137.7 | 297.9 → 72.8 | 132.1 → 27.9 | 82.6 → 15.1 |
| `worker` | One PHP file | 20.4 → 30.3 | 23.1 → 33.5 | 22.4 → 26.4 | 14.9 → 15.9 |
| `worker` | PHP fixtures | 184.1 → 35.8 | 188.2 → 43.0 | 132.4 → 28.7 | 85.0 → 18.0 |

Worker private memory sampled after the last result rose from 9.5 to
9.6 MiB for one file and 9.3 to 9.4 MiB for the fixtures. These snapshots
do not measure steady-state memory.

## JavaScript and TypeScript on the shared engine

The shared matcher reads the 26 structural policies and ten taint policies
from `rules.yaml`. The former provider implemented the policies separately
and used Opengrep for files it could not finish. The new path keeps the
bounded Oxc negative screen and uses Tree-sitter for possible matches.
This changes execution after target selection, not discovery or packaging.

The 19 fixtures matched all 96 Opengrep ranges. The [recorded corpus](../engine/tests/javascript.rs)
matched all 4,312 ranges in 222 files without changing the expectations.
The default all-policy comparison excluded two files with tool errors.
Running the reference with two jobs and a 30-second timeout reproduced
all 4,312 ranges on all 222 files with no errors. The isolated sources,
sanitizers and sinks also matched (217 fixture and
16,150 corpus ranges). Two generated sets of 285 files matched all 178
and 189 whole-policy ranges respectively. A further 59 controls compared
module assignments, callback initializers, defaults and destructuring.
All 23 ranges agreed. These are development comparisons, not accuracy
estimates.

On 47,819 JavaScript and TypeScript files from eight public projects, the
former provider deferred 577. Combining its direct answers with recorded
Opengrep results for deferred files gives 457 distinct ranges. Standalone
Opengrep reported 459. The shared engine kept all 457, added seven from
standalone Opengrep and retained seven SQL matches in truncated files.
Two JWT calls keep the former provider's expression ranges instead of
including the surrounding template delimiters. These comparisons use
byte ranges, not a reconstruction of tool timeouts or project selection.

Isolated rule parts disagreed on 441 public files. Both engines reported
82,863 common ranges. Another 724 appeared only in Opengrep (315
sanitizers, 219 sources, 190 sinks) and 412 only in Rust (184 sanitizers,
56 sources, 172 sinks). These are intermediate
matches, not additional complete-policy findings.

All seven SQL matches were in files missing a closing brace. Appending
only that brace on separate copies gave the identical seven ranges in
Opengrep. The scanner reports the originals as incomplete, without
modifying them. Twenty more TypeScript fragments had syntax diagnostics
than in standalone Opengrep; one valid TSX file no longer did. Overall,
41 files had diagnostics, compared with 22 in standalone Opengrep.

In the arm64 image, `scan`, `run` and `worker` each produced byte-identical
JSON and SARIF compared with `052d356` without opening Opengrep. This
covered the 19 fixtures separately, together and mixed with nine other
fixture groups. The combined fixture inventories had no components.

A separate [reachability fixture](reachability.py) compared 56 components
and 57 dependency entries in each mode. They matched after resolving
inventory references. All finding records and fingerprints matched, but
JSON and SARIF were not byte-identical. Two TypeScript findings that used
to be appended after an external repair now appear in file order. That
moves six rows. The regression test compares both reports after moving
only those two occurrences back to the end of the SAST results.

Packaged offline scans of the eight projects covered 100,235 files across
languages. All 515 previous SAST records, including fingerprints, remained
in order. The 524 results include the seven SQL matches above and two
redirects in Ghost that the previous provider found in isolation but the
packaged baseline did not report. Five projects had incomplete SAST both
before and after. Juice Shop gained 20 parse diagnostics (19 to 39).
Seventeen existing diagnostic locations changed there and one changed in
webpack: 15 gained lines, two moved from line 46 to 1, and one from 5,423
to 1. This is not byte parity on the public projects. The strict comparison
failed on the nine additions and one remaining Opengrep open (n8n, down
from seven projects). Two `.cjs` files with shebangs made JavaScript
target selection uncertain there. An instrumented run confirmed one
invocation with JS/TS policies and the same findings, not a retry of an
individual file.

The stripped Linux arm64 binary shrank by 1,245,280 bytes (70,754,472 to
69,509,192). Compressed image layers shrank by 151,622 bytes (157,087,843
to 156,936,221). Opengrep is still installed.

### JavaScript and TypeScript timings

On the 19 already-native fixtures, `scan` cost 13.3 ms more wall time,
22.8 ms more CPU and 3.8 MiB more peak process RSS. On `command.js`
alone, the increases were 7.8 ms, 8.4 ms and 4.7 MiB. These jobs didn't
start Opengrep in either image. This is a regression on small native jobs.

Medians of nine alternating pairs of fresh offline Linux arm64 containers
per row, two CPUs and 2 GiB, compared with `052d356`. Each bundle has
one commit. Worker times are per job for ten jobs after readiness. CPU
includes children, RSS is the largest process peak and cgroup peak includes
the harness and file cache. Every pair completed with byte-identical JSON
and SARIF. The host was shared. These are not capacity estimates.

| Command | Repository | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| `scan` | README only | 3.7 → 3.7 | 6.1 → 6.0 | 19.4 → 19.3 | 12.0 → 12.1 |
| `scan` | `command.js` | 8.2 → 16.0 | 10.2 → 18.6 | 23.2 → 27.9 | 12.1 → 13.8 |
| `scan` | JS/TS fixtures | 10.5 → 23.8 | 15.6 → 38.4 | 27.3 → 31.1 | 12.9 → 15.9 |
| `run` | JS/TS fixtures | 13.3 → 29.1 | 19.4 → 43.3 | 27.5 → 31.5 | 13.5 → 16.2 |
| `worker` | `command.js` | 7.7 → 15.6 | 9.7 → 17.8 | 24.0 → 28.7 | 21.1 → 16.8 |
| `worker` | JS/TS fixtures | 11.6 → 25.7 | 17.0 → 39.0 | 28.0 → 31.9 | 21.1 → 19.9 |
| `scan` | TS overloads | 146.0 → 10.8 | 148.7 → 13.4 | 98.1 → 26.5 | 47.1 → 12.8 |
| `run` | TS overloads | 144.8 → 12.2 | 147.3 → 14.6 | 98.1 → 27.2 | 47.0 → 13.0 |
| `worker` | TS overloads | 158.3 → 14.3 | 160.8 → 16.6 | 98.2 → 27.4 | 49.4 → 18.2 |

The overload case uses the single `app/overloads.ts` input from the
reachability fixture. Avoiding external parsing and repair saved 135.2 ms
wall time, 135.3 ms CPU and 71.6 MiB peak process RSS for `scan`.
Both findings matched. This case is not representative of files already
handled natively.

After ten jobs, median worker private memory rose from 1.5 to 9.2 MiB on
both already-native inputs and fell from 9.6 to 8.9 MiB on the overload
input. Anonymous memory was 1.3 MiB in all three pairs. These are separate
`smaps_rollup` readings after the last reply, not startup or peak memory.

## Rust TLS on the shared engine

The shared matcher runs both Rust TLS policies from `rules.yaml` on the
same Tree-sitter parse as the [33 native checks](rust-analysis.md).
This removes the last per-file Opengrep retry, not the executable. Custom
ignores and uncertain discovery can still require it.

The four [recorded ranges](../engine/tests/rust/expected.tsv) matched.
Across 335 generated inputs, all 224 standalone Opengrep ranges matched,
including 14 in files with reference diagnostics. The 316 inputs without
diagnostics accounted for 210 matches. The controls covered computed
flags, imports, shadowing, branches, macros and the Rust 2015 `try!`
repair. These are development checks, not accuracy estimates.

Two malformed inputs produced one additional certificate match each.
Both contained a complete call, literal backslash-`n` bytes and no closing
brace. Opengrep found both calls on separate copies with real line breaks
and a closing brace. Adding only the brace also found both calls but left
parse errors. The scanner did not modify the inputs. Both original files
still report incomplete coverage.

Across ripgrep, actix-web, Deno, Meilisearch, Reqwest and Tokio, the
standalone reference selected 2,384 Rust files and found no TLS matches.
In the packaged arm64 image, all 8,509 files in the six projects kept the
same 29 SAST records in order and the same seven diagnostics as `d7f13fe`.
Projects opening Opengrep fell from three to one. Deno still opens it once
to select JavaScript and TypeScript files. Deno and Meilisearch remained
incomplete. These snapshots exercise the independent checks and discovery,
not positive TLS coverage.

The mixed fixtures and the reachability repository with a computed flag
produced byte-identical JSON and SARIF in `scan`, `run` and `worker`.
The reachability inventories also matched (56 components). The arm64 binary
grew from 69,509,192 to 70,557,816 bytes and the compressed layers from
156,936,221 to 157,016,170 bytes.

### Rust TLS timings

**The host was heavily loaded (load average 70 to 225 on 18 cores), so
treat these times as rough.** Medians of nine alternating pairs of fresh
offline Linux arm64 containers per row, two CPUs and 2 GiB, compared with
`d7f13fe`. Each bundle has one commit. Worker times are per job for ten
jobs after readiness. Every pair completed with byte-identical JSON and
SARIF.

| Command | Repository | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| `scan` | `client.rs` | 10.4 → 13.4 | 16.1 → 18.8 | 22.3 → 23.0 | 12.0 → 12.1 |
| `worker` | `client.rs` | 20.0 → 28.1 | 20.0 → 27.2 | 22.9 → 24.2 | 31.0 → 27.9 |
| `scan` | computed flag | 339.6 → 10.9 | 348.5 → 15.4 | 95.6 → 23.0 | 45.4 → 11.9 |
| `run` | computed flag | 558.5 → 18.3 | 559.6 → 21.6 | 95.5 → 23.7 | 45.1 → 12.1 |
| `worker` | computed flag | 173.0 → 12.1 | 173.7 → 15.6 | 95.6 → 24.2 | 47.4 → 19.4 |

The computed flag previously started Opengrep. `client.rs` was already
native. A second run under higher load was stopped by its time limit
before the last row. It reversed the `client.rs` wall-time change
(`scan` 21.4 → 14.9 ms), so the total cost there is unresolved. Its SAST
stage was slower in both runs, by 0.7 to 2.4 ms. Peak process RSS rose
0.7 to 1.3 MiB. Worker private memory after ten jobs was 1.9 → 1.6 MiB on
`client.rs` and 9.2 → 1.6 MiB on the computed flag.

## Selecting source files without Opengrep

Rust now selects every source file itself, so no command starts Opengrep.
Before this, any link in the repository, a `.semgrepignore`, a script with an
unrecognized interpreter or a `.cjs` file with a shebang sent files to
Opengrep. The executable is still in the image.

Compared with an arm64 image of `5dad388`, on fresh archives that keep links
and file modes: 28 repositories chosen for a root `.semgrepignore` (one turned
out to have none) and 15 chosen for links or scripts, 120,920 files.

| | Before | After |
| --- | ---: | ---: |
| Repositories that opened Opengrep | 38 | 0 |
| SAST findings | 1,124 | 1,132 |
| Repositories with incomplete SAST that was complete before | | 1 |
| Repositories with complete SAST that was incomplete before | | 5 |
| Sum of `scan` wall times, s | 567 | 151 |

One finding was lost and nine were new. Those repositories now get the native
matchers that repositories without links or ignore files already had. To check
that nothing else changed, each of the 790 files whose findings or
diagnostics differ was scanned alone with the old image, where the native
matcher ran: all 790 gave the new result. The lost match is
`ruby-sql-injection` in `brave-intl/publishers`, a false positive: it
interpolates a relation name set in the class body, not input.

The file selection was also compared directly on these 43 repositories and
n8n. Opengrep scanned 70,410 files, and Rust selected the same ones among
those a policy can read, with no differences.

The times are single runs on a busy host, without other scanners' databases.
Read them as a direction, not as a benchmark. Among the 38 repositories the
median ratio was 3.9. A 29,831-file n8n snapshot with two such `.cjs` files
went from 317 to 36 s.

The stripped binary grew by 208 bytes (70,557,816 to 70,558,024) and the
compressed layers from 157,016,170 to 157,041,861 bytes.

## Removing Opengrep from the scanner image

The image no longer contains Opengrep 2.1.0. Nothing had started it since
the [previous change](#selecting-source-files-without-opengrep). The
Dockerfile's `opengrep` target still builds it as the reference for
[native-parity.sh](native-parity.sh).

| arm64 image | Before | After |
| --- | ---: | ---: |
| Compressed layers, bytes | 157,041,861 | 119,333,950 |
| Layers | 32 | 31 |
| `opengrep`, bytes on disk | 165,911,416 | 0 |

The `paikata` binary is byte-identical before and after, so reports, scan
times and memory don't change. The saving is in pulls and disk space.
Trivy (163,840,160 bytes) and OSV-Scanner (57,147,552 bytes) are the external
executables that remain.

## Verifying signatures without OpenSSL

`paikata verify` checks every signature with AWS-LC, which the binary already
contained for TLS and hashing. The image no longer ships `libssl`,
`libcrypto` or the `evp.so` bridge to them; CA certificates are copied in
without the Debian package that depends on OpenSSL.

| arm64 image | Before | After |
| --- | ---: | ---: |
| Uncompressed layers, bytes | 406,849,536 | 399,419,392 |
| Layers recompressed with gzip -6, bytes | 116,455,423 | 113,846,505 |
| `paikata`, bytes | 69,902,632 | 69,902,712 |

A scratch program ran the same data, key and signature through OpenSSL 3.0.22
(the former code) and AWS-LC: RSA from 512 to 16,384 bits, RSA-PSS with eight
parameter sets, DSA, every curve OpenSSL lists, PEM and DER variants, and
changed, cut and extended signatures and keys.

- RSA, RSA-PSS and DSA keys, and EC keys on P-224, P-256, P-384, P-521,
  secp256k1 and Brainpool `r1` from 224 bits, gave the same answer for
  intact and tampered input.
- Other curves went from checked to incomplete: below 224 bits, binary
  curves, secp224k1, the 239-bit prime curves and Brainpool `t1`.
- Changing the bytes of a key gave some different errors. AWS-LC accepted
  a key that OpenSSL rejected only when the unused RSA algorithm parameter
  was damaged, which leaves the key itself unchanged, or when a PKCS#1 key
  was labelled `PUBLIC KEY`.

## Reading dependency files without OSV-Scanner

Rust now lists the packages in a source tree for OSV matching. Before, a
single file it couldn't read sent the whole tree to OSV-Scanner, often twice:
once to list packages and once to match them.

Both versions scanned shallow clones of 100 public repositories in nine language
groups, offline, with the same advisory snapshots:

| | Before | After |
| --- | ---: | ---: |
| OSV-Scanner runs that read a tree | 174 | 0 |
| Repositories that start OSV-Scanner at all | 92 | 56 |
| Median `osv_source` stage, seconds | 1.90 | 0.75 |
| Total `osv_source` stage, 98 repositories, seconds | 505.8 | 147.8 |

The remaining runs only match packages whose ecosystem, version or advisory
range Rust doesn't compare yet. Times are single runs on a shared host with two
scans at once, so read them as a direction. The stage overlaps with others and
isn't a job's latency.

Of the 100 full reports, 93 were identical, including the inventory. The rest:

- `bitwarden/server` lost 49 findings that were wrong. Its project files pin
  `[3.1.12]`, which OSV-Scanner compared with the brackets.
- `JuliaLang/Pkg.jl` has a manifest that OSV-Scanner rejects and Rust reads.
- `symfony/symfony` and `tauri-apps/tauri` now name the files that couldn't be
  read. OSV-Scanner's error names them only when there is one.
- `astral-sh/ruff` and `dotnet/aspnetcore` differ between two runs of the old
  version too, in Trivy's npm output.
- `hashicorp/terraform` crashed in both, in the source policies.

The package lists were also compared directly with OSV-Scanner's, file by file:
on these repositories, and on 404 files from OSV-Scalibr's own tests, including
malformed ones. Yarn blocks for a tag such as `node-gyp@npm:latest`, which it
names `latest`, are the only packages that differ in more than one repository.

## Matching advisories without OSV-Scanner

Rust now orders versions and applies advisories the way OSV-Scalibr does, for
every ecosystem. Before, it left pre-releases, unusual versions and whole
ecosystems such as Hex, Swift and Julia to OSV-Scanner.

On the same 100 repositories, offline:

| | Before | After |
| --- | ---: | ---: |
| Repositories that start OSV-Scanner | 56 | 0 |
| Packages left to OSV-Scanner | 1,331 | 0 |

98 of the 100 full reports were identical. `astral-sh/ruff` and
`dotnet/aspnetcore` differ between two runs of one version too, in Trivy's npm
output. The first `kubernetes/kubernetes` scan of the old version ran out of
time on a busy host, so that report was compared with an earlier complete one.
The host was too busy for the times to mean anything.

Three direct comparisons with the pinned Go code found no difference:

- 56,354 pairs of versions from OSV-Scalibr's own generated tables.
- 18.2 million checks of a version against an advisory, from the 385,000
  advisories in the snapshot. One in 50 malware reports was included. OSV-Scalibr
  crashed on 2,748 of them, all `opam`, R or Haskell versions it can't order.
- The severity of all 6,439 distinct score lists in the snapshot.

Rust compares `opam` versions by opam's own rules. R and Haskell versions that
don't parse still went to OSV-Scanner when an advisory gave a range for them.

## Downloading advisories without OSV-Scanner

Online scans now download OSV's archives and match against them in Rust. The
same code reads a cache that `prepare-osv-cache` hasn't indexed. Before, both
cases started OSV-Scanner, up to several times per scan.

Eleven public repositories, scanned offline against the archives as downloaded,
with four CPUs:

| | Before | After |
| --- | ---: | ---: |
| Total `osv_source` stage, seconds | 178.1 | 55.2 |
| Total `osv_inventory` stage, seconds | 61.5 | 1.5 |
| Median container memory peak, MiB | 852 | 732 |

All 11 reports were identical. The memory peak includes cached files and was
lower in every repository. Times are single runs on a busy shared host, always
the old version first, so read them as a direction. Hosted jobs use an indexed
snapshot and don't change.

## Removing OSV-Scanner from the image

Rust now does all OSV work, so the image no longer contains OSV-Scanner. On
arm64, compared with `main` at `5d0cc50`:

| | Before | After |
| --- | ---: | ---: |
| Image, uncompressed | 526 MB | 448 MB |
| `docker save` through `gzip -1` | 116.0 MB | 95.3 MB |

Reports for 100 public repositories were compared with a build that still had
OSV-Scanner. 91 were identical. Six listed skipped Helm charts, which `main` does
too, and one hit the time limit on a busy host; all seven were identical when
`main` scanned them again. The other two differ between runs of one version.

Two source trees held inventories built from OSV's own archives, one version per
package name. Both versions reported the same findings. These are far larger than
real projects, and each was run on a shared host:

| | Findings | Before | After |
| --- | ---: | ---: | ---: |
| 15 ecosystems, 27,000 packages | 42,218 | 7 s, 1,123 MiB | 3 s, 274 MiB |
| Debian, 15,900 packages | 286,419 | 166 s, 5,370 MiB | 6 s, 1,821 MiB |

Memory is the container's peak and includes cached files. The limit on matches
per lookup rose from 32 to 128 MiB for the second case.
