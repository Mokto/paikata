# Full scans and advisory refreshes

On two large inputs, starting history earlier and tuning indexed OSV lookups
cut median warm full-scan latency by **3–6%** across two paired batches.
Query used about 4% less CPU. The synthetic history used about 1% more CPU
and had a higher sampled anonymous memory peak. These are local measurements,
not production capacity estimates.

For advisory updates, the larger saving came from rechecking an existing
inventory. On Query this took **0.82 s and 1.21 CPU seconds** per warm job
versus 3.31 s and 6.07–6.11 CPU seconds for a full scan. This omits checkout,
history and source checks. Do not compare it as equivalent coverage or use
it to resolve source findings. A fresh `sbom` process was just as fast here;
don't start a warm worker solely for occasional rechecks.

## Results

Before = `03aaa46`. After = this change. Each row is a separate pair of
batches, one fresh container per build. The second warm pair reversed build
order. Latency is median / nearest-rank p95 in milliseconds, including local
checkout and report writes but not worker startup. CPU is **mean cgroup CPU
seconds per job**; divide by 3.6 for CPU hours per 1,000 similar jobs. No
remote transfer, queueing, idle capacity or snapshot preparation is included.
For five or ten observations p95 is the maximum, not a production tail.

| Input | Mode | Jobs per build | Before ms | After ms | CPU before → after | Cgroup peak MiB before → after |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| History | warm | 5 | 3443 / 3503 | 3324 / 3331 | 4.495 → 4.548 | 903 → 586 |
| History | warm | 5 | 3495 / 3499 | 3301 / 3376 | 4.532 → 4.559 | 560 → 847 |
| History | one-shot | 5 | 3501 / 3510 | 3407 / 3517 | 4.544 → 4.749 | 452 → 435 |
| Query | warm | 5 | 3396 / 3568 | 3308 / 3365 | 6.320 → 6.071 | 733 → 638 |
| Query | warm | 5 | 3449 / 3577 | 3312 / 3398 | 6.352 → 6.106 | 688 → 566 |
| Query | one-shot | 5 | 3656 / 3787 | 3494 / 3609 | 6.705 → 6.447 | 563 → 624 |
| Query SBOM | warm | 10 | — | 823 / 842 | — → 1.210 | — → 272 |
| Query SBOM | one-shot | 10 | — | 810 / 842 | — → 1.188 | — → 416 |
| Tiny web | warm | 25 | 295 / 342 | 298 / 358 | 0.454 → 0.456 | 246 → 217 |
| Tiny web | warm | 25 | 305 / 350 | 298 / 343 | 0.455 → 0.448 | 245 → 445 |
| Tiny service | warm | 25 | 177 / 201 | 174 / 203 | 0.350 → 0.346 | 215 → 216 |
| Tiny service | warm | 25 | 174 / 195 | 168 / 189 | 0.337 → 0.330 | 221 → 230 |

Tiny web regressed in the first pair and improved in the second. One-shot
history p95 rose by 7 ms and CPU by 4.5%. Earlier history overlaps other
checks: the history stage itself took longer, yet the complete job finished
sooner. Waiting unconditionally for inventory before starting the tree scan
hurt tiny service in a trial (171 → 196 ms); instead, the first available
thread after history or inventory takes that work.

Worker startup was 244–289 ms before and 246–281 ms after. For the two large
warm inputs, idle median process RSS was about 4 MiB for the worker and
167–242 MiB for the helper before, 197–237 MiB for the helper after. Kernel
`memory.peak` above includes driver, tmpfs and file cache. The sampled warm
history anonymous maximum rose from 304–315 to 361–370 MiB; sampled file
maxima varied from 218 to 589 MiB across builds. Samples are 50 ms apart and
need not coincide. No claim of a memory saving.

## Reproduction

Use [bundles.py](bundles.py) as in the [benchmark instructions](../README.md#real-repository-benchmarks),
with `--mode cold` or `--mode warm` and the repeat count above. Run serially.
Shared Apple M5 Max, OrbStack Linux arm64, two CPUs, 2 GiB memory, no swap,
1,200 MiB `/tmp` tmpfs, no network, read-only root and advisory mounts. Host
page cache was not flushed. Same pinned tools, policies, inputs and databases
for both builds. All 280 jobs in the table completed without OOM or partial
coverage. SHA-256 comparisons of JSON and SARIF matched by input across
repetitions, builds and modes. The SBOM reports were compared with standalone
SBOM reports, **not** with full source reports.

- History: [history.py](history.py) `main`, all 1,001 synthetic commits,
  8,192 generated JS files and 64 lockfiles. Same [bundle hash](history.md#workload).
- Query: [TanStack Query snapshot and tiny controls](small-jobs.md#inputs),
  5,627 files, **one commit**, not upstream history. Bundle SHA-256
  `1be6fdb44ec0a7110173d3b38efc97a415737b6a10b71a148368102d202567ab`.
  The same saved 2.7 MiB CycloneDX file from the Query scan was submitted
  with `--sbom query /inputs/query.cdx.json` in both modes.
- Trivy DB SHA-256 `fb1a7a6d1478d85c70ba7d05ff578d9e9b5f090daa4b658e65b1d0257b4ff21e`.
- Indexed OSV npm ZIP SHA-256 `fb22d26e62d1f55239403f7f5978b7b89bbca7791a85ce71a128cf17be408532`,
  index SHA-256 `898d1efe822dd68366f2a59f8ebf305980dc9ec710aa276da94ab453e9bedea1`.

## Keyword and advisory matching

Compared `e741174` with the same image build plus the [Gitleaks](../gitleaks.patch)
and [Scalibr](../osv.patch) patches. Warm median job latency fell **6–9%**
on the full synthetic history, **11–18%** on the Query snapshot and **68–69%**
on its inventory. Tiny jobs got slower. No history was omitted, and the
inventory still has no source evidence.

- Git import and checkout were unchanged. In a separate CPU profile of the
  1,001-commit input, keyword search and lowercasing the fragment took about
  59% of Gitleaks CPU, excluding Git itself. The patch folds ASCII while
  preparing the trie's input and records hits without allocating a list of
  matches. Warm history stage medians fell from 2.56–2.64 to 2.34–2.37 s.
- The snapshot ZIP index limits which advisories are loaded. Scalibr still
  compared each package to every loaded advisory. Indexing those records
  once per process reduced Query's warm OSV source stage from 2.00 to
  0.70–0.74 s, and its inventory stage from 0.74 to 0.14–0.15 s. Stages
  overlap; these savings don't add directly to job latency.

Same [method, machine, limits, inputs and snapshots](#reproduction) as above.
History root is the one-commit [control](history.md#workload) with the same
tip tree. Each row is a separate pair of batches. Warm pairs ran in both
orders except the root control. Job wall times exclude worker startup and
show median / p95 in ms (p95 is the maximum below 20 jobs). CPU is mean
cgroup seconds per job. Cgroup peaks include tmpfs and file cache.

| Input | Mode | Jobs per build | Before ms | After ms | CPU before → after | Cgroup peak MiB before → after |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| History | warm | 5 | 3452 / 3543 | 3137 / 3289 | 4.824 → 4.308 | 940 → 910 |
| History | warm | 5 | 3343 / 3839 | 3157 / 3203 | 4.767 → 4.280 | 673 → 620 |
| Query | warm | 5 | 3666 / 4016 | 3014 / 3245 | 6.770 → 5.489 | 1215 → 1026 |
| Query | warm | 5 | 3680 / 3790 | 3264 / 3418 | 6.686 → 5.787 | 599 → 553 |
| Query SBOM | warm | 10 | 872 / 910 | 276 / 284 | 1.281 → 0.495 | 278 → 325 |
| Query SBOM | warm | 10 | 870 / 1009 | 270 / 308 | 1.306 → 0.499 | 272 → 249 |
| Tiny web | warm | 20 | 270 / 317 | 276 / 343 | 0.444 → 0.472 | 216 → 525 |
| Tiny web | warm | 20 | 261 / 310 | 284 / 341 | 0.436 → 0.483 | 468 → 200 |
| Tiny service | warm | 20 | 174 / 198 | 186 / 202 | 0.348 → 0.370 | 207 → 231 |
| Tiny service | warm | 20 | 180 / 195 | 185 / 196 | 0.352 → 0.359 | 224 → 214 |
| History root | warm | 3 | 1309 / 1379 | 1386 / 1461 | 2.242 → 2.356 | 443 → 435 |
| History | one-shot | 3 | 3436 / 3494 | 3241 / 3291 | 4.727 → 4.350 | 506 → 470 |
| Query | one-shot | 3 | 3638 / 3761 | 3197 / 3204 | 6.638 → 5.646 | 542 → 537 |
| Query SBOM | one-shot | 5 | 824 / 879 | 253 / 270 | 1.203 → 0.467 | 156 → 156 |

Tiny web and service medians rose by 5–23 ms, with higher CPU in both
pairs. The root control took 77 ms longer despite a faster history stage.
Worker startup ranged from 251–369 ms before and 249–312 ms after.
On warm Query scans the helper's median idle process RSS was 227–236 MiB
before and 225–240 MiB after. Sampled cgroup anonymous peaks were
452–465 and 448–460 MiB respectively. No consistent memory saving.

All 268 jobs above completed. JSON and SARIF hashes matched per input
across builds, modes and repetitions. An earlier Query batch spanning
host sleep failed the hash check; the driver discarded the reports, so
the cause is unknown. Both Query pairs were rerun against the original
hashes. After updating to `ae60116`, all six inputs matched those hashes
again with and without the patches in both modes (24 untimed checks).
