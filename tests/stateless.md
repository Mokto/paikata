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
