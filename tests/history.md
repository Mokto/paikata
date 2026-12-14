# Full-history baseline for [#1](https://github.com/Mokto/paikata/issues/1)

**History dominated the extra cost.** With identical tip trees, the warm
median rose from 1.73 to 3.98 seconds. History inspection alone rose from
0.42 to 2.21 seconds, while checkout rose from 0.44 to 0.89 seconds. A
changed-file optimization that still imports and scans all history would
leave both costs in place. Profile Git import and the history diff/scan
before adding state. Don't trade full coverage for a shallow checkout.

## Results

December 14, 2026, shared Apple M5 Max, OrbStack Linux arm64
`7.2.12-orbstack-00394-gbecdd6130068`, cgroup v2. Each row used a fresh
network-disabled container with 2 CPUs, 2 GiB and no swap. All 80 jobs
completed and passed parity. No partial jobs entered the timings.

Seconds per job, 20 serial runs per row. Nearest-rank p99 is the maximum
here, not a well-estimated production tail. CPU is cgroup CPU time during
jobs, not elapsed time. Batch wall includes startup, validation and retirement;
job latency excludes those and includes checkout through report writes.

| Commits | Mode | Latency median / p95 / p99 | CPU median / p95 | Batch wall / job CPU total | Startup |
| ---: | --- | --- | --- | --- | ---: |
| 1 | One-shot | 1.950 / 2.180 / 2.258 | 2.681 / 2.986 | 39.25 / 54.10 | — |
| 1 | Warm | 1.727 / 1.825 / 1.957 | 2.347 / 2.536 | 35.34 / 47.71 | 0.324 |
| 1,001 | One-shot | 3.993 / 4.056 / 4.068 | 4.886 / 4.968 | 79.88 / 97.69 | — |
| 1,001 | Warm | 3.984 / 4.077 / 4.144 | 4.913 / 5.049 | 80.11 / 98.11 | 0.397 |

Selected stages in seconds (median / p95). Checkout includes local bundle
import and revision verification, not network transfer. History is the Git
secret scan. Stages overlap; do not sum them.

| Commits | Mode | Checkout | History | Tree secrets | SAST | Dependencies |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | One-shot | .478 / .584 | .451 / .494 | .477 / .532 | .475 / .522 | .186 / .217 |
| 1 | Warm | .437 / .456 | .419 / .435 | .406 / .449 | .397 / .443 | .141 / .174 |
| 1,001 | One-shot | .890 / .931 | 2.222 / 2.262 | .403 / .428 | .402 / .432 | .154 / .180 |
| 1,001 | Warm | .892 / .930 | 2.210 / 2.240 | .409 / .433 | .403 / .427 | .159 / .189 |

Memory in MiB. `memory.peak` covers the entire container, including the
benchmark driver, bundle staging, validation and file cache. Anonymous and
file columns are independent maxima sampled from `memory.stat` every ~50 ms
during execution, **not** a breakdown at the instant of the kernel peak.

| Commits | Mode | Kernel peak | Sampled anon | Sampled file | OOM / kills |
| ---: | --- | ---: | ---: | ---: | --- |
| 1 | One-shot | 419 | 180 | 233 | 0 / 0 |
| 1 | Warm | 708 | 293 | 411 | 0 / 0 |
| 1,001 | One-shot | 437 | 175 | 258 | 0 / 0 |
| 1,001 | Warm | 813 | 269 | 531 | 0 / 0 |

Idle between warm jobs (19 samples per row). RSS is per process, not cgroup
usage. One-shot processes exit, so have no worker idle state.

| Commits | Median RSS worker / helper (MiB) | Max FDs worker / helper | Cgroup anon first → last (MiB) | File first → last (MiB) |
| ---: | --- | --- | --- | --- |
| 1 | 3.9 / 187.8 | 4 / 5 | 131 → 130 | 174 → 324 |
| 1,001 | 3.9 / 165.9 | 4 / 5 | 110 → 108 | 248 → 408 |

The helper stayed alive, job scratch checks passed, reports were removed and
scratch was empty after retirement in every cell. Idle file memory rose without
corresponding anonymous growth. This short run cannot establish leak freedom.

Keep the tested 2 CPU / 2 GiB limit for the next comparison, one job at a
time. Warm full-history scans had nearly identical median latency to one-shot,
slightly higher p95 and CPU, and a higher cgroup peak. Don't size from idle
RSS or assume warming pays off. This is one synthetic workload, one batch per
cell in the order below, with no host cache flush. Repeat on representative
histories before setting production limits or drawing small speed comparisons.

## Workload

[history.py](history.py) creates one synthetic linear history, then bundles its
root (`snapshot`) and tip (`main`) separately. Both are complete, not shallow.
The commit IDs necessarily differ. The Git tree is identical:
`89683965a9458d0739cf9e9df786f64c671c2b88`. No external repository is used.

- 64 copies of this project's `fixtures/transitive/package-lock.json` and 8,192
  generated JS files, each with a small export and 4 KiB of deterministic hex
  comments. This stresses file count and patch volume, not complex parsing.
- 999 intermediate commits replace 16 rotating files each. The first adds a
  synthetic marker; the final commit restores the original tree. Git identity,
  timestamps, data and pack thread count are fixed.
- The driver requires byte-identical JSON and SARIF across repetitions and
  modes at each depth. Across depths it checks the requested JSON revision,
  requires exactly the expected deleted marker in both full-history reports
  and none at depth one, then compares everything else including order. The
  private parity directory holds only hashes, never source or reports.

| Commits | Bundle bytes | Bundle SHA-256 |
| ---: | ---: | --- |
| 1 | 19,776,218 | `81b00a2c0d13b900faa8c9c366e766778b166cd5c7e65020d057f60d0ed4ee85` |
| 1,001 | 58,637,237 | `6e389b2596e1d62e1d938dfddfe4bca9f024d4a34a878d3725f450e32b5d9038` |

## Reproduction

Run from the repo root. Use the same [offline snapshots](../README.md#offline-worker-snapshots)
for all four cells. Prepare them **outside** the benchmark. The run used
Paikata v0.2.0 (Linux arm64, Git 2.39.5, Python 3.11.2), Trivy DB schema 2
and only the indexed npm OSV database. Snapshot identifiers and SHA-256:

| Input | Value |
| --- | --- |
| Trivy `--db-repository` | `mirror.gcr.io/aquasec/trivy-db@sha256:4d714795dba52f4e757a476128ba50b197d09a8ec8fecdb6c77b51b90e4ba89c` |
| Trivy `db/trivy.db` | `2ec7afb938a6776e3d47c2658cda52f9b2611eb1957e4ce9ec61f6264b0b418f` |
| OSV npm ZIP | `https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip?generation=1797240815633836` |
| OSV ZIP before indexing | `72672fec8b4230854767fedb805482bc1ee9749d57c0193ed25cb711f53e41d4` |
| Indexed `osv-scalibr/npm/all.zip` | `50042c90666b332e03396d9bdda5f2fe0d825d8f175260171de34cde01e4f541` |
| Indexed `osv-scalibr/npm/all.idx` | `82e663806897afd0ca94c577afa7708368f48148d825530dca3638186703e7d9` |

Keep private snapshot copies for exact replay. Public feeds rotate. With
new snapshots record new hashes and rerun **all** cells as a new baseline.
Set `TRIVY_CACHE_DIR` and `OSV_SNAPSHOT` to absolute paths readable by the
image user. Use a fresh private directory writable by that user for inputs
and parity hashes. Run serially; don't reuse the parity directory.

```sh
set -eu
image=ghcr.io/mokto/paikata@sha256:ad70bc23e06979694bf2f45e08e40dbba43c5aaf25c172c50e21408853c7b24b
work=$(mktemp -d)
mkdir "$work/inputs" "$work/check"
docker run --rm --network none --cap-drop ALL --entrypoint python3 \
  -v "$PWD/fixtures:/fixtures:ro" -v "$PWD/tests:/tests:ro" \
  -v "$work/inputs:/inputs" "$image" /tests/history.py /inputs
for cell in snapshot-cold main-warm main-cold snapshot-warm; do
  branch=${cell%-*}
  docker run --rm --network none --cap-drop ALL --security-opt=no-new-privileges \
    --cpus=2 --memory=2g --memory-swap=2g -e PAIKATA_WORKER_CPUS=2 \
    -e TRIVY_CACHE_DIR=/trivy -v "$TRIVY_CACHE_DIR:/trivy:ro" \
    -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv -v "$OSV_SNAPSHOT:/osv:ro" \
    -v "$PWD/tests:/tests:ro" -v "$work/inputs:/inputs:ro" -v "$work/check:/check" \
    --entrypoint python3 "$image" /tests/bundles.py fixture --mode "${cell#*-}" \
    --repeat 20 --history-check /check --repo history \
    "$(head -1 "$work/inputs/$branch.sha")" "/inputs/$branch.bundle" > "$work/$cell.json"
done
rm -r "$work/inputs" "$work/check"
printf 'Aggregate results: %s\n' "$work"
```
