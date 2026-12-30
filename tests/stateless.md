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

## Native upgrade verification

Compared the first [Rust verifier](../engine/src/upgrade/advisories.rs) to
Trivy 0.77.0 with the Trivy DB digest above. The next two experiments
isolate intermediate builds. See [the combined comparison](#native-inventory-and-range-coverage)
for the current path. On the four application ecosystems,
32,129 advisory records produced 316,612 stable version probes. These are
development checks: numeric boundaries, adjacent versions, fixed controls
and Maven release aliases, not independent recall measurements. Compared
with the pinned Go comparers, all 306,641 supported decisions agreed.
The rest need Trivy. An earlier matcher disagreed on 12 Maven probes
(`-m-1` and `-m-2`) and five PyPI probes (`alpha0` and `-beta.2`). These
forms now fall back rather than inferring ordering from the spelling.

For an end-to-end check, each one-commit input had 1,000 pinned entries:
one affected control, 200 package names with fix versions sampled from
OSV, and 799 synthetic names. Captured the planner's installed and
candidate coordinates on `3688727`, then checked each native decision's
full advisory ID set and follow-up candidate set against `trivy sbom`.
Every native result matched. An explicit empty lookup counts as evidence;
a missing package key does not. The ordinary and forced-fallback controls
in [ecosystems.py](ecosystems.py) also compare JSON and SARIF bytes.

| Input | Coordinates | Rust | Trivy fallback | Trivy-side response KiB before → after |
| --- | ---: | ---: | ---: | ---: |
| npm lock | 319 | 305 | 14 | 11,041 → 1,080 |
| Python requirements | 592 | 571 | 21 | 29,837 → 1,778 |
| Go modules | 370 | 363 | 7 | 6,173 → 303 |
| Gradle lock | 463 | 285 | 178 | 30,839 → 23,477 |

Bytes are subprocess output across upgrade rounds including the raw
advisory lookup, not network traffic, report size or memory saved. This
excludes initial inventory generation and OSV, which still checks
proposed versions independently. The Java fallback dominates the remaining
output. These fixtures are deliberately advisory-heavy.

Warm worker measurements without subprocess probes: Linux arm64, two CPUs,
3 GiB, no swap, 1,600 MiB tmpfs, no network, identical read-only snapshots.
One fresh container per input and build, alternating which build ran first.
Three jobs each, **all 60 complete**, byte-identical JSON and SARIF within
and across builds per input. Sparse has one affected Python pin plus 999
synthetic ones. Multi-lock splits the npm set over 250 locks and adds
4,000 synthetic entries. SBOM jobs use the same saved inventory on both
builds, without source or history.

| Input | Median job ms before → after | Mean CPU s/job | Cgroup peak MiB |
| --- | ---: | ---: | ---: |
| Sparse | 259 → 414 | 0.407 → 0.719 | 212 → 342 |
| npm | 1460 → 1427 | 2.367 → 2.019 | 466 → 386 |
| Gradle | 4834 → 5649 | 6.944 → 7.064 | 1163 → 1128 |
| Go | 1545 → 1618 | 2.292 → 2.254 | 526 → 364 |
| Python | 8629 → 5825 | 11.756 → 7.990 | 1407 → 1275 |
| Multi-lock | 1507 → 1324 | 2.553 → 2.027 | 446 → 506 |
| npm SBOM | 787 → 1082 | 1.283 → 1.456 | 393 → 361 |
| Gradle SBOM | 3284 → 3369 | 4.539 → 4.571 | 1047 → 1046 |
| Go SBOM | 785 → 741 | 1.293 → 1.030 | 370 → 357 |
| Python SBOM | 6395 → 5717 | 9.959 → 7.616 | 1094 → 1139 |

Job wall and CPU exclude worker startup (317–654 ms before, 320–1382 ms
after). Cgroup peaks include tmpfs and file cache. Maximum idle worker
RSS was 6.2 → 6.3 MiB and the resident configuration helper's was
190 → 185 MiB. Other scanner containers ran during 171 of 174 host
samples. Timings were mixed, including regressions on sparse and Gradle
inputs. These runs establish report parity, not a general speedup.

## Native package checks

The second experiment isolates source extraction and initial matching. Both
builds use the native upgrade verifier above. The reference uses `trivy fs`;
the candidate reads the four manifest formats in Rust, reusing raw advisory
records for the planner rather than doing a second lookup. Same six
one-commit fixtures, limits and snapshots as the source jobs above.

One instrumented `run` per build and input showed **no `trivy fs` calls**
in the candidate. Across those inputs, Rust handled 9,959 of 10,000
installed coordinates. The remaining 41 went to `trivy sbom`: 19 Gradle,
seven each for npm and multi-lock, six Python and two Go. These are counts
per input, not distinct packages across inputs. Most names are synthetic
and have no advisories. This is not a coverage estimate for real trees.
The initial Trivy-side responses totaled 18.45 → 7.07 MiB, including the
source lookup and fallback, excluding conversion, OSV and upgrade rounds.

All six JSON/SARIF pairs matched byte for byte. CycloneDX components,
properties and edges matched after resolving generated references and
normalizing ordering, timestamps, serial numbers and temporary checkout
paths. A second check made `trivy fs` fail in a disposable image. All six
warm bundle scans still completed with the same report hashes. Neither
experiment is included in the timings. [Docker parity](ecosystems.py)
checks the normal invocation against forced fallback, including duplicate
packages across manifests, `--ignore-unfixed` and standalone inventories.

Uninstrumented warm workers, three jobs per input per build, alternating
which build ran first. All 36 completed with identical JSON and SARIF per
input. The table excludes startup (420–980 → 498–919 ms) from job time.
Cgroup peak includes file cache and tmpfs. Maximum idle process RSS was
6.3 → 6.4 MiB for the worker and 208 → 188 MiB for its configuration helper.

| Input | Median job ms before → after | Mean CPU s/job | Cgroup peak MiB |
| --- | ---: | ---: | ---: |
| Sparse | 306 → 251 | 0.501 → 0.399 | 351 → 340 |
| npm | 1066 → 1177 | 1.564 → 1.824 | 389 → 421 |
| Gradle | 4065 → 4455 | 5.916 → 5.997 | 1140 → 1148 |
| Go | 1172 → 1223 | 1.655 → 1.681 | 371 → 376 |
| Python | 8045 → 8715 | 11.295 → 11.246 | 1353 → 1384 |
| Multi-lock | 1704 → 2157 | 2.624 → 3.149 | 570 → 525 |

Five of six median latencies regressed despite smaller responses. Those
five inputs needed a second process for installed-version fallback; the
sparse input did not. Other scanner containers ran during all 107 host
samples. Repeat on an idle host before attributing the differences to any
one stage. This change replaces filesystem scans on supported trees, not
the database adapter, CycloneDX converter or independent OSV checks.

## Native inventory and range coverage

The combined build writes CycloneDX in Rust for fully supported trees. It
compares npm prefixes, wildcards and caret bounds, Go partial versions,
numeric Python post releases and more Maven qualifiers. The Maven shortcut
is only for stable versions against a bound: `m1` is a milestone, but
`m-1` is not. It does not order two arbitrary qualifiers. Installed Maven
versions with zero-padded parts keep their spelling. They are still not
synthesized by the upgrade planner.

Replaying the same 316,612 probes, **312,370** decisions ran in Rust and
all agreed with the pinned Go comparers. An additional 4,290 synthetic
advisories exercised 29,250 version probes, with all 28,048 supported
decisions matching. For the 1,744 planner coordinates above, all 1,727
native results matched the reference IDs and follow-up candidates. The 17
remaining Python coordinates still went to Trivy. Do not interpret parser
errors for nonstandard Python bounds as evidence a package is safe.

On one instrumented source job per input, there were no `trivy fs` or
`trivy convert` calls. The Go, Gradle, npm, multi-lock and sparse jobs used
only the read-only database adapter on the Trivy side. The Python job also
used three `trivy sbom` batches (five installed versions, then 16 and one
for verification). Across all six jobs, Trivy-side subprocess output fell
from 50.99 MiB for the verifier-only build to 5.99 MiB including the
adapter, conversion and all fallbacks. This excludes OSV and is neither
peak memory nor scan latency. In separate warm-worker tests, replacing
the entire `trivy` executable with a failing stub still produced matching
report hashes for those five inputs. The `paikata-trivy` adapter and
OSV remained available.

[The differential fixture](ecosystems.py) compares byte-identical JSON
and SARIF and the full inventory graph after replacing generated UUIDs
with manifest-local references and removing timestamps and serial numbers.
It checks the intended generator difference separately: Paikata for native
inventories, Trivy for fallback. Rechecking both inventories must produce
the same JSON and SARIF. Two discrepancies found in development were fixed:
licence findings follow all vulnerability rows, and malformed Go major
suffixes such as `/v2.0` leave the tree to Trivy. After both fixes, 17
additional synthetic layouts matched forced Trivy, including cycles,
repeated manifests, a malformed module and a compound licence. Missing
or incomplete helper output retried the filesystem scanner. With no Trivy
snapshot, the same dependency, licence and remediation scopes failed and
independent findings remained available.

Warm workers on the same six one-commit bundles and limits as above, three
jobs per build per input, one container per group, rotating the order of
three builds. A = `3688727`, B = native upgrade verification only, C =
combined build. All 54 jobs were complete with identical JSON and SARIF
per input. The table excludes startup. No subprocess probes were present.

| Input | Median job ms A / B / C | Mean CPU s/job A / B / C | Cgroup peak MiB A / B / C |
| --- | ---: | ---: | ---: |
| Sparse | 307 / 596 / 211 | 0.522 / 0.803 / 0.380 | 363 / 357 / 172 |
| npm | 1483 / 1120 / 1328 | 2.352 / 1.664 / 1.736 | 407 / 390 / 384 |
| Gradle | 3977 / 4047 / 4007 | 6.010 / 5.756 / 4.837 | 1112 / 1115 / 1075 |
| Go | 893 / 1148 / 988 | 1.462 / 1.701 / 1.243 | 521 / 376 / 333 |
| Python | 9271 / 8048 / 8294 | 13.934 / 11.018 / 10.431 | 1337 / 1285 / 1383 |
| Multi-lock | 1386 / 1236 / 1438 | 2.358 / 1.926 / 1.988 | 727 / 433 / 578 |

Startup ranged over 331–692 / 381–738 / 351–651 ms. Maximum idle worker
RSS was 6.2 / 6.3 / 6.6 MiB and the resident configuration helper's was
189 / 186 / 184 MiB. Cgroup peaks include tmpfs and file cache. Other
scanner containers ran in 142 of 150 host samples. C used less CPU than A
on all six inputs but took longer on Gradle, Go and multi-lock. Python
peak memory rose. This is a compatibility result, not a production speedup
or an estimate of how many repositories qualify for native analysis.

## Nested npm locks

Compared the combined build above (flat locks only) with nearest-installation
resolution in Rust. Two synthetic one-commit bundles contain one or 600
parents. Each parent has a scoped child and its own copy of an older version
of a top-level package. The child also references that copy through a peer
edge. The large fixture has 1,801 installation records, 1,202 distinct
libraries and 2,402 graph edges including the application and root links.
The existing flat npm bundle is the control.

Three warm jobs per build and input, one container per group, alternating
build order, same snapshots and limits as above. All 18 jobs completed and
JSON and SARIF hashes matched per input. Separate instrumented runs verified
the normalized graphs and showed `trivy fs` and `trivy convert` replaced by
a single database lookup on both nested inputs. Both also matched in a
separate warm job each with `trivy` replaced by a failing stub. The
read-only adapter and independent OSV checks were still available.

| Input | Median job ms | Mean CPU s/job | Cgroup peak MiB |
| --- | ---: | ---: | ---: |
| One parent | 256 → 207 | 0.481 → 0.395 | 213 → 183 |
| 600 parents | 461 → 363 | 0.795 → 0.634 | 247 → 213 |
| Flat control | 971 → 975 | 1.323 → 1.333 | 387 → 458 |

Startup was 378–440 → 375–422 ms, excluded from job times. Maximum idle
worker RSS was 6.6 → 6.2 MiB and the resident helper's was 188 → 198 MiB.
Cgroup peaks include file cache and tmpfs. The flat control regressed in
all three columns. Another scanner ran during all 15 host samples. These
small samples do not establish a general speedup or a memory bound.

In 20 additional synthetic layouts, 17 native cases and one unresolved
edge sent to fallback matched forced Trivy. Two conflicting layouts differed
**between Trivy runs**. With the same name and version installed twice,
Trivy can select either licence or either set of resolved edges depending
on traversal order. Ten forced runs per layout reproduced both outcomes.
Ten ordinary runs per layout confirmed the Rust reader declined both
conflicts every time. These cases are not counted as matches.

## Native saved inventory checks

Compared `trivy sbom` plus native upgrade verification with the [native
CycloneDX reader](../engine/src/deps/cyclonedx.rs) and a single job-local
lookup for initial matching and upgrade verification. No source was present.
The two nested npm inventories came from the Rust writer; the other four
were saved from Trivy. Same snapshots and limits as above, three warm jobs
per container, one container per input and build with alternating order.
All 36 jobs completed with matching JSON and SARIF hashes per input.

| Saved inventory | Median job ms | Mean CPU s/job | Cgroup peak MiB |
| --- | ---: | ---: | ---: |
| One parent | 159 → 208 | 0.214 → 0.206 | 195 → 379 |
| 600 parents | 155 → 156 | 0.258 → 0.200 | 219 → 160 |
| npm | 773 → 717 | 0.982 → 0.848 | 406 → 376 |
| Go | 637 → 623 | 0.851 → 0.727 | 308 → 311 |
| Gradle | 2671 → 2558 | 3.343 → 3.017 | 973 → 982 |
| Python | 4000 → 3859 | 5.084 → 4.884 | 1090 → 1082 |

Startup was 259–415 → 281–551 ms, excluded from job times. Maximum idle
worker RSS was 6.3 → 6.5 MiB and the resident helper's was 200 → 188 MiB.
Cgroup peak includes file cache and tmpfs. For the one-parent regression,
sampled file memory rose from 12 to 226 MiB while anonymous memory fell
from 170 to 149 MiB. Other scanner containers ran during 9 of 55 samples.
These synthetic jobs do not predict production throughput.

The one-parent latency regression did not repeat in four alternating pairs
of containers with six warm jobs each (48 complete jobs, identical hashes,
no competing scanner in ten host samples). Median of the per-container
medians was 109 → 108 ms. Mean CPU was 0.162 → 0.130 seconds per job,
startup 252–266 → 256–339 ms, cgroup peak 159–265 → 145–186 MiB and
maximum idle worker/helper RSS 6.3/190 → 6.5/214 MiB. This is not evidence
of a latency improvement on small jobs.

Separate warm checks with the `trivy` executable disabled matched the
reference hashes for both nested inventories, npm, Go and Gradle. The
read-only database adapter and OSV were still present. Python still needed
three compatibility batches. In twelve direct offline comparisons, including
mixed inventories from both writers with and without `--ignore-unfixed`,
JSON and SARIF matched forced Trivy byte for byte. Ten changed inventories
(including conflicting versions, extra metadata, duplicate edges and
reformatted JSON) went back to Trivy and matched forced fallback. A missing
or incomplete adapter retried the full recheck. Without Trivy DB, 44
independent findings remained and the same dependency, licence and
remediation scopes were incomplete.

## Direct advisory reads and compact OSV results

The Go database adapter in the previous experiments was temporary. Compared
its saved-inventory build with [Rust bbolt reads](../engine/src/upgrade/advisories/bolt.rs),
streaming comparison of the saved JSON representation instead of allocating
another serialized inventory, and [smaller OSV responses](https://github.com/Mokto/paikata/blob/343b3ed/osv-output.patch).
No new snapshot files or shared worker state. The same pinned OSV matcher
still sees every version, including every installed and proposed release.

Enumerated all package names in the four supported ecosystems of the Trivy
DB [above](#reproduction), plus three negative controls per ecosystem. In
batches of 128, compared decoded Rust results with the old bbolt adapter,
with and without vulnerability details: 10,249 keys, 31,964 advisory records,
including source, title and severities, no differences. This checks database
reads, not range interpretation or independent detection accuracy. Missing
and disabled adapters no longer caused fallback. Linked database files and
folders, malformed inventories and a missing snapshot still matched forced
Trivy, including incomplete scopes. Five saved inventories matched with the
Trivy CLI disabled. Python still required three compatibility batches.

The main cost on large inputs was not parsing CycloneDX. On Gradle, one
upgrade check alone wrote 140 MiB of OSV JSON before and 14 MiB after.
Separate instrumented source runs, one per build and input, measured total
OSV stdout across stages and the maximum individual OSV process RSS:

| Input | OSV output MiB | OSV process peak RSS MiB |
| --- | ---: | ---: |
| npm | 23.34 → 3.63 | 230 → 104 |
| Go | 23.10 → 4.84 | 210 → 99 |
| Gradle | 160.02 → 16.75 | 761 → 171 |
| Python | 208.05 → 20.30 | 912 → 234 |

End-to-end saved inventory checks used the same six synthetic SBOMs as
above. Two pairs per input, reversing the build order for the second pair,
three warm jobs per container. All 72 jobs completed with identical JSON
and SARIF hashes per input. The second image added the upstream licence;
scanner executable hashes were identical. Values below are per pair, not
pooled. Other scanner containers ran in 64/64 and 40/44 samples during
these runs. This was not an idle host or a production workload.

| Inventory | Median job ms | Mean CPU s/job | Cgroup peak MiB |
| --- | ---: | ---: | ---: |
| One parent | 205 → 203 | 0.219 → 0.173 | 318 → 363 |
| One parent | 166 → 117 | 0.172 → 0.114 | 365 → 322 |
| 600 parents | 207 → 211 | 0.244 → 0.195 | 181 → 150 |
| 600 parents | 161 → 157 | 0.173 → 0.122 | 157 → 163 |
| npm | 671 → 424 | 0.811 → 0.461 | 421 → 218 |
| npm | 588 → 439 | 0.714 → 0.597 | 376 → 296 |
| Go | 1316 → 637 | 1.574 → 0.682 | 299 → 251 |
| Go | 584 → 422 | 0.708 → 0.446 | 350 → 218 |
| Gradle | 3179 → 1375 | 4.004 → 1.598 | 1033 → 335 |
| Gradle | 2415 → 818 | 2.806 → 0.978 | 973 → 386 |
| Python | 8494 → 3657 | 9.443 → 4.742 | 1192 → 499 |
| Python | 4349 → 2102 | 5.468 → 2.687 | 1231 → 685 |

Job latency excludes startup (256–764 → 259–561 ms). Maximum idle
worker/helper RSS was 6.5/210 → 6.4/211 MiB. Cgroup peaks include file
cache and tmpfs; sampled anonymous peaks ranged from 130–913 → 124–411
MiB. CPU fell in every pair. Small-job latency and memory varied in both
directions. Database reads overlap OSV: in the first one-parent pair,
`deps` fell from 41 to 1 ms but job latency only fell by 2 ms. No shared
index cache was added: the large savings came from verification output,
not repeated reads of the snapshot index.

## Native OSV upgrade verification

Compared the compact-output build above with [direct OSV verification](../engine/src/scanners/osv/native.rs).
In this experiment only the planner used the Rust matcher. OSV-Scanner still
handled extraction, initial findings, grouping and severity. No additional
feed, snapshot format, shared cache or dependency. The compatibility reference is the pinned
Apache-2.0 OSV-Scanner and Scalibr, not a second copy of Trivy data.

For each of the six saved inventories, captured the package-only requests
and replies from the reference scanner. Compared the union of IDs, aliases
and fixed versions per coordinate, including empty sets. Across upgrade
rounds Rust handled 1,369 of 1,443 requests: both nested cases 7/7 each,
npm 248/248, Go 304/304, Gradle 334/386 and Python 469/491. No differences
among the handled requests. The rest needed OSV-Scanner. An early attempt
rejected the entire Python batch for one affected entry without versions or
ranges. That lost time relative to the reference. Rust now retries just that
package, including any versions it already matched.

Separately sampled advisory-index keys (seed 2468, up to three records
per key) and generated versions around published boundaries, also checking
Maven `.Final` and crates.io name variants. Compared with the pinned scanner
in batches of up to 160. Rust handled 7,029 of 7,309 coordinates: 878/892 npm,
1,517/1,521 Go, 2,336/2,415 Maven, 827/850 PyPI and 1,471/1,631 crates.io.
No mismatches on handled coordinates. A lower-level comparison against
Scalibr's version comparator covered 151,437 of 160,341 generated stable
release/bound pairs with no ordering differences (excluded npm malware
records from this ordering check). These are snapshot compatibility checks,
not independent accuracy scores. The [synthetic regression](ecosystems.py)
checks call counts and byte-identical reports with native verification and
forced fallback, including a withdrawn advisory, a follow-up fix and unfixed
and malware matches with `--ignore-unfixed`.

Same six synthetic inventories, limits and snapshots as above. Two pairs
per input with reversed order, three warm jobs per container. All 72 jobs
completed with identical JSON and SARIF hashes per input. No other scanner
container was observed in 48 samples during the two runs.

| Inventory | Median job ms | Mean CPU s/job | Cgroup peak MiB |
| --- | ---: | ---: | ---: |
| One parent | 156 → 102 | 0.126 → 0.093 | 346 → 147 |
| One parent | 106 → 108 | 0.100 → 0.077 | 136 → 134 |
| 600 parents | 162 → 109 | 0.124 → 0.100 | 160 → 157 |
| 600 parents | 162 → 109 | 0.120 → 0.093 | 153 → 161 |
| npm | 374 → 270 | 0.430 → 0.265 | 309 → 209 |
| npm | 384 → 269 | 0.415 → 0.261 | 261 → 199 |
| Go | 425 → 216 | 0.430 → 0.201 | 218 → 215 |
| Go | 424 → 210 | 0.425 → 0.197 | 206 → 213 |
| Gradle | 749 → 431 | 0.876 → 0.499 | 342 → 242 |
| Gradle | 748 → 425 | 0.871 → 0.472 | 321 → 257 |
| Python | 1941 → 938 | 2.435 → 1.208 | 412 → 380 |
| Python | 1879 → 904 | 2.425 → 1.147 | 554 → 403 |

Job latency excludes startup (256–365 → 256–381 ms). Maximum idle
worker/helper RSS was 6.4/209 → 6.4/197 MiB. Cgroup peaks include file
cache and tmpfs; sampled anonymous peaks were 115–388 → 128–333 MiB.
CPU fell in every pair. The smallest inventory was 2 ms slower in one
pair, and peak memory rose in the second 600-parent and Go pairs. These
measurements do not predict production performance or source scan latency.

Repeated the comparison on the [three npm source bundles](#nested-npm-locks)
with one commit each, not full upstream history. Same limits and snapshots,
two pairs per input in opposite order, three warm jobs per container. Also
reran the original flat control with the two older builds to isolate the
cost of supporting nested locks. All 48 jobs completed with matching JSON
and SARIF hashes per input. No other scanner was seen in 28 samples.

| Source, change | Median job ms | Mean CPU s/job | Cgroup peak MiB |
| --- | ---: | ---: | ---: |
| Flat, nested lock support only | 749 → 699 | 0.984 → 0.937 | 639 → 388 |
| Flat, nested lock support only | 688 → 734 | 0.962 → 0.976 | 367 → 378 |
| Flat, native OSV verification | 485 → 370 | 0.674 → 0.542 | 255 → 223 |
| Flat, native OSV verification | 478 → 324 | 0.647 → 0.495 | 234 → 214 |
| One parent, native OSV verification | 207 → 153 | 0.291 → 0.257 | 200 → 205 |
| One parent, native OSV verification | 162 → 109 | 0.261 → 0.233 | 199 → 199 |
| 600 parents, native OSV verification | 270 → 215 | 0.456 → 0.393 | 237 → 225 |
| 600 parents, native OSV verification | 317 → 264 | 0.457 → 0.411 | 209 → 218 |

Startup was 252–462 ms across builds, excluded above. Idle worker/helper
RSS peaked at 6.6/202 MiB. The older flat control's latency regression
only repeated in one pair. Its sampled anonymous peak rose in both pairs
(231 → 252 and 241 → 348 MiB), while sampled file memory fell from 296
to 38 MiB in the first. Cgroup peaks alone conceal that difference. Native
OSV verification reduced CPU and latency in both pairs for all three inputs,
not peak memory on every input.

## Native OSV package findings

Extended the [matcher](../engine/src/scanners/osv/native.rs) to initial
package-only requests. OSV-Scanner still extracts source inventories and
handles unsupported requests. No new snapshot format, network access or
cross-job cache. The upgrade planner doesn't need grouping or scores, so
those computations stay out of candidate checks.

Compared complete ordered alerts, not just the union of IDs: primary IDs,
aliases, severity, fixes and affected symbols, including empty results.
The six saved inventories supplied 5,206 initial coordinates. Rust handled
5,196, with all 3,833 alert groups matching the pinned scanner. One npm
package had an invalid CVSS vector; nine Python packages had unsupported
bounds or affected records. Their requests went to OSV-Scanner. With both
Trivy and OSV-Scanner replaced by failing executables, the two nested, Go
and Gradle rechecks still completed with identical JSON and SARIF hashes.
This doesn't remove either executable from source scans.

The earlier sample overrepresented a single family of Cargo packages:
one index hit expanded to hundreds of names. Repeated with seed 382115,
requiring the affected name to hash to the sampled key, up to 800 names
per ecosystem. Compared against full OSV JSON, not the compact writer.

| Ecosystem | Native / requested | Matching groups | With symbols |
| --- | ---: | ---: | ---: |
| npm | 1,203 / 1,203 | 1,306 | 0 |
| Go | 3,228 / 3,243 | 9,177 | 1,272 |
| Maven | 4,878 / 4,955 | 5,962 | 0 |
| PyPI | 1,567 / 1,584 | 2,785 | 0 |
| crates.io | 2,517 / 2,774 | 2,065 | 57 |

No differences across 21,295 native groups. This checks compatibility, not
accuracy on unseen projects. Initially a single informational RustSec notice
sent an entire batch back to OSV-Scanner. Now only the affected package
falls back: even a notice filtered out later can connect aliases in a group.
The [regression](ecosystems.py) checks transitive grouping, severity,
zero OSV subprocesses for supported input, byte equality with forced fallback
and a mixed failure that must keep native results and report incomplete coverage.

Compared [polycvss 0.4.0](https://crates.io/crates/polycvss/0.4.0) (MIT-0)
against the pinned Go scorer on every base vector for CVSS 3.0, 3.1 and
4.0 (110,160 total) and 3,154 distinct snapshot vectors. No score differences.
Rejected `cvss` 3.0.0: 450 v4 base scores differed, though none changed
severity bands. Unsupported vector types and invalid metric order fall back.

Stable comparisons alone missed Maven qualifier ordering differences.
For example, `1.2-incubating` and `1.2.SEC1` both sort after `1.2`, but
comparing just the trailing numbers reverses the reference order. Reject
mixed post-release families and ambiguous padding instead. Checked 123,466
accepted two-event orderings across seven numeric prefixes and 155,340
accepted stable/bound pairs across five ecosystems with no discrepancies.

Compared the upgrade-only matcher with native package findings and the
expanded bound support above. Same six synthetic inventories, three
single-commit npm bundles, limits and snapshots as before. Two pairs per
input in opposite order, three warm jobs per container. All 108 jobs
completed with identical JSON and SARIF hashes per input. No other scanner
container was observed in 50 samples during the paired runs.

| Input | Median job ms | Mean CPU s/job | Cgroup peak MiB |
| --- | ---: | ---: | ---: |
| One parent | 110 → 56 | 0.083 → 0.045 | 362 → 154 |
| One parent | 109 → 53 | 0.075 → 0.048 | 130 → 128 |
| 600 parents | 107 → 111 | 0.094 → 0.063 | 158 → 140 |
| 600 parents | 107 → 105 | 0.096 → 0.060 | 163 → 137 |
| npm | 271 → 212 | 0.322 → 0.194 | 280 → 155 |
| npm | 268 → 218 | 0.292 → 0.202 | 197 → 185 |
| Go | 210 → 111 | 0.201 → 0.112 | 213 → 185 |
| Go | 213 → 111 | 0.221 → 0.089 | 284 → 163 |
| Gradle | 434 → 161 | 0.525 → 0.180 | 306 → 139 |
| Gradle | 436 → 161 | 0.484 → 0.180 | 246 → 148 |
| Python | 910 → 645 | 1.171 → 0.877 | 378 → 353 |
| Python | 904 → 635 | 1.155 → 0.816 | 429 → 201 |
| Flat source | 367 → 322 | 0.535 → 0.475 | 239 → 220 |
| Flat source | 369 → 320 | 0.513 → 0.474 | 225 → 370 |
| One-parent source | 157 → 111 | 0.244 → 0.204 | 202 → 200 |
| One-parent source | 161 → 108 | 0.230 → 0.210 | 187 → 203 |
| 600-parent source | 216 → 214 | 0.397 → 0.362 | 204 → 204 |
| 600-parent source | 267 → 215 | 0.398 → 0.368 | 217 → 230 |

CPU fell in every pair. The 600-parent inventory was 4 ms slower in one
pair. Startup (256–312 → 255–320 ms) is excluded. Maximum idle worker/helper
RSS was 6.4/190 → 6.4/206 MiB. Sampled anonymous peaks were 115–333 →
111–216 MiB. Cgroup peaks include file cache and tmpfs and rose on three
source pairs. For the flat source regression, sampled file memory rose
from 14 to 155 MiB while anonymous memory fell from 203 to 199 MiB.

An earlier 108-job run with competing scanners (31 of 77 samples) also
matched every report. The 600-parent source used more CPU in both pairs
and one median rose from 422 to 675 ms. That didn't repeat in the quieter
runs. Neither experiment predicts production throughput.

## Whole-repository dependency fallback

Compared the native package findings build above with expanded Go and npm
support. This is a development panel, not an independent accuracy sample or
an estimate of production fallback rates. Used the pinned `examples`,
`express`, `book24` and `book25` archives from [repositories.py](repositories.py),
`goquery` and `express-jwt` from [corpus.json](usage/corpus.json), and `ssh`
and `jwks` from [upstream.json](usage/upstream.json). Verified archive hashes,
kept `.gitattributes` and original executable bits, and made one synthetic
commit per snapshot. No builds, hooks or install scripts ran from the trees.

For each tree, compared offline `scan`, directory `sbom` and recheck of the
scan's inventory against forced Trivy and OSV-Scanner. All 24 report pairs
matched byte for byte in JSON and SARIF, including the incomplete `jwks`
control. The five newly native trees also matched on ten `--ignore-unfixed`
source and recheck pairs. Compared components and edges of both native
inventories per tree with [normalized_inventory](ecosystems.py), checking
the writer separately. The executable probes counted calls, not timings:

| Invocation across eight inputs | Source | Directory inventory | Saved inventory |
| --- | ---: | ---: | ---: |
| `trivy fs` | 8 → 3 | 8 → 3 | 0 → 0 |
| `trivy convert` | 8 → 3 | 8 → 3 | 0 → 0 |
| `trivy sbom` on the saved file | 0 → 0 | 0 → 0 | 7 → 4 |
| `trivy sbom` on verification coordinates | 3 → 2 | 0 → 0 | 3 → 2 |
| OSV-Scanner on a directory | 13 → 13 | 8 → 8 | 0 → 0 |
| OSV-Scanner on supplied packages | 1 → 0 | 0 → 0 | 4 → 2 |

- The two Cargo workspaces still need Trivy, including verification of
  seven and five coordinates. `jwks` has no supported lock and stays partial.
- `express` exercised v2, absent optional peers and prereleases. The npm
  tilde range removed the two remaining verification coordinates. `express-jwt`
  exercised nested v1 and mixed-case names. Its saved file has an extra OSV
  package property and still needs Trivy. No native source scan in this panel
  needed a separate Trivy batch for installed versions.
- The three Go trees exercised executable text scripts, empty modules,
  requirements before the Go directive, pseudo-versions and module checksums.
  The pinned Go library detector does not use advisory `OSes` or `Arches` to
  restrict module findings. Rejecting those fields forced extra installed
  batches of five and six coordinates on `ssh` and `examples` during development.

On the earlier generated advisory probes, native decisions matched pinned
Trivy on 48,335/48,435 Go, 66,846/66,909 npm, 73,571/73,734 Python and
123,867/127,534 Maven cases. The remainder need fallback. Accepting Python
`RC1`, `alpha0` and `-beta.2` as ordinary prerelease bounds disagreed on
seven probes; kept those on fallback. Additional Go prerelease probes
matched on 185,833/193,740 cases. Distinct prereleases with the same numeric
base still need Trivy. Of 2,696 Go and 801 npm prerelease package requests,
3,483 matched OSV-Scanner natively with no differences and 14 needed fallback.
These checks measure compatibility, not advisory correctness.

Separate fresh-process `--metrics` profiles (one scan and one recheck per
build on each of the five newly native trees) matched the reference reports.
Source `deps` took 37–102 → 0.6–5.8 ms and `sbom` took 89–176 → 0.3–2.6 ms.
`deps` includes extraction, licence checks and installed matching; these are
not separate measurements. `dependency_paths` never exceeded 0.8 ms. Source
OSV work still took 87–182 ms. Remediation on `express-jwt` rose from 33 to
78 ms; its recheck still used Trivy and the `deps` stage rose from 39 to
48 ms. These are overlapping diagnostics, not additive times or warm results.

### Warm jobs on the five newly native trees

Two pairs in opposite order, three jobs per warm worker, using the same
single-commit bundles and the same forced-reference SBOMs for both builds.
Two CPUs, 3 GiB, read-only snapshots, no network. All 120 jobs completed
with identical JSON and SARIF hashes per input. No competing scanner container
was observed in 72 samples during the runs. Each cell gives the two pairs in
order. Wall time excludes worker startup (251–306 → 251–311 ms).

| Input | Median job ms | Mean CPU s/job | Cgroup peak MiB |
| --- | ---: | ---: | ---: |
| examples SBOM | 52 → 56; 53 → 52 | .101 → .013; .088 → .013 | 565 → 131; 181 → 134 |
| express SBOM | 158 → 106; 160 → 104 | .174 → .061; .186 → .059 | 178 → 150; 185 → 143 |
| express-jwt SBOM | 107 → 108; 105 → 108 | .090 → .089; .093 → .093 | 144 → 139; 146 → 145 |
| goquery SBOM | 56 → 56; 56 → 55 | .005 → .005; .004 → .004 | 115 → 150; 121 → 120 |
| ssh SBOM | 52 → 54; 51 → 54 | .044 → .013; .045 → .009 | 148 → 120; 152 → 111 |
| examples source | 460 → 418; 438 → 416 | .627 → .550; .598 → .559 | 282 → 455; 285 → 256 |
| express source | 361 → 315; 365 → 302 | .651 → .510; .630 → .459 | 298 → 263; 302 → 274 |
| express-jwt source | 600 → 596; 644 → 643 | .749 → .686; .758 → .684 | 288 → 321; 280 → 287 |
| goquery source | 691 → 592; 692 → 596 | .810 → .725; .816 → .735 | 272 → 287; 300 → 266 |
| ssh source | 1940 → 1854; 1845 → 1850 | 3.494 → 3.208; 3.242 → 3.255 | 324 → 316; 325 → 316 |

The clearest recheck latency change was Express. Lower CPU did not always
reduce wall time: both `ssh` rechecks were slower, as was one `ssh` source
pair. Cgroup peaks include file cache and tmpfs. For `examples` source the
first pair's sampled file memory rose from 4 to 194 MiB while anonymous
memory fell from 270 to 241 MiB. On the first `goquery` recheck anonymous
memory rose from 113 to 148 MiB. Across all pairs sampled anonymous peaks
were 113–314 → 104–299 MiB; maximum idle worker/helper RSS was 6.32/208 →
6.46/214 MiB. These runs do not measure full-history scans or production capacity.

## Cargo workspace and inventory parity

Reused the eight development trees above. All 24 ordinary report pairs
matched forced Trivy and OSV-Scanner byte for byte in JSON and SARIF,
including the three partial `jwks` results. The seven supported trees also
matched for 14 `--ignore-unfixed` scans and rechecks. Compared all 14 native
source and directory inventories after normalizing volatile references and
checking generator identity separately. Both Cargo workspaces now needed
neither package CLI for any of the three operations. This is compatibility
evidence, not a held-out accuracy test.

- On `book24`, OSV saw 105 locked entries and Trivy's production graph
  contained 75. Omitting the other 30 would lose the `remove_dir_all`
  finding. The [workspace regression](ecosystems.py) blocks both CLIs and
  checks the separate graph and flat components, development findings,
  rechecks and fallback on a changed metadata path. A synthetic out-of-order
  lock exposed a difference in saved directness properties. Sort by role,
  name and version as the reference does, not by lock order within a role.
- Compared 13,862 synthetic version and boundary cases across 2,118 Cargo advisory
  records with Trivy's generic comparer. All matched. On the earlier OSV
  request panel 13,575 of 13,759 requests matched natively with no differences.
  A notice by itself no longer needs OSV-Scanner; notices alongside other
  matches still fall back because aliases can affect grouping.
- In a separate fresh-process `--metrics` run on each Cargo tree, `deps`
  went from 83–186 to 1.6–1.9 ms, `osv_source` from 196–199 to 1.4–1.5 ms
  and `sbom` from 97–116 to 1.0–1.2 ms. Extraction shared by both feeds is
  counted in `deps`. These stages overlap and other scans were running.
  End-to-end source wall time was about 0.64–0.66 s on both builds. Rechecking
  identical reference inventories took 110 → 50–60 ms. These are diagnostic
  samples, not warm-job measurements.

Compared the previous whole-repository build with the Cargo changes using
[the same limits and method](#warm-jobs-on-the-five-newly-native-trees).
Two opposite-order pairs, three warm jobs per worker. All 60 jobs completed
with identical report hashes per input. No competing scanner container was
observed in 25 samples. Four more warm jobs with failing stubs over both
package CLIs matched the reference hashes on both Cargo bundles and SBOMs.

| Input | Median job ms | Mean CPU s/job | Cgroup peak MiB |
| --- | ---: | ---: | ---: |
| book24 SBOM | 108 → 56; 110 → 56 | .115 → .005; .098 → .005 | 334 → 112; 169 → 111 |
| book25 SBOM | 106 → 56; 110 → 56 | .108 → .005; .099 → .006 | 166 → 122; 168 → 118 |
| book24 source | 200 → 106; 211 → 107 | .390 → .210; .438 → .233 | 274 → 225; 256 → 209 |
| book25 source | 212 → 106; 207 → 105 | .424 → .225; .441 → .235 | 219 → 216; 230 → 219 |
| express source | 295 → 336; 260 → 363 | .529 → .513; .487 → .589 | 293 → 282; 283 → 272 |

Wall time excludes startup (260–332 → 262–404 ms). Cgroup peaks include
file cache and tmpfs; sampled anonymous peaks were 128–266 → 101–263 MiB.
Maximum idle worker/helper RSS was 6.45/210 → 6.45/189 MiB.

Express regressed in both short pairs. Repeated with 12 jobs per warm
worker, again in both orders, and added `goquery`. All 96 reports matched.
Express medians were 323 → 309 and 350 → 318 ms, Go 668 → 645 and 690 →
679 ms. Mean CPU fell in all four pairs, but cgroup peaks rose on three,
including 305 → 545 MiB for Express. Maximum sampled anonymous memory was
306 → 309 MiB. Other scanner containers appeared in two of 51 samples.
The shorter-run regression didn't repeat; this does not establish a speedup
on unrelated trees.

## Shared npm and Go extraction

Compared the Cargo build above with native OSV extraction for npm and Go.
On the five npm and Go trees, the pinned directory extractor returned the
same 1,051 distinct manifest, name and version tuples as the lock readers:
552 for `express`, 260 for `express-jwt`, 186 for `examples`, 51 for `ssh`
and two for `goquery`. The Go directive did not add a `stdlib` package.
An executable probe counted eight OSV directory calls across five scans
and five more across directory inventories before this change, none after.
Saved inventory calls were unchanged. `express-jwt` still needed Trivy for
its recheck. With both package executables blocked, all five source bundles
completed on a warm worker.

Against forced Trivy and OSV-Scanner, all 24 ordinary and 14 `--ignore-unfixed`
JSON and SARIF pairs on the eight development trees matched byte for byte.
The three `jwks` results stayed incomplete. All 14 ordinary native inventories
and seven `--ignore-unfixed` inventories matched after normalization. A
separate comparison with forced OSV extraction on 43 synthetic trees matched
reports and supplemental metadata in both `scan` and directory `sbom`.
Cases included pre-1.17 modules, replacements, missing ecosystem data,
malformed peer metadata, a malformed SPDX YAML file, versioned Git resolutions
and non-registry packages. The [regression](ecosystems.py) checks the
extractor ran for a Git resolution and that an independent Go finding survived.
These are compatibility checks, not independent recall measurements.

One fresh-process `--metrics` run per build and tree put `osv_source` at
213–531 → 5–28 ms. Shared extraction is counted in `deps` (10–33 → 2–8 ms).
Stages overlap. Express remediation rose from 47 to 93 ms. These are
instrumented samples on a busy machine, not end-to-end improvements.

Two attempts to get an idle benchmark window expired. Ran two pairs in
opposite orders and repeated both, with three jobs per warm worker on each
of the five single-commit bundles and the unchanged `book24` control. Same
limits and snapshots as above. All 144 jobs completed with identical report
hashes per input. Other scanner containers appeared in 119 of 189 samples.
Of 20 npm/Go pairs, median wall time fell in 14, mean cgroup CPU per job in
15 and cgroup peak including file cache in 12. The largest wall regression
was `goquery` (716 → 1,433 ms, .884 → 1.676 CPU s/job); the other three
pairs on that tree were faster. The short Cargo control varied from 52 ms
faster to 27 ms slower. Startup (344–692 → 344–709 ms) was excluded.
Sampled anonymous peaks were 193–321 → 171–322 MiB, maximum idle worker/helper
RSS 6.45/202 → 6.33/204 MiB. The calls were eliminated, but these runs do
not establish a consistent end-to-end speedup.

## Shared Python and Gradle extraction

Extended the same reader to exact `requirements.txt` pins and
`gradle.lockfile`, including test configurations. On 43 synthetic trees,
`scan`, `scan --ignore-unfixed` and directory `sbom` matched forced OSV
extraction byte for byte in JSON and SARIF. Of those 129 runs, 78 avoided
OSV directory extraction and 74 needed no OSV executable. The other four
kept the missing PyPI or Maven snapshot failures. Includes, unpinned
requirements, hashes, markers and additional lock formats stayed on fallback.
A separate 26-case scan comparison forced both Trivy and OSV-Scanner and
checked normalized CycloneDX graphs as well as both reports.

The first implementation matched finding counts but changed inventory
metadata on mixed-case Gradle groups. The pinned OSV extractor prefixes
the original coordinate with the lowercased group. Keep that case on
fallback; mixed-case artifacts with lowercase groups matched. Python names
with leading, trailing or adjacent separators also stay with the extractor:
Scalibr rejects the first two and collapses runs, unlike Trivy. These are
compatibility checks, not a held-out Python scorecard.

Compared the previous npm/Go build with shared extraction and with a
separate [monitor change](../engine/src/metrics.rs). The sampler slept for
50 ms between reads. Joining it delayed even a finished job. Wake it on
shutdown, still join it and take the final sample. No sampling runs without
`--metrics`.

Two opposite build orders, seven jobs per warm worker per input and build,
2 CPUs, 3 GiB, same offline snapshots. Five synthetic single-commit bundles:
requests, Log4j, both, both plus nested pins and npm/Go, and both plus 1,000
synthetic packages. Controls: `book24` and the saved Go query inventory.
All 490 timed jobs completed and JSON/SARIF hashes agreed per input. The
five synthetic bundles also matched with both package executables blocked.
Repeated after competing scanners cleared (none in 93 samples). The busy
runs were excluded, including one where the unchanged Cargo control was
slower by over 200 ms.

Without metrics, ranges over the two runs, baseline → final build. Wall is
median job latency, CPU is mean cgroup CPU per job. Neither includes startup.

| Input | Wall (ms) | CPU (ms) | Cgroup peak incl. file cache (MiB) |
| --- | ---: | ---: | ---: |
| Python | 72–98 → 42–47 | 142–184 → 83–94 | 173–182 → 164–167 |
| Gradle | 76–84 → 43–49 | 152–165 → 84–98 | 177–178 → 164–165 |
| Both | 75–88 → 43–45 | 152–179 → 86–88 | 173–176 → 165–167 |
| Mixed | 136–152 → 101–103 | 266–281 → 205–208 | 211–224 → 189–207 |
| 1,002 packages | 99–110 → 52–57 | 179–203 → 96–105 | 174–183 → 168–182 |
| Cargo control | 103–105 → 102–109 | 224 → 215–240 | 229–235 → 206–264 |
| Saved inventory | 2.9 → 2.7–3.5 | 4 → 4–5 | 117–119 → 108–120 |

Startup was 279–349 → 278–352 ms. Maximum idle worker/helper RSS was
5.86/190 → 5.80/203 MiB; sampled anonymous peaks 114–220 → 101–229 MiB.
No consistent memory win. With metrics on, the saved recheck took 54–55 ms
before, 54–55 ms with extraction alone and 3.4 ms after waking the sampler.
Its dependency stage stayed at 0.5–0.6 ms. This removes instrumentation
latency, not advisory matching work. The Cargo control with metrics went
from 106 ms to 106–109 ms. These measurements do not predict production
capacity.

## Native npm licence declarations

Compared [licence classification](../engine/src/deps/license.rs) against
Trivy 0.77.0 and forced OSV-Scanner on 28 synthetic npm locks. All 112
report pairs (`scan`, `scan --ignore-unfixed`, directory `sbom`, recheck
of the reference inventory) matched byte for byte in JSON and SARIF.
Compared normalized components, licences and graph edges separately.
Thirteen locks (883 package entries) needed no Trivy package command for
any operation. Those included 62 individual SPDX IDs, 25 aliases, 288
pairs of `AND`/`OR` terms, 220 generated trees and 144 lists of legacy
objects. These test compatibility, not the prevalence of those declarations.

The first reader accepted a two-string array as a legacy object because
Serde can deserialize a struct by field order. That added a licence absent
from Trivy. Require an object for every array element. All 15 unsupported
controls kept filesystem fallback; nine also needed it on saved recheck.
Six reference inventories no longer contained the unsupported syntax and
could be read directly. The [mixed regression](ecosystems.py) also checks
that a `WITH` exception reaches Trivy, and that source expression spelling
and its normalized CycloneDX spelling survive in their respective reports.

Compared the previous Python/Gradle build with this one using two opposite
orders, seven jobs per warm worker, no `--metrics`, 2 CPUs and 3 GiB.
Four single-commit synthetic bundles (six mixed declarations, 62 IDs,
288 expressions, 144 arrays), their reference inventories and the unchanged
`book24` bundle. All 252 timed jobs completed with matching JSON and SARIF
hashes per input. The eight npm inputs also matched with both package
executables blocked. Other scanners ran in 86 of 89 samples.

Across the eight npm source pairs, median wall time went from 170–274 to
105–162 ms and mean CPU per job from 315–581 to 216–314 ms. Saved rechecks
went from 50–123 to 27–40 ms wall and 83–146 to 28–43 ms CPU. The Cargo
control regressed in both orders (205 → 215 and 225 → 255 ms wall).
Startup was 403–1,243 → 403–800 ms, excluded from job latency. Cgroup peaks
including file cache were 139–438 → 110–367 MiB, sampled anonymous peaks
130–223 → 105–208 MiB and maximum idle worker/helper RSS 5.80/202 →
5.68/193 MiB. A 15-job repeat in each order on the mixed and compound
bundles, their inventories and the control matched all 300 report pairs
against the per-input hashes. CPU and latency fell in every npm pair.
Cargo went 141 → 121 and 175 → 227 ms. With competitors in 105 of 111
samples, these are busy-host observations, not capacity estimates.

## Native pnpm and Yarn extraction

Compared [the readers](../engine/src/deps/node.rs) against Trivy 0.77.0
and forced OSV-Scanner on 49 synthetic trees. All 196 pairs matched in
JSON and SARIF (`scan`, `scan --ignore-unfixed`, directory `sbom`, recheck
of the reference inventory). Normalized components, licence choices and
graphs matched on all 39 natively extracted trees. The other ten kept
filesystem fallback, including private tarballs, unmatched selectors,
missing root coordinates, duplicate keys and inconsistent graphs. A Git
resolution and a malformed package record retained incomplete scopes.
Saved rechecks avoided both package CLIs on 44 of 49 inputs.

Two independent OSV-Scanner inventory comparisons matched the exact
manifest, name and version sets: 16 entries across six locks with and
without root manifests, and 1,503 across three locks with 500 scoped
parents each sharing one vulnerable child. The latter is a stress case,
not an estimate of real lockfile sizes. The existing eight-tree development
panel also matched on all 24 reports (three partial); it does not measure
coverage of the new formats.

The initial Yarn reader ordered relationship properties by package ID rather
than root, direct and indirect. It also kept a direct dev dependency direct
when another package pulled it into production. That changed the reported
path and upgrade advice. The [mixed regression](ecosystems.py) compares
both writers and rechecks, and requires the same package to be transitive
in Yarn and direct in pnpm. The pnpm snapshot keeps its peer-qualified ID
but advisory matching uses the installed version without peer context.

Compared the previous npm licence build with this one, same snapshots,
2 CPUs, 3 GiB, seven jobs per warm worker, two opposite orders. Five
single-commit synthetic bundles, their saved Trivy inventories and the
unchanged `book24` control. All 308 jobs without metrics and 308 with
metrics completed with matching per-input JSON and SARIF hashes. All ten
Node inputs also matched in both modes with both package CLIs blocked.
Other scanner test containers ran on the host. This measures compatibility
and local latency, not production throughput.

Without metrics (ranges of the two batch medians for wall time and the
two per-job means for cgroup CPU, in ms):

| Input | Wall before → after | CPU before → after |
| --- | ---: | ---: |
| pnpm v9 | 180–200 → 104–106 | 355–398 → 214–224 |
| Yarn Classic | 170–171 → 98–107 | 336–356 → 199–217 |
| Yarn Berry | 162–165 → 99–105 | 334–337 → 198–216 |
| All three | 188–190 → 107–114 | 376–383 → 234–240 |
| Four corresponding rechecks | 59–66 → 43–47 | 74–83 → 43–48 |
| 1,503 locked packages | 347–349 → 231–271 | 662 → 390–416 |
| Large recheck | 94–96 → 57–62 | 119–121 → 60–64 |
| Cargo control | 101–103 → 99–102 | 208–209 → 211–214 |

Worker startup was 257–351 → 258–338 ms, excluded from job latency.
Maximum idle worker/helper RSS was 5.68/230 → 5.67/214 MiB. Sampled
anonymous peaks were 128–329 → 116–299 MiB. Cgroup peaks including file
cache were 142–685 → 120–550 MiB; the large source job regressed in one
order (348 → 550 MiB) even as anonymous memory fell (329 → 299 MiB).
With metrics on the mixed source, median `deps` fell from 35–38 to
0.5–0.6 ms and `osv_source` from 139–145 to 15–20 ms. These stages can
overlap; their savings are not additive.

Repeated the mixed, large and Cargo cases without metrics at 15 jobs per
worker in each order. Discarded the first repeat because the host-load
sampler failed. The rerun matched all 180 report hashes with no competing
scanner in 40 samples. Mixed latency was 187–190 → 107–111 ms, large
312–344 → 251–287 ms. Large cgroup peaks were 351–359 → 314–316 MiB.
The small Cargo CPU increase did not repeat (198–202 → 197–198 ms).

## Native Poetry and uv extraction

Compared [the Python lock readers](../engine/src/deps/python.rs) with
Trivy 0.77.0 and forced OSV-Scanner. Compared JSON and SARIF byte for byte
for `scan`, `scan --ignore-unfixed`, directory `sbom` and recheck of the
same reference inventory. All 360 comparisons matched. Normalized
components, properties and graph edges also matched on the native source
cases. Counts below are trees, not a population coverage estimate.

| Inputs | Trees | No package CLI on source | No package CLI on recheck |
| --- | ---: | ---: | ---: |
| Synthetic Poetry, uv, mixed and fallback cases | 34 | 24 | 32 |
| Metadata types, TOML syntax, manifest precedence and range controls | 39 | 24 | 34 |
| Pinned Trivy parser and analyzer fixtures | 17 | 9 | 13 |

The first reader ignored fields that the Go parsers type-check. A quoted
`optional` boolean hid an OSV extraction failure. Invalid `description`,
`marker` and `python-versions` values changed reference inventories. All
four now use fallback. Two more mismatches came from malformed Poetry
constraints shadowed by `[project]`: Trivy still decodes both sections.
The [mixed regression](ecosystems.py) also checks
that a failed Poetry extraction does not discard independent uv matches.

Poetry's legacy `category = "dev"` excludes a package from edge resolution,
whereas `groups = ["dev"]` does not. A manifest caret range is not a lock
edge: Trivy did not link `^1.0` to `1.2.3`. Leave those cases to Trivy
rather than reusing the full manifest comparator. Independent OSV-Scanner
extraction matched the expected manifest, name and version sets on six
synthetic trees, including 1,008 entries on a large two-lock case. A
versioned uv virtual root was absent from OSV and present in Trivy; its
editable counterpart appeared in both. The eight-tree development panel
matched all 24 reports (three partial). These are compatibility checks,
not independent Python accuracy measurements.

Fresh-process diagnostic: two rounds in reverse order, five jobs per
build, input and mode per round, no metrics. On a synthetic Poetry plus
two uv trees (virtual and editable) the two median directory `sbom`
times fell from 98–100 to 2–5 ms wall and 102–103 to about 1 ms CPU.
With 500 added leaves per lock in a separate two-lock tree, directory
`sbom` fell from 152–229 to 14–15 ms wall and 169–251 to 10 ms CPU.
Maximum child RSS across the six cases per round was 125–126 versus
36–37 MiB, not a simultaneous memory peak. These ran alongside other
checks: use the quiet worker timings for end-to-end comparisons.

Compared with the preceding pnpm/Yarn build, same offline snapshots,
2 CPUs and 3 GiB. Seven jobs per warm worker in each of two opposite
orders, no metrics; ranges are the two job medians for wall time and the
two per-job cgroup means for CPU, in ms. Source bundles use one synthetic
commit; rechecks use the same Trivy inventory. No competing scanner was
observed in either order. Separate metrics runs and workers with both
package CLIs blocked reproduced the reports on all ten Python inputs.

| Input | Wall before → after | CPU before → after |
| --- | ---: | ---: |
| Poetry | 98–100 → 39–42 | 199–200 → 80–82 |
| uv, virtual root | 97–98 → 40–41 | 198–201 → 80–81 |
| uv, editable root | 96–104 → 39–40 | 200–206 → 78 |
| All three | 100–104 → 41 | 205–230 → 80–85 |
| All three, saved | 36 → 7–8 | 41–43 → 9 |
| Two large locks | 132–136 → 53–54 | 285–298 → 94 |
| Two large locks, saved | 56–58 → 15 | 66 → 17 |
| Unchanged Cargo control | 95–103 → 95–98 | 196–205 → 198–200 |

Worker startup was separate (257–312 → 257–306 ms). Large source cgroup
peaks including file cache were 198–290 → 158–159 MiB; sampled anonymous
memory was 169–200 → 130–132 MiB. Not all memory measurements improved:
one editable recheck rose from 134 to 141 MiB peak. Cargo's second pair
rose from 95 to 98 ms; a 15-job repeat also varied by order (101 → 99,
96 → 99 ms). Excluded overlapping repeats on the other inputs. With
metrics, mixed `osv_source` medians fell from 88–94 to 3.2 ms and `deps`
from 32–53 to 0.7 ms. Stages overlap. These are local synthetic timings,
not production capacity estimates.

## Native Composer and Packagist checks

Compared the [Composer reader](../engine/src/deps/composer.rs) with
Trivy 0.77.0 and OSV-Scanner. Two version orderings matter. For Trivy,
`v4.4.0` and `4.4` compare equal. For Packagist a missing numeric segment
sorts before an explicit zero. Preserve the published version, including
`v`, in the report, graph and purl. Do not treat prerelease advisory bounds
as permission to propose prerelease upgrades.

The Trivy snapshot contained 7,357 GitHub and 1,435 PHP advisory records.
Compared the Rust matcher with Trivy's Go generic comparator on stable
three-part versions around numeric boundaries, with and without `v`.
Of 186,564 record/version pairs, 180,726 were answered directly, all in
agreement. The others still require Trivy. This measures rule compatibility,
not the number of distinct vulnerabilities or effectiveness in production.

For Packagist, sampled indexed OSV records with seed 382115, checking the
name against the index key before generating versions. Compared full parsed
alert groups, aliases, severities and fixes against OSV-Scanner. Rejecting
whole batches with registry-qualified records left only 4,887 of 9,799
coordinates native. Scalibr matches a qualified record to an unqualified
query; Paikata still requires the exact ecosystem for fix attribution.
Matching those records raised the count to 8,399. Supporting numeric
prerelease bounds including `-rc2` and `-BETA1` raised it to 9,584 with
zero differences. A separate sample from Drupal-qualified entries matched
on all 3,228 native coordinates of 3,356 tested. The samples can overlap.
Post-release forms such as `-p1` remain on fallback.

Compared `scan`, `scan --ignore-unfixed`, directory `sbom` and recheck of
the same reference inventory with forced Trivy and OSV-Scanner. All 408
JSON and SARIF pairs matched byte for byte. Normalized components,
properties and edges also matched on the native source cases. The counts
below describe the fixtures, not a population coverage estimate.

| Inputs | Trees | No package CLI on source | No package CLI on recheck |
| --- | ---: | ---: | ---: |
| Synthetic lock and fallback cases | 44 | 29 | 32 |
| Licence, graph, version and syntax controls | 42 | 37 | 41 |
| Pinned Trivy and Scalibr fixtures | 16 | 5 | 10 |

Four Scalibr fixtures reference packages outside the supplied lock.
The Drupal lock also contains prereleases. Other upstream fallbacks were
empty, malformed or duplicate inputs. Independent OSV extraction matched
manifest, name and version sets on ten trees, including a 503-package lock.
A malformed distribution reference still failed OSV coverage without losing
Trivy findings. All 24 reports on the eight-tree development panel matched
(three partial). These checks measure compatibility, not independent recall.

The first complete package reader still launched the configuration scanner
for ordinary `composer.json`. On one instrumented four-lock scan, `iac`
took 569 ms while `osv_source` took 3 ms. Narrowing discovery to recognize
bounded metadata avoided that call. The [configuration regression](kubernetes.py)
blocks the helper on the metadata case and compares a Kubernetes Pod stored
under that same filename with forced Trivy. It must still find the Pod.

Fresh-process diagnostic: five jobs per workload and build in each of two
opposite orders, no metrics, alongside other checks. On the four-lock tree,
median directory `sbom` fell from 144–150 to 3–4 ms wall and 150–155 to
1–2 ms CPU. On the 503-package lock the corresponding medians were 211–326
to 14 ms wall and 229–314 to 9–12 ms CPU. Across the six fresh-process
cases per round, maximum child RSS was 193–211 versus 94 MiB, not a
simultaneous memory peak. Use the quiet worker results for job comparisons.

Warm workers compared with the Poetry/uv build on identical read-only
snapshots, 2 CPUs and 3 GiB. Seven jobs per input and build in each of two
opposite orders, metrics off. Source bundles have one synthetic commit.
Both builds rechecked the same forced Trivy inventories. Ranges are the two
medians for wall time and the two per-job means for cgroup CPU, in ms.

| Input | Wall before → after | CPU before → after |
| --- | ---: | ---: |
| Production and development packages | 179–185 → 60 | 354–356 → 132 |
| One package with a distribution commit | 176–179 → 58–59 | 354–355 → 129–132 |
| Lock without `composer.json` | 124–125 → 38–40 | 260–261 → 75 |
| Four locks | 180–189 → 62–63 | 365–373 → 132 |
| Four locks, saved | 69–70 → 4 | 133–135 → 5–6 |
| 503 packages | 200–201 → 63–68 | 405 → 142 |
| 503 packages, saved | 83–85 → 10 | 150–151 → 12 |
| Unchanged Cargo control | 99–100 → 98 | 201–205 → 196–201 |

Worker startup was separate (256–289 → 259–277 ms). For 503 packages,
peak cgroup memory including file cache was 228–237 → 182–198 MiB and
sampled anonymous memory 216–224 → 170–182 MiB. Idle worker RSS excluding
helpers rose from 5.4 to 5.7 MiB. Cargo peaks rose from 211–219 to
217–223 MiB. A 15-job repeat confirmed the source gains on four locks
(187–189 → 60–64 ms) and 503 packages (201 → 62–67 ms); Cargo varied by
order (101 → 97, 97 → 101 ms). No competing scanner was observed.

With metrics enabled separately, four-lock worker stage medians were
111–144 → 1.7 ms for `osv_source`, 57–69 → 0.6 ms for `deps` and
47 → under 0.1 ms for `iac`. Stages overlap. Both metrics modes reproduced
the reports on all ten Composer inputs with Trivy and OSV-Scanner package
executables blocked. These synthetic timings do not predict production load.

## Native Maven POMs

This section describes the first reader, for standalone POMs. For parents and
modules see [Maven projects on unseen
repositories](#maven-projects-on-unseen-repositories).

The [offline POM reader](../engine/src/deps/maven.rs) shares extraction,
not the two inventories. For a compile dependency plus a test dependency,
Trivy reports the project and the compile dependency. Scalibr extracts both
dependencies, not the project. The saved inventory retains the test coordinate
as an OSV property on that manifest, with unknown dependency kind. It must not
become a production edge or be checked against Trivy DB as a flat library.
The project itself still needs advisory checks. Maven package IDs include a
hash of the absolute POM path, so source comparisons used the same checkout
for both runs. Rechecks use the recorded IDs, not the location of the SBOM.

Compared ordinary `scan`, `scan --ignore-unfixed`, directory `sbom` and a
recheck of the same reference inventory with forced Trivy 0.77.0 and
OSV-Scanner. All 572 JSON and SARIF pairs matched byte for byte. Normalized
CycloneDX components, properties and graph edges agreed on the native cases.
The matrix includes repeated coordinates across manifests, rootless POMs,
managed and overridden versions, property interpolation, licences, test-only
and optional dependencies, installed snapshots and Gradle snapshot controls.

| Inputs | Trees | No package CLI on source | No package CLI on recheck | Partial source scans |
| --- | ---: | ---: | ---: | ---: |
| POMs and fallback cases | 42 | 28 | 37 | 2 |
| XML, scope and version controls | 40 | 24 | 32 | 3 |
| Mixed and malformed controls | 27 | 16 | 23 | 2 |
| Pinned Trivy and Scalibr files | 34 | 13 | 24 | 7 |

These are compatibility checks, not a held-out accuracy estimate. The
upstream cases used standalone POM files, not a populated Maven repository.
Snapshots with matching Trivy DB records still needed a version lookup.
Malformed XML and missing versions retained the reference failures. A
self-dependency gave an ambiguous reference graph, so only reports were
compared for that fallback case. Independent OSV extraction matched the
per-manifest package sets, including the 501-dependency lock-free stress
case. All 24 reports on the unchanged development panel agreed (three
partial); all 14 native inventories matched after normalization.

With the package executables replaced by failing stubs, ten one-commit
bundle jobs and ten corresponding saved rechecks completed and reproduced
the previous build's reports. These include optional, provided and test
scopes, a project without dependencies and combinations of rootless and
ordinary POMs. No Maven build or repository access was used.

Compared with the preceding Composer build, using the same read-only
snapshots, 2 CPUs and 3 GiB. Discarded the first fresh-process measurements
because they overlapped other checks. On a quiet repeat (five jobs per input
and build in each of two opposite orders, metrics off), directory `sbom`
for four POMs took 87–90 → 4.9 ms median wall and 86–90 → 0.6–0.7 ms CPU.
For 501 dependencies it took 108–109 → 7.8–7.9 ms wall and 109–111 →
3.6–4.0 ms CPU. Maximum child RSS across the six cases in each round was
112–113 → 35–36 MiB, not simultaneous memory use.

Warm workers, seven jobs per input and build in each order, metrics off.
The source bundles have one synthetic commit. Both builds rechecked
identical scanner-generated inventories. Ranges are the two job medians
for wall time and the two per-job means for cgroup CPU, in ms.

| Input | Wall before → after | CPU before → after |
| --- | ---: | ---: |
| One explicit dependency | 101–105 → 37–41 | 209–217 → 74–82 |
| Property reference | 98–100 → 39–40 | 202–207 → 77–79 |
| Four POMs | 102 → 38–40 | 209–212 → 77–80 |
| Four POMs, saved | 34–35 → 3.0–3.3 | 36–37 → 4 |
| 501 dependencies | 115–126 → 45–47 | 248–282 → 84–87 |
| 501 dependencies, saved | 44–46 → 7.1–7.2 | 48–53 → 8 |
| Unchanged Cargo control | 100–104 → 101–105 | 202–213 → 204–227 |

Worker startup was separate (262–305 → 260–294 ms). For 501 dependencies,
cgroup peak including file cache was 186–197 → 153–164 MiB; sampled
anonymous memory was 174–184 → 145–160 MiB. Worker RSS excluding helpers
was 5.7 → 5.4 MiB. Cargo regressed 5 ms in one order and improved 3 ms in
the other. With 15 jobs per order, Cargo was within 1 ms in both, four POMs
went from 100–106 to 38–39 ms and 501 dependencies from 109 to 42–43 ms.

With metrics enabled separately, four-POM stage medians were 89–90 → 1.1 ms
for `osv_source`, 27–56 → 0.6 ms for `deps` and 30–53 → 0.1 ms for `sbom`.
Stages overlap. Reports matched with and without instrumentation, including
the blocked-CLI runs. These are local synthetic workloads, not production
latency or a measure of how often real Maven projects need fallback.

## Native NuGet checks

Compared ordinary `scan`, `scan --ignore-unfixed`, directory `sbom` and
rechecks of the same reference inventory with forced Trivy 0.77.0 and
OSV-Scanner. All 476 JSON and SARIF pairs were byte-identical. Normalized
CycloneDX graphs, components and properties agreed on the native cases.
Two deliberately dangling fallback graphs were only compared as reports.
The counts below refer to package CLIs, not configuration checks.

| Inputs | Trees | No package CLI on source | No package CLI on recheck | Partial source scans |
| --- | ---: | ---: | ---: | ---: |
| Package and project combinations | 41 | 35 | 36 | 0 |
| Schema, XML and resolution controls | 47 | 10 | 21 | 11 |
| Trivy and Scalibr files | 31 | 10 | 17 | 8 |

The upstream files were placed under the corresponding manifest names;
project files had a synthetic sibling lock. These are compatibility tests,
not independent accuracy measurements. Nine cases also compared per-file
coordinates with standalone OSV extraction, normalizing case and excluding
versionless local projects. Trivy keeps package ID casing and omits
`developmentDependency` entries. OSV checks those entries and reads
project references separately from lock entries. A project declaration
is not proof of a direct lock edge. The multi-framework check merges
locations and resolves children in their own framework. Conflicting roles
for the same installed coordinate use fallback rather than relying on Go
map iteration order.

An isolated package cache with a synthetic `.nuspec` produced the same
licence evidence via `NUGET_PACKAGES` and `~/.nuget/packages`; both required
Trivy. Changing a saved package ID, version or project property owner also
required fallback. The unchanged inventory rechecked without Trivy.

For 11,400 NuGet advisory records in the pinned Trivy snapshot, including
case variants, checked numeric versions at and around range boundaries
against its generic comparator. Of 107,827 comparisons, 107,809 ran natively
with no disagreement and 18 required fallback. Separately, compared full
OSV results for 6,457 numeric coordinates across 899 names against the
pinned scanner. Treating every non-ASCII advisory name as unsupported
prevented native lookup even for ASCII IDs because 513 records share the
index's catch-all key. Only names that cannot lowercase to an ASCII query
can be skipped. With numeric bounds alone 4,667 coordinates ran natively.
Supporting case-insensitive prerelease bounds and four numeric components
raised that to 6,445 with no disagreement; 12 stayed on fallback. Installed
prereleases and non-three-part upgrade candidates were not enabled.

Ten one-commit bundles and their ten saved inventories matched the
preceding Maven build with both package executables blocked on the new
worker. The paired worker panel covered single files, mixed manifests,
501 packages and an unchanged Cargo control. Reports matched across both
orders with and without metrics (154 jobs per build per mode, plus 90 per
build on the repeated controls). No partial jobs or cgroup OOMs. Fresh
scan, inventory and recheck reports also matched. Other scanner runs
overlapped the timing rounds, so these results establish compatibility,
not a CPU, memory or latency improvement.

## Native Bundler and Pub checks

Compared ordinary `scan`, `scan --ignore-unfixed`, directory `sbom` and
rechecks of the same forced inventory against Trivy 0.77.0 and OSV-Scanner.
All 404 pairs had byte-identical JSON and SARIF. Normalized CycloneDX graphs,
components and properties matched. Nine trees also compared per-file package
sets against standalone OSV extraction with vulnerability matching disabled.
These are development and compatibility checks, not held-out accuracy scores.

| Inputs | Trees | Source without package CLIs | Recheck without package CLIs | Partial source scans |
| --- | ---: | ---: | ---: | ---: |
| Bundler, Pub and mixed projects | 20 | 18 | 18 | 0 |
| Malformed, source and graph controls | 33 | 11 | 21 | 7 |
| Trivy and Scalibr parser fixtures | 29 | 13 | 17 | 5 |
| Platform, build and resolution boundaries | 19 | 13 | 14 | 3 |

The 29 upstream files were placed under their manager's normal lock filename.
Requiring every gem edge to resolve initially rejected the Rails fixture:
`bundler` can be a resolver requirement rather than an installed gem. With
`BUNDLED WITH` and no installed `bundler`, both tools omit that edge. The
168 findings on that fixture matched without either package CLI. Conflicting
platforms, Git revisions and local sources still require fallback. The mixed
malformed controls checked incomplete scopes and findings from the other lock.

A synthetic Pub cache supplied a parent edge through both `PUB_CACHE` and
`~/.pub_cache`. Both scans used Trivy and preserved the full path; without a
cache the same transitive package had no path. Changing an application owner,
either package ID, a version or a PURL in the saved graph required fallback.
The untouched inventory rechecked without either package CLI.

Compared numeric releases around advisory boundaries with Trivy's pinned
comparators. Across 2,626 RubyGems advisory records, 23,964 of 24,177 checks
ran natively. Supporting pessimistic prerelease bounds such as `~> 3.1.0.rc6`
added 180 checks. Empty advisory records and unsupported spellings stayed on
fallback. All 355 checks against 12 Pub records ran natively, including `+1`,
`+2`, `+10` and `+abc.1` builds. No native decisions disagreed.

Separately compared the independent OSV results for 2,651 RubyGems and 41
Pub coordinates, then 384 focused gem coordinates and 164 Pub builds. A fixed
list of gem prerelease labels missed bounds like `5.0.0.beta1.1`. Splitting
labels from their numeric parts covered all sampled coordinates with no
disagreement. Pub builds are ordered lexically by OSV but ignored in Trivy's
range comparison. At `jose` 0.3.5, the `<0.3.5+1` advisory therefore matched
only through OSV. Neither feed reported the fixed build. Build metadata never
becomes a stable upgrade candidate.

Compared with `ffa3214` using identical offline snapshots, five synthetic
one-commit bundles and their saved inventories reproduced both report hashes
with `trivy` and `osv-scanner` blocked. The paired warm-worker panel added an
unchanged Cargo control: seven jobs per order, 154 per build with metrics and
154 without. No partial jobs or cgroup OOMs. Fresh-process scans, inventories
and rechecks of the mixed and 503-package trees also matched (five runs per
order). Other scanner containers overlapped the timing rounds, including a
slower Cargo control. No workload had two uncontended orders, so these runs
establish compatibility, not CPU, latency or memory improvements.

## Reference file coverage

The native package gate used to accept only listed extensions, and the
configuration scan ran for any JSON, extensionless file or non-Kubernetes
YAML. On 35 pinned public snapshots (Go, npm, PHP, Python, Ruby and docs
repositories reused from earlier panels, not a held-out sample),
`trivy fs` or OSV-Scanner extraction ran on 28 and `paikata-trivy config`
or `manifests` on 34. In 27 of the 28 package fallbacks the first blocker
was a file neither tool reads.

Built two oracles from the pinned modules. One registers every Trivy 0.77.0
analyzer, disables the ones `trivy fs --scanners vuln,license` disables
(individual packages, SBOM, configuration, secrets, licence files,
executables) and calls `Required` and `RequiredPostAnalyzers`. The other
resolves OSV-Scanner's `lockfile`, `sbom` and `directory` presets with the
patched Scalibr and calls `FileRequired`; offline scans drop `vendored` and
omit `gitrepo` without `--include-git-root`. Over 19,165 paths (every file in
the panel plus 133 manifest, SBOM and OS database names in 29 directories),
each with and without the executable bit:

- No analyzer or extractor depends on the mode bit.
- Every path either reader claims is a supported manifest, under a rejected
  directory or matched by the Rust rule, except `license*` files the Yarn
  analyzer collects. Yarn reads licences only under `node_modules`, `.yarn`
  and cache archives, which the gate rejects.
- The rule over-claims: any file under `etc/`, `usr/`, `var/` or `root/`, and
  `METADATA`, `PKG-INFO` and `.rpm` names. Those trees still use Trivy.

For configuration, the decoder applies Trivy's own detectors. The pinned
`trivy-checks` bundle has 366 cloud, 170 Kubernetes and 28 Dockerfile checks
and none for generic YAML or JSON. Helm locates charts only by `Chart.yaml`
or archive, and Ansible only by project markers or a first YAML document
that decodes as a play list with hosts, using the same `yaml.v3` call.

| Image | Snapshots with `trivy fs` or OSV extraction | Snapshots with the configuration helper | Saved rechecks without either package CLI |
| --- | ---: | ---: | ---: |
| `feat/native-gem-pub` on `main` (`a31d390`) | 28 | 34 | 11 |
| This change | 24 | 5 | 11 |

Each snapshot ran `scan`, directory `sbom` and a saved recheck, natively and
with `TRIVY_BIN` and `OSV_SCANNER_BIN` forced. The forced run also disables
the configuration decoder, so Trivy scans the whole tree. Every report was
byte-identical to the earlier image's (210 JSON and SARIF pairs), except
`marked`. Its npm lock installs the same versions with different children,
and Trivy keeps whichever copy Go's map iteration reaches first. Six scans of
`marked` gave five distinct reports with the earlier image and three with
this one, all with the same 767 findings; up to 20 dependency paths and 10
upgrade suggestions changed. That tree still uses `trivy fs`.

Remaining fallbacks from `paikata_job_reference_fallbacks`:

| Check | Reason | Snapshots |
| --- | --- | ---: |
| packages | `unpaired_manifest` (lockless `package.json`, `composer.json` or `Gemfile`) | 14 |
| packages | `reader_npm`, `reader_pnpm`, `reader_yarn`, `reader_pip` | 7 |
| packages | `installed` (`vendor` or `node_modules` in the tree) | 2 |
| packages | `unsupported_file` (`bun.lock`) | 1 |
| config | `unhandled` (Dockerfiles the native checks decline, one Azure parameters file) | 5 |
| recheck | `inventory` (saved inventory from a Trivy scan) | 23 |

[tests/kubernetes.py](kubernetes.py) compares workflow YAML, a YAML file with
ERB, extensionless and INI files and `tsconfig.json` with forced Trivy without
running the configuration scan. A playbook, CloudFormation YAML and JSON, an
ARM template and a plan JSON each still run it. No timings: other scanner
containers overlapped every run.

## Native npm and pnpm lock features

Traced each lock the [reference file coverage](#reference-file-coverage)
panel still left to Trivy, then compared every changed rule with the pinned
sources. Trivy's `parseV2` names an aliased package after its `name` field
but resolves edges by folder, so `string-width-cjs@4.2.3` stays an edge
without a package; Scalibr also reports the real name. Neither tool reads
`inBundle`, `bundleDependencies`, `libc` or a dependency's `workspaces`
(Scalibr only tags a `bundled` group, which Paikata doesn't use for npm).
Trivy skips edges it can't resolve and fills a missing licence from any copy.
Its pnpm v9 parser ignores platform, deprecation, peer metadata and
`optional` fields, cuts a snapshot key at the first `(` and drops an edge
like `wrap-ansi-cjs: wrap-ansi@7.0.0`, whose `name@version` isn't a package.

| Snapshot | Cause | Now |
| --- | --- | --- |
| `leaflet` | `libc` | Native |
| `jasmine` | Aliases and uninstalled optional dependencies for other platforms | Lock native; Git dependencies keep OSV extraction |
| `redux` | 35-character prerelease, one-sided licence; pnpm platform lists, nested and hashed peer suffixes, alias edges | 2 npm and 3 pnpm locks native; 4 example locks have conflicting duplicate installations |
| `marked` | `inBundle`, then conflicting duplicate installations | Reference tools |
| `outline` | Yarn 4: `peerDependencies`, `bin`, `conditions`, `dependenciesMeta`, `patch:` entries, prerelease ranges | Reference tools |
| `excalidraw` | pnpm workspaces, `overrides`, one package with two peer sets | Reference tools |

Conflicting duplicate installations still use the reference tools: Trivy
keeps whichever copy Go's map iteration reaches first.

Ran `scan`, directory `sbom` and a saved recheck for each of 23 locks from 13
snapshots alone, with its `package.json`, natively and with `TRIVY_BIN` and
`OSV_SCANNER_BIN` forced. Eight locks ran without either package CLI, five of
them newly, and their JSON, SARIF and CycloneDX components and edges matched
the reference. Every other report matched too, except `marked`, which Trivy
itself reports differently between runs. All 23 saved rechecks ran natively
and matched.

On the full panel, packages ran without either CLI on 12 snapshots instead of
11, and `jasmine` no longer runs `trivy fs`. The 210 JSON and SARIF pairs
matched the earlier image except `marked`: six scans gave five distinct
reports with each image, all with 767 findings.

## Duplicate npm installations

Trivy's npm parser collapses installations by package ID and records edges
only for the first copy it reaches (`parse.go` skips the rest), iterating a
Go map. When copies of one version have different children, its graph changes
between runs. Paikata now takes the union of the copies' edges instead of
declining. Two copies with different licences still use the reference tools.

For each of 14 `package-lock.json` files from 9 panel snapshots, alone with
its `package.json`, ran `scan` and directory `sbom` twice natively and four
times with `TRIVY_BIN` and `OSV_SCANNER_BIN` forced. For the 12 locks read
without `trivy fs`:

- Native runs were byte-identical to each other.
- CycloneDX components matched every forced run.
- Every edge of every forced run was in the native graph. A lock oracle,
  resolving each installation's dependencies by nearest `node_modules` in
  Python, contained every native edge.
- Findings matched every forced run apart from `dependency` and
  `remediation`, including fingerprints.

| Locks | Forced graph variants | Native now |
| --- | ---: | --- |
| `mocha`; `redux` `counter-ts`, `shopping-cart`, `todos`, `tree-view` | 2–3 | Yes, newly; reports equal to all four forced runs |
| `marked` | 4 | Without `trivy fs`; a GitHub tarball keeps OSV extraction |
| `axios`, `nyc` | 1–3 | No: uppercase `JSONStream` |

Six whole-tree scans of `marked` gave one report natively and four distinct
reports with forced Trivy, all with 767 findings. On the full panel every
JSON and SARIF pair matched `main` except `marked`'s. The whole `redux` tree
still uses Trivy because its six npm locks exceed the 10,000-package budget.

## Yarn 4 locks and unpinned requirements

`outline`'s Yarn 4 lock (metadata version 10) declined on fields and forms
Trivy ignores or matches as text: `peerDependencies`, `peerDependenciesMeta`,
`dependenciesMeta`, `bin`, `conditions`, ranges such as `npm:latest`, and
Yarn's built-in `patch:` blocks, which Trivy and OSV-Scanner both skip.
Its `resolutions` leave 21 dependency patterns with no block. Trivy keeps an
empty `DependsOn` entry for each, twice for `koa-body`, and four packages
reached only that way get no relationship. Root ranges fall back to npm
version comparison when no pattern matches, as for `@types/koa`, which
`resolutions` pin to `3.0.4`.

Against `trivy fs` on outline, the reader's 1,380 production packages,
relationships, locations and edges matched. Its 1,876 lock entries matched
OSV-Scanner's extraction except `node-gyp@npm:latest`, which OSV-Scanner
names `latest` because it reads the range as an alias. A lock with such a
range now leaves OSV extraction to OSV-Scanner. At this point Outline still
used Trivy: its root licence, `Business Source License 1.1`, is not an SPDX
expression. The metric changed from `advisories` to `license`.
[Business Source licence names](#business-source-licence-names) covers the
subsequent change.

`flask22` and `flask31` declined on an unpinned `gunicorn`. Trivy skips the
line. OSV-Scanner lists it without a version, so the forced run marks
`deps` and `malware`, or `sbom`, incomplete with `unresolved_python_version`
and adds a version-less component. The native inventory records the same
gap and component, and the scan keeps native OSV matching instead of
rerunning extraction. Both trees now run without either CLI, and their JSON
and SARIF equal the previous image's forced output.

[ecosystems.py](ecosystems.py) adds a Yarn 4 project to the native and
forced comparison, an unpinned requirement compared byte for byte in `scan`
and `sbom`, and a free-text licence that must report `license`. On the
panel, 15 snapshots instead of 13 read packages natively; every JSON and
SARIF pair matched the previous image's except `marked`'s forced runs.

## Licence names

Source inventories used to have their own short list of licence names, separate
from the [port of Trivy's licence code](../engine/src/image/licensing.rs) that
image scans use. Maven projects mostly write names in full, such as
`The Apache Software License, Version 2.0`, so most stayed on Trivy. Both now
use the port.

A Go program calling Trivy's own functions served as the oracle for the names,
CycloneDX choices, category and severity, on the source report and on a
recheck. The inputs were the 419 names in Trivy's table, 740 SPDX IDs, spelling
variants of both, generated expressions with `WITH` exceptions, and lists of
two to four licences. Three seeds of about 20,000 declarations gave 119,028
comparisons that agreed, 1,860 declined and none that differed. Rust declines
names outside ASCII and expressions too large for its parser limits.

The first run differed on 19. Trivy looks up a name such as
`gpl 2 with classpath exception` inside a longer expression only when `WITH` is
uppercase. The port ignored case, which also affected image scans.

## Business Source licence names

The `installed` metric on two pinned source snapshots was not the only
reason they needed Trivy. `nyc` has three JavaScript files under
`node_modules` but also 16 unpaired `package.json` files. `brakeman` has
only placeholders and a README under `vendor`, plus three unpaired Gemfiles
and an unpaired `package.json` elsewhere. Allowing those directories alone
would not have removed a call at this revision. Both still need the
installed-directory check after the [unpaired manifest change](#unpaired-source-manifests).

For `outline`, Trivy 0.77.0 keeps `Business Source License 1.1` in source
findings but writes `Business-Source-License-1.1` as `license.name` in
CycloneDX. A saved recheck sees the latter. Neither is the SPDX identifier
`BUSL-1.1`. Rust now accepts these standalone names for versions 1.0 and 1.1
with unknown category and severity. At that point a mix with another licence or
an expression containing one of these names still fell back. [The Yarn 4 fixture](ecosystems.py) compares
both reports and the normalized inventory with Trivy, then rechecks both
producers' outputs. Adding the Yarn licence exposed a report ordering
difference: Rust emitted the Yarn row before Composer and npm because its
manifest came first by path. Trivy orders licence results by application
type, then path, on both source and saved checks. Rust now applies that
order to licence rows only.

On `outline` at `805537b0`, `scan` and source `sbom` stopped invoking
`trivy fs` and `trivy convert`. Independent OSV extraction still ran twice
and once respectively. The 101 scan findings and both commands' JSON and
SARIF matched main `7a0de7d` and forced Trivy byte for byte. All four
inventories matched after normalizing producer, timestamp, serial number,
references and ordering: 1,877 libraries, one application and 3,535 edges.
Eight reachable packages have no dependency row because Trivy drops their
unresolved keys. At that point saved rechecks still used Trivy. See
[rechecks with omitted dependency rows](#rechecks-with-omitted-dependency-rows).

On the 35-snapshot [development panel](#reference-file-coverage), 16 instead
of 15 snapshots skipped both Trivy calls for `scan` and source `sbom`. The
harness put test Python on `PATH`, so both Flask snapshots still triggered
the local-cache guard. Of 210 report pairs, 207 matched byte for byte. Only
`marked`'s forced scan and the two rechecks of that inventory changed. Both
builds reproduced both originals on replay, with the same fingerprints and
only the [known path and remediation variation](#duplicate-npm-installations).
All 20 ordinary `marked` scan replays matched.

A separate synthetic tree used each spelling of each version and the SPDX
ID in npm, Yarn, Composer and Maven projects. All 20 licence findings matched
in order on source and saved checks, and both commands produced the same
normalized inventories as forced Trivy.

Five alternating-order pairs per command and pinned snapshot, medians on
Linux arm64, main → candidate. Each command ran with `--offline --metrics`,
read-only snapshots and no call tracing in a fresh container limited to two
CPUs and 3 GiB. Each snapshot had one synthetic commit, not full history.
Wall and CPU exclude container startup and fixture setup. CPU includes
children. RSS is the largest process peak; cgroup peak includes fixture
setup, the harness and charged cache. All 60 runs were complete and matched
the baseline reports. We discarded a pilot that counted Git setup in CPU.

| Snapshot | Command | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | --- | ---: | ---: | ---: | ---: |
| outline | `sbom` | 276.0 → 95.9 | 305.8 → 100.4 | 134.6 → 57.3 | 130.5 → 101.2 |
| outline | `scan` | 1996.8 → 2232.5 | 3193.0 → 3434.2 | 161.0 → 160.9 | 374.3 → 326.1 |
| express control | `sbom` | 12.3 → 13.6 | 11.0 → 10.0 | 19.6 → 18.7 | 24.8 → 25.0 |
| express control | `scan` | 246.2 → 257.8 | 327.0 → 271.0 | 181.4 → 181.3 | 163.8 → 163.7 |
| composer control | `sbom` | 6.9 → 7.1 | 3.0 → 3.2 | 15.1 → 14.8 | 23.8 → 23.7 |
| composer control | `scan` | 2393.4 → 2149.0 | 4475.3 → 4026.3 | 241.0 → 240.8 | 199.0 → 197.5 |

`outline` source `sbom` saved 180.1 ms median wall time, 205.4 ms CPU and
77.3 MiB peak process RSS. All five pairs were faster. The two small `sbom`
controls regressed by 1.3 and 0.2 ms. Full `scan` was noisier: the `outline`
`deps` stage fell from 451.7 to 49.3 ms but median wall time rose by 235.7 ms
and CPU by 241.2 ms. Stage times overlap and do not add up to job time.

After regressions finished, we repeated `outline` `scan` alone for 12 more
alternating-order pairs. All 24 runs were complete and matched the reports.
Median wall time fell by 88.2 ms (1609.3 → 1521.1 ms), CPU by 162.1 ms
(2547.9 → 2385.8 ms), max RSS by 0.1 MiB (160.8 → 160.7 MiB) and cgroup
peak by 22.5 MiB (343.4 → 320.9 MiB). All 12 pairs were faster. The two
batches disagree on full-scan latency, so the consistent result here is
faster inventory generation, not a general full-scan speedup.

## Dangling npm alias edges in CycloneDX

`jasmine`, `marked` and `redux` read their npm locks natively but still wrote
CycloneDX with `trivy convert`. The inventory keeps Trivy's dependency keys,
and an alias such as `string-width-cjs` or a tarball package installed as
`marked-repo` leaves a key that names no package in the file. Paikata's
writer declined on such a key; Trivy's encoder skips it, and a package whose
every key was skipped gets no entry in the dependency graph. The writer now
does the same.

The normalized CycloneDX from `trivy convert` and from Paikata matched for all
three trees: components, dependency graph, root and vulnerabilities, with
bom-refs mapped to package URLs and IDs. On the panel, no snapshot that reads
packages natively still runs `trivy convert`, and every JSON and SARIF pair
matched the previous image's except `marked`'s forced runs and the recheck of
their Trivy-made inventory. `jasmine` and `marked` keep OSV extraction for
their Git and tarball dependencies.

## Rechecks with omitted dependency rows

A package can appear as a child in CycloneDX without having a row of its
own. Both writers do this when all its dependency keys were dropped.
Trivy 0.77.0’s `pkg/sbom/io/decode.go` collects the package through the
incoming edge before it looks for outgoing edges. The saved source reader
now follows that order for npm and Yarn. It consumes only rows that exist,
without writing `dependsOn: []` or guessing a missing child. Dependency
paths and OSV still read the original graph. A missing component, orphan,
ambiguous owner, unused row or missing root or manifest row still declines.

The [npm unit test](../engine/src/deps/cyclonedx.rs) keeps a package whose
only dependency key was an alias. The [Yarn 4 fixture](ecosystems.py)
checks the exact omission, the incoming path and both writers’ reports
against forced Trivy. On the pinned `outline` snapshot both writers retained
1,877 libraries, 3,535 edges and 1,871 dependency rows. Eight reachable
libraries had no row. Rechecking either file skipped the one `trivy sbom`
call and preserved all 11 findings.

We compared eight saved files (Paikata and Trivy for `outline`, `express`,
`composer` and `redux`) and 14 variations against main `cd3bcad` and forced
Trivy. All 22 matched on JSON and SARIF bytes, fingerprints and failed
scopes. Explicit empty rows still worked. An added manifest gap kept `deps`
incomplete. Twelve unsupported or malformed cases still used Trivy,
including an extra row substituted for an omitted one, invalid or oversized
references, an omitted Composer row and noncanonical JSON.

Both writers’ normalized graphs matched on the first three snapshots.
For `redux`, the [duplicate npm rule](#duplicate-npm-installations) applied:
all Trivy package edges were present and all 17,882 npm package edges were
backed by the six locks. Five extra package edges gave one previously
parentless library a parent, removing its synthetic application edge.
Both files produced identical reports. Repeating native generation on all
four snapshots gave identical normalized graphs.

On the [35-snapshot development panel](#reference-file-coverage), saved
inventory fallbacks fell from three to two (`brakeman` and `hono`). The
same 17 rechecks reported incomplete `deps`. Across six modes per snapshot,
207 of 210 JSON and SARIF pairs matched. Only `marked`’s forced scan and
both rechecks of that scan differed. Both builds reproduced both original
variants, with the same fingerprints and only dependency paths and
remediation changing. All 21 ordinary `marked` scan replays matched.

Eight alternating-order pairs per saved file, medians on Linux arm64,
main → candidate. We ran `sbom --offline --metrics` on identical files with
read-only snapshots and no call tracing. Each invocation used a fresh
container with two CPUs and 3 GiB. Wall time excludes container startup;
CPU includes children. RSS is the largest process peak, not their sum.
Cgroup peak includes the test harness and charged cache. All 80 runs were
complete and matched the baseline reports. No source or history was read.

| Snapshot and writer | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| outline, Paikata | 90.2 → 43.1 | 112.3 → 47.3 | 122.3 → 39.0 | 65.1 → 34.7 |
| outline, Trivy | 90.4 → 44.4 | 114.9 → 48.0 | 121.9 → 39.0 | 67.3 → 34.6 |
| composer, Paikata | 4.3 → 4.2 | 3.5 → 3.8 | 16.9 → 16.0 | 10.4 → 10.5 |
| express, Paikata | 21.0 → 21.7 | 23.3 → 23.9 | 35.3 → 34.3 | 28.5 → 28.7 |
| redux, Paikata | 162.1 → 164.5 | 187.3 → 188.1 | 100.3 → 99.2 | 99.1 → 98.8 |

Both `outline` files were faster in every pair. Median savings were
46.0–47.1 ms wall, 65.0–66.9 ms CPU, 82.9–83.3 MiB peak process RSS and
30.4–32.7 MiB cgroup peak. These are two encodings of one snapshot, not
independent workloads. `express` and `redux` controls regressed by 0.7 and
2.4 ms wall respectively; `composer` used 0.3 ms more CPU. This removes one
call for eligible rechecks, not a runtime dependency.

## Saved Bun and Deno inventories

Trivy 0.77.0 decodes a `bun.lock` application as `bun` even though its
libraries use npm package URLs. In contrast, `pkg/sbom/io/decode.go` groups
unreferenced npm components by package type. The combined Trivy report calls
this group `node-pkg` with target `Node.js`. The saved reader keeps that
separation: the Bun graph supplies paths and OSV’s `deno.lock` properties
supply the file for flat packages. Neither a shared ecosystem nor a matching
name establishes a graph edge.

The reader checks the versioned flat additions in package order against the
same component encoder that wrote them. Each needs one distinct, canonical
npm property for a `deno.lock`. A duplicate owner, a package already in the
graph, missing evidence or a different representation keeps the whole file
on Trivy. This does not read a source lock, change independent OSV extraction
or make an unsupported source tree complete.

On pinned `hono`, ordinary and forced `scan` and `sbom` on main `52f890b`
and the candidate produced identical normalized CycloneDX graphs (1,334
components, 1,331 rows, 1,869 edges). Trivy still wrote all eight. Of 137
Bun packages, 45 were scoped. Two versioned npm additions came from Deno;
two versionless components and both manifest gaps remained. Rechecking
either saved input preserved 176 findings and incomplete `deps` while
avoiding one `trivy sbom` process.

We also checked 35 saved inputs and controls against main and forced Trivy.
Seven switched to Rust, four already used it and 24 stayed on Trivy. JSON,
SARIF and fingerprints matched for 34, including all newly supported cases.
The exception was a deliberately malformed graph where two Bun manifests
referenced the same library. Trivy attributed it to either manifest, changing
which file had combined evidence rather than OSV alone, including the IDs
and fingerprints. All three routes reproduced both original report pairs
exactly. This is why the reader still declines shared references. The
[Docker fixture](ecosystems.py) checks a transitive Bun path, a Deno package
with unknown directness and a separate unresolved range in one inventory.

On the [35-snapshot development panel](#reference-file-coverage), saved
inventory fallbacks fell from two to one (`brakeman`), with the same 17
incomplete `deps` scopes. Across six modes, 207 of 210 report pairs matched.
Both builds reproduced both original `marked` variants for the forced scan
and its two saved rechecks. Only dependency paths and remediation varied,
not fingerprints. All 19 ordinary scan replays matched.

We timed eight alternating-order pairs per file (128 runs) on Linux arm64.
Each `sbom --offline --metrics` ran without tracing in a fresh container
with two CPUs, 3 GiB, the same saved bytes and read-only snapshots. Wall
time excludes container startup. CPU includes children. RSS is the largest
process peak, not their sum. Cgroup peak includes the harness and charged
cache. No source or history was read. Medians, main → candidate:

| Saved input | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Bun fixture | 53.7 → 16.0 | 53.8 → 14.5 | 102.0 → 29.3 | 48.5 → 24.1 |
| Deno fixture | 50.0 → 13.6 | 49.3 → 13.8 | 101.2 → 29.0 | 44.0 → 23.9 |
| Both fixtures | 51.0 → 15.2 | 51.8 → 13.9 | 101.7 → 29.4 | 42.6 → 24.1 |
| Overlapping package, fallback | 46.7 → 49.4 | 51.0 → 51.5 | 102.3 → 102.1 | 47.9 → 41.8 |
| composer | 6.3 → 7.7 | 4.1 → 4.0 | 15.6 → 15.8 | 10.6 → 10.7 |
| express | 25.6 → 28.6 | 28.0 → 29.1 | 33.8 → 34.1 | 28.9 → 28.8 |
| redux | 227.8 → 213.7 | 259.8 → 241.5 | 99.0 → 99.2 | 98.8 → 98.8 |
| hono, incomplete `deps` | 95.4 → 39.2 | 115.6 → 45.5 | 121.0 → 40.4 | 57.8 → 35.2 |

The three complete synthetic cases saved 35.8–37.7 ms wall, 35.5–39.3 ms
CPU and 72.2–72.7 MiB peak process RSS. All 24 pairs were faster. The
fallback, `composer` and `express` medians regressed by 2.7, 1.4 and 3.0 ms
wall respectively. Paired differences went both ways on all four controls.
All reports matched main. `hono` is a partial recheck, not evidence of a
complete-scan speedup. This change removes a subprocess call, not a runtime
dependency.

## Saved Bundler prereleases

The pinned `brakeman` inventory contains five `Gemfile.lock` applications,
246 libraries and 413 edges. None of the 252 dependency rows are missing.
Three manifests contain 20 prerelease packages: one `2.0.0.alpha`, eleven
`5.2.0.beta2` and eight `3.2.9.rc2`. The other two manifests already worked
in isolation. A shared package constructor required a version the native
advisory checker could compare before it built the inventory metadata.

The saved reader now preserves the exact prerelease text, package ID and
package URL without turning a prerelease into a stable version. It still
checks the whole graph and the original JSON bytes. Trivy checks the
original file for advisories. For a validated Bundler-only file with no
licence evidence, Rust supplies the empty licence result. This changes the
fallback reason from `inventory` to `advisories` and the scanner selection
from `vuln,license` to `vuln`. It does **not** remove a process. Source
lock parsing, OSV extraction and upgrade eligibility are unchanged.

Against main `7fb77eb` and forced Trivy, all 34 saved files and controls
matched on JSON, SARIF, fingerprints and failed scopes. Seven used the
narrower fallback, five already ran in Rust and 22 kept the combined check.
These included inconsistent IDs, versions and URLs, unsupported qualifiers,
missing rows and licence evidence. The [Docker fixture](ecosystems.py)
checks the actual scanner arguments and both reports before and after adding
an MIT licence. Both saved `brakeman` inputs kept 830 findings and the
incomplete `deps` scope. The eight ordinary and forced `scan` and `sbom`
graphs across the two builds matched after normalization. On each build,
six consecutive jobs in one Linux worker matched standalone rechecks on
both report files, status and fallback reason, including a repeat of the
first file after the licence and partial-coverage controls.

The [35-snapshot development panel](#reference-file-coverage) now has no
saved rechecks declining on inventory shape. `brakeman` then still called
Trivy for advisories, until the [prerelease port](#installed-prerelease-advisories). The same 17 saved rechecks reported incomplete `deps`.
Across six modes, 207 of 210 JSON and SARIF pairs matched. Both builds
reproduced both original `marked` variants in the forced scan and its two
saved rechecks. Dependency paths and remediation varied, but fingerprints
matched. All 13 ordinary `marked` scan replays matched.

Eight alternating-order pairs per input (128 runs), medians on Linux arm64,
main → candidate. We ran `sbom --offline --metrics` without tracing on the
same saved bytes and read-only snapshots, in fresh two-CPU, 3 GiB containers.
Wall excludes container startup. CPU includes children. RSS is the largest
process peak, not their sum. Cgroup peak includes the harness and charged
cache. No source or history was read. The two single-manifest subsets and
the MIT variation retain `brakeman`’s gap marker.

| Saved input | Wall ms | CPU ms | Max RSS MiB | Cgroup peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Synthetic prerelease | 48.2 → 49.6 | 84.2 → 85.8 | 102.2 → 102.1 | 51.1 → 50.1 |
| Synthetic with MIT | 51.3 → 50.3 | 95.0 → 89.7 | 102.6 → 102.9 | 50.7 → 51.8 |
| composer | 6.3 → 7.3 | 4.0 → 4.2 | 14.1 → 14.1 | 10.1 → 9.8 |
| outline | 53.9 → 52.0 | 62.3 → 61.7 | 37.6 → 37.1 | 34.0 → 34.0 |
| brakeman, incomplete | 119.4 → 113.3 | 214.7 → 205.0 | 114.1 → 114.1 | 72.6 → 72.4 |
| With MIT, incomplete | 113.7 → 108.9 | 206.0 → 202.5 | 114.5 → 114.3 | 71.9 → 70.4 |
| 75 gems including beta, incomplete | 77.3 → 80.0 | 143.9 → 146.3 | 108.6 → 108.5 | 60.9 → 63.5 |
| 42 numeric versions, incomplete | 23.0 → 21.9 | 25.3 → 25.9 | 16.3 → 16.6 | 12.1 → 11.9 |

All timed reports matched. This is a compatibility change, not a measured
speedup. The complete prerelease fixture took 1.4 ms longer and used 1.6 ms
more CPU. `composer` regressed by 1.0 ms wall. The incomplete beta subset
regressed by 2.7 ms wall and 2.6 MiB cgroup peak. `brakeman` took 6.1 ms
less at the median with unchanged peak RSS, but paired differences ranged
from 29.8 ms slower to 32.3 ms faster. The earlier eight pairs before the
runtime change on main `c92f7a5` showed a 0.6 ms wall regression instead.

## Uppercase npm names and the package budget

`axios` and `nyc` declined on `JSONStream`: the npm reader rejected uppercase
names in v2 and v3 locks, with no recorded reason. Trivy keeps the name's case
in the package and lowercases it in the package URL and for its database
lookup; OSV-Scanner matches the advisory's spelling. The pinned OSV snapshot
has 113 npm advisories with uppercase names, including `Haraka`, `Flowise`, and
both `OpenClaw` and `Openclaw` with different advisories. The reader now
accepts them and declines two names differing only in case, which share a
package URL. [ecosystems.py](ecosystems.py) compares `Haraka` and `OpenClaw`
locks with forced Trivy and OSV-Scanner.

A saved inventory names those packages after the package URL. The forced
recheck then reports Trivy's `haraka` and OSV's `Haraka` advisories as four
findings instead of two merged ones, so that recheck stays with Trivy.

The `redux` tree has 10,139 npm and about 2,200 pnpm package records, over the
10,000-record budget. The npm reader returned before the budget check, so the
metric said `reader_npm`. The lock map, tree budget, advisory lookups and
saved-inventory library count now allow 50,000 and the metric reports
`limit`. Each lock stays within 4 MiB and the tree within 16 MiB.

Ran each `axios` and `nyc` lock alone twice natively and four times forced:
both now read natively, and reports and CycloneDX components equalled every
forced run. On the panel, packages ran without either CLI on 13 snapshots
instead of 12, `redux` included, and every JSON and SARIF pair matched the
previous image's except `marked`'s forced runs. A 49,999-package lock now
produces Paikata's own CycloneDX; one `sbom` run each, under the production
container limits with other containers running, peaked at 385 MiB of process
RSS natively and 419 MiB with Trivy.

`jasmine`, `marked` and `redux` still convert their native inventory to
CycloneDX with `trivy convert`.

## Saved inventories with manifest gaps

On the 35-snapshot panel, 22 saved-inventory rechecks used `trivy sbom`
because the native reader declined their inventories. In 14 the only
unsupported parts were ones Trivy doesn't match: `paikata:manifest:incomplete`
metadata properties, which Trivy never reads; flat npm and PyPI components
without a version, which Paikata writes for unresolved `package.json` ranges
and unpinned requirements and which Trivy's detector skips; and inventories
with no manifest at all, such as Composer or gemspec projects without a lock.
The reader now accepts these exact shapes and OSV's lookup reports the gaps,
as before. A versioned flat component other than Cargo's still uses Trivy,
because Trivy matches it.

Those 14 rechecks ran without Trivy, kept `deps` incomplete where it was, and
their JSON and SARIF equalled both the forced recheck and the previous image's.
[ecosystems.py](ecosystems.py) compares native and forced rechecks of an
inventory with a gap, version-less npm and PyPI components and a pinned
requirement, and of one with no manifest, and asserts that Trivy isn't called.

The remaining eight decline for other reasons: an npm `paikata:osv:package`
property (axios, nyc, express-jwt, vue, outline), a `bun.lock` manifest
(hono), a pnpm package with two peer sets (excalidraw) and RubyGems
prereleases such as `5.2.0.beta2` (brakeman).

## npm supplements and pnpm peer sets in saved inventories

Five of the eight remaining declined rechecks failed on shapes Trivy handles
deterministically:

- An npm `paikata:osv:package` property names a package OSV extracted and
  Trivy didn't: `JSONStream` in axios, nyc and express-jwt, and pnpm's
  platform binaries in vue. Trivy never reads these properties.
- Trivy writes `JSONStream` as the component `jsonstream` with the ID
  `JSONStream@1.3.5`, and its decoder takes the name from the component and
  the ID from the property. The reader rebuilt the ID from the lowercase name.
  It now keeps an npm ID that differs only in case, so the recheck reports
  `jsonstream` as Trivy does, beside OSV's `JSONStream`. The `Haraka` check in
  [ecosystems.py](ecosystems.py), which #187 left on Trivy, now compares
  native and forced rechecks byte for byte.
- vue and excalidraw install a package with two peer sets, such as
  `fdir@6.5.0(picomatch@4.0.4)` and `fdir@6.5.0(picomatch@4.0.7)`. A recheck
  reads both IDs from the inventory. At this revision only the recheck
  accepted vue's workspace peer, `vue@packages+vue`. See the [subsequent
  source comparison](#workspace-and-installed-directory-inventories).

On the panel all five rechecks ran without Trivy and their JSON and SARIF
equalled the forced recheck's. At that point brakeman (RubyGems prereleases),
hono ([Bun and Deno](#saved-bun-and-deno-inventories)) and outline (a
free-text licence) still used Trivy.

## Unpaired source manifests

Trivy 0.77.0 disables individual package analyzers for `fs`. Bundler and
Pub read locks, not standalone `Gemfile` or `pubspec.yaml` declarations.
The Go, Composer and Poetry analyzers consult `go.sum`, `composer.json`
and `pyproject.toml` beside the corresponding lock or module. A standalone
`package.json` outside an installed tree adds no Trivy package, but Yarn
can walk workspace directories. The first revision kept any `yarn.lock`
with an unpaired `package.json` on Trivy. See [mixed Bun trees](#mixed-bun-source-inventories)
for the narrower guard. Trivy still handles installed package metadata and
unsupported locks.

Skipping `trivy fs` does **not** make a lockless tree eligible for shared
OSV extraction. Even if the native inventory has zero rows, OSV-Scanner
still extracts the full tree. `tests/ecosystems.py` compares ordinary and
forced `scan` and `sbom`, including flat components from exact pins,
unresolved declarations, a separate resolved manifest and saved rechecks.
The mixed flat Ruby, PHP and Python inventory still needs `trivy sbom`.

With just the unpaired manifest change (`8e484af` vs `3e59d74`), both
`sbom` and `scan` went from 17 `trivy fs` calls to five on the same 35
public development snapshots. Neither ran
`trivy convert`. With the production `PATH`, no Trivy command ran on 30
inventories, 29 scans and 33 saved rechecks. These counts include partial
jobs. Completeness stayed at 18 inventories, 13 scans and 18 saved rechecks;
16, 10 and 17 respectively were complete without a Trivy command. Of the 12
changed trees only Mocha had a complete inventory and none had a complete
scan. OSV extraction counts stayed at 20 for inventories and 26 for scans.
The lockless ky, jwks and fastify trees still had 15, 33 and 52 libraries.
Putting the test Python interpreter on `PATH` adds two unrelated Flask
fallbacks on both builds, so the comparison used absolute test tool paths.

Of the 210 ordinary and forced comparisons, 207 matched JSON and SARIF
byte for byte. Both builds reproduced both `marked` variants in the forced
scan and its two saved rechecks. Only paths and remediation varied, not
fingerprints. All 28 ordinary reruns matched. Comparing the 17 original
filesystem cases against forced extraction also matched all 34 report pairs
and 17 saved rechecks. Normalized inventories matched except for the two
npm graphs below.

The five remaining filesystem calls were nyc and Brakeman (installed
directories), Vue and Excalidraw (the pnpm reader declined) and Hono
(unsupported inputs including a Bun lock). The pnpm cases changed fallback
reason, not process count. This is not a production coverage estimate.

An additional 16 synthetic cases compared ordinary and forced source
inventories and scans. These included malformed declarations, installed
and Yarn workspace controls, and a failed OSV extraction. With extraction
unavailable both paths retained eight findings and incomplete dependency
and malware scopes on a pinned npm declaration. Breaking **all** OSV calls
also left remediation incomplete on the forced path, which uses external
lookups. Both builds reproduced that distinction.

For the [duplicate npm installations](#duplicate-npm-installations) in
Axios and Mocha, ran each whole tree twice normally and eight times with
both tools forced, in each source mode. All JSON and SARIF pairs matched,
including 532 and 370 findings respectively on `scan`, and the saved
rechecks matched. Both native runs gave the same normalized graph. Every
forced package edge was in that graph and every native package edge was in
the independent nearest-installation lock oracle (3,357 edges for Axios,
2,007 for Mocha). Components and omitted rows matched. Forced Axios gave
four package graphs for `sbom` and three for `scan`; Mocha gave two each.
In eight of the 16 forced Axios runs, losing a parent edge also attached a
now-parentless library to the application. The native union kept its parent
instead. No other application attachment changed.

## Workspace and installed directory inventories

Compared with `3e59d74` on all 35 snapshots, `be07080` (before the
[Bun reader](#mixed-bun-source-inventories)) gave:

| Mode | `trivy fs` before → after | No Trivy command before → after | Complete, no Trivy before → after | Complete on both |
| --- | ---: | ---: | ---: | ---: |
| `sbom` from source | 17 → 1 | 18 → 34 | 15 → 18 | 18 |
| `scan` | 17 → 2 | 17 → 32 | 10 → 12 | 13 |
| Saved recheck | 0 → 0 | 33 → 33 | 17 → 17 | 18 |

Hono still needed filesystem extraction in both modes. Brakeman's full
scan did too. `library` still used a Trivy batch during scan and recheck.
The counts include partial results, not just complete scans. OSV still ran
20 source extractions for `sbom` and 26 for `scan`. This development panel
is not an estimate of production coverage or removal of the runtime.

The combined audit again matched 207 of 210 JSON and SARIF pairs byte for
byte. The other three were the forced `marked` scan and its two saved
rechecks. Both builds reproduced the original hashes from both sides.
Across six observed variants per build only dependency paths and remediation
varied, not fingerprints. All 26 ordinary `marked` reruns matched.

All 34 source report pairs and 17 saved rechecks matched forced extraction.
Reran the npm lock oracle above: the same stable native edge sets covered
all forced variants (five and four for Axios, two each for Mocha). In 11
of 16 forced Axios runs the missing parent also changed an application
attachment. All other normalized graphs were identical.

Beyond the [unpaired manifests](#unpaired-source-manifests), three more
trees skipped `trivy fs` in both source modes, and a fourth skipped it
only for `sbom`. Compared each against pinned Trivy 0.77.0 and
OSV-Scanner on the full tree. All eight JSON and SARIF pairs, normalized
inventories and four saved rechecks matched. No edge exception applied.

| Tree | Libraries | Scan findings | Why source extraction changed |
| --- | ---: | ---: | --- |
| nyc | 710 | 115 | The only files in `node_modules` were three `index.js` fixtures. |
| Excalidraw | 2,516 | 526 | Two pnpm locks, including a 13-importer workspace, overrides, a prerelease pin and multiple peer sets. |
| Vue | 614 | 67 | A pnpm 11 environment document, 18 project importers, default catalog, workspace links and a workspace peer. |
| Brakeman | 246 | 864 | Only placeholders and a README under `vendor`. The five Bundler locks now supply inventories and, after the [prerelease port](#installed-prerelease-advisories), full scans. |

Only nyc and Excalidraw had complete scans and inventories. On Vue the
17 environment snapshots aren't project packages. The project document
had 610 package records and 611 snapshots. An importer marks every peer
set of the same version direct, but each snapshot owns its edges. The
comparison keyed peer sets by application, PURL **and** Trivy package ID.
Workspace links were not followed. Unmatched snapshots, missing targets
and ambiguous YAML still trigger fallback. OSV extraction remains independent.

On Brakeman the first native inventory had all 252 graph rows and every
unique edge, but three rows had one child reference instead of two. Trivy
retains repeated constraints on the same gem. Preserving multiplicity rather
than using a set restored exact parity. The legacy RubyGems URL is data,
not permission to fetch it. A resolver requirement without a resolved
`bundler` spec does not create an installed package. The reader keeps
prerelease spellings unchanged. Advisory comparisons used Trivy until the
[prerelease port](#installed-prerelease-advisories).

In 28 synthetic trees both source modes matched forced reports and graphs.
Controls included real installed metadata, a vendored README with `go.mod`,
invalid and dangling workspace references, repeated gem edges and the
extraction failure above. Separate traces compared 40 reports across `sbom`,
`scan`, hosted `run`, worker and saved recheck. The workspace kept OSV and
ran no Trivy command. An installed `package.json` still forced `trivy fs`.
The prerelease tree then kept `trivy fs` for full scans and `trivy sbom` on
recheck; see the [prerelease port](#installed-prerelease-advisories).

## Mixed Bun source inventories

Hono was the last source inventory on this development panel that needed
`trivy fs`. Removing only the `bun.lock` blocker didn't suffice. Isolating
the four locks showed that npm was already supported but Yarn Classic
and pnpm also fell back. The root of a Yarn project may declare workspace
globs outside its directory. The reader rejects such declarations, so an
unpaired sibling manifest no longer blocks it. An unpaired descendant
still does. `pkg/fanal/walker/fs.go` matches `dev`, `sys` and `proc` against
the relative path, not its basename. Nested directories with these names
are traversed, not skipped. The root-level guard stays in place.

The pnpm change accepts uppercase names in ignored peer metadata, not in
resolved package IDs. The Classic reader can match quoted `a || b` and
`>= a < b` selectors by their text. It checks optional dependency blocks
but doesn't add their edges. The Bun graph uses Trivy 0.77.0's
`pkg/dependency/parser/nodejs/bun/parse.go` semantics: walk installations
before merging identical IDs. All copies contribute edges and sorted source
locations. One production copy makes that ID production, but does not make
children reached only through a dev copy production. This merge is exact,
not the npm lock exception. No workspace links or registry URLs are followed.

Compared 906 package records from Hono's text lock and 75 generated locks
against `trivy fs --scanners vuln,license --include-dev-deps`. IDs, names,
versions, package URLs, roles, dev and indirect flags, ordered edges and
line ranges matched. The generated inputs varied nested and scoped copies,
cycles, declaration groups and entry order. All 45 fixture pairs matched
forced reports and normalized graphs in both source modes, including
fallbacks for installed metadata, aliases, conflicting locks, comments,
local sources and other workspace layouts. The 50 traces across source,
bundle, worker and saved commands matched main's reports. A plain Bun tree
kept OSV extraction but no Trivy process. Installing package metadata
restored the filesystem and saved-inventory fallbacks.

Against `3e59d74`, `trivy fs` calls fell from 17 to zero for `sbom` and
17 to one for `scan` (Brakeman). No Trivy command ran for 35 inventories,
32 scans and 33 saved rechecks. Hono's scan still rechecked supplemental
packages. Its 386 findings and partial scopes stayed unchanged, so it is
not a complete-scan benchmark. Completeness stayed at 18, 13 and 18,
respectively; OSV extraction counts stayed at 20, 26 and zero. Of 210
report pairs, 207 matched byte for byte. Both images reproduced the other
three `marked` pairs (forced scan and its two rechecks); only dependency
paths and remediation varied, not fingerprints. All 17 ordinary `marked`
reruns matched.

Compared ordinary and forced output again on all 17 affected trees. All
34 source reports and 17 saved rechecks matched. Hono's normalized graph
matched exactly in both modes. The only allowed graph differences remained
in the npm source lock comparisons: six observed Axios variants per mode
and two Mocha variants per mode. All 32 reference graphs passed the lock
oracle above. Eight Axios runs also changed an application attachment.
See [Bun source timings](small-jobs.md#bun-source-timings) for complete
synthetic jobs, including the larger worker's latency regression.

## Installed prerelease advisories

Three trees on the development panel still ran Trivy after the Bun change.
`library` has `pug@2.0.0-beta11`, and `brakeman` has 20 prerelease gems. The
advisory matcher declined both. Hono's scan sent two npm packages that OSV
reads from a file Trivy doesn't to `trivy sbom`.

Rust now has [ports](../engine/src/upgrade/advisories/exact.rs) of the
go-npm-version and go-gem-version comparers pinned by Trivy 0.77.0. A Go
program called Trivy's own `IsVulnerable` for every distinct npm and
RubyGems range in the offline database: 4,572 and 1,825 ranges, with
versions derived from each range's bounds. Of 319,894 cases, 319,298
agreed, none differed and 596 were declined. The Go libraries themselves
reject the range in 75 of those. Trivy reads a rejected range as not
vulnerable; the port declines it, so the package stays on Trivy.
Another 12,000 generated constraints covered wildcards, tildes, carets,
build metadata and malformed parts: 3,808 agreed, 8,192 were declined and
none differed. Every constraint that made Go return an error or panic was
declined.

Against `8052644`, no Trivy command ran in any of the 35 inventories, scans
or saved rechecks, up from 18, 17 and 33. Completeness stayed at 18, 13 and
18; Hono and Brakeman are still partial. OSV extraction counts stayed at 20,
26 and zero. Of 210 report pairs, 207 matched byte for byte. The forced
`marked` scan and its two rechecks differed. Both outputs had already
appeared on earlier builds: forced Trivy cycles through several dependency
paths for this tree. An earlier run against `3e59d74` matched all 210. `library`, Hono and Brakeman matched forced Trivy on JSON,
SARIF and normalized graphs in both source modes.

Trivy remains the fallback. A saved inventory with a prerelease gem and
licence evidence still runs `trivy sbom`. So do Seal Security builds and
constraints outside the grammar. Other ecosystems followed in
[exact version matching](#exact-version-matching). See the
[timings](small-jobs.md#installed-prerelease-timings).

## Exact version matching

On `70451c5`, a version the matcher declined, such as `1.0.0-beta01`, sent 11 of the 84
scans on the two guiding panels and 31 of their saved rechecks to `trivy sbom`,
counting packages only OSV-Scanner found. Every ecosystem now uses a
[port](../engine/src/upgrade/advisories/exact.rs) of the comparer Trivy 0.77.0
uses, and the earlier approximate matcher is gone.

A Go program called Trivy's own comparers on all 33,189 distinct advisory
entries in the offline database, with versions derived from each entry's
bounds. Of 2,639,742 cases:

| Ecosystem | Agreed | Declined | Version not read | Differed |
| --- | ---: | ---: | ---: | ---: |
| Maven | 915,637 | 0 | 0 | 0 |
| Composer | 568,819 | 325 | 0 | 0 |
| Go | 367,966 | 1 | 31,229 | 0 |
| PyPI | 276,048 | 0 | 20,754 | 0 |
| npm | 122,757 | 0 | 98,508 | 0 |
| Cargo | 63,938 | 0 | 5,702 | 0 |
| NuGet | 63,869 | 0 | 5,472 | 0 |
| RubyGems | 62,934 | 2 | 23,846 | 0 |
| Hex | 7,547 | 0 | 678 | 0 |
| Swift | 3,253 | 0 | 0 | 0 |
| Pub | 414 | 0 | 43 | 0 |

Packages in the declined and unread columns stay on Trivy. The derived versions
include malformed ones, so these shares don't describe real packages. Every case the
earlier matcher answered is still answered. The database doesn't use Python
wildcards, `~=` or `===`, or Maven bracket ranges, so the ports decline them.

Jobs without a Trivy command, on the guiding panels and on a new
[panel of 42](#fallbacks-on-unseen-repositories) that was first run on the
finished code and guided none of it:

| Mode | Two guiding panels (84) | Unseen panel (42) |
| --- | ---: | ---: |
| `sbom` | 40 → 42 | 18 → 19 |
| `scan` | 30 → 39 | 18 → 19 |
| Saved recheck | 49 → 78 | 24 → 35 |

The gain on unseen repositories is in saved rechecks. Only one more scan is
free of Trivy. On three others the second Trivy command is gone, but `trivy fs` still
reads their packages. All 756 jobs matched `70451c5`, and forced Trivy, on JSON and SARIF.
Complete scans stayed at 38 of 84 and 11 of 42.

[check_recheck_gaps](ecosystems.py) found an error the panels missed: with
packages from several ecosystems, native findings were grouped by ecosystem
while Trivy sorts its results by target. The matcher now sorts them the same
way. A saved inventory stays on Trivy when it has more than 12 results and
several without a target, because Go's sort doesn't keep the order of equal
targets there.

The remaining rechecks on Trivy have a lock type the reader doesn't support, a
missing or shared reference, or a package form it doesn't cover. See the
[timings](small-jobs.md#exact-version-timings).

## Fallbacks on unseen repositories

The 35 development snapshots ran without Trivy, but they had shaped every
reader. A first panel of 42 public repositories used a fixed rule: for 14
languages, the three most-starred active projects under 40 MB with a
dependency file, excluding any named in this repository. On `a946d35`, only 6
of 42 scans ran without Trivy. Reports still matched forced Trivy in all 126
pairs.

That panel guided the Cargo, Swift, Elixir, Pub, licence and flat-package
changes. A second panel, chosen by the same rule with no overlap, was first run
on the finished code and guided none of it. Jobs without a Trivy command:

| Mode | Guiding panel | Unseen panel |
| --- | ---: | ---: |
| `sbom` | 13 → 22 | 13 → 18 |
| `scan` | 6 → 16 | 5 → 10 |
| Saved recheck | 17 → 30 | 13 → 19 |

The unseen column is the better estimate for new repositories, and neither is
a production rate. On both panels all 252 jobs, ordinary and forced, matched
the earlier build on exit status, incomplete scopes, library counts, JSON and
SARIF. Complete scans stayed at 17 and 18 of 42. Symlinks were not copied. The
saved rechecks read the inventory of the forced scan.

After merging `bab5715`, three jobs on the unseen panel differed: both `jadx`
scans and one Seal scan. On a busy host, Opengrep reached its time limit on
`SmaliTokenMaker.java` or `PreferenceUtil.kt` and the report recorded
`source_analysis_limit_reached`. With less CPU, `bab5715` alone produced the
same two reports byte for byte. Findings didn't change. The other 711 of 714
jobs on the three panels matched, and complete scans were 19 of 42 on both.

The first build of the Swift and Elixir readers returned no Trivy advisories:
the database lookup skipped bucket names it didn't know. OSV reported the same
vulnerabilities, so counts matched and only the report hashes differed. An
unknown bucket now fails the lookup, and
[check_native_locks](ecosystems.py) requires the native matcher itself to
report each ecosystem.

Go programs using Trivy's own packages served as oracles:

| Rule | Agreed | Declined | Differed |
| --- | ---: | ---: | ---: |
| Cargo, Pub, Hex and Swift advisory ranges | 75,400 | 38,098 | 0 |
| `Cargo.toml` requirements | 66,027 | 32,679 | 0 |

The ranges cover 1,169 distinct advisories with derived versions, plus 60,000
generated pairs. The 78 added licence IDs are those Trivy keeps unchanged as
SPDX IDs, with its category and severity.

The most common remaining causes on the unseen panel are packages only OSV
finds with an ecosystem or version the matcher doesn't cover (9 scans),
configuration files the native checks decline (9) and lock features across
eleven formats.
See the [timings](small-jobs.md#lock-reader-timings).

## Configuration files on unseen repositories

On `7fa8398`, configuration files sent 21 of the 84 scans above to Trivy. Four
causes covered most of them: shell syntax in `RUN`, JSON that was large or
invalid, YAML with custom tags, templates or invalid UTF-8, and `.tar` or
`.tar.gz` files that might hold a Helm chart. Both panels guided the changes. A new panel
of 42, chosen by the same rule with no overlap, was first run on the finished
code and guided none of it.

| Jobs | Two guiding panels (84) | Unseen panel (42) |
| --- | ---: | ---: |
| Scans needing Trivy for configuration | 21 → 6 | 12 → 5 |
| Scans without a Trivy command | 26 → 30 | 19 → 20 |

Most of these scans still need Trivy for their packages, so few become free of
it. Complete scans didn't change: 38 of 84 and 17 of 42.

Four of the 756 jobs differed from `7fa8398`. One forced `jadx` scan on the
baseline differed from the other three `jadx` scan reports. The other three
jobs are the forced scan of `tashfeenahmed/freellmapi` and the two rechecks of
its inventory. Its npm lock has
[duplicate installations](#duplicate-npm-installations): ten forced scans on
`7fa8398` alone gave the same two reports five times each, differing in
dependency paths. For either inventory, both builds return the same recheck
report, but only one can be read without Trivy, so that count went from 28 to
27 of 42.

The shell reader was compared with Trivy's own `sh.parse_commands`:

| Commands | Agreed | Declined | Rejected by both | Differed |
| --- | ---: | ---: | ---: | ---: |
| Public `RUN` lines | 1,004 | 2 | 46 | 0 |
| Mutations of them | 26,338 | 147 | 15,140 | 0 |
| Generated | 29,127 | 27,796 | 87,303 | 0 |

The earlier tokenizer accepted 881 of the 1,006 public commands Trivy can
parse. An earlier run found two errors, now covered by
`shell_calls_follow_trivy`: `!(` starts an extended pattern, and inside
`$( )` a `#` right after a closing quote starts a comment.

Each of 422 distinct Dockerfiles and 738 YAML or JSON files was also scanned
alone. JSON and SARIF matched forced Trivy for all 1,160. Trivy still read 69
Dockerfiles, 44 of them with heredocs, mostly from BuildKit's tests, and one
Kubernetes file with octal modes such as `0440`.

Saved rechecks now name the part of the inventory that needs Trivy. Of the 34
on the guiding panels, 16 stop at a package's version, licence or property, 15
at packages only OSV found and 3 at a lock type.
See the [timings](small-jobs.md#configuration-fallback-timings).

## Helm charts on unseen repositories

**On 42 held-out Helm repositories, scans that never run Trivy rose from 0 to
5.** All five are complete scans. All 252 jobs, forced Trivy included, gave the
same reports as the previous build, and 31 scans were complete on both.

The gain comes from [charts that Helm can't load](../README.md#helm-charts),
not from rendering. Their dependencies aren't in the repository, so Trivy
skips the chart and only checks the raw files. The other 37 repositories still
use Trivy for configuration: 35 have a chart or other input that Rust leaves
to it, and two have a file Rust can't check.

The development and held-out sets each contain 42 repositories from the
`helm-chart` GitHub topic with a `Chart.yaml`. Selection alternated by zero-based
rank, even for development and odd for measurement, descending by stars. The
first search (`stars:>30`) yielded 66 eligible snapshots. The other 18 came
from `stars:11..30`. Both searches excluded forks and archives, required
`size:<40000 pushed:>2026-01-01` and excluded earlier panels. Each snapshot
contains regular files and a synthetic commit, not full history. An earlier
build with only a simpler renderer ran on 39 of the held-out repositories and dropped
Trivy on none. No rule was chosen from the held-out results.

On the development set, 4 of 42 scans stopped using Trivy, three of them
complete. All 252 jobs matched after the baseline for `ory-k8s`, which had hit
Trivy's time limit (below), was repeated on a quieter machine. A separate scan
of all 84 snapshots found identical normalized CycloneDX inventories. In eight repositories every chart lacks a dependency. The other four
still need Trivy, either to review manifests or for files outside their charts,
such as Azure Terraform.

An empty Trivy result isn't proof that a chart was skipped, so Rust checks the
declared dependencies itself. These comparisons back that up:

| Input | Compared with | Result |
| --- | --- | --- |
| 246 dependency layouts | forced Trivy | identical reports, 124 without Trivy, 40 of those with findings |
| 94 single charts | forced Trivy | identical reports, 38 without Trivy |
| 43,202 real and mutated YAML files | Go's decoders | none wrongly skipped |

The mutations also exposed two errors in the existing YAML classification: it
missed line breaks that only Go's reader recognizes, and it accepted block
scalars at the root of a document that Go rejects. Both now go to Trivy.

The panels also exposed an older error, now fixed. Trivy stops after 5 minutes
unless told otherwise, and Paikata didn't pass its own limit. When the time ran
out while Trivy was scanning charts, it skipped the rest. If Helm was the last
of its scanners, whose order is random, it still exited 0. One forced scan of
`ory-k8s` on a busy machine reported 12,163 of 23,743 findings as a complete
scan. With `trivy config --timeout 12s`, the same repository gave exit 0 with
8,027 of 23,718 configuration findings and 1,081 charts skipped at the
deadline. That happened in two of six such runs; the other four failed openly.
Paikata's own limit now ends Trivy first, which marks the scope incomplete.

## Rendering Helm templates in Rust

**On 42 unseen Helm repositories, scans that never run Trivy only rose from 1
to 2.** The new one is a complete scan with 79 findings. Trivy runs across the
42 scans fell from 84 to 65, mostly because fewer need its separate manifest
review (40 → 24). All 252 jobs, forced Trivy included, gave the same reports as
`2a0fbfe`, and 33 scans were complete on both.

| Repositories | Scans without Trivy | Complete ones | Matching jobs |
| --- | ---: | ---: | ---: |
| Development (42) | 4 → 10 | 3 → 7 | 252 of 252 |
| Held out for the [previous batch](#helm-charts-on-unseen-repositories) (42) | 5 → 8 | 5 → 8 | 252 of 252 |
| Unseen (42) | 1 → 2 | 0 → 1 | 252 of 252 |

The [renderer](../README.md#helm-charts) was written against the development
set, so only the last row estimates new repositories. Those come from the
`helm-charts` GitHub topic, have more than 10 stars and appear in no earlier
panel. They were first scanned with the finished code.

Rust drops Trivy's configuration check only when it can settle every chart in
the repository. Of the 40 unseen repositories that still use Trivy, 22 have
three or more top-level charts, and one has 63. A text search found random
values in 19 of the 40, `lookup` in 17, dependencies that aren't included in
16, `.Files` in 14 and schemas in 12. These are possible causes, not proven
ones. In 30, at least one chart has none of them.

A Go program using Trivy's Helm checked the final renderer:

| Charts | Total | Rust decided | Wrong |
| --- | ---: | ---: | ---: |
| Unpacked development charts | 139 | 75 | 0 |
| Mutations of them | 12,000 | 3,829 | 0 |
| Generated templates, type-correct | 60,000 | 14,698 | 0 |
| Generated templates, random | 30,000 | 8,624 | 0 |
| Generated map keys | 40,000 | 21,387 | 0 |
| Generated `Chart.yaml` metadata | 30,000 | 7,242 | 0 |

"Decided" means that Rust rendered the same manifests as Helm, or that both
rejected the chart. Everything else goes to Trivy. Earlier rounds found errors
in `dig`, YAML key order and numbers with underscores. Planted bugs check the
comparison itself: it caught seven of eight, and the eighth, a wrong key order,
only after the map key charts were added.

Comparing rendered text isn't enough. Whole scans of synthetic charts found
three more errors in how the renderer was connected: a chart named `Y`, plain
manifests inside charts that skipped the raw checks, and equal manifests in one
template that were counted twice. On the final code, 500 random layouts and the
340 synthetic charts above gave the same reports as forced Trivy, 365 of them
without its configuration check.

Normalized CycloneDX inventories matched on all 126 Helm repositories above.

On the 35 snapshots, 207 of 210 jobs matched. The other three are the forced
scan of `marked` and the two rechecks of its inventory. Trivy's report for it
varies: 23 builds, including these two, gave six different ones, while Paikata's
own scan never changed.

Scanning rendered files in place of the originals shifted two secret findings
in Docker Compose by one line, so only the Kubernetes checks see the rendered
text. See the [timings](small-jobs.md#helm-template-rendering).

## Skipped Helm charts and manifest reviews

On **42 unseen repositories**, 16 of the 31 scans that `96f7771` called
complete had skipped at least one chart. The candidate reported 253 failed
charts (20 archives) in 23 repositories. Five of those repositories already
had an incomplete IaC scope. All 126 ordinary jobs matched forced Trivy,
including the chart paths. The new signal changes coverage, not findings.

| Ordinary source scans | Unseen 42, before → after | Earlier 210, before → after |
| --- | ---: | ---: |
| Complete | 31 → 15 | 152 → 81 |
| Without Trivy, including incomplete scans | 11 → 12 | 48 → 52 |
| Without Trivy, among scans complete on both builds | 6 → 7 | 22 → 26 |
| Trivy invocations | 52 → 40 | 302 → 259 |
| Of which `config` | 29 → 28 | 150 → 143 |
| Of which `manifests` | 21 → 10 | 112 → 76 |

Only `quickwit-oss/helm-charts` stopped starting Trivy on the unseen panel.
Four more complete scans avoided a manifest review but still ran `config`.
See [paired timings](small-jobs.md#skipped-chart-and-manifest-review-timings).
On the five earlier Helm panels, 106 repositories had 501 failed charts
(61 archives). Seven already had incomplete IaC coverage. The 71 newly
incomplete scans include four with no findings and no Trivy invocation.
Neither an empty report nor avoiding Trivy proves a chart was checked.

The unseen set used pinned public GitHub repositories with the `helm-charts`
topic, more than ten stars and a `Chart.yaml`, excluding forks, archived
repositories and earlier panels. Each offline scan used one local commit
of regular files, without symlinks or earlier history. Each repository had
six jobs: source scan, source SBOM and recheck of the forced scan's inventory,
each ordinary and forced. PATH wrappers recorded actual tool calls, not
fallback reason counts. Against `96f7771`, 206/252 unseen and 1,048/1,260
earlier JSON and SARIF pairs matched byte for byte. The other 46 and 212
matched after removing only the new chart issues and, where newly needed,
the IaC diagnostic and scope change. All 756 ordinary/forced pairs on the
candidate matched without those removals.

All 42 unseen normalized CycloneDX graphs matched, keeping component content,
installation evidence, ownership, edge multiplicity and missing versus empty
rows. The identity-based checker rejected duplicate packages in both builds
of `pxkundu/DevSecOps-Bootcamp`. A separate rooted-tree comparison consumed
each of the 218 nodes and rows once, including duplicate children, and
compared the 30 unlinked components separately. On the earlier sets 209/210
graphs matched. The remaining [two `chalk` graphs](#independent-charts-and-npm-installation-paths)
recurred on both builds of `BigBitBusInc/kubernetes-automation-toolkit`:
`ansi-styles` 4.2.1 versus 4.3.0 appeared 11/5 times before and 8/8 after
in 16 further runs per build. There was no third graph.

All 35 standard snapshots still avoided Trivy on ordinary scans. All 35
graphs and 207/210 report pairs matched. Only `marked`'s forced scan and its
two rechecks differed. Both builds reproduced both sets of hashes in 20
forced replays each. Only dependency paths and remediation advice varied.

The development probe traced discovery, rendering, raw checks and review.
Configuration alone kept 131 of 210 scans on Trivy. Five repositories had
CRDs over 1 MiB, each with another blocker. Raising the YAML budgets in the
probe cleared the last blocker in just one repository, `agabani/tor-operator`,
with a 3,148,940-byte YAML file. Raising only the YAML limit to 4 MiB was
enough there. The aggregate byte and parser event limits are unchanged.
The other three newly Trivy-free scans had declined rendered Deployments.

On 102 synthetic workload manifests with nullable fields, including private
user namespaces, ordinary and forced scans matched byte for byte (1,683
findings). A second comparison covered 13 charts using `split`, `urlParse`,
`fromYamlArray` and version constraints (221 findings). Neither ordinary
scan used Trivy. Invalid constraints stayed with Helm. A missing dependency
failed coverage even when disabled; a vendored, disabled dependency with
a failing template didn't. These are compatibility tests, not independent
accuracy measurements.

## Independent charts and npm installation paths

On 42 **new repositories**, scans avoiding Trivy rose from 5 to 8. Of the 33
complete scans on both builds, 4 → 6 avoided it. All 252 jobs matched
`977d228` and the intermediate kinds/functions build. These public GitHub
repositories had the `helm-charts` topic, more than 10 stars, at least one
`Chart.yaml` and no overlap with the earlier panels. The scans ran offline
on pinned archives with one local commit, without symlinks or prior history.

| Unseen set, ordinary scans | `977d228` | Kinds and functions | Combined |
| --- | ---: | ---: | ---: |
| Trivy invocations | 62 | 56 | 56 |
| Of which `config` | 36 | 32 | 32 |
| Charts excluded from remaining `config` runs | 0 | 0 | 21 |

The earlier changes account for all three newly Trivy-free scans. Supporting
some generated values and splitting charts didn't eliminate another process.
Six mixed repositories sent fewer charts to Trivy, four of them complete.
Exclusions count `Chart.yaml` paths in actual `--skip-files` arguments,
not how many charts Trivy would have successfully rendered. See the
[paired timings](small-jobs.md#independent-chart-timings), including one
mixed scan that got slower.

On the four earlier Helm sets (168 repositories), scans avoiding Trivy
rose from 23 to 40 against `977d228`. Complete scans stayed at 119; 18 → 34
were both complete and Trivy-free. The intermediate kinds/functions build
already avoided Trivy on the same number of scans. The additional chart work
excluded 119 `Chart.yaml` files across 37 scans that still ran `trivy config`.
Across the whole change, configuration runs fell from 138 to 118, manifest
reviews rose from 92 to 93, and total Trivy invocations fell from 265 to 246.
The 35 standard snapshots still avoided Trivy in all 35 ordinary scans.

Of 1,218 jobs on those 203 snapshots, 1,213 matched `977d228` on exit,
failed scopes, finding and library counts, and byte-identical JSON and SARIF.
Only the ordinary source scan of `k8s-stuff/helm-framework` and the four
source and recheck jobs on `marked` differed. The panel rechecks use the
inventory from the forced source scan. An earlier comparison also saw a
variable `KSV-01010` ConfigMap finding on `zopdev/helm-charts` (6,093 or
6,094 findings on both builds); the final comparison matched.

Normalized offline CycloneDX graphs matched on 244 of 245 repositories,
including every library, application, edge and edge multiplicity, after
accounting for the new npm properties. An independent walk from declared
roots through the nearest installed copies verified all 373 paths in ten
locks. The one difference was `BigBitBusInc/kubernetes-automation-toolkit`.
Both images used Trivy for its v1 lock. Two copies of `chalk@4.1.0` resolve
`ansi-styles` to `4.2.1` and `4.3.0`. When Trivy chose `4.2.1`, `4.3.0`
attached to the application instead of `chalk`. In 16 further runs per
build, `977d228` produced the `4.3.0` and `4.2.1` graphs 7 and 9 times;
`7019936` produced them 10 and 6 times. There was no third graph.

On `k8s-stuff/helm-framework`, the earlier [Kubernetes and Helm comparison](#kubernetes-kinds-and-more-helm-functions-on-unseen-repositories)
exposed a path that spliced different installations of `fdir` together.
The copy under `@semantic-release/github` resolves `picomatch@4.0.5`, not
`4.0.3`. The path to `4.0.3` starts at `semantic-release@24.2.9` and goes
through `@semantic-release/npm`, `npm`, `node-gyp` and `tinyglobby@0.2.15`.
The new build used that path in an ordinary scan and five forced scans, and
in each saved-inventory recheck. The source scan kept 593 findings and the
recheck kept 568. Against `977d228` only two `picomatch` findings changed:
the path and the advice, including the same text in the SARIF message.

On `marked`, ten ordinary-scan findings now trace back to
`@semantic-release/npm@13.1.5`: eight for `brace-expansion@5.0.4` and two
for `picomatch@4.0.3`. Rechecking that inventory gives the same correction.
Forced inventories can still omit the edge needed to prove the path. In
that case the advice names no parent. The first implementation also
withheld valid `mocha` advice for `ansi-regex` on `express-jwt`'s v1 lock.
The final build leaves v1 alone and matched the original source and saved
reports, both ordinary and forced.

Seven chart layouts matched forced Trivy byte for byte in JSON and SARIF.
One ran without `trivy config`. In a mixed tree the skip list named all 40
files of eight supported charts and none of nine unsupported charts. A
nonliteral helper name, a Dockerfile that had to stay with the other
Dockerfiles, or an unsupported raw manifest each put one chart back. Nested
charts and Terraform inside a chart kept every chart with Trivy. These are
synthetic checks, not measurements of how often real charts qualify.

## Kubernetes kinds and more Helm functions on unseen repositories

**On 42 new unseen Helm repositories, scans that never run Trivy rose from 3 to
8**, seven of them complete. The [renderer](#rendering-helm-templates-in-rust)
alone had taken them from 1 to 3. Trivy runs across the 42 scans fell from 79 to
72. The same 24 scans were complete on all three builds.

Two changes account for this. Rust no longer needs a schema for
[Kubernetes kinds that no check names](small-jobs.md#kubernetes-kinds-without-a-schema),
such as custom resources, and it renders 19 more Helm functions, including
`merge`, `keys`, `substr`, `regexFind` and `sortAlpha`.

| Repositories | `2a0fbfe` | Renderer | This change | Matching jobs |
| --- | ---: | ---: | ---: | ---: |
| Development (42) | 4 | 10 | 12 | 252 of 252 |
| Held out for the [skipped charts](#helm-charts-on-unseen-repositories) (42) | 5 | 8 | 13 | 252 of 252 |
| Unseen for the renderer (42) | 1 | 2 | 7 | 252 of 252 |
| Unseen (42) | 1 | 3 | 8 | 252 of 252 |

The middle columns count scans that never run Trivy. Only the last row estimates
new repositories. They come from the `helm-chart` and `helm` GitHub topics, have
more than 10 stars, appear in no earlier panel and were first scanned with the
finished code. The last column compares JSON and SARIF with `2a0fbfe`, including
scans forced through Trivy. All 252 jobs on the unseen set also matched the
renderer build (`08f77ac`, merged as `977d228`). On the 35 standard snapshots,
all 210 jobs matched `2a0fbfe`, including the forced runs. As before, `marked`'s
native and forced reports differed from each other. Normalized CycloneDX graphs
from `sbom --offline` matched the renderer build on all 168 Helm repositories.

Of the 34 unseen repositories that still use Trivy, 33 need its configuration
check. See [timings for the five that stopped using Trivy](small-jobs.md#kubernetes-kinds-and-helm-function-timings).

**Before the [npm path fix](#independent-charts-and-npm-installation-paths)**,
one native scan differed from its forced scan on every build, for
`k8s-stuff/helm-framework`. Its npm lock installs the same `picomatch` and `fdir`
versions more than once, and Trivy keeps the edges of one copy at random: over ten
forced scans it gave two different dependency paths, four and six times. Rust
always gave the same one. The findings were the same, but that path went
through a copy of `fdir` that used a fixed `picomatch`, so the upgrade advice
named the wrong parent.

**Checks against Trivy and Helm:**

| Input | Total | Rust decided | Wrong |
| --- | ---: | ---: | ---: |
| Manifests from public repositories | 2,159 | 1,610 | 0 |
| Generated manifests | 4,000 | 1,376 | 0 |
| Generated charts with the new functions | 12,000 | 2,664 | 0 |
| Hand-written `merge` and `keys` charts | 66 | 62 | 0 |

A chart whose `annotations` isn't a map of strings was the one error found on the
way: Helm skips the whole chart, but Rust had kept scanning it. All 18 bugs planted
in the new functions were caught, as were all four safety conditions removed from
the manifest checks. The 340 synthetic charts and 400 random layouts gave the same
reports as forced Trivy, 345 of them without its configuration check.

## Ansible projects on unseen repositories

**26 of 42 held-out repositories** scanned without starting Trivy, up from 3
on `052d356`. Among the 23 complete scans the change was **3 to 17**. The
same 19 scans stayed incomplete: 18 had dependency and malware gaps, four had
source gaps and one had a configuration gap (overlapping). Configuration calls
fell from 39 to 15. `ansible-lint` dropped that call but kept a package pass.
The 15 remaining configuration fallback reasons were `unhandled` (8), `mixed`
(4), `ansible` (2) and `plan` (1). These are the first reasons recorded, not
a count of every blocker. OSV extraction and lookup are independent of Trivy.

All 252 held-out jobs matched the baseline on exit status, incomplete scopes,
finding and library counts, and JSON and SARIF bytes. Neither inventory-only
jobs (40 of 42 without Trivy) nor saved rechecks (41 of 42) changed. A
separate scan of all 84 held-out and development snapshots compared normalized
CycloneDX inventories including dependency edges, plus JSON and SARIF bytes.
All matched. See [timings for the 14 complete scans that dropped Trivy](small-jobs.md#ansible-projects).

Previously an `ansible.cfg`, an include, an import or a role dependency
sent the configuration check to Trivy. The [Rust loader](../engine/src/scanners/trivy/ansible.rs)
now follows those references without running Ansible or Jinja. It can skip
Trivy's Ansible checks when no reachable task uses `s3_bucket` and Trivy's
loader can finish normally. That does not rule out other configuration or
package checks starting Trivy.

The development and held-out sets alternate by zero-based rank among the
first 84 eligible, previously unused GitHub repositories with the `ansible`
topic, ordered by stars (`stars:>100 size:<40000 pushed:>2026-01-01`, no
forks or archived projects). Even ranks guided development. Odd ranks were
reserved for measurement. These are offline snapshots with one synthetic
commit and regular files only, not a random sample of hosted jobs.

On the development set, scans without a Trivy command rose from 5 to 29,
including 3 to 21 of the 23 complete scans. Configuration calls dropped from
36 to 9. All 252 jobs matched `052d356` on exit status, incomplete scopes,
library counts and report bytes (JSON and SARIF). Each repository ran in three
modes: scan, inventory and saved recheck, each also with Trivy forced.

On the 317 earlier repositories, scans without Trivy rose from 269 to 270
(114 to 116 of 133 complete scans). `mac-dev-playbook` and
`ansible-collection-hardening` no longer start Trivy. `netboot.xyz` no longer
needs its configuration pass but still needs its package pass. `quarkdown`
now starts Trivy because Rust can't parse a YAML list in a test fixture. It
was already incomplete for unrelated checks. The same regression appears
among the 20 controls with links retained, where 18 rather than 19 avoid
Trivy. All 120 control jobs matched the baseline.

Of the 1,902 earlier-panel jobs, 1,899 matched `052d356`. The exceptions were
`freellmapi`'s forced scan and both rechecks using its forced inventory. Its
ordinary scan was unchanged. For `marked` and `freellmapi`, [duplicate npm
installations](#duplicate-npm-installations) still make forced and ordinary
reports differ. On **each** build, 12 forced scans produced five reports for
`marked` and two for `freellmapi`; four ordinary scans produced one per input.
Only dependency evidence and, for `marked`, remediation varied. Fingerprints
and order stayed identical. The seven graph differences in the 334 isolated
locks were the same seven npm source locks as before.

A separate comparison used Trivy 0.77.0's Ansible loader, not the full scanner.
The Rust check could either clear a tree or leave it to Trivy. For the generated
trees, the reference counted recursion beyond 400 calls deep or 200,000 calls
in total as a failure rather than waiting for a stack overflow.

| Input | Finished without a bucket | Of those, cleared by Rust | Bucket or loader failure | Of those, cleared by Rust |
| --- | ---: | ---: | ---: | ---: |
| 62 filtered trees from development and earlier panels | 61 | 57 | 1 | 0 |
| 30,000 generated projects | 24,489 | 12,353 | 5,511 | 0 |

The filtered trees contain candidate Ansible files up to 4 MiB each. They
include 19 trees in which Trivy found no project. The four successful loads
Rust declined were `ceph-ansible`, `ansible-plugin`, `algo` and `kubespray`.
The generated trees mix imports, roles, aliases, templates and malformed files.

A separate check compared file classification on 13,693 inputs, including
8,000 mutations. For files the Rust decoder declined, it missed no potential
playbook flagged by the Go decoder. It flagged 1,491 extra candidates. That
triggers the Rust project check, not necessarily a Trivy invocation.

In 161 standalone Ansible scans, parsed JSON and SARIF text matched a forced
Trivy run in every case on each build. The number that needed no configuration
fallback went from 0 to 44. This comparison checks the full scan, including
other configuration formats; clearing an Ansible project alone isn't enough.

An empty task exposed a coverage bug in `052d356`: Paikata reported no gap,
but Trivy failed while reading the play, even without `hosts`. The Rust check
now leaves that case to Trivy. Tests also cover an alias as the module key,
an import in a sibling playbook without `hosts`, a variable inside a Jinja
comment and a role qualified by its Galaxy collection. The generated trees
alone did not catch those cases.

## Heredocs, Ansible and small format gaps

On `c628cb8`, configuration files sent 20 of the 275 scans on seven known
panels to Trivy. Every blocking file was traced. Four repositories had heredocs
in Dockerfiles, four had Helm charts and ten had one small gap each. The other
two, syntax-highlighting samples in `bat` and an invalid build file in `jib`,
still need Trivy, as do the charts. Rust now also handles:

- heredocs, quoted flags and a byte order mark in Dockerfiles;
- trees Trivy treats as Ansible projects but whose Ansible checks have nothing
  to report, such as Java folders named `roles`;
- octal modes, `CSIDriver` and under-indented flow brackets in Kubernetes YAML;
- JSON with comments or a byte order mark that names a schema other than
  Azure's, JSON over 16 MiB, YAML tags that can't hide a key, and archives
  without a gzip header.

The parsers were compared with the Go code Trivy runs. "Differed" counts cases
where Rust gave an answer and it wasn't Trivy's:

| Input | Agreed | Declined | Rejected by both | Differed |
| --- | ---: | ---: | ---: | ---: |
| Public Dockerfiles | 412 | 7 | 88 | 0 |
| Mutated and generated Dockerfiles | 74,040 | 4,226 | 28,684 | 0 |
| Scripts, parts of them and mutations | 262,002 | 61,848 | 202,873 | 0 |
| Public Kubernetes manifests | 565 | 410 | 1 | 0 |
| Mutated Kubernetes manifests | 42,573 | 154,155 | 177,828 | 0 |

The third row uses Trivy's own `sh.parse_commands`; 23,398 of its agreements
are texts Rust proves invalid. The manifest rows leave out 454 with Secrets,
whose values Rust drops. Most declined manifests have a kind or field outside
the supported schemas.

These comparisons found errors that `c628cb8` already had, now fixed:

- A `# check=` comment after the first instruction crashes Trivy, which leaves
  a reported gap. Rust read the file as if nothing had happened.
- Trivy rejects Kubernetes YAML with a tab in the indentation or after a `-`,
  and flow items such as `[:"*"]`. Rust accepted 16 of 75,982 manifests in one
  run that Trivy rejects.

Each case below was also scanned alone. JSON and SARIF matched forced Trivy for
all 1,603:

| Cases | Without Trivy on `c628cb8` | Now |
| --- | ---: | ---: |
| 509 public Dockerfiles | 433 | 487 |
| 699 generated heredoc Dockerfiles | 0 | 629 |
| 248 Kubernetes, tagged or `$schema` files | 198 | 207 |
| 147 small trees with Ansible-like folders | 0 | 103 |

Of the 22 public Dockerfiles left, 5 use a custom `escape` and 2 `ONBUILD`. The
rest use shell or value forms outside the evaluator.

The check that a file is harmless, or could hold Ansible plays, was compared
with the Go decoder on 12,749 files: 4,749 from the known panels and the cases
above, and 8,000 mutations. Rust never called a file harmless, free of plays or
reviewed when Go didn't. It was more cautious on 1,373, of which 89 weren't
mutations.

Whole jobs were then compared with `c628cb8` (inventory, scan and saved recheck,
each also with Trivy forced). The last panel is 42 repositories with the topics
kubernetes, docker, ansible, devops, self-hosted and homelab, chosen by rule and
not opened until the code was finished:

| Scans without Trivy | `c628cb8` | Now |
| --- | ---: | ---: |
| 42 unseen infrastructure repositories | 16 | 17 |
| 275 on the seven known panels, which shaped this work | 240 | 252 |

On unseen repositories the gain is therefore small. All 252 jobs of the unseen
panel match `c628cb8`, and so do 1,647 of 1,650 on the known panels. The other
three belong to `freellmapi`, whose forced Trivy report alternates between the
same two versions on older builds as well. Its scan without Trivy is unchanged.

Of the 25 unseen scans that still start Trivy, 9 do so only for packages. The
other 16 need it for configuration: 6 are real Ansible projects with includes,
role dependencies or an `ansible.cfg`, 5 have Helm charts and 5 have other files,
Terraform in two of them. Including the known panels, charts block 9
repositories.

## Maven projects on unseen repositories

On `cc69450` any POM with a parent or modules sent the package check to Trivy.
All 12 Java repositories tested during development needed it. The [reader](../engine/src/deps/maven.rs)
now follows Trivy's offline parser through both. A new panel took the 30
most-starred active Java repositories under 40 MB with a dependency file, not
used before. It was first run on the finished code and guided none of it.
Jobs without a Trivy command:

| Mode | Five earlier panels (210) | Unseen Java panel (30) |
| --- | ---: | ---: |
| `sbom` | 186 → 197 | 0 → 23 |
| `scan` | 174 → 182 | 0 → 23 |
| Saved recheck | 196 → 203 | 9 → 27 |

The Java panel says nothing about other languages. Complete scans stayed at 9
of 30; all 9 now run without Trivy. The rest have gaps that Trivy has too, such
as a version set only by a remote parent.

All 180 jobs on the unseen panel, ordinary and forced, matched `cc69450` on exit
status, incomplete scopes, library counts, JSON and SARIF. So did 1,257 of 1,260
on the earlier panels, 207 of 210 on the 35 development snapshots and all 120 on
the 20 repositories with links kept. The six others are again
`tashfeenahmed/freellmapi` and `marked`, whose forced reports [vary between
runs](#package-files-on-unseen-repositories). For `freellmapi` Trivy writes two
different inventories, and one of them needs Trivy on a recheck. Both builds
gave the same reports and fallbacks on eight saved copies.

A Go program calling Trivy's own POM parser served as the oracle for packages,
versions, licences and edges. All 327 POMs in 12 known Java repositories
matched. Of 29,467 generated POMs, a third of them damaged copies of real ones,
Rust read 22,730 and all matched. It declined the other 6,737, including 385
that Trivy failed on.

The parser oracle can't show what Trivy does with the result. An early version
skipped POMs under `src/it`, which Trivy marks as development packages, and
passed it. Paikata runs Trivy with `--include-dev-deps`, so real findings went
missing. Comparing whole jobs found that.

What still needs Trivy on the unseen panel: package files with no Rust reader (4
scans, one of which also needs a configuration review), POMs the reader declines
(2) and installed packages (1).
See the [timings](small-jobs.md#maven-timings).

## Package files on unseen repositories

On `16951c8`, package files sent 83 of 168 scans on four panels to Trivy; 16
still go. All four guided the changes, which cover every reader except Maven's.
A new panel of 42,
chosen by the [same rule](#fallbacks-on-unseen-repositories) with no overlap,
was first run on the finished code and guided none of it. Jobs without a Trivy
command:

| Mode | Four guiding panels (168) | Unseen panel (42) |
| --- | ---: | ---: |
| `sbom` | 85 → 152 | 26 → 34 |
| `scan` | 80 → 142 | 24 → 32 |
| Saved recheck | 148 → 157 | 38 → 39 |

Many of these jobs are incomplete, for reasons that didn't change. Counting
only complete scans, those without Trivy went from 27 to 62 on the guiding
panels, of 66, and from 7 to 10 on the unseen one, of 15.

All 252 jobs on the unseen panel, ordinary and forced, matched `16951c8` on
exit status, incomplete scopes, library counts, JSON and SARIF. So did 1,007 of
1,008 on the guiding panels and 207 of 210 on the 35 development snapshots. The
four others are scans or rechecks of `tashfeenahmed/freellmapi` and `marked`,
whose npm locks have [duplicate installations](#duplicate-npm-installations). In
12 forced scans of each, Trivy gave two and five reports. Their findings,
fingerprints and order were the same as in four ordinary scans, which all
agreed; only dependency paths and the remediation built on them varied.

The panels leave out symbolic links, which used to send the whole tree to
Trivy. Twenty of the guiding repositories were also run with their links kept:
all 120 jobs matched, and scans without Trivy went from 0 to 17.

Each of 334 lock files was also compared alone, on JSON, SARIF and the
normalized graph. Of these, 320 matched and 7 still use Trivy. The other 7 are
npm locks with duplicate installations: components were equal, and each package
that differed had the edges of all its copies where Trivy had one copy's.

Damaging those locks at random found what real ones didn't. The last rounds
made 4,775 variants. Trivy still read 2,899, 1,875 matched, and one differed by
the same npm rule. Earlier rounds found these errors, now covered by unit
tests:

- Trivy rejects a JSON lock with a repeated key, even in a field nothing uses.
- OSV-Scanner can't read an npm lock whose `peerDependenciesMeta` has another
  shape. Paikata called that lock complete.
- Trivy lists a package under a folder such as `node_modules1/a`. Paikata left
  it out.
- Trivy repeats the edges of a package that `uv.lock` lists twice.

What still needs Trivy on the unseen panel: Maven POMs (3 scans), package files
with no Rust reader (2), a pnpm lock, a Yarn lock, version ranges in
`Directory.Packages.props`, and configuration files (4, of which 2 also have a
package file with no reader).

The CocoaPods comparer was checked against Trivy's on 1,324 advisory ranges
with derived versions: 1,111 agreed, 213 were declined and none differed.
See the [timings](small-jobs.md#package-reader-timings).

## Native Dockerfile policies

The Rust evaluator ports each default Dockerfile policy in the pinned
`trivy-checks` from its Rego source. Regular expressions run with ASCII
classes as in Go; inputs with a vertical tab, the one class difference, use
Trivy. Policies that read shell words use a reader for the mvdan.cc/sh
constructs described in the [README](../README.md#incomplete-coverage).

Trivy evaluates every Dockerfile in a scan as one batch. `applyRule` stops at
the first input whose query fails and drops that policy's results for all of
them. Conflicting `ARG` defaults before `FROM` fail DS001's object
comprehension this way. Two BuildKit files in the corpus below do, so a
whole-corpus Trivy scan reports no DS-0001 while `main` reported 79. Paikata
now removes DS-0001 for every Dockerfile in that case and sends all
Dockerfiles to Trivy when it must read any.

Corpus: 467 files with Dockerfile-like names from pinned public Go modules
(BuildKit, Trivy, OSV-Scanner, Scalibr, the Docker CLI and others), the
panel's 8 and the 3 fixtures, plus 280 synthetic cases covering each policy,
shell form and boundary above. Each file was scanned alone, natively and with
the decoder disabled so Trivy scans everything.

| Files | Native on `main` | Native now | Reports matching forced Trivy |
| --- | ---: | ---: | ---: |
| Public corpus | 92 | 381 | 467 |
| Synthetic | | 260 | 280 |

All 641 natively evaluated files scanned together also matched. Adding one
file with conflicting `ARG` defaults removed DS-0001 from all of them
(933 to 827 findings) in both runs. The whole corpus, which includes files
Paikata leaves to Trivy, matched with every Dockerfile sent to Trivy.

Of the 86 public files still sent to Trivy at the time ([heredocs](#heredocs-ansible-and-small-format-gaps)
are native since), 52 use heredocs, 4 a custom
`escape`, 2 `ONBUILD`, 3 unsupported flag combinations and 4 the text
`ignore`; the other 21 use shell syntax or values outside the evaluator's
subset. Files Trivy reads as neither by name nor by its lenient parser,
mostly Go sources and golden files, are now inert. So is an ARM parameters
file: Trivy returns no result for it or for a template with empty
`resources`, while `resources: {}` is detected as CloudFormation.

On the [reference file coverage](#reference-file-coverage) panel the
configuration helper ran on 1 snapshot instead of 5: `excalidraw`'s
Dockerfile uses `FROM --platform`, `RUN --mount` and the word `ignore`.

## Keyword and advisory matching

Compared `e741174` with the same image build plus the Gitleaks
and [Scalibr](https://github.com/Mokto/paikata/blob/343b3ed/osv.patch) patches. Warm median job latency fell **6–9%**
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
