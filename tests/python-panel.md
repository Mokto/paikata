# Python provider: independent repository comparison

This checks compatibility with Opengrep 2.1.0, **not** whether a reported
issue is a vulnerability. There are no independent truth labels. All 45
Python policies ran; 18 produced a match somewhere in the panel. Keep the
[separate labelled tests](sast_heldout.py) for detection quality.

## Protocol and first observations

[Repository revisions](python-panel.txt) were fixed from commit metadata
before fetching any source. None of the repositories were in the existing
Paikata benchmark or development panels. Use the original relative paths
of regular `.py` and `.pyi` files from the pinned archives, not full checkouts
or history. No project code, hooks or builds run. The two panels contain
7,765 and 2,480 such files before Opengrep's default exclusions. Get reference
results for the whole panel before comparing the candidate. Keep failures
and partial matches. Do not select or replace projects based on the results.

- **First observation, 15 repositories, `3bb7ede`:** 4,201 of 4,576 selected
  files finished natively. Thirteen reports matched. Two findings were
  missing (296 vs 298), and one partial parse was incorrectly treated as
  complete. The latter file was excluded from the native byte comparison,
  not from the report comparison.
- **Development rerun, same 15, `64d8a3f`:** 4,272 files (93.4%) finished
  natively, 303 fell back and one had a tool error. All 298 SAST findings
  and all 15 reports matched. These are not new independent observations.
- **First observation, five reserved repositories, `64d8a3f`:** only fetched
  after freezing the fix. 1,415 of 1,586 selected files (89.2%) finished
  natively, 170 fell back and one had a tool error. All 166 SAST findings
  and all five reports matched. No further edits went into this score.
  The three `successor` revisions are unscored. Do not fetch them for
  development. Both scored panels are now regression inputs.

All comparisons use `269808a` as the scanner still running the original Python
policies in Opengrep, with the same rules (SHA-256 of `rules.yaml`:
`ccdd85943431b878a02ba5237bb1b2e99acceaf4f0a7ff7337e73642624c4a70`).
The native example compares the file, rule and both byte offsets on files
it finishes. The CLI comparison checks complete JSON and SARIF byte for
byte, including ordering, identities, locations, failed scopes and diagnostics.
A separate local audit intercepted the actual fallback runs and compared the
sets of scanned files and (path, rule, start, end) tuples with the reference:
475 files including the two partial parses, 316 matches, no differences.
The other 148 matches came from native files (133 development, 15 reserve).
**92.3% of files finished natively, but only 31.9% of SAST findings came
from those files.** Every repository still needed Opengrep.

## Reviewed differences

- A constructor can store request data used by another method even if there
  is no explicit constructor call in the file. Defer uncertain constructor
  state instead of assuming a clean field. A setup method with the same
  body did not have equivalent propagation in the reference tool.
- Imported logging functions can match a qualified logging rule even when
  called without a receiver. Compare the imported binding as well as the
  spelled name. Local functions and unrelated imports are controls.
- Opengrep can partially parse a valid starred type argument or subscript.
  Tree-sitter accepting it does not prove equivalent coverage. Pass these
  files back to Opengrep and retain its diagnostic and any valid matches.
- Simple top-level NumPy and pandas aliases need not defer the whole file.
  Resolve them for both positive and negative checks. Shadowing, rebinding
  and ambiguous imports still defer. Dask gained 74 native files. Three
  other files now conservatively defer instead of claiming native coverage.

The [recorded controls](../engine/tests/python/panel.py) and the Python
provider's fallback tests cover these cases. An additional 1,011 local
synthetic cases exercised imports, logging, constructor state, variadic
types and aliases: 889 native comparisons, 112 fallback files and 10
reference parse errors. These were development probes, not a held-out set.

## Per-repository observations

Selected excludes ignored files. Before and after count files the native
provider finished without a reference error. Fallback gives the first
reason per file in this order: **imports or name resolution / flow or
logging / static patterns or configuration / unsupported call syntax**.
These buckets came from temporary local instrumentation, not production
telemetry. Error files are separate. Hits are reference SAST matches.

Resources are **wall seconds / CPU seconds / peak MiB**, one offline CLI
scan per image per snapshot, two CPUs, 2 GiB, shared machine, concurrent
work. CPU includes child processes. Cgroup v2 peak includes file cache,
not process RSS. Wall excludes archive download and container startup.
These are resource observations only, **not speed measurements for
complete jobs**. Every input lacks Git history. Six also have incomplete
dependency and malware scopes; two have incomplete SAST. No failed scope
was treated as clean. Memory increased on several inputs, notably the
first row. There is no throughput estimate.

| Snapshot | Selected | Before | After | Fallback | Errors | Hits | Legacy | Before | After |
| --- | ---: | ---: | ---: | --- | ---: | ---: | --- | --- | --- |
| wagtail/wagtail | 906 | 861 | 860 | 16 / 19 / 11 / 0 | 0 | 40 | 2.54 / 4.53 / 420 | 1.09 / 1.96 / 189 | 1.26 / 2.25 / 507 |
| encode/django-rest-framework | 74 | 67 | 67 | 5 / 1 / 1 / 0 | 0 | 13 | 0.54 / 0.88 / 130 | 0.33 / 0.43 / 130 | 0.39 / 0.47 / 128 |
| django-oscar/django-oscar | 481 | 464 | 464 | 0 / 16 / 1 / 0 | 0 | 10 | 1.30 / 2.30 / 140 | 0.55 / 1.08 / 174 | 0.63 / 1.15 / 178 |
| flask-admin/flask-admin | 131 | 109 | 109 | 8 / 11 / 3 / 0 | 0 | 82 | 1.18 / 1.81 / 136 | 0.89 / 1.33 / 133 | 0.89 / 1.37 / 137 |
| dpgaspar/Flask-AppBuilder | 277 | 253 | 253 | 10 / 8 / 6 / 0 | 0 | 43 | 1.04 / 1.69 / 144 | 0.90 / 1.47 / 136 | 0.79 / 1.32 / 140 |
| fastapi/fastapi | 569 | 554 | 554 | 5 / 3 / 7 / 0 | 0 | 10 | 1.01 / 1.77 / 153 | 0.60 / 0.97 / 125 | 0.62 / 1.01 / 165 |
| fastapi-users/fastapi-users | 68 | 67 | 67 | 0 / 0 / 1 / 0 | 0 | 0 | 0.38 / 0.39 / 128 | 0.12 / 0.28 / 105 | 0.12 / 0.29 / 96 |
| aio-libs/aiohttp | 90 | 78 | 78 | 8 / 4 / 0 / 0 | 0 | 4 | 0.80 / 1.39 / 154 | 0.53 / 0.81 / 132 | 0.51 / 0.83 / 134 |
| sanic-org/sanic | 213 | 186 | 186 | 7 / 15 / 5 / 0 | 0 | 18 | 0.89 / 1.41 / 134 | 0.44 / 0.60 / 118 | 0.49 / 0.64 / 122 |
| python-poetry/poetry | 193 | 165 | 165 | 23 / 3 / 2 / 0 | 0 | 1 | 0.80 / 1.37 / 134 | 0.55 / 0.87 / 382 | 0.51 / 0.78 / 125 |
| Textualize/textual | 578 | 573 | 571 | 6 / 0 / 0 / 1 | 0 | 2 | 1.94 / 3.38 / 159 | 0.56 / 0.81 / 121 | 0.61 / 0.97 / 135 |
| scrapy/scrapy | 220 | 188 | 188 | 12 / 7 / 12 / 0 | 1 | 14 | 1.16 / 2.00 / 154 | 0.68 / 1.23 / 133 | 0.73 / 1.15 / 138 |
| dask/dask | 188 | 86 | 160 | 25 / 0 / 2 / 1 | 0 | 7 | 1.86 / 3.48 / 164 | 1.81 / 3.32 / 172 | 0.99 / 1.67 / 155 |
| pyinfra-dev/pyinfra | 182 | 170 | 170 | 6 / 6 / 0 / 0 | 0 | 4 | 0.96 / 1.72 / 132 | 0.55 / 0.86 / 130 | 0.50 / 0.86 / 130 |
| celery/celery | 406 | 380 | 380 | 6 / 14 / 0 / 6 | 0 | 50 | 3.55 / 6.59 / 187 | 1.42 / 2.41 / 185 | 2.15 / 3.65 / 180 |
| django-cms/django-cms | 376 | – | 351 | 10 / 11 / 4 / 0 | 0 | 39 | 2.92 / 4.36 / 155 | – | 1.14 / 2.12 / 180 |
| pallets-eco/flask-sqlalchemy | 20 | – | 10 | 7 / 3 / 0 / 0 | 0 | 3 | 0.59 / 0.85 / 133 | – | 0.48 / 0.66 / 115 |
| litestar-org/litestar | 729 | – | 687 | 20 / 16 / 3 / 2 | 1 | 20 | 3.73 / 5.30 / 157 | – | 1.25 / 2.05 / 129 |
| locustio/locust | 114 | – | 102 | 1 / 11 / 0 / 0 | 0 | 5 | 1.60 / 2.68 / 144 | – | 1.38 / 2.39 / 132 |
| sqlalchemy/sqlalchemy | 347 | – | 265 | 21 / 56 / 1 / 4 | 0 | 99 | 10.04 / 18.26 / 212 | – | 5.62 / 10.76 / 229 |

## Follow-up: reducing fallback on the scored inputs

This is a development rerun, not a second held-out score. The table above
stays frozen at `64d8a3f`. The updated provider resolves simple SQL string
formatting, markup built from parameters or percent formatting, and log
calls with no arguments or only literal strings. It defers formatted SQL
after potentially terminating control flow. Synthetic cases showed that
Opengrep does not report a statement after both branches have returned.

| Same inputs | Native files | Native SAST matches | Fallback files including errors | Fallback matches |
| --- | ---: | ---: | ---: | ---: |
| First 15 | 4,279 | 155 | 297 | 143 |
| Former reserve | 1,417 | 22 | 169 | 144 |
| Total | 5,696 | 177 | 466 | 287 |

Nine files moved to native analysis and none moved back. They account for
15 markup, eight deserialization and six SQL matches. The deserialization
policy did not change: a separate logging call had deferred the entire
file. Native and fallback ranges matched the reference, as did all 20 JSON
and SARIF pairs. The two incomplete SAST scopes remain incomplete.

This did **not** eliminate an Opengrep launch. At two CPUs the fallback
probe recorded 25 invocations instead of 24. Celery went from 26 deferred
files in one batch to 25 in two parallel batches under the existing split
heuristic. Fewer fallback matches do not establish a speedup.

For a separate complete-job check, compare `64d8a3f` with the follow-up on
[the single-commit bundles](small-jobs.md#python-without-fallback-on-the-benchmark).
Offline warm workers, two CPUs, 2 GiB, alternating image order on a shared
machine. These are medians of six five-job batch medians per image. All jobs
completed. Startup is separate. Memory is the median worker cgroup peak
including cache / sampled anonymous maximum, not RSS.

| Bundle | Wall ms | CPU ms | SAST ms | Startup ms | Memory MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1,104 Python files, before | 592 | 1,127 | 507 | 307 | 243 / 222 |
| 1,104 Python files, after | 622 | 1,186 | 509 | 297 | 246 / 230 |
| Tiny, before | 107 | 181 | 1.4 | 312 | 184 / 164 |
| Tiny, after | 104 | 180 | 1.4 | 304 | 180 / 152 |

The 30 ms Python wall regression in short batches did not repeat in two
longer batches of 15 complete jobs per image: before 593/584 ms wall and
1,098/1,091 ms CPU, after 581/587 ms wall and 1,092/1,103 ms CPU. Both
images already finished the Python bundle without fallback. These checks
cannot measure the benefit of avoiding fallback on other workloads.

## Sizing the fallback worker pool

The scan used to choose the worker count from the entire source tree even
when native analysis finished most of it. Keep the existing parallel split
when a batch can run fewer rules. Otherwise, use one Opengrep worker for
up to 192 deferred files totalling at most 128 KiB, only if the Python
provider recorded the size of every file. Missing sizes and larger batches
keep the existing scheduling. No rules or targets are removed.

The extra launch on Celery was not a reason to remove the split. Replaying
its 25 deferred files alone on two CPUs took 757 ms wall / 1,329 ms CPU in
two concurrent batches versus 1,027 / 1,707 ms in one two-worker process
(medians of four trials). This isolated comparison is not job latency.
Running two copies of the full policy set also increased memory on several
inputs without a consistent wall-time benefit, so that variant was dropped.

Only Django REST framework, Flask-SQLAlchemy and Sanic changed worker
counts on the 20 snapshots. At two CPUs the scanner still made 25 calls;
all 466 fallback targets and 287 matches agreed with the reference, as did
all 20 JSON/SARIF pairs. Seven additional comparisons each at one and four
CPUs also matched. Sanic had incomplete dependency and malware scopes and
is excluded from job timings.

For complete jobs, package each Python-only snapshot as a synthetic
single-commit bundle, not upstream history. Compare `c91049a` with this
change using [the bundle runner](bundles.py), offline warm workers, two
CPUs and 2 GiB. Four batches of seven jobs per image in ABBA then BAAB
order on a busy shared machine; medians of batch medians. Startup is
separate. Memory is cgroup peak including cache / sampled anonymous maximum,
not RSS. Both reports were byte-identical across builds for every bundle.

| Bundle | Wall ms | CPU ms | SAST ms | Startup ms | Memory MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Django REST framework, before | 435 | 715 | 378 | 393 | 266 / 248 |
| Django REST framework, after | 358 | 649 | 303 | 415 | 250 / 217 |
| Flask-SQLAlchemy, before | 414 | 587 | 379 | 380 | 233 / 218 |
| Flask-SQLAlchemy, after | 337 | 528 | 305 | 432 | 240 / 213 |
| FastAPI Users, before | 215 | 403 | 136 | 385 | 210 / 194 |
| FastAPI Users, after | 254 | 442 | 155 | 399 | 201 / 189 |
| Tiny, before | 108 | 222 | 1.6 | 403 | 183 / 165 |
| Tiny, after | 129 | 216 | 1.6 | 362 | 176 / 150 |
| 1,104 Python files, before | 676 | 1,313 | 582 | 342 | 242 / 219 |
| 1,104 Python files, after | 667 | 1,273 | 566 | 355 | 232 / 210 |

In a repeat with two batches of 15 jobs per image, Django REST framework
went from 370 to 289 ms wall (543 to 545 ms CPU), and Flask-SQLAlchemy
from 363 to 242 ms wall (472 to 413 ms CPU). The short-batch regressions
on FastAPI Users and Tiny did not repeat: 208 to 209 ms and 136 to 135 ms
wall respectively. Tiny CPU rose from 223 to 241 ms. FastAPI Users already
ran a single fallback file; Tiny and the 1,104-file bundle needed no
fallback at all. The latter's unchanged path varied from 602 to 974 ms wall
across batches. Treat these as rough local measurements, not a general
speedup or a production capacity estimate.

## Reproduction

Run from the root with a prewarmed, read-only scanner data volume, Docker
with cgroup v2, Python 3.9+, curl and Rust. Build each image from its
pinned revision. The checkout must match the candidate provider; the
comparison example is compiled locally. Pass a **new** private output
directory each time. The script downloads only the named panel. It keeps
the snapshots and local reports there; do not upload them.

```sh
git archive 269808a | docker build -t paikata:python-legacy -
git archive 64d8a3f | docker build -t paikata:python-panel -
python3 tests/python_panel.py first /tmp/python-first "$VOLUME" paikata:python-legacy paikata:python-panel
python3 tests/python_panel.py reserve /tmp/python-reserve "$VOLUME" paikata:python-legacy paikata:python-panel
```

The runner prints the two image IDs, native/fallback/error counts, raw
range difference count on native files, mismatched report formats and
per-scan resources. It exits nonzero on disagreement or a failed command.
The JSON summary counts findings across **all** scopes, not just SAST.
The reference range files retain paths and offsets but not source text.
For the original observation use `3bb7ede` for both candidate image and
provider with the same runner. Expect the three differences above.
For the follow-up, use the updated checkout for both the provider and the
candidate image, and new output directories for each panel.
