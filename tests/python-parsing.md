# Native Python parsing

## Service and framework flow regression checks

The comparison with `00b6157` kept the same 16 development trees,
offline cache and report formats. All JSON and SARIF pairs were
byte-identical. Fourteen were partial in both runs and count only as
output regressions. For the [new service cases](../docs/sast-coverage.md#python-project-flows)
the ordinary and forced-Opengrep runs gave identical complete reports
at 1, 2 and 4 CPUs. All analysis uses the existing MIT-licensed Ruff
parser. No additional policy source or dependency was needed.

The warm check used one-commit bundles, offline with 2 CPUs and 2 GiB,
in baseline/candidate/candidate/baseline order. Wall and cgroup CPU
are per-container job medians, excluding startup. Peak is the cgroup
memory peak including file cache, not process RSS.

| Bundle | Build | Jobs per container | Wall (ms) | CPU (ms) | Peak (MiB) |
| --- | --- | ---: | ---: | ---: | ---: |
| Python | Baseline | 4 | 641 / 524 | 1214 / 987 | 216 / 227 |
| Python | Service flows | 4 | 666 / 672 | 1239 / 1213 | 241 / 227 |
| Tiny | Baseline | 8 | 153 / 104 | 239 / 216 | 187 / 192 |
| Tiny | Service flows | 8 | 155 / 153 | 290 / 237 | 176 / 182 |

All 48 jobs were complete with identical report hashes per bundle.
Startup took 368–486 ms. Maximum sampled idle worker RSS was 6.2 MiB,
excluding the helper. The candidate had higher Python wall times and
higher CPU use on the tiny job. Three to four other scanner containers
ran during sampling and the baseline varied substantially. These runs
do not isolate the cost of the new checks.

## Project flow regression checks

The comparison with `3f95bb9` used the same scanner version, snapshots
and offline cache. All 16 development trees produced byte-identical JSON
and SARIF. Fourteen were partial in both runs and count only as output
regressions. A separate six-file synthetic package added three redirects
(a URL capture, an imported sink and an imported return) and removed two
(a constant dependency and an allowlisted dependency). A root ignore file
forced Opengrep to select the files. Both selection paths produced identical
JSON and SARIF at 1, 2 and 4 CPUs. These are development checks, not a new
independent accuracy measurement.

For the warm worker check, the baseline and candidate ran in ABBA order
on one-commit bundles, offline with 2 CPUs and 2 GiB. Each row gives the
two per-container medians for wall time and cgroup CPU per job, excluding
startup. Memory is the cgroup peak including file cache, not process RSS.

| Bundle | Build | Jobs per container | Wall (ms) | CPU (ms) | Peak (MiB) |
| --- | --- | ---: | ---: | ---: | ---: |
| Python | Baseline | 4 | 899 / 662 | 1560 / 1207 | 241 / 213 |
| Python | Project pass | 4 | 719 / 774 | 1303 / 1439 | 228 / 223 |
| Tiny | Baseline | 8 | 204 / 156 | 334 / 255 | 182 / 174 |
| Tiny | Project pass | 8 | 154 / 154 | 275 / 297 | 176 / 190 |

All 48 jobs were complete with identical report hashes per bundle.
Startup ranged from 444 to 747 ms. The worker's maximum idle RSS was
6.0–6.1 MiB, excluding the helper. Three to five other scanner containers
ran throughout sampling. The baseline drift exceeded the differences
between builds, including on the tiny job. These runs check result stability
and resource limits; they do not establish a speedup or rule out a slowdown.

## Shared parsing

SAST, reachability and `setup.py` now start from the same bounded Ruff
parser. The Rust libraries are version 0.0.24, from the Ruff 0.17.7 tag.
The lexer still bounds recursion and work before parsing. It no longer
stops on the first relevant import: the other consumers need the AST too.

- SAST collects [project summaries](../engine/src/scanners/opengrep/python/project.rs)
  before screening out files without local candidates: a route table or
  value-returning helper may have no local sink. For unaliased Django URL,
  response and HTML helpers, the screen counts the import and each bare
  call against the identifier tokens. Shadowing, aliases, unaccounted uses,
  generator arguments and comments in those calls require full evaluation.
- When a policy needs details, [the index](../engine/src/parsers/py/index.rs)
  adds parent, field and sibling relationships to Ruff ranges. The existing
  policy and flow code reads those or Tree-sitter through the same view.
  The index rejects constructs it cannot represent faithfully, including
  grouping parentheses elided by Ruff, comments within statements, decorated
  definitions and complex interpolation. `setup.py` uses that same view.
- Reachability reads the Ruff AST directly. It shares the existing binding
  resolver and treats a second binding anywhere in the file as ambiguous.
  Nested imports, match patterns and ambiguous grouping use Tree-sitter.
  A file without policy candidates can still provide usage evidence.
- The job indexes documents by SHA-256 of their exact bytes. Concurrent
  readers of a retained document wait for the same parse. After SAST,
  ordinary files can be replaced by import and call offsets or an explicit
  request to use Tree-sitter later. A failed parse is not an empty result.
  Keep `setup.py` available for the manifest reader. Limits are 1 MiB of
  input across 1,024 retained documents, 150,000 fallback nodes and 150,000
  usage records across 4,096 handoffs. Outside those limits a consumer can
  parse again. Opengrep remains a separate process.

### Checks against `29a2041`

Compared 16 scans and their 16 SBOM rechecks byte for byte (JSON and
SARIF): six pinned repository controls, Ruff Bandit examples, the native
Python and SAST corpora, the scanner fixture, three synthetic trees for
setup declarations, parse failures and binding edges, and three NetBox
trees (Python, Python with a vulnerable dependency, and all extracted
Python files including tests). All 32 matched, including partial scopes.
Rechecks had no reachability evidence. The earlier independent panel was
not available for this comparison.

A separate instrumented source scan of the same 1,104-file Python
selection as below counted 1,104 preflights and 1,095 Ruff parser calls;
nine files exceeded the guards. SAST screened out 869, evaluated 32
through the Ruff index and used Tree-sitter on 203. Opengrep was not
invoked at one, two or four CPUs. The native parity runner also compared
all 1,104 files and all ten native Python fixtures with Opengrep without
differences or deferrals.

Adding `requests==2.19.1` did not increase Ruff parses. Reachability
read 966 offset handoffs and requested 57 additional Tree-sitter parses.
The first prototype retained too many unsupported documents and repeated
30 preflights. Recording the need for fallback separately removed those
repeats. A standalone `setup.py` control used one Ruff parse for both
views of its syntax and no Tree-sitter. These are counts, not timings.

### Warm jobs against `29a2041`

Local Linux Docker workers, two CPUs, 2 GiB, offline, same advisory volume,
one-commit bundles (no upstream history). No other Paikata container was
observed during the run. Used the normal release binaries, not the counter
build. Three workers per image and input, in AB/BA/AB order. Each ran
five jobs (15 for tiny). Values are medians of the three worker medians,
in milliseconds. Startup is separate. All 150 jobs completed with the
same JSON and SARIF hashes for each input.

| Input | Startup | SAST | Reachability | Job wall | Job CPU |
| --- | ---: | ---: | ---: | ---: | ---: |
| NetBox Python only | 260 → 261 | 262 → 241 | — | 448 → 426 | 835 → 832 |
| Same + requirements | 273 → 257 | 286 → 331 | 423 → 59 | 987 → 618 | 1,426 → 1,057 |
| Tiny | 259 → 257 | 1.4 → 1.4 | — | 106 → 106 | 160 → 161 |

The mixed job moves some work into SAST: that stage took 45 ms longer.
The whole job used 26% less CPU and finished 37% sooner. On Python only,
the three SAST medians were 239–257 ms; this is not a production latency
bound. Whole-job CPU barely moved. The tiny job gained no wall time and
used about 1 ms more CPU. An earlier prototype built a common syntax
index for reachability; the direct visitor covers more syntax. Before
restoring cursor traversal and narrowing import deferrals the Python-only
SAST comparison regressed from 285 to 303 ms.

Idle worker RSS was about 5–6 MiB, not peak job RSS. Median cgroup peaks
including file cache were 265 → 229 MiB (Python), 246 → 230 MiB (mixed)
and 185 → 179 MiB (tiny). Sampled anonymous maxima were 205 → 204,
225 → 216 and 143 → 142 MiB respectively. File cache varied substantially:
the Python control peaked at 222–465 MiB across workers. Do not infer a
memory reduction from these runs.

## Earlier screen-only implementation

The rest of this document describes the earlier `29a2041` implementation,
not the shared parser above.

Comparison against `76a9375`, including the SQL, markup and logging fixes
and the Opengrep worker sizing change.
The [previous measurements](small-jobs.md#python-without-fallback-on-the-benchmark)
were 476 ms SAST and 584 ms whole job. They are context, not the control
for this run.

### What changed

- Ruff 0.0.24 validates syntax and checks for potential policy inputs. Only
  when it rules out **all** candidates can SAST omit the Tree-sitter tree.
  A parse error, unsupported syntax, settings file, ambiguous import or
  potential sink still takes the existing path. Ruff never supplies a finding
  range, a repair or a dependency binding. Keep the candidate visitor in sync
  when adding new kinds of policy entry points. On the Python benchmark
  272 files still needed Tree-sitter and 832 skipped it (3,633,685 bytes).
- Ruff has no cancellation callback. A lexer pass checks the deadline every
  512 tokens, caps input at 512 KiB and 80,000 tokens and bounds nesting and
  expression chains before recursive parsing. Indentation contributes to the
  depth budget. Suffixes after a call count against its longest argument,
  not just the last one. Bare CR goes to Tree-sitter because the parsers
  disagree about line breaks; ordinary CRLF remains eligible. The parser
  call itself cannot be interrupted. The evaluator checks the deadline
  again before accepting a result. Larger files still use the original
  cancellable parser. The Ruff result is dropped before constructing a
  Tree-sitter tree. A relevant `from … import …` seen while lexing goes
  straight to Tree-sitter. Missing that hint cannot skip a policy: the
  AST visitor still checks every import.
- Ruff's parser and AST are MIT licensed. The image includes
  [upstream and dependency notices](../engine/src/parsers/py/ruff.LICENSE),
  including both Unicode data notices. No Python runtime is used for parsing.
- PyPI still needs scope, shadowing and import evidence even for a file with
  no SAST candidates. Keep the existing bounded, job-local Tree-sitter handoff
  for identical bytes rather than cache a second AST or treat a negative
  SAST result as negative package evidence. Reachability uses one cursor and
  passes parents down the walk instead of searching back up from identifiers
  and allocating two child lists per node. Long left-associative chains keep
  their real parents without consuming the nesting budget.

### Isolated experiments

NetBox Python only: 1,104 files, 7,003,689 bytes, 1,614,729 Tree-sitter
nodes. Release build on Apple silicon, macOS, one thread, inputs already
loaded. Median thread CPU in ms over five passes. These are separate probes,
not additive stages of a Linux worker job.

| Operation | ms |
| --- | ---: |
| New Tree-sitter parser and language setup | 0.31 |
| Parse including tree construction | 287 |
| Drop parser | 0.52 |
| Cursor walk reading node kinds | 69 |
| Compiled `(call function: (_) @target)` query | 101 |
| Drop tree | 19 |
| Ruff lexer alone | 10.7 |
| Ruff parse including AST and tokens | 27 |
| Drop Ruff parse | 5.4 |

A separate Tree-sitter allocation probe counted 1,967,190 malloc/calloc
calls and 7,550 reallocations requesting 185 MB in total, **not** peak
memory. In five instrumented C runtime passes, leaf construction took about
8 ms, internal node construction 17 ms and allocator calls 10 ms (elapsed,
subtracting an empty timer pair per call). These overlap parsing and each
other. They exclude other work like GLR stack manipulation. Changing the
allocator alone would not eliminate the cost of constructing a second tree.

On the same prebuilt trees, five reachability walks took 500 → 127 ms
median thread CPU. The ordered module, call, line and dot-import records
hashed identically. A first version that flattened chains without preserving
the actual parent was slightly faster but could change shadowing.

### Avoiding redundant Ruff parses

The import hint saved work without changing which files needed Tree-sitter.
Five alternating passes per variant over preloaded source, median screening
CPU in ms, excluding Tree-sitter. The host was also running Docker checks.

| Input | Files | Skipped Tree-sitter, both variants | AST screen only | With import hint |
| --- | ---: | ---: | ---: | ---: |
| NetBox | 1,104 | 832 | 54.5 | 38.2 |
| First Python panel | 7,765 | 3,672 | 430 | 241 |
| Development controls | 10,843 | 82 | 31.4 | 23.5 |

A separate raw substring check also picked up text inside strings. It
routed eight extra panel files to Tree-sitter and was slower than using
the lexer's `from` token. No substring test can declare a file clean.

### Rejected alternatives

- The call query was slower than a complete cursor walk and did not cover
  imports, assignments or defaults. Parser reuse was not retried.
- A token-only candidate prototype avoided less work with strict limits and
  could not prove qualification or alias handling. Widening the AST shortcut
  to more Django imports skipped six native deferrals in the development
  comparison. Rejected even where final matches appeared unchanged.
- Early rejection based on the token preceding `(` and broad star-token
  exclusions sent too much ordinary Python back to Tree-sitter. Checking
  starred annotations and subscripts in context avoids penalizing calls
  with argument unpacking.
- A one-worker budget took 384–484 ms SAST versus 297 ms with two workers
  in two exploratory five-job batches per setting. Whole-job times moved in
  both directions. The budget affects other scanners too. Kept the existing
  bounded work queue; no extra worker or cross-job cache.

### Report checks

Compared both report files byte for byte, including diagnostics and scope
failures, on 45 pairs: 26 existing development and repository inputs
(including full NetBox), the native Python corpus, the scanner fixture,
two hosted bundles and the first 15 independent Python panel snapshots.
Also compared JSON and SARIF for source and SBOM rechecks of all six
checksum-pinned [repository controls](repositories.py) and 13 more pairs
from [the SAST fixtures](sast.py) (including malformed and oversized inputs)
and [Ruff's pinned Bandit examples](sast_heldout.py). All 70 report pairs
matched. Partial reports count for parity only, not speed. No reserve
panel was used. A wrapper around Opengrep saw zero invocations on the
1,104-file snapshot with one, two and four CPUs; 68 findings, all scopes
complete. Repeated the same 70 comparisons on `c91049a` and a separate
prototype of Opengrep fallback scheduling. Both matched. These are
compatibility checks on the same inputs, not additional independent samples.

### Warm worker measurements

Used [the bundle driver](bundles.py), offline Linux arm64, two CPUs, 2 GiB,
no swap, 1,200 MiB temporary filesystem and the same read-only advisory
snapshots. Each series used three paired batches per build, reversing
order in the middle. Each batch used a fresh worker. Single-commit inputs,
not full histories:

- Python: NetBox `006e26d505f64d386988a4d220444c94779a378c`, selected Python
  files only, snapshot `9c159796e1485905ef103b566796cce350d0056b`.
- Tiny: one SQL match, `c65a404571f4f32b6543f62c033ce113c8f30a60`.
- PyPI: same Python tree with `requests==2.19.1` in `requirements.txt` to
  exercise dependency reachability, `cea9f869a4fcce0068514c58b81a0310960c31f3`.

For each input and build, run `python3 /tests/bundles.py acme --mode warm
--repo NAME COMMIT /inputs/NAME.bundle --repeat 5` (17 for tiny). Compared
the driver's report digests across builds as well as within each batch.
All jobs completed. Times are medians of batch medians in ms; CPU is
cgroup usage per job. Startup is separate from job latency. Peak memory is
the cgroup high-water mark including file cache, not process RSS.

### Final comparison against `76a9375` (candidate first)

No other Paikata containers were observed in two-second samples. Python
SAST batch medians were 480/481/497 → 271/254/287 ms. All three candidate
batches were below 300 ms. The median whole-job savings were 18% on Python
and 20% on PyPI. PyPI reachability fell from 611 to 415 ms. Worker startup
across inputs was 255–279 → 256–316 ms.

| Input | Jobs per build | SAST wall | Job wall | Job CPU | Peak MiB | Sampled anonymous MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | 15 | 481 → 271 | 591 → 485 | 1,080 → 863 | 228–248 → 223–628 | 199–217 → 200–205 |
| Tiny | 51 | 1.4 → 1.4 | 110.5 → 110.1 | 163 → 162 | 186–207 → 174–190 | 171–181 → 155–165 |
| PyPI | 15 | 496 → 304 | 1,237 → 986 | 1,812 → 1,402 | 246–264 → 230–244 | 229–244 → 209–227 |

In the first candidate Python batch, cgroup peak rose to 628 MiB, with
419 MiB sampled file cache versus 14–25 MiB in the other two batches.
The three candidate anonymous peaks were 200/202/205 MiB. Median idle
worker RSS between Python jobs was 5.3 → 5.4 MiB, not including the
helper or job subprocesses. Tiny-job median batch p95 was 114 → 115 ms.

A second tiny-only run used four batches of 50 (baseline, candidate,
candidate, baseline). All 200 complete jobs produced identical reports.
SAST stayed at 1.4 ms. Median job wall was 110.5/108.8 → 110.9/111.0 ms;
p95 was 115.2/114.2 → 116.5/115.4 ms. Median job CPU was 164/162 →
162/163 ms. Startup was 260–274 → 259–269 ms, cgroup peaks 195–287 →
188–191 MiB and sampled anonymous peaks 185–214 → 161–185 MiB.

### Concurrent load on `c91049a` (baseline first)

This series used the same parser changes before the Opengrep worker
sizing change. Multiple other scans shared the host, with load averages
around 13–19. The Python SAST batch medians were 862/789/896 →
617/624/419 ms. Neither build reached 300 ms. Tiny job wall regressed by 49 ms despite a 0.2 ms
change in SAST; startup across inputs varied from 438–686 → 353–815 ms.
Contention varied within pairs. These measurements do not isolate the
effect of the parser.

| Input | Jobs per build | SAST wall | Job wall | Job CPU | Peak MiB | Sampled anonymous MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | 15 | 862 → 617 | 988 → 951 | 1,895 → 1,743 | 228–272 → 214–238 | 209–239 → 191–206 |
| Tiny | 51 | 2.0 → 2.2 | 155 → 204 | 291 → 319 | 173–189 → 187–197 | 158–177 → 173–184 |
| PyPI | 15 | 934 → 599 | 2,417 → 2,050 | 3,301 → 2,838 | 255–271 → 235–244 | 237–253 → 214–230 |

Seven separately instrumented Python jobs per build under contention
measured 759 → 378 ms native thread CPU. Tree-sitter parsing fell from
539 to 225 ms; lexing, Ruff parsing, screening and drop together took
52 ms. Collection took 126 → 55 ms, policy evaluation 24 → 14 ms and
Tree-sitter destruction 36 → 14 ms. Totals include file I/O and coordination.

### Earlier builds

Before the lexer hint, a separate quiet series on `c91049a` with the same
batch sizes gave SAST 476 → 295 ms, job 571 → 499 ms and job CPU 1,061 →
886 ms. The candidate's three SAST medians were 289/298/295 ms. Tiny SAST
rose 1.3 → 1.4 ms, job wall fell 107 → 106 ms and CPU rose 160 → 161 ms.
The PyPI job fell from 1,237 to 1,002 ms. These are not paired timings
against the final candidate.

On `64d8a3f` under concurrent load before the hint, the Python SAST
median missed the 300 ms target in two series (503 → 311 and 506 → 305
ms). Job latency fell from 602 to 505 and 617 to 529 ms. The highest
candidate Python cgroup peak was 415 MiB, with 218 MiB sampled file cache.
Median idle worker RSS rose from about 5 to 6 MiB, excluding the helper
and job subprocesses.

Before tightening the bare CR, relative import and depth checks, two series
with the same batch sizes gave these Python medians:

- Quieter host: SAST 482 → 287 ms, job 587 → 474 ms, job CPU 1,065 → 879 ms.
  Tiny job wall increased by 3 ms, with unchanged 1.4 ms SAST. A follow-up
  with two batches of 50 tiny jobs per build gave 111/109 → 108/109 ms
  wall and 162/162 → 161/162 ms CPU. All 200 reports matched.
- Concurrent scans: SAST 514 → 335 ms, job 586 → 537 ms, job CPU
  1,130 → 1,037 ms. Tiny job CPU rose from 177 to 202 ms and the median
  of three tiny batch p95s rose from 116 to 155 ms.

The highest Python cgroup peaks increased in those series (273 → 399 and
281 → 588 MiB). The high candidate batches also recorded 205 and 358 MiB
of sampled file cache, respectively. Their sampled anonymous peaks were
188 and 227 MiB. Median idle Python worker RSS between jobs was about
5 MiB for both builds, excluding the helper and job subprocesses. These
are small samples on a shared machine, not production capacity estimates.
