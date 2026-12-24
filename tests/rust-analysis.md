# Rust analysis and measurements

## Scope

Baseline: `eb44911b9f1f44e60c6ce6f945fc195a22569d87` (includes #138 and #139).
The two original `rules.yaml` policies keep their messages, CWEs, severities,
`tool: opengrep` and occurrence ordering. The [shared matcher](../engine/src/scanners/opengrep/formats/rust.rs)
compares method names, not inferred Reqwest types. Simple local bindings,
boolean negation, conjunction and disjunction can supply a constant argument.
This does not evaluate arbitrary Rust expressions or expand macros. Selected
files aren't retried externally. Custom ignores and uncertain discovery
still leave file selection to Opengrep.
The 33 [additional checks](../engine/src/scanners/opengrep/rust/checks.rs) use
`tool: paikata`. Opengrep cannot supply those checks. Unreadable or unparseable
selected files therefore leave `sast` incomplete even if Opengrep can finish
its part. A malformed control with no TLS tokens was silently clean on the
baseline; it now has `unparsed_source_file`. Other files' findings survive.

The native pass visits scopes in source order after collecting their item
bindings. It handles explicit and grouped imports, aliases, simple public
re-exports from inline modules, functions in impls, closures, `await`, `?`,
selected `Option`/`Result` patterns, matches, shadowing and simple assignments.
Known extractors and request methods, not a parameter named `req`, start
flows. Sources include Axum, Actix Web, Rocket route captures and Hyper requests.
A field of an extracted Serde model can carry input. Ordinary Serde decoding is
not a code-execution sink. The deserialization policy concerns **unchecked**
rkyv access. Literal allowlist and ASCII-digit rejection guards and explicit
primitive parsing can stop a flow. Unknown calls can also lose evidence; this
is not proof of sanitization.

When an input reaches an unqualified call to an unambiguous top-level
function in the same file, the visitor follows one call with up to two
arguments. It binds input by position and tracks it through the helper to
a sink or back to the caller via a tail expression or final return. It uses
the existing tree and visit budget, not a second parse. Each helper has at
most three nonempty input-position combinations to evaluate. The caller's
imports and locals are out of scope. An existing finding is not repeated
when a helper is revisited. Newly discovered helper sinks are appended in
source order so the extra visits do not renumber direct findings.

The [macro checks](../engine/src/scanners/opengrep/rust/checks/macros.rs)
recognize selected formatting and logging arguments. A formatting argument
can be a free helper applied to an identifier or field, optionally borrowed.
An explicitly numeric return stops that flow. For local `macro_rules!`
invocations the scanner looks for direct calls to `mem::uninitialized`
inside unsafe blocks of an exact literal arm or single pattern arm. It skips
nested macro invocations and reports the template site once, not once per
invocation. It does not expand macros, resolve arbitrary patterns or model
hygiene. It cannot infer arbitrary types, dispatch through traits, validate
custom extractors, follow arbitrary call chains or cross-file flow, or prove that a
route requires authorization. JWT and cookie checks cover explicit mistakes,
not missing access control. In particular, credential names and non-security
uses of MD5/SHA-1 can mislead a syntactic check. Unsafe Rust is not itself a
finding. Memory checks cover specific constructions such as directly assuming
initialization or taking a pointer from a temporary CString, not alias analysis
or soundness proofs. No customer build, build script, test or proc macro runs.

The vector check follows fresh empty allocations and selected literal
integer fills through reservations. Capacity is not initialization. It
recognizes `set_len` in method and associated-function forms, including
a requested length after reserving the difference from a known prefix.
It stops tracking on other uses that may have initialized storage.
Unknown length variables may turn out to be zero; arbitrary constants,
aliases, raw writes and length arithmetic are not resolved.

`unchecked-slice-length` (CWE-805) covers straight-line safe functions
constructing raw slices from borrowed primitive slices. It follows simple
pointer and length bindings back to a caller-supplied count, a positive
constant, the whole length plus a positive constant, a maximum with a caller
count, or a byte count used as an element count for wider primitives.
Other preceding statements may guard the length, so the check declines
rather than guessing. It does not infer a contract for an unsafe function.

`weak-secret-randomness` also follows process IDs into credential bindings
and simple generator returns. It recognizes single-value formatting,
selected integer operations with constants, byte conversions and RNG seeding.
A non-secret worker label or a format combining the PID with other values
is insufficient. This is not a general entropy or information-flow analysis.

### Policy inventory

All IDs below have the `rust-` prefix. The two Reqwest rules are from
[rules.yaml](../rules.yaml); the rest are original native policies.

| Area | IDs without prefix |
| --- | --- |
| Processes | `command-program`, `shell-injection` |
| Queries and paths | `sql-injection`, `path-traversal`, `archive-path`, `predictable-temp-file` |
| Network and responses | `ssrf`, `open-redirect`, `reflected-xss` |
| TLS | `reqwest-certificates`, `reqwest-hostnames`, `openssl-peer-verification`, `curl-peer-verification`, `curl-host-verification` |
| Authentication and disclosure | `jwt-signature`, `jwt-expiration`, `literal-jwt-key`, `literal-cookie-key`, `session-secure`, `session-http-only`, `credential-log` |
| Cryptography | `md5`, `sha1`, `obsolete-cipher`, `aes-ecb`, `weak-secret-randomness` |
| Decoding | `unchecked-archive`, `unchecked-request-utf8` |
| Memory | `dangling-c-string`, `null-slice`, `unchecked-slice-length`, `uninitialized-value`, `assume-uninitialized`, `zeroed-reference`, `uninitialized-vector` |

Design references: [RustSec](https://rustsec.org/) audits package versions;
[cargo-geiger](https://github.com/rust-secure-code/cargo-geiger) counts unsafe
usage, which is not evidence of a bug. [Miri](https://github.com/rust-lang/miri)
interprets compiled code and is unsuitable for this scan boundary. Policy
semantics draw on the documented contracts of [MaybeUninit](https://doc.rust-lang.org/std/mem/union.MaybeUninit.html),
[raw slices](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html),
[ZIP paths](https://docs.rs/zip/latest/zip/read/struct.ZipFile.html#method.enclosed_name),
[SQLx binding](https://docs.rs/sqlx/0.8.6/sqlx/fn.query.html),
[JWT validation](https://docs.rs/jsonwebtoken/latest/jsonwebtoken/struct.Validation.html)
and [rkyv](https://docs.rs/rkyv/latest/rkyv/fn.access_unchecked.html). No external
rules or scanner executable were added.

## Verification

- `tests/native-parity.sh IMAGE tests/sast/rust engine/tests/rust` compared six
  matches with zero byte-range differences. The recorded TSV includes nested
  chains, comments, a trailing comma, multiline calls and a non-ASCII prefix.
  The 64-, 320- and 321-file projections below and all 66 development examples
  had zero differences or deferrals. One separate combined constant, macro,
  raw identifier and generic-call probe deferred. A three-file checkout with
  that probe and both TLS fixtures produced byte-identical JSON and SARIF
  (16 findings) against the baseline. Default ignores, dotfiles, case,
  non-ASCII names, custom ignores and an oversized control were also compared.
- [coverage.py](coverage.py) runs 33 new positive/control pairs with exact
  rule, path, line, severity and CWE assertions. It checks scan, bundle and
  worker consistency; these are development tests, not accuracy estimates.
  [native.rs](native.rs) covers mixed discovery, malformed input, shadowing,
  aliases, closures, extractor fields and controls. [changes.py](changes.py)
  checks changed Rust files with literal and computed flags and a malformed
  control without an Opengrep executable. [reachability.py](reachability.py) checks a renamed, optional
  target dependency inherited through a workspace, an excluded member and
  the absence of usage on SBOM recheck. The existing external Cargo usage
  scorecard had five affected calls, four known negatives, two unknowns,
  no disagreements and no incomplete cases (11 cases, not SAST labels).
- Cargo candidate selection still requires the existing direct relationship;
  the manifest narrows it rather than inferring directness from graph depth.
  [Cargo declaration syntax](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html)
  is read as data. No feature resolution, target evaluation, custom library
  name resolution or inference of implicit workspace membership. Build-only
  bindings are separate for `build.rs`; custom build paths aren't resolved.
  Usage does not affect whether a vulnerability is reported.

### Published RustSec fixes

[The history check](rust_history.py) takes one entire source file from
each of seven affected releases and the same path from a patched release.
The advisories describe the defect and fix; the selected paths, line
labels and related calls were reviewed here. The sample targets
uninitialized memory, not the distribution of all Rust defects. It is
not a held-out estimate of scanner precision.

Run `python3 /tests/rust_history.py` in the image with warm databases.
For a disconnected run, pass a directory of the 14 `name-version.crate`
files. SHA-256 values come from the crates.io index. The test copies only
the specified regular file, byte for byte, to an otherwise empty checkout,
then runs an offline scan. No upstream code or manifests are executed
and no upstream sources are vendored. Releases use the MIT option except
lzf (BSD-3-Clause). Advisory references use the [pinned RustSec snapshot](https://github.com/RustSec/advisory-db/tree/9af89d8dc6de67777f9d58b78106c8add835ea2b).

| Advisory | Crate: affected → patched | Affected file result |
| --- | --- | --- |
| [2021-0032](https://rustsec.org/advisories/RUSTSEC-2021-0032.html) | byte_struct 0.6.0 → 0.6.1 | Found both array readers in the invoked template at 415 and 436. |
| [2022-0022](https://rustsec.org/advisories/RUSTSEC-2022-0022.html) | hyper 0.14.11 → 0.14.12 | Found header creation at 120 and 873. Index buffers at 118 and 870 are related calls, not additional advisory hits. |
| [2020-0026](https://rustsec.org/advisories/RUSTSEC-2020-0026.html) | linked-hash-map 0.5.2 → 0.5.3 | Found the map replacement at 1137. The node allocation at 174 is recorded separately. |
| [2022-0067](https://rustsec.org/advisories/RUSTSEC-2022-0067.html) | lzf 0.3.1 → 0.3.2 | Found the table at 58. The separate output buffer growth at 48 is not another advisory hit. Decompression is not scored. |
| [2021-0014](https://rustsec.org/advisories/RUSTSEC-2021-0014.html) | marc 1.0.0 → 2.0.0 | Found the reserved but uninitialized buffer extension at 110. |
| [2018-0018](https://rustsec.org/advisories/RUSTSEC-2018-0018.html) | smallvec 0.6.12 → 0.6.13 | Found all five selected sites, including the user-supplied array at 1044. |
| [2018-0022](https://rustsec.org/advisories/RUSTSEC-2018-0022.html) | temporary 0.6.3 → 0.6.4 | Found both aliased calls on line 145 after recovering a Rust 2015 `try!` at 54. |

Initially four of five completed affected files matched. The scanner
missed byte_struct and could not parse marc and temporary. On first
inspection the patched Hyper file incorrectly produced
four `assume-uninitialized` findings (116, 121, 876, 881). Its explicitly
typed arrays hold `MaybeUninit<T>` storage, not initialized `T` values.
After distinguishing those declarations, all seven fixed files complete
without findings. The [contrast test](native.rs) retains an ordinary array
and an invalid operation inside an otherwise valid storage initializer.

All seven affected sites or groups of sites now match. The [parser](../engine/src/parsers/rust.rs)
retries only if Tree-sitter marked exactly `try!` as an error immediately
before a parenthesized expression. It reparses a same-width call in memory
under the original deadline. Source text, line and byte ranges stay original
for SAST and Cargo usage. Other syntax errors still leave coverage incomplete.

### Independent synthetic labels

Independent agents wrote and labeled inert files without inspecting the
implementation. The first panel was frozen before implementing the checks;
the reserve was written after the first review and kept unseen until the
second evaluation. A third agent froze a new panel after the performance
changes, without looking at the scanner code or prior panels. Only category
names and fixture formatting were normalized for replay. These are small,
balanced API examples, not estimates of production prevalence or a
human-audited real-world vulnerability corpus. No source was
compiled. The unit is a file with one labeled category, not a finding count.
Run `python3 /tests/rust_panel.py` in the image with the tests mounted. The
script rejects incomplete scans and unrelated matches. All eleven inputs are now
regression fixtures. Do **not** quote retest numbers as held-out accuracy.

| Panel / time | TP | FP | FN | TN | Precision | Recall | Incomplete |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [First](rust-blind.json), first look | 12 | 2 | 12 | 22 | 85.7% | 50% | 0 |
| [Reserve](rust-reserve.json), first look | 19 | 2 | 1 | 18 | 90.5% | 95% | 0 |
| First, after review | 22 | 0 | 2 | 24 | 100% | 91.7% | 0 |
| Reserve, after review | 20 | 0 | 0 | 20 | 100% | 100% | 0 |
| [Validation](rust-validation.json), first look before the raw-slice check | 11 | 0 | 1 | 12 | 100% | 91.7% | 0 |

Disagreement review, zero-based file numbers:

- First false alarms: 16 logged a boolean presence check, not the secret;
  43 returned on values outside a literal allowlist. Narrowed macro arguments
  and recognized an early-return guard.
- First misses: 5 and 37 used Rocket route attributes, 15 used a typed
  Postgres client, 17 used a tar entry, 36 used ZIP with `create_new`
  (atomic creation doesn't ensure containment), 38 used separate shell
  builder statements, 45 used OpenOptions. Cases 35 and 44 stored fresh
  uninitialized storage in locals. These now track the first use rather than
  treating storage as uninitialized after an intervening write. Case 32
  returned bytes from a fixed-seed generator; the same limitation reappeared
  in reserve 26. The credential check now follows simple `fill_bytes` flows.
- Still missed: first case 0 uses MD5 as an HMAC type argument, not a direct digest
  call. Collision attacks on an unkeyed digest don't directly establish the
  same risk for HMAC. We intentionally did not reuse the collision warning.
  Case 4 formats a process ID as a token. It is now detected.
- Reserve false alarms: 13 rejected non-digit paths; 35 shadowed a credential
  with one of two constant labels. Both have contrasting unsafe cases. More
  complex predicates, branch joins and redaction helpers remain unsupported.
- Validation 22: a safe function constructs a slice from a non-null pointer
  with a separate caller-supplied length, without bounding it by the backing
  slice. This is now detected by the separate raw-length check. Replaying
  the first three panels gives 23/24, 20/20 and 12/12 positives respectively
  and no false positives among 56 controls.

### Independent follow-up: slice lengths and process IDs

Three new agents independently froze synthetic panels without seeing the
scanner or earlier examples. Each panel is balanced. Compare first looks
**within** a panel only: the tasks and constructions differ. All examples
completed with zero false positives.

| Panel | First TP / positives | TN | After review TP / positives |
| --- | ---: | ---: | ---: |
| [Bounds and credentials](rust-bounds.json) | 2 / 12 | 12 | 6 / 12 |
| [Raw slices and credentials](rust-raw.json) | 4 / 12 | 12 | 10 / 12 |
| [Final audit](rust-audit.json) | 6 / 8 | 8 | Not tuned |

- Bounds 0, 3, 4, 7, 8 and 11 are labeled for possible indexing, split
  or arithmetic panics. They do **not** construct invalid raw slices.
  Retain the disagreements, not a false claim of memory unsafety. Cases
  15, 17, 20 and 23 surfaced cookie/signing-key names, byte conversion,
  constant prefixes and repeated bytes. These are now regression cases.
- Raw 1, 2 and 4 used a byte count for wider elements, length plus one,
  and a maximum instead of a minimum. Cases 15–17 used arithmetic, rotation
  or a PID-seeded RNG. Those now match. Case 3 takes a subslice with the
  original length; 5 checks only for non-emptiness before taking eight
  elements. The check does not follow subslice offsets or reason about
  insufficient guards.
- The final audit was frozen separately before the last refinements.
  Cases 12 and 14 use wrapping multiplication and a loop copying PID bytes
  into key material. Neither is modeled. The 75% recall and 100% precision
  here describe only eight positive and eight negative examples.

In a single checkout of all 176 panel files, the 35-policy build preserved
all 53 prior JSON and SARIF records and their order. The only additions were
15 predictable-credential and nine unchecked-length findings. Of the 176
files, only reserve 18 and 19 deferred TLS analysis to Opengrep (a boolean
variable, not a literal). There were no incomplete scopes.

### Same-file helper panel

A new independent agent froze [20 cases](rust-helpers.json) before the
implementation. They cover Axum inputs reaching file reads, HTTP requests,
SQLx statements or executable names through one helper. The previous build
detected 0/10 positives. The first helper build detected 9/10; both rejected
all ten controls and completed every scan. Case 14 calls a helper **inside**
a formatting macro. The scanner now follows that call without treating
every argument to an unknown helper as flowing through its return.

### Formatting, templates and initialization

Each independent agent froze its panel before disclosing examples. All
cases completed. The first three sets informed subsequent changes. The
last set was created after implementation, with no tuning after scoring.

| Panel | First TP / positives | First FP / controls | Replay TP | Replay FP |
| --- | ---: | ---: | ---: | ---: |
| [Templates](rust-templates.json) | 6 / 12 | 0 / 12 | 10 | 0 |
| [Syntax](rust-syntax.json) | 5 / 9 | 0 / 9 | 9 | 0 |
| [Returns](rust-returns.json) | 6 / 9 | 1 / 9 | 9 | 0 |
| [Post-implementation](rust-post.json) | 11 / 12 | 0 / 12 | 11 | 0 |

- Templates 0 and 3 passed references, 2 changed case and 16 reserved
  space on an empty vector. These now match. Case 18 computes a new
  length from a saved base and 19 clears a caller-supplied vector. We
  do not infer initialized storage from either sequence.
- Syntax 1 used a named format argument and field access, 6 and 8 used
  explicit generic arguments in templates, and 14 called `Vec::set_len`
  as an associated function. Case 10 guards against scoring an unused arm.
- Returns 5 parsed a number with type inference. Its explicit numeric
  return type now prevents the SQL false positive. Cases 12–14 used an
  imported module or a type metavariable and now match.
- Post-implementation 19: `try!` recovered, but a digest invocation inside
  `format_args!` was not an ordinary call node. The scan completed without
  a finding. This is a missed check, not a syntax failure.

## Parser and sharing experiments

Apple M5 Max, macOS arm64, release, one thread. Preload the 64 UTF-8 files
below, time parse, error check and drop, one warmup then five passes. New
Tree-sitter parser and language setup for each file; `SourceFile::parse`
with Edition2024 and `errors()` for `ra_ap_syntax` 0.0.372. Both accepted
all 64. Tree-sitter 0.27.3 / tree-sitter-rust 0.24.2 took 67.7 ms median
wall versus 40.2 ms for rust-analyzer. Across the six passes `/usr/bin/time
-l` reported 0.41 versus 0.26 user CPU seconds and process peak RSS 8.3
versus 41.2 MiB. These are separate process peaks, not AST sizes.

Kept Tree-sitter for the policy walk and RustSec evidence. It supports the
existing cancellation callback and needs no second AST visitor. A keyword
check **after** building the tree didn't help (508 → 516 ms in the two-CPU
large warm SAST sample). A keyword check alone would miss malformed code.

### Syntax-only negatives

The lower-level [rust-analyzer parser](https://crates.io/crates/ra_ap_parser/0.0.372)
can validate syntax without constructing an AST. On the same 64 files,
`LexedStr::new`, `to_input`, `TopEntryPoint::SourceFile.parse` and checking
all events for errors took 13.2 ms median, 0.08 user CPU seconds across
six passes and 6.1 MiB process peak RSS. This measures the parser, not the
whole scanner. The dependency adds 14 locked packages but no new executable.

The [screen](../engine/src/scanners/opengrep/rust/screen.rs) only answers
negative when **both** conditions hold:

1. No possible API or request source for any current rule is present.
   Examine original identifiers (including imports), not just call names.
   Check sensitive identifiers and string captures for logging, and keep
   raw TLS spellings for Opengrep parity. Any new policy must preserve this
   invariant. Check `process` and `id` as identifiers, not substrings:
   `"subprocess"` in an unrelated policy caused five unnecessary full
   parses in unique. Development pairs include only their own bindings.
2. The Edition 2024 lexer and parser finish without errors or ambiguous
   syntax. This is not a compiler or type check. The event grammar accepts
   some incomplete constructs, so uncertain forms including unusual patterns,
   numeric suffixes, expression attributes and incomplete bounds take the
   normal Tree-sitter path. Other editions can fall back as well.

The event parser has no cancellation callback. Only attempt it up to 96 KiB
and 24,576 lexer tokens, with deadline checks between phases. Limit nested
groups to 48 and bound token runs before recursive parsing; defer event
depth over 128. All other inputs, including policy candidates and screen
failures, use the existing cancellable parser. The screen accepted 62/64
files in medium and 310/320 in unique. It does not accelerate a tree of
policy candidates and adds lexing work on some files.

To test recovery differences, substitute 29 alternatives (deletion, whitespace,
punctuation and token fragments) at each byte of seven small ASCII examples
covering functions, types, imports, impls, matches and loops. Of 14,413
inputs, Tree-sitter reported syntax errors on 12,323. The first screen
accepted 138 of those. After narrowing the supported syntax it accepted
none. This is a differential development check, **not** proof that the two
grammars agree. Representative disagreements are regression tests in the
screen module.

### Cargo handoff

The original tree-only mixed scan saw 52/64 hits at 300,000 nodes, then
64/64 at 400,000 across one, two and four CPUs (one counter run each).
Now SAST can pass up to 4,096 SHA-256 digests of validated source files,
including at most 1,024 trees covering 2 MiB of source and 400,000 nodes.
Reachability consumes each entry once. With validation but no tree, a file
can only be skipped if none of its candidate module names occurs anywhere
in the source. Search renamed and inherited keys, not only the registry
package name. More than 32 names, any possible use, changed bytes or a
cache miss require the normal usage parser. Race, duplication or cache
exhaustion can cost another parse, never a skipped check. No state survives
the job. Tree-sitter evaluation bounds include a 1,000,000-byte file limit,
depth 160, 500,000 visits and 4,096 matches per policy family per file.
The shared TLS matcher charges branch copies and joins against its work
budget. A failed pass leaves coverage incomplete. Neither a partial TLS
result nor a failed native check populates the cache.

## Workloads and method

Linux arm64 Docker on the same host, pinned scanner tools, offline, no network,
1/2/4 CPU quotas, 2 GiB memory with no swap, 1,200 MiB temporary filesystem.
All inputs are one-commit snapshots with no upstream history:

- Tiny: `tests/sast/rust/client.rs` (461 bytes, two TLS matches).
- Medium: `git archive eb44911 engine/src` retaining only `*.rs` (64 files,
  1,230,705 bytes). An authorized projection of this engine, not a random sample.
- Large: five directories containing identical copies of medium (320 files,
  6,153,525 bytes). A scaling stress test, **not** five independent projects.
- Unique: the same projection, appending a newline and
  `const COPY_N: usize = N;` plus a newline to each file, substituting
  the directory number 1–5 for N. This forces 320 distinct byte sequences
  (6,161,845 bytes), not 320 independently authored files.
- Mixed: medium plus a `probe` 1.0.0 Cargo.toml with `chrono = "=0.4.10"`
  and v3 Cargo.lock containing that local package and the registry dependency.
- Locked: unique plus the same Cargo inputs and a 321st file importing
  `chrono::Utc` and calling `Utc::now()`. This exercises usage extraction
  alongside negative files, not just syntax validation.

### Measurement protocol

For isolated SAST use a temporary release probe invoking
`providers::analyse` with the job-local Rust provider (`Checks::new(None)`),
one thread per CPU. Include process startup, traversal and reads but not
report formatting or other stages. Check all files completed and none
deferred. Compare with Opengrep using only the two Rust rules and the
flags in [native-parity.sh](native-parity.sh). Assert two TLS matches for
tiny and zero elsewhere. Run A/B/B/A with one warmup then five fresh
processes per batch. Report the median of two batch medians. Wall time by
monotonic clock, user + system CPU and max RSS by Linux `wait4`.

For whole jobs use [bundles.py](bundles.py) `acme --mode warm --repeat 10
--repo NAME SHA /inputs/NAME.bundle` with the same read-only Trivy and indexed
OSV snapshots. One fresh worker per batch. Record the existing `expected`
report hash pairs for cross-build checks. Exclude partial runs. Stage times
overlap. Startup is separate; warm job wall includes checkout and reporting.
CPU is cgroup usage per job. Report the median of two ten-job batch medians
(or two startups or batch peaks). Cgroup peak includes file cache; sampled
anonymous maxima can miss spikes. All timings in ms, memory in MiB. This was
a shared host, not a capacity estimate or latency guarantee.

### Legacy syntax, macro and vector changes

**First helper build / current build**, same procedure as the helper
comparison below. All 400 warm jobs on the five unchanged workloads had
matching JSON and SARIF hashes. Median idle worker RSS was 6.0 / 6.2 MiB.
Other scanner containers were present at 19/20 batch starts (one to four).
The helpers row is another 40 complete jobs, stable per build. Case 14 now
matches in all 16 copies: 144 → 160 findings. The earlier 144 records and
their ordering are identical in both formats. The first six panels, the
earlier 64 development examples and the duplicate checkout were also
byte-identical between builds.

| CPUs | Input | Startup | SAST | Job wall | Job CPU | Peak | Anon |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | tiny | 344 / 493 | 1 / 1 | 131 / 152 | 230 / 277 | 191 / 196 | 166 / 163 |
| 2 | medium | 299 / 413 | 13 / 15 | 165 / 206 | 288 / 327 | 194 / 246 | 177 / 167 |
| 2 | large | 361 / 386 | 18 / 17 | 307 / 299 | 558 / 538 | 193 / 202 | 174 / 172 |
| 2 | unique | 335 / 301 | 102 / 115 | 327 / 330 | 617 / 599 | 232 / 198 | 185 / 173 |
| 2 | locked | 287 / 335 | 83 / 92 | 334 / 330 | 620 / 630 | 209 / 254 | 187 / 186 |
| 2 | helpers | 263 / 273 | 6 / 7 | 111 / 107 | 192 / 193 | 206 / 181 | 188 / 165 |

The small jobs regressed in this run. Tiny and medium increased by 21
and 41 ms respectively despite at most 2 ms change in the SAST stage.
Unique wall increased by 3 ms, CPU decreased by 18 ms. Locked reachability
time was 7.5 / 7.6 ms. These totals include concurrent non-SAST stages.

Repeat the three smaller or distinct workloads in reverse batch order,
with no competing scanner observed at any batch start. All 240 jobs matched;
idle worker RSS was 6.1 / 6.2 MiB. The small-job wall regression did not
repeat. The medium cgroup peak rose 70 MiB despite the lower anonymous
sample. Distinct wall was 271.9 / 271.5 ms, CPU 504.1 / 505.5 ms. This
comparison is against the first helper build, not the original two rules.

| CPUs | Input | Startup | SAST | Job wall | Job CPU | Peak | Anon |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | tiny | 274 / 260 | 1 / 1 | 112 / 112 | 164 / 163 | 201 / 183 | 183 / 171 |
| 2 | medium | 262 / 270 | 12 / 12 | 164 / 164 | 258 / 257 | 192 / 262 | 165 / 163 |
| 2 | unique | 264 / 283 | 85 / 88 | 272 / 272 | 504 / 506 | 202 / 192 | 181 / 171 |

Isolated native SAST, **first helper build → current**, separate containers:

| CPUs | Input | Wall | CPU | Peak process RSS |
| ---: | --- | ---: | ---: | ---: |
| 1 | medium | 48.9 → 46.6 | 48.5 → 46.4 | 10.6 → 10.5 |
| 1 | large | 96.5 → 87.5 | 91.5 → 87.1 | 10.6 → 10.5 |
| 1 | unique | 229.9 → 227.2 | 229.2 → 225.9 | 10.6 → 10.5 |
| 2 | medium | 23.0 → 17.4 | 41.7 → 31.8 | 10.6 → 10.6 |
| 2 | large | 36.5 → 35.0 | 65.0 → 61.2 | 10.6 → 10.6 |
| 2 | unique | 81.9 → 96.2 | 155.0 → 180.7 | 10.6 → 10.6 |
| 4 | medium | 13.6 → 13.4 | 41.0 → 37.9 | 10.5 → 10.5 |
| 4 | large | 26.4 → 28.4 | 75.0 → 79.9 | 10.5 → 10.5 |
| 4 | unique | 55.5 → 57.5 | 191.0 → 197.5 | 10.5 → 10.6 |

The two-CPU unique comparison was 14.3 ms slower. Repeating in one container,
interleaving builds as below, gave a much smaller difference. No other
scanner container was seen at the start of the interleaved comparison.

| Input | Wall | CPU | Peak process RSS |
| --- | ---: | ---: | ---: |
| medium | 14.7 → 14.7 | 26.9 → 26.9 | 10.4 → 10.4 |
| large | 24.6 → 24.6 | 43.9 → 43.9 | 10.4 → 10.4 |
| unique | 68.9 → 69.6 | 130.2 → 131.3 | 10.6 → 10.6 |
| helpers | 14.2 → 14.4 | 26.4 → 26.9 | 10.6 → 10.6 |

### Same-file helper and storage changes

Compare the **previous 35-policy build / first helper build**. Both have the
same syntax screen. On all five original inputs the two builds had matching
JSON and SARIF hashes across 400 complete jobs (two batches of 20 per
input per build, current/previous/previous/current). Zero to two other
Paikata containers were observed at batch starts. Median idle worker RSS
was 5.9 / 6.1 MiB. The earlier 176 panel files, 64 policy examples and a
duplicate-file checkout also retained byte-identical JSON and SARIF.

The last row is a separate stress test: 16 copies of the helper panel with
the same constant suffix scheme as unique, 320 files, 81,328 bytes, one
commit. Two ten-job batches per build completed. The reports are stable
within each build, **not** identical between builds. Source scan comparisons
checked the new 144 findings (nine per copy), their paths, rule IDs and
matching SARIF fingerprints. Previously there were zero.

| CPUs | Input | Startup | SAST | Job wall | Job CPU | Peak | Anon |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | tiny | 355 / 381 | 1 / 1 | 131 / 118 | 209 / 220 | 196 / 191 | 159 / 166 |
| 2 | medium | 426 / 382 | 16 / 17 | 207 / 230 | 360 / 391 | 179 / 185 | 169 / 169 |
| 2 | large | 418 / 315 | 16 / 16 | 269 / 263 | 500 / 484 | 256 / 210 | 181 / 188 |
| 2 | unique | 283 / 293 | 108 / 98 | 294 / 290 | 559 / 550 | 207 / 268 | 190 / 184 |
| 2 | locked | 271 / 290 | 81 / 89 | 319 / 331 | 623 / 629 | 224 / 221 | 199 / 194 |
| 2 | helpers | 272 / 274 | 6 / 7 | 106 / 106 | 189 / 192 | 193 / 198 | 163 / 158 |

Medium was slower, locked was slightly slower and tiny used more CPU
despite lower wall time. Unique was close on time but the cgroup peak
including file cache grew by 61 MiB. These are not consistent speedups.

Isolated native SAST, **previous → current**, using separate containers:

| CPUs | Input | Wall | CPU | Peak process RSS |
| ---: | --- | ---: | ---: | ---: |
| 1 | medium | 43.0 → 41.0 | 42.2 → 40.5 | 10.5 → 10.5 |
| 1 | large | 76.7 → 70.8 | 76.5 → 70.2 | 10.5 → 10.5 |
| 1 | unique | 252.0 → 178.5 | 249.4 → 176.9 | 10.5 → 10.5 |
| 2 | medium | 26.5 → 30.9 | 47.8 → 55.1 | 10.4 → 10.4 |
| 2 | large | 48.0 → 62.2 | 85.3 → 108.2 | 10.4 → 10.4 |
| 2 | unique | 117.3 → 153.9 | 222.6 → 289.9 | 10.4 → 10.4 |
| 4 | medium | 16.4 → 16.2 | 50.0 → 47.1 | 10.5 → 10.6 |
| 4 | large | 34.4 → 32.2 | 95.3 → 91.9 | 10.5 → 10.6 |
| 4 | unique | 66.3 → 68.2 | 227.3 → 231.9 | 10.7 → 10.6 |

The two-CPU differences went in the opposite direction from the one-CPU
ones. To reduce host load differences, repeat on two CPUs with both
release probes in the same container. Alternate previous/current/current/
previous for one warmup cycle then ten measured cycles (20 samples per
build per input). No other Paikata container was seen at the start. All
files completed without TLS fallback. Median peak RSS was 10.5 MiB for
both builds on all four inputs.

| Input | Wall | CPU |
| --- | ---: | ---: |
| medium | 14.9 → 14.8 | 27.3 → 27.1 |
| large | 24.8 → 25.0 | 44.1 → 44.6 |
| unique | 68.7 → 68.0 | 129.8 → 128.8 |
| helpers | 14.1 → 14.5 | 26.3 → 26.9 |

The helper-heavy case cost 0.4 ms more wall time here. This test exercises
only short functions, not a bound for production workloads.

### 35-policy build before same-file helper analysis

Isolated **original two-rule Opengrep → current native build**, two CPUs:

| CPUs | Input | Wall | CPU | Peak process RSS |
| ---: | --- | ---: | ---: | ---: |
| 2 | tiny | 57.4 → 1.2 | 56.3 → 1.1 | 96.1 → 10.5 |
| 2 | medium | 63.8 → 20.6 | 66.4 → 37.8 | 94.8 → 10.5 |
| 2 | large | 91.7 → 33.9 | 109.7 → 60.3 | 102.0 → 10.5 |
| 2 | unique | 96.2 → 86.8 | 113.0 → 164.2 | 102.0 → 10.5 |

All inputs met the isolated 300 ms target here. On unique the native
provider had lower elapsed time but used more CPU. Unlike the two original
rules it validates syntax on every distinct negative.

Whole jobs: **original / previous 34-policy build / current 35 policies**.
Run the builds in that order and then in reverse. All 300 jobs completed;
both report hashes matched per input. None of these inputs exercises the
new detections. Idle worker RSS excluding helpers was 6.0 / 5.9 / 5.9 MiB.
Zero or one other Paikata container was observed at batch starts. This did
not rule out other host load.

| CPUs | Input | Startup | SAST | Job wall | Job CPU | Peak | Anon |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | tiny | 366 / 361 / 283 | 94 / 1 / 1 | 133 / 131 / 106 | 270 / 226 / 171 | 213 / 175 / 209 | 179 / 164 / 173 |
| 2 | medium | 354 / 442 / 442 | 90 / 17 / 18 | 198 / 213 / 239 | 360 / 398 / 417 | 251 / 182 / 218 | 230 / 158 / 179 |
| 2 | large | 310 / 284 / 291 | 106 / 15 / 15 | 285 / 238 / 252 | 514 / 476 / 473 | 265 / 198 / 211 | 243 / 177 / 194 |
| 2 | unique | 450 / 444 / 394 | 177 / 163 / 150 | 401 / 481 / 396 | 742 / 857 / 758 | 318 / 202 / 270 | 243 / 171 / 187 |
| 2 | locked | 595 / 596 / 420 | 227 / 186 / 198 | 1491 / 576 / 595 | 1995 / 1041 / 1163 | 273 / 243 / 217 | 248 / 183 / 190 |

Locked reachability alone went from 934 to 13 to 14 ms, benefiting from
the small set of possible crate names. Expect less benefit with many
direct vulnerabilities or many policy candidates. The tiny job improved;
medium regressed in wall and CPU despite the faster SAST stage. The
distinct job was within 6 ms of the original in this batch alone.

In a separate isolated comparison **previous → current**, all TLS results
were unchanged. Two-CPU results regressed vs the previous native build;
one- and four-CPU samples did not show a consistent change of that size.

| CPUs | Input | Wall | CPU | Peak process RSS |
| ---: | --- | ---: | ---: | ---: |
| 1 | medium | 28.9 → 27.3 | 28.8 → 27.1 | 10.6 → 10.4 |
| 1 | large | 48.3 → 49.5 | 48.0 → 49.4 | 10.6 → 10.4 |
| 1 | unique | 140.2 → 133.1 | 139.4 → 130.8 | 10.6 → 10.4 |
| 2 | medium | 16.9 → 23.6 | 30.8 → 43.4 | 10.5 → 10.5 |
| 2 | large | 30.5 → 41.2 | 54.1 → 73.5 | 10.5 → 10.5 |
| 2 | unique | 74.1 → 93.9 | 140.6 → 178.7 | 10.5 → 10.5 |
| 4 | medium | 9.9 → 10.1 | 31.1 → 32.0 | 10.4 → 10.4 |
| 4 | large | 18.4 → 19.7 | 54.8 → 56.0 | 10.4 → 10.4 |
| 4 | unique | 40.1 → 41.9 | 142.4 → 146.2 | 10.6 → 10.6 |

### Whole-job repeats

Repeat unique with the same three builds, ordered current, original,
previous, previous, original, current. The columns remain **original /
previous / current**. All 180 jobs matched. Idle worker RSS was 6.7 /
5.9 / 5.9 MiB. No competing Paikata container was seen at batch starts.

| CPUs | Input | Startup | SAST | Job wall | Job CPU | Peak | Anon |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | unique | 434 / 446 / 474 | 368 / 324 / 405 | 750 / 538 / 614 | 738 / 524 / 607 | 239 / 205 / 320 | 212 / 190 / 193 |
| 2 | unique | 343 / 346 / 388 | 126 / 117 / 131 | 316 / 354 / 357 | 596 / 686 / 690 | 272 / 206 / 394 | 247 / 183 / 179 |
| 4 | unique | 362 / 278 / 305 | 88 / 34 / 40 | 221 / 234 / 260 | 643 / 678 / 802 | 296 / 206 / 219 | 229 / 174 / 198 |

On two CPUs the current build was 13% slower in this repeat. One CPU
favored the current build, four favored the original. Peak memory including
cache increased at one and two CPUs despite lower anonymous memory.

Finally, compare **original / current** in longer two-CPU batches, current,
original, original, current with 20 jobs each. All 160 jobs matched.
Median idle worker RSS was 6.0 / 5.9 MiB; no other Paikata containers were
observed at batch starts.

| CPUs | Input | Startup | SAST | Job wall | Job CPU | Peak | Anon |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | medium | 286 / 273 | 81 / 12 | 185 / 185 | 319 / 280 | 249 / 188 | 234 / 173 |
| 2 | unique | 311 / 325 | 113 / 98 | 290 / 291 | 522 / 553 | 280 / 215 | 242 / 191 |

Medium was flat in this repeat. On unique the current build took 290.7
vs 289.5 ms (+0.4%) and used 553.2 vs 522.3 ms CPU (+5.9%). The 640
complete jobs across the three comparisons support a large improvement
over the initial full-tree implementation, not a claim of equal CPU cost
or a consistent wall-time win against two-rule Opengrep.

### Earlier 34-policy comparison

Before adding raw-slice lengths and PID credentials, isolated two-CPU
SAST on unique took 88.1 → 67.8 ms wall, 104.3 → 128.1 ms CPU and
101.9 → 10.4 MiB process RSS (original → native). The first two-CPU job
comparison had 300 matching jobs. With other scanner activity on the
distinct input, original vs native wall was 310 → 335 ms; 855 → 348 ms
with Cargo. Repeating the distinct input across one, two and four CPUs
gave another 180 matching jobs. With no competing scanner observed at
two-CPU batch starts, wall was 260.8 → 265.4 ms and CPU 473.0 → 497.9 ms.
The syntax screen before the range and hash changes took 285.1 ms wall
and 528.6 ms CPU in that repeat.

### Profiling decisions

On Linux arm64, we instrumented the distinct release probe with timers
around the existing provider phases. With one CPU, two batches of five per
build in alternating order (accelerated, default, default, accelerated),
UTF-8 validation, hashing and cache lookup together fell from 10.9 to 2.2 ms.
The screen itself took 79 ms; Tree-sitter parsing and policy evaluation on
the remaining files took another 22 ms before refining range handling.
These are sums of per-file timers, not whole-job CPU or process wall time.

Use the existing RustCrypto `sha2` 0.10 hardware backend on arm64 Linux
and macOS. It checks CPU support at runtime and keeps a software fallback.
This adds [sha2-asm](https://crates.io/crates/sha2-asm) (MIT) at build time.
An upgrade to 0.11 instead broke hexadecimal digest formatting at seven
call sites. We kept 0.10 to avoid changes to reporting, verification and
indexing. A single codegen unit for the lexer and
parser saved only about 4 ms in a separate parser-phase sample. A repeat
with just the parser at one codegen unit reduced two-CPU isolated unique
wall from 69.4 to 67.7 ms and CPU from 131.2 to 128.2 ms. We did not change
the release profile for that small a difference.

The syntax screen also accepts literal ranges directly in match arms.
It still defers non-literal patterns, other contexts and incomplete bounds.
The first relaxation accepted eight malformed edits with missing endpoints.
After rejecting incomplete inclusive ranges, the screen accepted none of
the 3,076 Tree-sitter errors in 3,393 edits of two range examples and none
of the 12,323 errors in the original differential test.

## Earlier experiments

Before the range and hash changes, two-CPU isolated SAST on unique fell
from 352 to 101 ms with the syntax screen. On a busy host with two to
four other scanner containers at batch starts, the two-CPU warm job took
368 / 705 / 401 ms (original / full trees / first screen). Medium regressed
from 230 to 254 ms vs original, while locked improved from 1,081 to 466 ms.
The first distinct comparison also overlapped a previous probe. In a quieter
confirmation original vs first screen was 261 → 266 ms wall, 469 → 521 ms
CPU on unique, 172 → 158 ms wall on medium, 804 → 347 ms on locked. All
360 jobs in the first matrix (two batches of five per build and input/quota)
and 160 in the confirmation (two batches of ten) had matching report hashes.

Before the syntax screen, the original 320-file stress test turned out to
contain only 64 distinct files. Two-CPU isolated SAST improved from 262 to
74 ms by sharing results for identical bytes. That did **not** solve unique
files: 259 → 265 ms. The two-CPU warm job on the distinct projection still
regressed from 288 ms with two-rule Opengrep to 672 ms with full native
trees. The corresponding repeated-file job was 266 → 264 ms. On a busy
host a parse-only diagnostic took 313 ms on distinct files; that was not
a scan. Neither the repeated-file speedup nor the best quiet-host sample
is representative of arbitrary Rust projects.

The SAST result cache uses SHA-256 of all source bytes. Only successful
local analysis with resolved TLS calls can populate it. It holds at most
4,096 digests and 1,024 total matches. Attribution and occurrence numbering
happen afterwards. Concurrent misses can both parse; the parser never runs
under the cache lock. The key is valid only for path-independent policies.
Results disappear after SAST; Cargo bindings are not cached by content.

For a positive control, compare full JSON and SARIF on 48 identical files
each containing two MD5 calls and one TLS switch, a same-length variant
without MD5, and two identical uncertain TLS probes. The reports matched
byte for byte with 165 unique fingerprints; both probes still deferred
in that build. See the [shared matcher comparison](small-jobs.md#rust-tls-on-the-shared-engine)
for current behavior.
