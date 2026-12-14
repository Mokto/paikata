# Static dependency usage: first held-out measurement

The unmodified [scanner at fee7b96](https://github.com/Mokto/paikata/commit/fee7b962344c2766eaa2413bc0e9f4d8e99b2b57) found **23 of 32 package calls** and **14 of 19 advisory-listed calls**. These are counts of files with at least one such call, not call sites. All 50 cases completed. All 37 positive evidence records (including imports) had a reviewed location. There were 13 abstentions.

This is a small, deliberately selected sample, **not an estimate of production accuracy**. In the 18 upstream files alone, the scanner found 10/16 and 5/7 respectively. The 32 original controls contributed 13/16 and 9/12. All five upstream npm files share one project's binding style. The absence of false positives here is not a general precision guarantee.

## Baseline

| Language | Task | N | TP | FP | TN | FN | Unknown + | Unknown − | Incomplete | Precision | Recall |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Go | Package | 13 | 7 | 0 | 4 | 1 | 0 | 1 | 0 | 100% | 87.50% |
| Go | Listed | 13 | 4 | 0 | 7 | 1 | 0 | 1 | 0 | 100% | 80.00% |
| npm | Package | 13 | 4 | 0 | 3 | 0 | 5 | 1 | 0 | 100% | 44.44% |
| npm | Listed | 13 | 3 | 0 | 4 | 0 | 1 | 5 | 0 | 100% | 75.00% |
| Python | Package | 13 | 8 | 0 | 3 | 0 | 1 | 1 | 0 | 100% | 88.89% |
| Python | Listed | 13 | 4 | 0 | 7 | 0 | 1 | 1 | 0 | 100% | 80.00% |
| Rust | Package | 11 | 4 | 0 | 3 | 0 | 2 | 2 | 0 | 100% | 66.67% |
| Rust | Listed | 11 | 3 | 0 | 4 | 0 | 2 | 2 | 0 | 100% | 60.00% |

`package_call` and `affected_call` both predict package use by call. Only `affected_call` predicts a listed call. `imported` predicts neither. Unknown +/− split `unknown` by the actual label; they are not TN or FN. Precision is TP/(TP+FP). Recall is TP/(TP+FN+Unknown +), so abstaining cannot inflate it. Empty denominators give `null`.

Each language gets a separate offline scan. Failed scopes invalidate that language. A missing or duplicate match on manifest, package, version and advisory ID/alias, or absent evidence, makes the case incomplete. Incomplete cases enter neither matrix. The runner exits unsuccessfully on incomplete coverage, a wrong file, line or affected symbol, or any change to the [current regression expectations](baseline.json). Review changes individually, including improvements.

## Corpus and label review

[Corpus v1](corpus.json) pins archive revisions, SHA-256, licence files, exact paths, synthetic dependency coordinates and expected locations. The labels were frozen before the first scanner run, not inferred from findings. `imports` lists binding lines, `calls` lists direct calls to **other** exports, and `listed` maps advisory symbols to direct call lines. All locations are one-based. A case may have multiple valid witnesses. [The runner](score.py) checks the source file within its own manifest boundary, not just the line number.

| Upstream files | Licence selected | Label reference |
| --- | --- | --- |
| 5 goquery files | [BSD-3-Clause](https://github.com/PuerkitoBio/goquery/blob/7d37930884bfdad3d5a49b185e89be42f7bf4410/LICENSE) | [GO-2024-3333](https://pkg.go.dev/vuln/GO-2024-3333): `html.Parse` and `ParseFragment`, not `Render` or `EscapeString` |
| 5 express-jwt files | [MIT](https://github.com/auth0/express-jwt/blob/c4de5dea90f245b3a09873cb0f25dfc91f216bfe/LICENSE) | [GHSA-qwph-4952-7xr6](https://github.com/advisories/GHSA-qwph-4952-7xr6): `verify`, not `sign` or `decode` |
| 5 scikit-learn files | [BSD-3-Clause](https://github.com/scikit-learn/scikit-learn/blob/bddd9257f39f190fec3d72872cff73c2b3cc2734/COPYING) | [GHSA-9fq2-x9r6-wfmf](https://github.com/advisories/GHSA-9fq2-x9r6-wfmf): `numpy.load`, not `loadtxt`. The advisory is disputed. |
| 1 file each from [rust-postgres](https://github.com/sfackler/rust-postgres/blob/c50fcbd9fb6f0df53d2300fb429af1c6c128007f/LICENSE-MIT), [SQLx](https://github.com/launchbadge/sqlx/blob/c55aba0dc14f33b8a26cab6af565fcc4c8af8962/LICENSE-MIT) and [whoami](https://github.com/ardaku/whoami/blob/e4fa92e708916d1ca6edfebdcd8145f1178e38d2/LICENSE_MIT) | MIT option | [RUSTSEC-2024-0020](https://rustsec.org/advisories/RUSTSEC-2024-0020.html): `username` and `realname` in these examples. No platform inference. |

Only paths and labels are stored for upstream files. The runner reads whole files unchanged from verified archives, never extracts a tree or installs, builds, imports or runs examples. It supplies minimal manifests rather than claiming the upstream projects installed these versions. The original controls are [MIT](../../LICENSE). No Ruff examples, RustSec generated call pairs or existing reachability fixtures were reused. Packages or advisory facts may recur; this tests unseen **source**, not unseen advisories.

Review decisions and observed gaps:

- Direct calls count even in tests and branches. Imports, storing or passing a function (including SQLx's `unwrap_or_else` callback), local modules and shadowing parameters do not. This says nothing about runtime reachability or exploitability.
- `outer` and `inner` are nested projects with different pins of the same package. Only the child calls a listed function. File and version checks prevent credit leaking to the parent.
- The Go dot import binds the unqualified call, but the scanner reported only an import. All five express-jwt files use `var` bindings and returned `unknown`.
- Python's conditional import and call share a branch, so the binding is unambiguous. Rust's function-local `use` and direct calls inside `println!` arguments also count. All three cases returned `unknown`.

**Development results after tuning:** The same 50 cases now yield 32/32 package calls and 19/19 listed calls. The four express-jwt test files call `sign` and gained only package evidence. The other five gaps gained listed calls. The five remaining unknowns are negative controls, not misses. The table above preserves the [first observations](https://github.com/Mokto/paikata/blob/662f1f8b298e865f58522f4ceef12258d9db1284/tests/usage/baseline.json).

## First reserve evaluation

After freezing the scanner and [replacement reserve](evaluation2.json), we evaluated the [original reserve](https://github.com/Mokto/paikata/blob/9537bf657dc14fcdc4cdfbeb782e8628caa0b300/tests/usage/reserve.json) without tuning. All four languages had five synthetic cases each: package calls 3 TP / 2 TN, listed calls 2 TP / 3 TN, no FP, FN, unknown or incomplete results. That's 12/12 package calls and 8/8 listed calls, not an estimate of real-world coverage.

**Location review: 19/20 matched the frozen labels.** The Go `constant` control marked line 4, the closing parenthesis. The import path and reported location are on line 3. Only this label was corrected in the [regression copy](evaluation.json); no scanner change followed the evaluation. The scorecard reports this split separately under `<language>/evaluation`.

## Second reserve and new upstream files

We froze [reserve v3](reserve.json) before opening [reserve v2](evaluation2.json), unchanged from its published SHA-256 `695d26f21d69a260bcd9a4105a4cd2453dcafdba4ce42631e9e0112347f9c361`. We then pinned [13 whole files and their labels](upstream.json) from four repositories absent from the previous usage scorecard. Selection was manual, before scoring. No examples were executed. As above, the dependency versions come from synthetic manifests, **not** from an audit of the upstream repositories.

| Split | Task | N | TP | FP | TN | FN | Unknown + | Unknown − | Recall |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Reserve v2 | Package | 20 | 12 | 0 | 8 | 0 | 0 | 0 | 12/12 |
| Reserve v2 | Listed | 20 | 6 | 0 | 12 | 2 | 0 | 0 | 6/8 |
| Upstream | Package | 13 | 8 | 0 | 0 | 1 | 1 | 3 | 8/10 |
| Upstream | Listed | 13 | 3 | 0 | 5 | 1 | 0 | 4 | 3/4 |

The published v0.4.0 scanner and the [signed build of 13b2460](https://github.com/Mokto/paikata/actions/runs/49349855055) returned identical scorecards on Linux arm64 with the snapshots below. No cases were incomplete. All 29 non-abstentions had valid evidence locations, including imports. All three upstream files without a direct package call returned unknown, **not** a confirmed negative. Zero false positives here is not a precision estimate. The two tasks overlap; don't sum their misses.

| New files | Licence | Package / listed calls found | Label review |
| --- | --- | --- | --- |
| 5 Go SSH tests | [BSD-3-Clause](https://github.com/golang/crypto/blob/7042ebcbe097f305ba3a93f9a22b4befa4b83d29/LICENSE) | 4/4 · 2/2 | [GO-2024-3321](https://pkg.go.dev/vuln/GO-2024-3321): both direct server constructor calls matched. |
| 2 node-jwks-rsa tests | [MIT](https://github.com/auth0/node-jwks-rsa/blob/527d44fa803bce5376a0397ef4407b01b81af2c2/LICENSE) | 1/1 · — | [GHSA-qwph-4952-7xr6](https://github.com/advisories/GHSA-qwph-4952-7xr6): signing isn't verification. |
| 5 PyYAML examples/tests | [MIT](https://github.com/yaml/pyyaml/blob/41309b0bcb4559edb1d691d47199035ef539d785/LICENSE) | 3/4 · 1/2 | [GHSA-8q59-q68h-6hv4](https://github.com/advisories/GHSA-8q59-q68h-6hv4): the highlighter reports only an import, missing the direct `full_load` call on line 40. |
| 1 time benchmark | [MIT option](https://github.com/time-rs/time/blob/4235bd860d6c0fe074b06e172010d34e3399ffd8/LICENSE-MIT) | 0/1 · — | [RUSTSEC-2020-0071](https://rustsec.org/advisories/RUSTSEC-2020-0071.html): with an explicit `extern crate`, the clock calls on lines 11–12 returned unknown. Neither is listed. |

The two remaining gaps are both in the Pillow controls. Both calls to [`ImageFont.truetype`](https://github.com/advisories/GHSA-8ghj-p4vj-mr35) were found at the right line but only as package calls. The label tests the named function, not whether the other conditions in the advisory hold. The other reserve cases cover Go SSH, [validator](https://github.com/advisories/GHSA-9965-vmph-33xx) and time.

**Advisory detection is separate.** [The inventory check](../ecosystems.py) pairs the six versions above with their published fixes. Only the named advisory or an alias counts. All six affected coordinates matched and none of the six fixed controls matched that advisory. This is a feed consistency check, not independent evidence that a package is safe. The nightly tracker compares usage with the labels independently of the regression baseline.

**Development results after tuning:** Only the four records above changed. Both Pillow calls now match `truetype` on line 4. A separate `getattr` read no longer suppresses PyYAML's direct call on line 40. The Rust benchmark now has package evidence on line 11, not a listed call. Across these 33 cases, package recall rose from 20/22 to 22/22 and listed recall from 9/12 to 12/12. The three upstream package negatives remain unknown.

**Split discipline:** All 103 evaluated cases are now regression data. Do not report improvements from tuning on them as fresh held-out results. The runner checks the checksum and disjointness of the 20 new controls but never materializes or scores them. Before evaluating a frozen future scanner, freeze a successor reserve. Retire any case inspected for tuning to development before scoring. Do not regenerate labels from predictions.

## Reproduction

To reproduce the first measurement (including its expectations), use [the benchmark at 662f1f8](https://github.com/Mokto/paikata/tree/662f1f8b298e865f58522f4ceef12258d9db1284/tests/usage) with `ghcr.io/mokto/paikata@sha256:d61cb4905f2c12043c4963e9b29256df4ee97f16c9ea77f4743f64250549c91e`. On that revision the following recomputes the original table without scanners, databases or downloads. On later revisions it scores the reviewed development expectations:

```sh
(cd tests/usage && python3 -B - <<'PY'
import json
from score import here, score
corpus = json.loads((here / "corpus.json").read_bytes())
baseline = json.loads((here / "baseline.json").read_bytes())
for language in ("go", "npm", "python", "rust"):
    cases = corpus[language]["cases"]
    predictions = {k: baseline[f"{language}/{k}"][0] for k in cases}
    print(language, score(cases, predictions))
PY
)
```

For a fresh measurement, run `./tests/docker-parity.sh` or substitute the matching scanner image in the following command from the repository root with [warm read-only snapshots](../../README.md#offline-worker-snapshots). The runner fetches the ten pinned archives only if no directory is supplied. For network isolation, populate `$ARCHIVES` with `https://codeload.github.com/<repository>/tar.gz/<revision>` saved as `<archive-key>.tar.gz` using the `archives` tables in `corpus.json` and `upstream.json`.

```sh
image=ghcr.io/mokto/paikata:v0.4.0@sha256:13d1b24a3bd993e1ff369058274f7b8082d34af7957620082e4267b70c9c1225
docker run --rm --network none --cap-drop ALL --entrypoint python3 \
  -e TRIVY_CACHE_DIR=/trivy -v "$TRIVY_CACHE_DIR:/trivy:ro" \
  -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv -v "$OSV_SNAPSHOT:/osv:ro" \
  -v "$PWD/tests:/tests:ro" -v "$ARCHIVES:/archives:ro" \
  "$image" /tests/usage/score.py /archives
```

The local build and published Linux arm64 image produced identical JSON. The first run used Trivy DB schema 2, updated `2026-12-13T19:11:20Z`, and indexed OSV archives. Public feeds rotate; retain the snapshots for exact replay. SHA-256:

```text
fb1a7a6d1478d85c70ba7d05ff578d9e9b5f090daa4b658e65b1d0257b4ff21e  db/trivy.db
8f958e045b4d75939ffe12fe004dab558f347436795040c21ad555354c898734  osv-scalibr/Go/all.zip
de990f85976cf65407927610b8dc16eebac8aa6ebbcac197b7818c1f0019ceb6  osv-scalibr/Go/all.idx
fb22d26e62d1f55239403f7f5978b7b89bbca7791a85ce71a128cf17be408532  osv-scalibr/npm/all.zip
898d1efe822dd68366f2a59f8ebf305980dc9ec710aa276da94ab453e9bedea1  osv-scalibr/npm/all.idx
f7e755f407a943854aaba7e8b248d15277107f0683a23a3a9d077d12c87343e4  osv-scalibr/PyPI/all.zip
364258fdacfcc281792b39bbf1739de61a6d2083e7f5d59b1c944f318fc05c79  osv-scalibr/PyPI/all.idx
197eacfc5ca5daf76deeebb5931dee99143ca0106d715e14facc47598009083a  osv-scalibr/crates.io/all.zip
7a45214f962538a2a81a2a78c18431e62bc0a81d314dc2f9c25735a51f6e04f2  osv-scalibr/crates.io/all.idx
```
