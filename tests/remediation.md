# npm upgrade scorecard

On three historical npm manifest pairs, Paikata proposed upgrades for **27 of 39** affected package occurrences. All 19 distinct proposed releases were published and cleared both advisory feeds. Only **17 of the 27** fit all current parent constraints. The other ten require changing at least one parent or its dependency constraints. This is a small, deliberately selected regression panel, not an estimate of how many upgrades will work in production.

## Protocol frozen before scoring

Freeze the scanner at [98e015b](https://github.com/Mokto/paikata/commit/98e015b57db284786724df2f985f63d1614fa0ca). Use the exact `package.json` and `package-lock.json` pairs from three historical teaching projects, not source trees or installed packages. The [runner](remediation.py) pins both file hashes per project. These are the last lockfile revisions before June 2024, selected for small size, lockfile v2/v3 and different direct dependencies. They are not current project assessments.

| Pair | Upstream | Licence | Reviewed direct controls |
| --- | --- | --- | --- |
| library | [MDN local library](https://github.com/mdn/express-locallibrary-tutorial/tree/a95e1e0d989f7bb61d2b49316a45e54d43150042) | CC0-1.0 | Express 4.19.2, Mongoose 8.4.1 |
| getting-started | [Heroku Node](https://github.com/heroku/node-js-getting-started/tree/bf257f0c228dabe5c3ea340d4553a767a540e615) | Unlicense | Express 4.19.2 |
| desktop | [Electron quick start](https://github.com/electron/electron-quick-start/tree/e142c370b73e9f293114fd4e3c8b9bba4cca7c56) | CC0-1.0 | Electron 30.0.9 |

- Count one affected package per lockfile, name and installed version, not one per advisory. Require the same recommendation or abstention across all its findings. Track direct and indirect separately. A withheld suggestion is not evidence that no fix exists. An incomplete scan is not a successful abstention.
- Original label (one withdrawal, adjudicated below): require both Express advisories [GHSA-qw6h-vgh9-j6wx](https://github.com/advisories/GHSA-qw6h-vgh9-j6wx) and [GHSA-pj86-cfqh-vqx6](https://github.com/advisories/GHSA-pj86-cfqh-vqx6). A candidate in major 4 must reach **4.22.0**, not just 4.20.0. For Mongoose, [GHSA-m7xq-9374-9rvx](https://github.com/advisories/GHSA-m7xq-9374-9rvx) requires at least **8.8.3** on major 8. These are lower bounds, not claims that the boundary is safe. For Electron, [GHSA-vmqv-hx8q-j7mg](https://github.com/advisories/GHSA-vmqv-hx8q-j7mg) covers every 30.x release. Expect no same-major recommendation.
- Evaluate the complete direct declaration set, not just the named positives. On these pairs, every stable direct installation has a positive major and a caret declaration except MDN's two tildes (`debug`, `http-errors`), which must stay in the same minor. The exact prerelease Pug pin is ineligible. A transitive package must not claim compatibility with a direct declaration. No source-free report can establish manifest compatibility.
- Separately pair the same Express 4.19.2 installation with `^4.19.2` (in range), `4.19.2` and `~4.19.2` (edit required), and `4.x` (accepted by npm; `unknown` until partial ranges were supported, now `in_range`). The hyphen range `4.19.2 - 4`, added later, stays unsupported: expect unknown. Do not count unknown as a negative. These controls are synthetic, not more projects.
- Independently rebuild one-package lockfiles for installed controls and proposed releases. Run both native scanners directly, offline, with all advisories including unfixed ones. Require evidence that both readers saw each version, installed matches reproduce, and neither feed reports **any** advisory on a target. This checks consistency using the same databases, not independent feed accuracy. Separately check proposed releases against public npm publication metadata. No registry query is part of scanner execution.

## First measurement and review

Linux arm64, scanner revision above, [frozen Trivy and npm OSV databases](usage/README.md#reproduction), December 2026. The test only reads the six pinned JSON files and inert synthetic manifests. It never installs dependencies, runs project code, regenerates a lockfile or tests a build.

| Historical cases | Affected | Suggested | Withheld | All current parents accept | At least one parent excludes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Direct | 7 | 5 | 2 | 5 | 0 |
| Transitive | 32 | 22 | 10 | 12 | 10 |
| Total | 39 | 27 | 12 | 17 | 10 |

- **Label correction, not a scanner fix.** The original Express check failed: the scanner proposed 4.20.0, not 4.22.0. GitHub [withdrew GHSA-pj86-cfqh-vqx6](https://github.com/advisories/GHSA-pj86-cfqh-vqx6) on 2025-12-02. Exclude that advisory from active requirements rather than count it as a miss. Keep the 4.20.0 floor for GHSA-qw6h-vgh9-j6wx. This is one repeated labeling error across two historical and four synthetic declarations. The scanner did not change.
- **Manifest judgments.** All five historical direct suggestions were in range. Paikata abstained on all 22 transitive constraints. On the four separate Express controls, it reported one in range, two requiring edits and one unknown, as expected. Source-free rechecks reproduced the findings without compatibility or reachability evidence. The first comparison also caught the source-specific prefix of the remediation text; the runner now checks for generic advice on recheck and compares the candidate text separately.
- **Grouped fixes.** The eleven Mongoose advisories shared 8.24.10, well beyond the first reviewed boundary. Electron and the prerelease Pug installation had no direct suggestion. Of the 27 suggestions, repeated coordinates reduce to 19 distinct installed-to-target pairs. The four synthetic controls add no new target.
- **Parent constraints.** Express 4.19.2 pins `body-parser`, `path-to-regexp`, `qs` and `serve-static` in both web projects. Those eight suggestions cannot be applied in isolation. The other two conflict with tilde ranges on `on-headers` and `validator` in the library project. These are not incorrect scanner compatibility claims: the scanner reported unknown. A parent upgrade could change those constraints. Passing this check does not prove that the entire new dependency graph resolves, is free of other advisories, or works at runtime.

### Post-measurement evidence

[Reviewed targets](remediation.tsv) record the historical pair, exact installed and proposed versions, npm publication date and whether all incoming ranges accept that release. These observations were made **after** collecting predictions, not used to select the inputs. The offline runner only credits an exact match; a new suggestion is `unreviewed`, not a compatibility failure or a verified publication. Do not refresh these observations automatically when feeds change.

To audit the observations, read the public npm registry metadata for each reviewed name. Check `versions[target].version` and the date of `time[target]`. In the first measurement all 19 had both. With npm's Arborist 9.9.2, use `loadVirtual()` on each isolated pair (offline, scripts disabled), not an install or a resolution. For every inventory node matching the exact package and installed version, inspect every `edgesIn` entry. Require at least one incoming edge per node, valid edges, and a valid range accepting the installed version. Check the target against **every** such range with node-semver 7.8.5 `satisfies`. Missing or ambiguous evidence cannot establish acceptance. These tools are not scanner dependencies.

## Development check: transitive constraints

On the same frozen inputs, `upgrade.blocking_parents` now distinguishes
the 12 accepted transitive suggestions from the ten blocked ones. The
runner compares the exact parent names and installed versions from the
Arborist review, including both parents of `qs` and `on-headers`. The two
versions of `brace-expansion` in the Heroku example resolve through
different parents. No direct manifest judgment is inferred for a transitive
package, and no parent evidence is carried over to a source-free recheck.
These are regression results, not a new held-out measurement.

## Reproduction

Run `python3 /tests/remediation.py` in a scanner image with warm Trivy and npm OSV databases to download the checksummed pairs. For isolated replay, place the two original files under each of `$PAIRS/{library,getting-started,desktop}/` using the pinned revisions above. From the repository root:

```sh
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  -e TRIVY_CACHE_DIR=/trivy -v "$TRIVY_CACHE_DIR:/trivy:ro" \
  -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv -v "$OSV_SNAPSHOT:/osv:ro" \
  -v "$PWD/tests:/tests:ro" -v "$PAIRS:/pairs:ro" \
  --entrypoint python3 "$IMAGE" /tests/remediation.py /pairs
```

The runner rejects partial reports, missing coordinates, contradictory grouped suggestions, compatibility disagreements, lost installed matches and residual advisories. The native verification uses fresh lockfiles, not the planner's candidate SBOM or index predictions. Do not pool source and inventory results as independent measurements.

## First parent-constraint holdout

We froze [scanner #59](https://github.com/Mokto/paikata/commit/2c1ed04734909b6a53104a2ad4ae4ffca13acc9a) and the replacement reserve below before evaluating the two manifest pairs reserved in [#57](https://github.com/Mokto/paikata/pull/57). We used both, with no exclusions based on scanner output.

- [VS Code Hello World](https://github.com/microsoft/vscode-extension-samples/tree/f4e09a3b7bce2604b93be118f9e006ef808e1ae9/helloworld-sample)
- [Octokit REST](https://github.com/octokit/rest.js/tree/bc41b700870420f814d3ea4db7f1390c360ceaf2)

### Protocol

Use the same frozen Trivy and npm OSV snapshots as the first scorecard.
Before reading predictions, compute and pin the complete incoming edge
graph of both pairs with npm Arborist 9.9.1 `loadVirtual()` and freeze the
[scorer](parents.mjs). Include every installation, not just packages in
scanner output. No install, package scripts, upstream builds or networked
resolution. Both projects are MIT licensed.

Group advisory findings by pair, package and installed version, requiring
consistent upgrades and complete source and SBOM reports. Classify direct
packages by root edges, independently of scanner paths. Separate missing
or ambiguous installations (including aliases), withheld recommendations
and unsupported reference ranges from transitive suggestions we can judge.
For each such suggestion, node-semver 7.8.5 must accept the installed
version on every incoming edge. Include peers and optional dependencies.
Compare the exact sorted set of immediate parents excluding the proposed
version, including every matching copy. Count a missing field as an
abstention, split by reference verdict. Count an incorrect empty list,
a spurious blocker and a wrong nonempty set separately. Never infer
security, installability or coverage of undiscovered advisories from this
conditional measurement. Keep the two projects separate.

### First results (Linux arm64, scanner 2c1ed04)

| Project | Affected | Direct | Transitive withheld | Unscorable suggestions | Correct parent sets | Wrong sets | Unknown: would fit | Unknown: blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| VS Code Hello World | 10 | 0 | 1 | 0 | 9 | 0 | 0 | 0 |
| Octokit REST | 46 | 5 | 13 | 2 | 0 | 0 | 22 | 4 |

**Coverage was 9/35 (26%)** on suggestions with a reference verdict. All nine answers
were correct empty lists. There were no false blockers, incorrect empty
lists or partial sets, but **no confirmed blocker received an answer**
(0/4). Do not interpret 9/9 as evidence that the scanner can reliably
name blockers. These projects were held out, not their entire dependency
graphs: 16 of 35 suggestions repeated a package and version change from the first
panel, including all four blocked cases.

- The VS Code lockfile has 134 installations. All nine proposals fit.
- Octokit has 1,128 installations. The first alias (`fetch-mock`) makes
  [the original check](https://github.com/Mokto/paikata/blob/2c1ed04734909b6a53104a2ad4ae4ffca13acc9a/src/upgrade/npm.rs)
  abandon the entire lockfile. It also contains 207 bundled entries. Only
  four of the 26 scored proposals include a bundled installation.
  `@babel/core` and `@babel/runtime` have an aliased parent, so the
  reference excludes both from the 35 rather than guessing its identity.
- Express 4.19.2 pins `body-parser` 1.20.2, `path-to-regexp` 0.1.7,
  `serve-static` 1.15.0 and `qs` 6.11.0. Body-parser 1.20.2 also pins
  `qs`. All five edges exclude the proposed releases.

The [original grouped observations](parents.json) are now regression
data. Keep them unchanged when testing later scanner versions.

### Development results: isolated aliases and bundles

On the same versions and snapshots, coverage increased from 9/35 to
30/35. VS Code stayed at nine correct answers. Octokit gained 17 correct
empty lists and all four exact blocker sets, including both parents of
`qs`. No answered set disagreed with the reference. The five remaining
abstentions were `browserslist` (peer constraint) and four packages with
bundled copies: `brace-expansion` 2.0.1, `cross-spawn`, `diff` and
`postcss-selector-parser`. The unbundled 1.1.11 installation of
`brace-expansion` received an answer. The two unscored Babel cases
remain unknown. This is a regression comparison, not a fresh measurement.

## Second parent-constraint holdout

We froze [scanner #66](https://github.com/Mokto/paikata/commit/91a872b069eeba7a2c6fa1a9c9acfc7e61080ab6)
and the successor below before evaluating the two MIT-licensed projects
reserved in [#61](https://github.com/Mokto/paikata/pull/61). We used the
last root lockfile revisions before December 2024 and the [same protocol](#protocol)
and advisory snapshots as the first holdout. The two new pairs were scanned
together, separately from the earlier projects.

Use the same reference versions and the effective incoming specifications
reported by Arborist, including root overrides. Reference evidence concerns
the recorded ranges only, not whether npm will actually select the release.
Count each proposal once per project; a repeated version change means the
same package, installed version and proposed version.

- [Setup Node](https://github.com/actions/setup-node/tree/1c7b2db92075f828bee89d7e19d33a911d15e7b3)
- [Mocha](https://github.com/mochajs/mocha/tree/43c3157c6ef4f2d4bfecf3ad3a42479fd64187b8)

### First results (Linux arm64, scanner 91a872b)

| Project | Affected | Direct | Transitive withheld | Correct parent sets | Wrong sets | Unknown: would fit | Unknown: blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Setup Node | 22 | 1 | 8 | 11 | 0 | 2 | 0 |
| Mocha | 90 | 8 | 24 | 0 | 0 | 48 | 10 |

**Coverage was 11/71 (15%)**. All 11 answers correctly indicated that
the installed parents accept the candidate. There were no false blockers,
incorrect empty lists or partial sets. The scanner abstained on all ten
confirmed blocked upgrades. All 71 transitive suggestions had reference
verdicts. The [original observations](parents2.json) are now regression
data, separate from the first holdout and its tuning results.

- **Setup Node:** 464 installations. All 13 suggestions fit. The two
  abstentions, `@babel/core` and `browserslist`, have peer constraints.
- **Mocha:** 1,398 installations. A root override makes the
  [scanner](https://github.com/Mokto/paikata/blob/91a872b069eeba7a2c6fa1a9c9acfc7e61080ab6/src/upgrade/npm.rs)
  skip parent checks for the entire lockfile. Arborist reported one changed
  edge, from `karma-sauce-launcher` to `webdriverio`. None of the 58
  suggestions targeted `webdriverio`. Other limitations may still apply.
- **Overlap:** 7/13 Setup Node and 12/58 Mocha proposals repeated changes
  from the first holdout. Of those, three and eight respectively also
  appeared on the original teaching projects. No additional changes
  overlapped just the teaching projects. Of the 52 new changes, four
  received a verdict. Only `qs` among the ten blocked cases repeated an
  earlier version change.

Review of all ten blocked Mocha upgrades:

| Installed | Suggested | Parents that exclude the suggestion |
| --- | --- | --- |
| diff 4.0.2 | 4.0.4 | unexpected 11.15.1 |
| engine.io 6.4.1 | 6.6.13 | socket.io 4.6.1 |
| minimatch 3.0.8 | 3.1.4 | markdownlint-cli 0.30.0 |
| prismjs 1.29.0 | 1.30.0 | markdown-it-prism 2.3.0 |
| qs 6.11.0 | 6.16.1 | body-parser 1.20.2 |
| serve-static 1.13.2 | 1.16.0 | browser-sync 2.28.3 |
| tar-fs 2.1.1 | 2.1.4 | puppeteer-core 13.1.3 and 13.7.0 |
| ws 8.11.0 | 8.23.0 | engine.io-client 6.4.0, engine.io 6.4.1, socket.io-adapter 2.5.2 |
| ws 8.2.3 | 8.23.0 | puppeteer-core 13.1.3 |
| ws 8.5.0 | 8.23.0 | puppeteer-core 13.7.0 |

### Development results: isolated override selectors

On the frozen second panel, parent verdicts rose from 11/71 to 60/71.
All 60 agreed with npm: 52 accepted and eight blocked. Setup Node was
unchanged. Mocha gained 41 accepted and eight blocked verdicts. The
five direct Mocha suggestions also fit their declared ranges; those
are not part of the transitive score.

Mocha's nine remaining unknowns include the blocked `diff` 4.0.2 and
`minimatch` 3.0.8 upgrades. The root declares different versions of
`diff`, `js-yaml` and `minimatch`, and the scanner excludes those names
from transitive checks. One `minimatch` copy also has an overridden
parent. Peer constraints and a partial-major range account for the
other unknowns. These are development results on the same fixtures, not
another held-out measurement.

### Development results: separate direct and nested versions

On the same second panel, parent verdicts rose from 60/71 to 64/71.
All 64 matched npm, including all ten blocked upgrades. Mocha's four
new verdicts distinguish nested copies from the versions declared at
the root:

- `unexpected@11.15.1` blocks the `diff` 4.0.2 upgrade, while
  `markdownlint-cli@0.30.0` blocks the `minimatch` 3.0.8 upgrade.
- The parents of `js-yaml` 3.14.1 and `minimatch` 3.1.2 accept their
  proposed upgrades. The parent of `minimatch` 6.2.0 is overridden,
  so that copy stays unknown.

The first panel stayed at 30/35. These are regression results.

## Third parent-constraint holdout

We froze [scanner #75](https://github.com/Mokto/paikata/commit/4896d9014c072753671084b8760d66cf2de9da6c)
and the successor below before opening the two projects reserved in
[#69](https://github.com/Mokto/paikata/pull/69). Use both root manifest
pairs from the last lockfile revisions before June 2025, the [same
protocol](#protocol), effective incoming ranges and frozen databases.
Scan these pairs together, separately from the other panels. Report
overlap with earlier suggestions by package, installed version and
proposed version, counting each suggestion once per project.

- [Rollup](https://github.com/rollup/rollup/tree/0fbd796d4efcb32ab55dba4560cb5751a64cbe2e) (MIT)
- [nyc](https://github.com/istanbuljs/nyc/tree/41f4476f9f1010367d62c9e7841e14cfe4a2801a) (ISC)

### First results (Linux arm64, scanner 4896d90)

| Project | Affected | Direct | Transitive withheld | Correct parent sets | Wrong sets | Unknown: would fit | Unknown: blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rollup | 53 | 4 | 15 | 0 | 0 | 30 | 4 |
| nyc | 30 | 2 | 10 | 15 | 0 | 3 | 0 |

**Coverage was 15/52 (29%).** All 52 transitive suggestions had reference
verdicts. All 15 answers correctly indicated that the parents accept
the candidate. The scanner abstained on all four blocked upgrades; it
did not incorrectly call them compatible. Keep the [first observations](parents3.json)
separate from later regression results.

- **Rollup:** 1,179 installations. The root overrides `readable-stream`
  with an npm alias. The [scanner](https://github.com/Mokto/paikata/blob/4896d9014c072753671084b8760d66cf2de9da6c/src/upgrade/npm.rs)
  rejects that manifest for compatibility checks. Independently,
  `emmet@2.4.11` has workspace metadata in its lockfile entry, which
  prevents parent checks across the lockfile. Neither is evidence that
  a particular upgrade is blocked. All four direct suggestions fit their
  root declarations but had unknown manifest compatibility.
- **nyc:** 929 installations. All 18 transitive suggestions fit. The three
  abstentions (`@babel/core`, `browserslist` and `yaml`) have peer
  constraints. Both direct recommendations were withheld.
- **Overlap:** 13/18 nyc and 9/34 Rollup suggestions repeated earlier
  version changes. Only 2/30 previously unseen changes received a verdict.
  Seven changes appeared in both projects. For example, nyc's parents
  accept the same Lodash upgrade that Rollup's licence plugin excludes.

All four blocked upgrades were in Rollup:

| Installed | Suggested | Parents that exclude the suggestion |
| --- | --- | --- |
| @vue/server-renderer 3.5.16 | 3.5.42 | vue 3.5.16 |
| lodash 4.17.21 | 4.18.1 | rollup-plugin-license 3.6.0 |
| lodash-es 4.17.21 | 4.18.1 | @chevrotain/cst-dts-gen 11.0.3, @chevrotain/gast 11.0.3, chevrotain 11.0.3 |
| moment 2.30.1 | 2.31.0 | rollup-plugin-license 3.6.0 |

### Development results: alias overrides and installed workspace metadata

On the same third panel, coverage rose from 15/52 to 40/52. All 40
answers matched npm: 36 accepted and four exact blocker sets, including
all three parents of `lodash-es`. Rollup gained 25 answers and all four
of its direct suggestions were in range. nyc was unchanged. Coverage
on the 30 version changes absent from earlier panels rose from 2/30 to
19/30. These are regression results, not a new held-out measurement.

Of Rollup's nine remaining abstentions, six have incoming peer constraints,
including the overridden `axios`. Two more (`follow-redirects` and
`form-data`) have `axios` as a parent. The last, `picomatch` 2.3.1,
shares its name with a different installation subject to a peer constraint.
The first two panels stayed at 30/35 and 64/71.

### Development results: peer constraints

On the same fixtures, checking installed peers and accepting spaces
between comparators and versions added 13 correct acceptance verdicts.
Five were for `browserslist` with a `>= 4.21.0` peer range. Rollup's
`picomatch` 2.3.1 no longer loses guidance because of a peer constraint
on 4.0.2. Coverage on the third panel's 30 previously unseen changes
rose from 19/30 to 26/30.

| Regression panel | Before | After | Accepted | Blocked | Wrong sets | Unknown |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| VS Code and Octokit | 30/35 | 31/35 | 27 | 4 | 0 | 4 |
| Setup Node and Mocha | 64/71 | 68/71 | 58 | 10 | 0 | 3 |
| Rollup and nyc | 40/52 | 48/52 | 44 | 4 | 0 | 4 |

All 18 blocked suggestions retained their exact parent sets. None of the
newly answered cases was blocked. The peer-specific blocking checks use
synthetic fixtures, not additional held-out examples. Unsupported ranges
such as Setup Node's prerelease peer constraints on `@babel/core` and
Rollup's `^8` peer range on `postcss` still yield unknown.

## Fourth parent-constraint holdout

We froze [scanner #79](https://github.com/Mokto/paikata/commit/03ee95d18f8634cc9dbab8149cfc9c0b2c329907)
and the successor below before opening the two projects reserved in
[#76](https://github.com/Mokto/paikata/pull/76). Use both root manifest
pairs from the last lockfile revisions before December 2025. Follow the
[same protocol](#protocol) with the same snapshots and effective incoming
ranges. Scan the pair together, separate from the earlier panels. Count
overlap with all previous panels by package, installed version and proposed
version, once per project. Report suggestions with incoming peer constraints
separately as a subset, not extra observations.

- [Cache](https://github.com/actions/cache/tree/5868a9c4a9ad6586e6f5d43cb1250d1ae7937d61) (MIT)
- [Axios](https://github.com/axios/axios/tree/08b84b52d5835d0c7b81049c365c3d271ade8bff) (MIT)

### First results (Linux arm64, scanner 03ee95d)

| Project | Affected | Direct | Transitive withheld | Correct parent sets | Wrong sets | Unknown: would fit | Unknown: blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cache | 16 | 0 | 4 | 0 | 0 | 12 | 0 |
| Axios | 97 | 9 | 34 | 50 | 0 | 3 | 1 |

**Coverage was 50/66 (76%).** All 66 transitive suggestions had reference
verdicts. All 50 answers matched npm: 40 accepted and ten exact blocker
sets. The scanner abstained on one of the eleven blocked upgrades and
made no incorrect claims. Keep the [first observations](parents4.json)
separate from later regression results.

- **Cache:** 508 installations. The root depends on `@actions/cache`
  through `file:../packages/cache`, a link outside the pair. A link
  prevents parent checks across the whole
  [lockfile](https://github.com/Mokto/paikata/blob/03ee95d18f8634cc9dbab8149cfc9c0b2c329907/src/upgrade/npm.rs),
  so all twelve suggestions were unknown. All twelve fit their parents.
- **Axios:** 2,266 installations in a v2 lockfile. Its four abstentions use
  ranges the scanner does not parse: `^1` for `node-forge`, `2 || 3 || 4 || 5`
  for `semver` 5.7.1, `^3 || ^4` for `picomatch` 4.0.3, and `3.x` and
  `2 >=2.2.1` alternatives for `semver` 7.3.8. Only the last was blocked,
  by `@release-it/conventional-changelog` 5.1.1.
- **Direct:** all seven Axios direct suggestions were `in_range` and the
  other two were withheld. This judges the root declaration only. Express
  4.21.1 pins `body-parser` 1.20.3, so the in-range `body-parser` 1.20.9
  suggestion still requires an Express upgrade.
- **Peers:** five transitive suggestions had incoming peer constraints.
  Axios's `ajv` and `browserslist` were accepted. The `picomatch`
  abstention is listed above; Cache's two fell under the link.
- **Overlap:** 30 of 66 suggestions were version changes absent from all
  earlier panels (4 Cache, 26 Axios). 23/30 received a correct verdict,
  including 7 of the 8 previously unseen blocked changes. All seven
  version changes shared by both projects were answered in Axios and
  unknown in Cache.

Review of the eleven blocked Axios upgrades:

| Installed | Suggested | Parents that exclude the suggestion |
| --- | --- | --- |
| diff 5.0.0 | 5.2.2 | mocha 10.3.0 |
| form-data 2.3.3 | 2.5.6 | request 2.88.2 |
| js-yaml 4.1.0 | 4.3.2 | mocha 10.3.0 |
| lodash 4.17.21 | 4.18.1 | release-it 15.11.0 |
| minimatch 5.0.1 | 5.1.8 | mocha 10.3.0 |
| path-to-regexp 0.1.10 | 0.1.13 | express 4.21.1 |
| qs 6.13.0 | 6.16.1 | body-parser 1.20.3, express 4.21.1 |
| qs 6.5.3 | 6.16.1 | request 2.88.2 |
| semver 7.3.8 | 7.5.2 | @release-it/conventional-changelog 5.1.1 (unknown) |
| semver 7.5.1 | 7.5.2 | release-it 15.11.0 |
| ws 8.17.1 | 8.23.0 | engine.io 6.6.2, socket.io-adapter 2.5.5 |

### Development results: partial and prerelease ranges and links

The fourth panel is now a regression panel. Parsing partial ranges such as
`^1`, `3.x` and `2 || 3`, and ranges with prerelease bounds such as
`^7.0.0-0`, answered all four Axios abstentions, including the
`@release-it/conventional-changelog` blocker. Limiting a `file:` link to the
names its two entries install or declare answered all twelve Cache suggestions.
Every new answer matched npm.

| Regression panel | Before | After | Accepted | Blocked | Wrong sets | Unknown |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| VS Code and Octokit | 31/35 | 31/35 | 27 | 4 | 0 | 4 |
| Setup Node and Mocha | 68/71 | 70/71 | 60 | 10 | 0 | 1 |
| Rollup and nyc | 48/52 | 49/52 | 45 | 4 | 0 | 3 |
| Cache and Axios | 50/66 | 66/66 | 55 | 11 | 0 | 0 |

The eight remaining abstentions are four Octokit versions that also have a
copy bundled inside npm and four Rollup or Mocha candidates with an overridden parent.
Paikata does not simulate either.

Every range in the eight lockfiles, other than hyphen ranges, tags and
`npm:` or `file:` specifiers, was compared with npm's `semver` on 160
stable versions: 232,000 pairs over 1,450 ranges, with no disagreements.
Against the previous build, SBOM rechecks were byte-identical and only
parent guidance changed: 89 findings gained `[]` and one gained a blocker.

## Fifth parent-constraint holdout

We froze [scanner #83](https://github.com/Mokto/paikata/commit/b354d90)
and the successor below before opening the two projects reserved in
[#80](https://github.com/Mokto/paikata/pull/80). Use both root manifest
pairs from the last lockfile revisions before June 2026. Follow the
[same protocol](#protocol) with the same snapshots and effective incoming
ranges. Scan the pair together, separate from the earlier panels. Count
overlap with all previous panels by package, installed version and proposed
version, once per project.

Jasmine's lockfile installs `jasmine`, `jasmine-core` and
`jasmine-browser-runner` from Git, which leaves dependency and malware
coverage incomplete for the combined scan. We decided before scoring to
require exactly these two incomplete scopes for this pair and to score the
suggestions that the scan still reports. Git-sourced packages cannot receive
suggestions, so the affected count is a lower bound.

At scanner b354d90 the source-free SBOM recheck reported complete
coverage, because the SBOM listed the three Git packages as ordinary
registry versions. The SBOM now records the gap, so the runner requires
`deps:sample` on recheck too. An SBOM recheck never establishes malware
coverage.

- [Marked](https://github.com/markedjs/marked/tree/763f72903f032bca64bb5c3c0633276aa924df70)
- [Jasmine](https://github.com/jasmine/jasmine/tree/ae3292604d32a1fa2ac1a255bfc2d76a06c3cd79)

### First results (Linux arm64, scanner b354d90)

| Project | Affected | Direct | Transitive withheld | Correct parent sets | Wrong sets | Unknown: would fit | Unknown: blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Marked | 26 | 2 | 5 | 10 | 0 | 8 | 1 |
| Jasmine | 18 | 1 | 3 | 14 | 0 | 0 | 0 |

**Coverage was 24/33 (73%).** All 33 transitive suggestions had reference
verdicts. All 24 answers matched npm, and all were acceptances. The scanner
abstained on the panel's only blocked upgrade and made no incorrect claims.
Keep the [first observations](parents5.json) separate from later
regression results. The 364 earlier-panel rows were identical to the
[partial-range results](#development-results-partial-and-prerelease-ranges-and-links).

- **Marked:** 690 installations. Eight abstentions are versions installed
  only inside npm's bundled `node_modules`, under the `npm` dev dependency.
  The reference accepts them because their ranges allow the candidate, but
  a lockfile refresh cannot change a bundled copy; only an npm upgrade can.
  The ninth is `marked` 18.0.0, nested under `@markedjs/testutils`, which
  pins it exactly. Two separate reasons kept it unknown: the parent's own
  version `18.0.0-1` is a prerelease, and the same coordinate is also
  installed as the `marked-repo` alias from a GitHub tarball, which a
  lockfile refresh cannot change. (The first report named only the
  prerelease.)
- **Jasmine:** 315 installations, all 14 suggestions answered.
- **Direct:** Marked's `esbuild` suggestion was `in_range`. Its exact
  `markdown-it` 14.2.0 pin was `manifest_change_required`. Jasmine's
  direct `glob` finding was withheld.
- **Peers:** of two suggestions with incoming peer constraints, Jasmine's
  `browserslist` was accepted. Marked's `picomatch` is one of the bundled
  copies.
- **Overlap:** 27 of 31 distinct version changes were absent from all
  earlier panels. 19/27 received a correct verdict; the eight others are
  the bundled copies and the prerelease-parent blocker.

### Development results: prerelease parents

Parents with full prerelease versions such as `1.0.0-beta.1` can now be
named as blockers. Wildcards, build metadata and `v` prefixes stay unknown.
All 408 rows across the five panels were unchanged: Marked's `marked`
18.0.0 remains unknown because of the tarball alias, which is correct.

### Development results: parents of direct installations

Direct npm suggestions with a manifest verdict now also list installed
packages that use the root copy and exclude the candidate. The project's
own declaration stays in `manifest_compatibility`. Paikata `HEAD` was
compared with and without the change on the same pairs, image build and
snapshots. Across the 408 rows, the only difference was 21 direct
suggestions that gained `blocking_parents`; no other field changed. The
reference scores those rows as `direct_*` with non-root edges only, and
all 21 agreed with npm. Twenty were `[]`. Axios's in-range `body-parser`
1.20.9 now names `express@4.21.1`, which pins 1.20.3, so refreshing the
lockfile alone would keep a vulnerable copy nested under Express. Eleven
direct rows without a parent verdict remain `direct`: withheld
suggestions and the abstentions above. These are development results on
seen panels, not a held-out measurement.

## Replay all five parent holdouts

Use Python 3.10+ and Docker. Download the twenty checksummed files
into a new directory. The pinned Node image supplies npm's reference
libraries, not a scanner dependency. The scorer checks all ten graph hashes
and all five original result tables without requiring the advisory snapshots.

```sh
PAIRS=$(mktemp -d)
python3 tests/remediation.py --fetch-parents "$PAIRS"
reference() {
  docker run --rm -i --network none --read-only --memory=1g --cap-drop ALL \
    --security-opt=no-new-privileges -v "$PWD/tests:/tests:ro" -v "$PAIRS:/pairs:ro" \
    node@sha256:01d566e8d94d8c619591d78652babfccd3c6992a3dffa9ed5ab39e11cf6c70e9 \
    node /tests/parents.mjs "$@"
}
reference </dev/null
```

For a new measurement, use the same pairs and the warm caches described
above. Keep the runner from this checkout when changing `IMAGE`. The
runner scans each panel separately in a temporary repository with a single
synthetic commit, not upstream history. Neither the scanner nor the
reference runs project code.

```sh
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  -e TRIVY_CACHE_DIR=/trivy -v "$TRIVY_CACHE_DIR:/trivy:ro" \
  -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv -v "$OSV_SNAPSHOT:/osv:ro" \
  -v "$PWD/tests:/tests:ro" -v "$PAIRS:/pairs:ro" \
  --entrypoint python3 "$IMAGE" /tests/remediation.py --parents /pairs > "$PAIRS/results.json" &&
  reference --score < "$PAIRS/results.json"
```

## Unscored successor

Reserve the last root lockfile revisions before December 2026 in these two
other repositories. Freeze another disjoint reserve before opening them.
Do not fetch or score these pairs in the runner or during development.

- [Leaflet](https://github.com/Leaflet/Leaflet/tree/2ffcca678c465334106089f31c8710292a158191)
- [jQuery](https://github.com/jquery/jquery/tree/d81ebb2fb820cd15a3c195af5e0ca658eb1cee7c)
