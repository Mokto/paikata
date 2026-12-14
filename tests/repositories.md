# Whole-repository dependency benchmark

The scanner is frozen at [v0.5.0 source](https://github.com/Mokto/paikata/commit/d5ae141ee73da4688102c1f89f466e6ba88cfc90). The [runner](repositories.py) pins complete tutorial archives, not snippets or synthetic manifests. These are historical examples, not current project assessments. The inputs were selected by hand for varied lockfiles, repeated versions and known advisory controls before running the scanner.

| Snapshot | Upstream tree | Licence | Independently counted coordinates |
| --- | --- | --- | ---: |
| express | [Azure-Samples/js-e2e-express-server](https://github.com/Azure-Samples/js-e2e-express-server/tree/4d9352bb22130faa3f0321a80c504e8453386138) | [MIT](https://github.com/Azure-Samples/js-e2e-express-server/blob/4d9352bb22130faa3f0321a80c504e8453386138/LICENSE.md) | 552 |
| flask22 | [Azure-Samples/msdocs-python-flask-webapp-quickstart](https://github.com/Azure-Samples/msdocs-python-flask-webapp-quickstart/tree/223b3cf48eb78f055f670202ead044e98ab0360a) | [MIT](https://github.com/Azure-Samples/msdocs-python-flask-webapp-quickstart/blob/223b3cf48eb78f055f670202ead044e98ab0360a/LICENSE.md) | 2 |
| flask31 | [Azure-Samples/msdocs-python-flask-webapp-quickstart](https://github.com/Azure-Samples/msdocs-python-flask-webapp-quickstart/tree/5bfb67bffda1a5083e33fec45861de6b55f74e57) | [MIT](https://github.com/Azure-Samples/msdocs-python-flask-webapp-quickstart/blob/5bfb67bffda1a5083e33fec45861de6b55f74e57/LICENSE.md) | 1 |
| book24 | [rust-cli/book](https://github.com/rust-cli/book/tree/c3948a1d7b25d627611c5520bf7024038bfbe122) | [MIT](https://github.com/rust-cli/book/blob/c3948a1d7b25d627611c5520bf7024038bfbe122/LICENSE) | 103 |
| book25 | [rust-cli/book](https://github.com/rust-cli/book/tree/c5bebbdde5bba39bd55e87c830a9e1e64f6a7951) | [MIT](https://github.com/rust-cli/book/blob/c5bebbdde5bba39bd55e87c830a9e1e64f6a7951/LICENSE) | 111 |
| examples | [golang/example](https://github.com/golang/example/tree/e8420e48cb0ab72c0dc1ac230329e313ed218851) | [BSD-3-Clause](https://github.com/golang/example/blob/e8420e48cb0ab72c0dc1ac230329e313ed218851/LICENSE) | 111 |

One inventory case is a distinct package name and version within one ecosystem and snapshot. Read the manifests directly, without a scanner or registry lookup. Count npm lock v2 installation entries including development and optional dependencies, Cargo registry packages (not workspace members), exact Python pins (not unversioned Gunicorn), and Go requirements including indirect ones. These readers only cover the pinned formats. Collapse repeated installations and repeated Go module coordinates for inventory. The 186 Go requirements span seven manifests, three empty. Keep paths separate for advisory checks, including the same version required by two different Go modules.

## Reviewed advisory controls

Check only the named advisory on the exact package, version and manifest. Each decision was recorded before scanning. The references may also supply the scanners' feeds: this checks end-to-end detection against published ranges, not the independent correctness of those feeds. It says nothing about runtime use, exploitability or other findings.

- Express 4.19.2 is at the [first fix](https://github.com/advisories/GHSA-rv95-896h-c2vc) and below the [second fix](https://github.com/advisories/GHSA-qw6h-vgh9-j6wx). Also check transitive development packages: [braces](https://github.com/advisories/GHSA-grv7-fg5c-xmjg) 3.0.2 is below 3.0.3; [semver](https://github.com/advisories/GHSA-c2qf-rxjj-qqgw) 6.3.1 and 7.6.0 are at or above their respective fixes.
- Two actual revisions each straddle the published ranges for [Flask](https://github.com/advisories/GHSA-m2qf-hxjv-5gpq) and [crossbeam-channel](https://rustsec.org/advisories/RUSTSEC-2025-0024.html). The older revision is positive; the newer is negative for that same advisory.
- The three indirect x/net requirements are above the [0.23.0 fix](https://pkg.go.dev/vuln/GO-2024-2687) and below the [0.36.0 fix](https://pkg.go.dev/vuln/GO-2025-3503).

## First measurement

Linux arm64, v0.5.0 source, [frozen Trivy and OSV snapshots](usage/README.md#reproduction). Each input is the full archive in a fresh single-commit repository, not upstream history. No packages were installed and no upstream code was run. Inventory counts refer to exact coordinates, not to the completeness of a repository scan.

| Snapshot | Expected | Component names and versions | Supplement only | Source coverage | Advisory controls (positive / negative) |
| --- | ---: | ---: | ---: | --- | --- |
| express | 552 | 552 | 0 | complete | 2 / 3 |
| flask22 | 2 | 2 | 0 | incomplete | unscored |
| flask31 | 1 | 1 | 0 | incomplete | unscored |
| book24 | 103 | 73 | 30 | complete | 1 / 0 |
| book25 | 111 | 80 | 31 | complete | 0 / 1 |
| examples | 111 | 111 | 0 | complete | 3 / 3 |
| Total | 880 | 819 | 61 | 4 of 6 complete | 6 / 7 |

- **Cargo:** The 61 missing standard components are exactly the packages reachable only through the testing workspace member's development dependencies. Following the ordinary dependency roots through each lockfile gives 73 and 80 registry packages. All 61 other coordinates survive in `paikata:osv:package` metadata. Consumers reading only standard components miss them. Both archives also contain two legitimate local workspace members; these are not registry packages or false positives.
- **Go:** Two names have mixed-case namespaces. Package URLs alone recover only 109 literal module names because of [Go PURL lowercasing](https://github.com/package-url/purl-spec/blob/7b1a9e1a04820403f88a1327c45165dd88fbd9ba/docs/types/definitions/golang-definition.md). The component names preserve case. The runner reports both measures rather than folding Go import paths to lowercase.
- **Python:** Both snapshots returned `unsupported_input` for dependencies and malware. Each includes unversioned Gunicorn. Removing only that line in separate diagnostic copies cleared both failures; those copies do not contribute to any score. The original snapshots retained the exact pins and the older snapshot's positive match. Both SBOM rechecks completed, but neither establishes that the original dependency coverage was complete.

Source and recheck each matched all six positives, with no false positives among seven negatives, no duplicates and no misses on the scored controls. Do not pool these two runs: they use the same inventory and feeds. This is a small, deliberately selected regression panel, not a population precision estimate. The two incomplete controls are excluded from both scores. The runner fails on a change to the expected failed scopes or reason, lost partial evidence, unexpected coordinates, missing required components or an advisory disagreement.

## Python coverage after the first measurement

The original Gunicorn declarations now produce one versionless CycloneDX library per snapshot. Source scans and rechecks both diagnose `unresolved_python_version`. Rechecks now keep `deps` incomplete; they still retain the older snapshot's Flask match. The two controls remain unscored and the exact-version totals above do not change.

## Cargo portability after the first measurement

On the same six development snapshots, standard CycloneDX names and versions
now cover **880/880** coordinates, up from 819. Both Cargo inventories have
a package URL for every registry coordinate (103 and 111). The two local
workspace members in each remain outside the denominator. The 61 additions
are not new advisory detections: Paikata already checked those packages
through its supplementary metadata.

The runner now compares all Cargo dependency findings between source and
recheck except source-only reachability. This catches an extra unlocated
Trivy result for a development dependency that the original named controls
would not detect. The original measurements above remain unchanged.

## Reproduction

Run `python3 /tests/repositories.py` in the scanner image with warm databases to download the six checksummed archives. For an isolated run, save each `https://codeload.github.com/<project>/tar.gz/<revision>` as `$ARCHIVES/<snapshot>.tgz` using the table in [the runner](repositories.py). From the repository root:

```sh
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  -e TRIVY_CACHE_DIR=/trivy -v "$TRIVY_CACHE_DIR:/trivy:ro" \
  -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv -v "$OSV_SNAPSHOT:/osv:ro" \
  -v "$PWD/tests:/tests:ro" -v "$ARCHIVES:/archives:ro" \
  --entrypoint python3 "$IMAGE" /tests/repositories.py /archives
```

## Unscored successor

Reserve these repository revisions for a future measurement. Do not fetch them in the runner, score them during tuning or mix them with the [call evidence reserve](usage/README.md). Freeze another disjoint set first.

- [Azure-Samples/msdocs-python-fastapi-webapp-quickstart](https://github.com/Azure-Samples/msdocs-python-fastapi-webapp-quickstart/tree/96f8ab7526a84c8616431f882869cdbfa49eb9e2)
- [actions/javascript-action](https://github.com/actions/javascript-action/tree/376ade8d596cb9ca2fb17b44e686c7a885a48419)
- [GoogleCloudPlatform/cloud-run-hello](https://github.com/GoogleCloudPlatform/cloud-run-hello/tree/05ccc51aab75f92f286c2177bec821b426967e0b)
- [rust-lang/rustlings](https://github.com/rust-lang/rustlings/tree/bde6f7470c651c1d608eda6a18940b092a982184)
