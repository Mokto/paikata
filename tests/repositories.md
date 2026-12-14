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

## Unscored successor

Reserve these repository revisions for a future measurement. Do not fetch them in the runner, score them during tuning or mix them with the [call evidence reserve](usage/README.md). Freeze another disjoint set first.

- [Azure-Samples/msdocs-python-fastapi-webapp-quickstart](https://github.com/Azure-Samples/msdocs-python-fastapi-webapp-quickstart/tree/96f8ab7526a84c8616431f882869cdbfa49eb9e2)
- [actions/javascript-action](https://github.com/actions/javascript-action/tree/376ade8d596cb9ca2fb17b44e686c7a885a48419)
- [GoogleCloudPlatform/cloud-run-hello](https://github.com/GoogleCloudPlatform/cloud-run-hello/tree/05ccc51aab75f92f286c2177bec821b426967e0b)
- [rust-lang/rustlings](https://github.com/rust-lang/rustlings/tree/bde6f7470c651c1d608eda6a18940b092a982184)
