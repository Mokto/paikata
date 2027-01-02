# Paikata

A Rust scanner for source code and infrastructure. Use the local CLI, a
one-shot job or a [warm Linux worker](#warm-bundle-workers). The binary is `paikata`.
It writes local reports and has no upload client or scheduler.
Run it only on code and infrastructure you own or are authorized to check.

## Hosted repository jobs

Use `run` for one process per repository revision. No customer CI workflow or
cluster agent is required. The platform authorizes the repository, chooses a full
40-character commit SHA and creates a fresh output directory for each attempt.
There are two ways to provide the source:

```sh
# GitHub.com: pipe a short-lived, read-only installation token from the platform.
paikata run owner/repo "$COMMIT" --token-stdin --out /reports/job-42

# Enterprise Cloud with data residency: use the enterprise's ghe.com subdomain.
paikata run owner/repo "$COMMIT" --github-host acme.ghe.com --token-stdin --out /reports/job-44

# Enterprise Server: omit --github-ca-cert if its certificate is publicly trusted.
paikata run owner/repo "$COMMIT" --github-host git.acme.internal \
  --github-ca-cert /trust/acme-ca.pem --token-stdin --out /reports/job-45

# Alternatively, on a trusted producer with the full history:
git bundle create /transfer/source.bundle HEAD
# On an isolated worker with prewarmed scanner databases:
paikata run owner/repo "$COMMIT" --bundle /transfer/source.bundle --offline --out /reports/job-43
```

With Docker, use `docker run --rm -i` for the token pipe. Do not put credentials
in command arguments, repository URLs or the worker environment. The runner
reads one line from stdin and supplies authorization only to the Git fetch
process. Use an installation token issued by the selected GitHub instance
with read access to the repository contents. The runner does not mint tokens.

Set `--github-host` from the platform's trusted installation configuration,
never directly from a webhook or repository. It defaults to `github.com`,
including Enterprise Cloud accounts hosted there. Supply a DNS name only,
not an API URL. The runner validates syntax, not ownership. It uses HTTPS on
port 443, scopes authorization to that host and refuses redirects. The optional
PEM CA file applies only to Git fetch; certificate verification stays enabled.
A private Enterprise Server requires network access from the worker. Otherwise,
transfer a self-contained bundle with the requested commit and its ancestors.
For bundles, host and repository are labels, not verified origins.

The image has no Git executable. Rust uses [gitoxide](https://github.com/GitoxideLabs/gitoxide)
([MIT](engine/src/runner/gitoxide.LICENSE)) for pack indexing, detached checkout,
merge bases, changed files and history. It accepts self-contained v2 and v3
SHA-1 bundles. Token mode uses Git smart HTTP over verified TLS to request the
exact commit and optional base. It checks the received pack and walks the
objects reachable from both requested commits before checkout. It never installs
advertised refs or uses host Git configuration, credential helpers or proxies.
The loader limits bundle headers and HTTP ref advertisements to 16 MiB, input
and checked-out file data to 8 GiB each, decoded object buffers to 256 MiB and
expanded tree data to 32 MiB. Pack indexing, integrity verification and
worktree checkout each use at most two threads within the worker CPU budget.

The worker verifies the detached checkout, runs the same code, history,
infrastructure-as-code and inventory checks as `scan`, and removes the private
temporary checkout. It disables Git hooks and global Git configuration during
checkout, materializes symlinks as text and does not initialize submodules,
install packages or run project build scripts. History covers ancestors of the
selected commit, not unrelated branches. `findings.json` includes
`source.repository` and `source.commit`. For hosts other than `github.com`,
it also includes `source.host` and uses `host/owner/repo` instead of `owner/repo`
as the default scope target. Fetch or checkout errors fail the job without a
findings report.
Scanner failures follow the partial-report contract below.

For a pull request, pass `--diff-base <full-base-sha>` to `run` or add
`"diff_base":"<full-base-sha>"` to a worker commit request. Supply both
commit histories in the bundle. Token mode fetches both. The scanner compares
the unique merge base to the verified head, not just its last commit.
A bundle can also come from a shallow fetch of both commits. Add a
`refs/shallow/<sha>` ref for each commit in the fetched repository's `shallow`
file and bundle with `--all`. The scanner marks those commits shallow. It
uses the merge base only if no boundary lies among the commits either side
added since it, so the result matches the full history. Otherwise the job
takes the full scan, whose history check is incomplete on a shallow bundle.
It selects checks from what the pull request changed:

- Working-tree secret checks scan up to 1,024 added or modified regular
  files of any type, whole and at their original paths.
- PR commits are always checked for secrets, including content removed
  before the final revision.
- Static policies run on the changed files whose languages the embedded
  rules cover, such as TypeScript, Python, Dockerfile or YAML. A changed or
  existing `.semgrepignore` selects the whole revision.
- Infrastructure checks run on the whole revision when a changed or removed
  path is an infrastructure input under the same discovery as a full scan,
  because Terraform modules, charts and Ansible projects span files.
- Agent settings run when one of their files changed.
- Dependency, license, malware, inventory, remediation, usage and lifecycle
  checks run on the whole revision unless every changed or removed path is
  documentation, an image, a Dockerfile or source code outside package
  directories. Executable files, manifests, lockfiles and unrecognized names
  select them.

For example, a Markdown change gets secret checks only, a TypeScript change
adds static policies on those files, and a lockfile change adds the
dependency checks. This is not a findings delta: a pre-existing issue in a
touched file, or anywhere in a whole-revision check, can still appear.

Symbolic links, submodules, type changes and oversized diffs use the full
scan; history still covers only the PR commits. An unavailable or ambiguous
merge base in a valid checkout also selects full coverage, including all
history. Fetch or checkout failure is still a failed job. Omit the
base to always scan the whole revision.

For a repeat scan of a branch whose history an earlier scan already covered,
pass `--history-base <full-sha>` (worker request field `history_base`) instead
of `--diff-base`; the two conflict. The whole revision is scanned as usual, but
history covers only the commits reachable from the scanned commit and not from
the base. That includes a branch merged in that forked before the base. The
platform carries the earlier history findings itself. The base counts only if
it is an ancestor of the scanned commit and no shallow boundary lies among the
commits added since it. Otherwise, or if the base is absent from the checkout,
history covers every commit as without the flag, and a shallow checkout reports
it incomplete. Token mode fetches the base with the commit. Bundles need both,
with `refs/shallow/<sha>` refs for a shallow fetch.

A temporary directory is **not a sandbox**. For one-shot jobs, use a
disposable non-root container per job with ephemeral scratch storage, CPU,
memory, disk and time limits,
restricted egress, no service-account token and no shared writable tenant
storage. Destroy the container even on cancellation. For no network access
during scanning, provide a bundle and caches and enforce network isolation.
The platform is responsible for issuing credentials, scheduling, collecting
reports and deleting job storage.

### Warm bundle workers

Use `worker` when you have repeated jobs for **one tenant and GitHub owner**
and can supply offline bundles or saved CycloneDX inventories. Keep the
process running between jobs. Before reporting readiness, the worker
validates the cache directories and runs a sandboxed process to check
Landlock. It does not start the private `paikata-trivy` configuration
helper until a job asks it to evaluate configuration. Bundles with no such
request and SBOMs never start it. The first request compiles Trivy 0.77.0's
Rego policies. Later bundle jobs reuse the helper. An SBOM job on a mixed
worker leaves any existing helper running but does not inherit its socket.

The first time the helper waits one second for a request, it asks Go to
return unused memory to the OS. On later idle gaps it does this only after
at least 4 MiB of cumulative Go heap allocations since the previous trim.
Small requests count toward the next trim. This is not a memory cap and
does not change Go's automatic garbage collection. A new request cancels
the pending timer. The helper keeps its compiled policies. Each job gets a
fresh Rust child, scratch space, home, report directory and Trivy artifact
cache.
Only a bundle job gets a checkout. [Native package checks](#native-package-checks)
keep advisory records in that child only. Trivy handles unsupported trees
and inventories. There is no scanner server port or shared verdict cache.

Use the Docker image with [prewarmed databases](#offline-worker-snapshots).
The runtime must allow Linux Landlock ABI 3 or newer. The worker fails
closed rather than running without its filesystem restrictions. Keep inputs,
outputs and caches on separate mounts outside `/usr`. Use a disposable
non-root container with no network, credentials or service-account token.
For example, with `bundles/job-42.bundle` already staged:

```sh
mkdir -p reports
docker run --rm -i --init --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev \
  --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  -e TRIVY_CACHE_DIR=/trivy -v "$TRIVY_CACHE_DIR:/trivy:ro" \
  -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv -v "$PWD/osv-snapshot:/osv:ro" \
  -v "$PWD/bundles:/bundles:ro" -v "$PWD/reports:/reports" \
  paikata:local worker acme --bundles /bundles --out /reports --max-jobs 100
```

Wait for `{"ready":true}`, then submit one newline-terminated JSON object
at a time (at most 4,096 bytes). For example:

```json
{"id":"job-42","repository":"acme/demo","commit":"0123456789abcdef0123456789abcdef01234567"}
```

Use a new ID of 1–96 ASCII letters, digits, underscores or hyphens. Stage
`<id>.bundle` atomically before submission. The worker verifies the full
commit, not the bundle's origin. Use the trusted startup flag `--github-host`
for Enterprise. Requests cannot set paths, hosts, flags or tokens. The
private platform owns authorization, fetching, scheduling and deleting the
staged inputs and collected reports.

**Recheck after an advisory refresh.** Start a replacement worker with the
new Trivy and OSV snapshots mounted read-only. The platform can then stage
the saved `sbom.cdx.json` as `<id>.cdx.json` in the same read-only input
directory, without staging any source. Send its SHA-256 **instead of** a
commit. For example, from a trusted producer:

```sh
digest=$(sha256sum bundles/job-43.cdx.json | cut -d' ' -f1)
printf '{"id":"job-43","repository":"acme/demo","sbom_sha256":"%s"}\n' "$digest"
```

The sandboxed child hashes the inventory as it streams it into a private
copy with a 256 KiB buffer. Only a regular file of at most 128 MiB with
the expected length and digest reaches offline `sbom` analysis. For
parsing, the child maps that verified copy read-only, falling back to
file reads if mapping fails. It never maps the submitted file. Up to
16 MiB, cached rechecks can compare the original JSON bytes without a
second copy. Staging copies and hashes every byte. The mapped parser skips
only trailing buffers that staging verified contain nothing but JSON
whitespace. It parses each top-level component in full, then releases its
`description` string and `externalReferences` array. Above 16 MiB, the
mapped reader can keep [dependency links](tests/small-jobs.md#saved-dependency-graph-memory)
instead of retaining the graph's JSON objects. It also releases unused
[library fields](tests/small-jobs.md#saved-library-component-memory) after
validation. External readers get the complete, verified copy.

A mismatch or invalid inventory fails the job. The digest identifies
bytes, not their origin. Keep the authorized repository, revision,
inventory digest and snapshot version together in the platform. The
platform triggers these jobs; workers never poll feeds or retain
inventories between requests.

This is inventory coverage only. The scope target includes the configured
Enterprise host just as it does for `run`. No `source`, reachability, manifest
compatibility or replacement SBOM is emitted. Never use a recheck to clear
source findings. Missing advisory coverage stays incomplete. If no suitable
inventory exists or extraction changed, schedule a full scan instead.

Wait for `{"id":"job-42","status":"complete"}` before collecting
`reports/job-42/`. **Complete means all scopes ran, not zero findings.**
`changes` means the changed-file checks succeeded, not a complete scan.
`partial` preserves successful results alongside `failed_scopes` in either mode.
Before starting a job, the worker reaps any Trivy helper that exited while
idle. It starts a replacement only if configuration is requested. A helper
that stalls or breaks during the job, or a compact response over 64 MiB,
leaves IaC incomplete. The worker discards that helper without retrying
the request. If helper initialization fails,
that request returns `failed` and the worker can still process SBOMs or
retry initialization on another bundle. `failed` means no new report;
never reuse an old one. Invalid messages can return a null ID. A lost
response is unknown. Use `--timeout` for scanner
timeouts and enforce an outer job deadline and memory, CPU and scratch
limits. Closing stdin or reaching `--max-jobs` (default 100, counting failed
requests) retires the worker. Replace workers when refreshing snapshots.

Landlock restricts job data access to the staged bundle, private work area,
output and read-only scanner caches. The helper can read the active job's
scratch tree but not its reports. This does **not** make a shared process
a cross-tenant security boundary. Keep each worker and its volumes dedicated
to a single trust domain. For mutually untrusted jobs use disposable `run`
containers instead.

### Prometheus metrics

Add `--metrics` to any scan command or to the worker at startup:

```sh
paikata scan ./checkout --offline --out reports/job-42 --metrics
paikata worker acme --bundles /bundles --out /reports --metrics
```

Metrics use Prometheus textfile format. No HTTP port, network access or push
gateway is needed. Files are replaced atomically. Use a fresh output directory
for each job and a separate output root per worker process.

- **Job:** `<out>/metrics.prom` (worker: `<out>/<id>/metrics.prom`) contains
  `paikata_job_info{operation,status}`, `paikata_job_duration_seconds`,
  `paikata_job_stage_duration_seconds{stage}`, `paikata_job_report_findings`,
  `paikata_job_findings{scope,severity}`, `paikata_job_incomplete_scopes{scope}`,
  `paikata_job_reference_fallbacks{check,reason}` and, when an inventory was
  processed, `paikata_job_sbom_components`.
  In the image, `native_screen` measures working-tree candidate selection
  inside `secrets`. It overlaps verification; don't add the two durations.
  On Linux with cgroup v2, `paikata_job_memory_peak_bytes` and
  `paikata_job_anonymous_memory_peak_bytes` sample the scanner container's
  `memory.current` and anonymous memory at job start, every 50 ms and at
  completion. They report the maxima without waiting for another interval.
  The first includes file cache and scratch space; the second excludes file
  cache. They cover the worker and its scanner subprocesses, not fetchers.
  Sampling can miss shorter spikes and is not an exact `memory.peak` reset.
  The worker publishes the job snapshot once, after the child exits and
  the worker takes its final memory sample. Job duration still measures
  the child's scan through report writing.
  These gauges describe one report. A severity gate can fail a complete
  scan. A partial scan still counts its findings. A rejected or failed job
  without a report has no snapshot.
- **Worker:** `<out>/worker.prom` starts with zero jobs and updates after
  each request. It exposes `paikata_worker_jobs_total{status}` (complete,
  changes, partial or failed, including rejected requests), a
  `paikata_worker_job_duration_seconds` histogram, and cumulative
  `paikata_worker_stage_duration_seconds_total{stage}`,
  `paikata_worker_findings_total{scope,severity}`,
  `paikata_worker_incomplete_scopes_total{scope}`,
  `paikata_worker_reference_fallbacks_total{check,reason}` and
  `paikata_worker_sbom_components_total`. Counters reset on worker restart.
  `paikata_worker_memory_peak_bytes` and
  `paikata_worker_anonymous_memory_peak_bytes` are gauges holding the maximum
  sampled job values, not cumulative totals. Counts are observations, not
  unique vulnerabilities or packages.

Point a node_exporter textfile collector at the worker output root **without
recursing into job directories**. Give the collector read access to the
worker file only, not the reports. For one-shot jobs, collect the snapshot
as a job artifact; do not combine multiple snapshots into one scrape target.
IDs, repositories, paths, commits and advisory names are not labels.
Stage times include overlapping work; don't sum them to estimate job latency.

`reference_fallbacks` counts checks handed to Trivy or the
configuration helper, with fixed reason names:

| `check` | `reason` |
| --- | --- |
| `packages` | `online`, `settings` (custom advisory settings), `limit`, `unreadable`, `installed` (packages or licences under `node_modules`, `vendor` and similar), `unsupported_file`, `unpaired_manifest`, `conflicting_locks`, `local_cache`, `reader_<ecosystem>` (the reader declined a lock), `license` (an unsupported licence name or expression), `advisories` (native matching failed) |
| `recheck` | `online`, `advisories`, `supplemental` (packages only the OSV inventory lists, with an ecosystem or version native matching doesn't cover); for a saved inventory also `inventory` (another generator's or an edited file), `manifest` (a lock type native matching doesn't read), `package` (a version, licence or property it doesn't cover) and `graph` (missing or shared references) |
| `image` | `online`, `settings`, `archive` (not a supported single-image Docker or OCI tar), `limit` (the deadline or more than 2 GiB of expanded layers), `inventory` (another OS, or a file another Trivy analyzer reads), `license`, `advisories` |
| `config` | `plan`, `helper`, `ansible`, `mixed`, `unhandled`, `review` |

Each check records at most one reason per job.
Worker request duration excludes queue time and worker startup. When a job
starts the configuration helper, initialization counts toward worker request
duration, child job duration and the child's `iac` stage.

```promql
sum by (status) (rate(paikata_worker_jobs_total[5m]))
histogram_quantile(0.95, sum by (le) (rate(paikata_worker_job_duration_seconds_bucket[5m])))
sum by (scope, severity) (increase(paikata_worker_findings_total[1h]))
sum by (check, reason) (increase(paikata_worker_reference_fallbacks_total[1d]))
```

### Offline worker snapshots

Hosted `run` jobs never refresh the Trivy or OSV databases, even when Git
fetch needs network access. Refresh them separately and mount the snapshots
read-only. A missing required database leaves coverage incomplete. Use
`--offline` to disable lifecycle and enrichment lookups too.

Prepare a snapshot once per database refresh. Start with
a trusted, idle OSV cache warmed for every required ecosystem, and a warm
Trivy cache. Use a new destination each time.

```sh
docker build -t paikata:local .
mkdir -p "$PWD/reports" "$PWD/snapshots"
docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY:/cache:ro" -v "$PWD/snapshots:/out" \
  paikata:local prepare-osv-cache /cache /out/osv
docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv -v "$PWD/snapshots/osv:/osv:ro" \
  -e TRIVY_CACHE_DIR=/trivy -v "$TRIVY_CACHE_DIR:/trivy:ro" \
  -v "$PWD/source.bundle:/source.bundle:ro" -v "$PWD/reports:/reports" \
  paikata:local run owner/repo "$COMMIT" --bundle /source.bundle --offline --out /reports/job-43
```

To resolve Maven versions that remote parent POMs and imported BOMs manage,
add a POM mirror to the OSV snapshot before publishing it. This is the only
step that needs network access, to Maven Central:

```sh
paikata maven-mirror "$PWD/snapshots/osv/maven" --previous "$PREVIOUS/maven"
```

It mirrors the 100 newest releases of [common parents and BOMs](engine/src/scanners/osv/pom.rs),
such as Spring Boot, Jackson, Netty, JUnit, Quarkus and the Apache parents,
with every parent and BOM they need: about 21,000 POMs and 190 MB. The first
run downloads them in about 20 minutes. `--previous` hard-links POMs from an
earlier mirror, so a nightly rebuild downloads only the version lists and new releases.

`paikata prepare-osv-cache SOURCE DEST` replaces `scripts/prepare-osv-cache.py`.
It reads stored or deflated ZIPs, retains every entry uncompressed and writes
the same package-name index beside each archive. It publishes a new destination
only after all ecosystems are ready. Existing `paikata-v1` snapshots remain
usable. Rebuild older snapshots once to enable indexed lookups.

The [Rust OSV matcher](engine/src/scanners/osv/native.rs) reads advisories
directly for every ecosystem Paikata looks up in OSV. Hosted jobs and `--offline`
scans use the indexed snapshot. Other scans [download OSV's archive](engine/src/scanners/osv/archive.rs)
for each ecosystem they need into the cache directory, over HTTPS, and check its
CRC-32C. They replace a cached archive only when OSV has published a new one.
Without an index, Rust reads the whole archive once per scan and keeps the names in memory.
This covers saved inventories, package-only source lookups and
[upgrade verification](#grouped-package-upgrades). The index intentionally
overmatches names. Rust checks the actual ecosystem, package and version,
groups matching advisories by shared IDs and aliases and combines severity
and fixes. It [orders versions](engine/src/scanners/osv/version.rs) and applies
advisories as [OSV-Scalibr](https://github.com/google/osv-scalibr) does, so
pre-releases, Maven qualifiers and Debian revisions match the same advisories.
OSV-Scalibr can't order `opam` versions and stops there. Rust compares them by
opam's own rules. Only source scans collect affected symbols. `tool: "osv-scanner"`
identifies this independent feed in both JSON and SARIF, regardless of
which matcher ran.

Rust applies the selected records in archive order. Without a matching index,
it reads the full archive. These gaps make the scope incomplete, and the other
matches are still reported:

- A missing or damaged archive, or a failed download, is `missing_advisory_data`.
  So is a selected record that fails its checksum or can't be read.
- An advisory range for a version its ecosystem doesn't accept, such as an R
  package version with letters, is `unsupported_input`.
- Running out of time is `timeout`, and more than 128 MiB of matches is
  `resource_limit`.

The hashes check consistency, not authenticity.

[Rust](engine/src/scanners/osv/extract.rs) lists the packages in the tree for
OSV itself, independently of the Trivy inventory. It selects files by name in any folder and reads coordinates
from them as [OSV-Scanner](https://github.com/google/osv-scanner/commit/430e768dd0f01b7e6be839b95a4299d7ecd07ebd)
does, following [OSV-Scalibr](https://github.com/google/osv-scalibr/commit/bc492623171600b28ce223c6a7a34d054d214e0c) and
[deps.dev's Maven library](https://github.com/google/deps.dev/tree/main/util/maven)
([Apache-2.0](engine/src/scanners/osv/extract/scalibr.LICENSE)). Paikata then
checks each coordinate once and maps the results back to every manifest. A file or folder it can't read is [named as a gap](#configuration-issues)
while the others are still checked. Scanning `/` is always incomplete, because
Rust doesn't read an installed system's package databases there: scan an
[image](#native-image-checks) instead. No customer data is cached across jobs.

These differences from OSV-Scanner's own extraction are intended:

- An exact NuGet range such as `[3.1.12]` is compared as `3.1.12`. OSV-Scanner
  compares the text with its brackets and reports advisories that don't apply.
- A Yarn Berry pattern with a tag, such as `node-gyp@npm:latest`, is the package
  `node-gyp`, not one named `latest`.
- A Julia manifest with two packages of one name is read, not rejected.
- `-r` in a requirements file is followed only inside the scanned directory, and
  never through a link.
- An SPDX document in RDF is a gap.

Use the same UID to prepare and read the snapshot. Refresh the original cache,
not the snapshot; point new jobs at the new snapshot and retire old snapshots
after their jobs finish. Never share writable caches or store source or reports
in the snapshot.

Include ecosystems from **embedded SBOMs**, not just language lockfiles.
For example, scanning this repository offline needs OSV `Debian` alongside
`crates.io`, `Go` and `npm`. Trivy's database does not replace any of them.
Verify that the worker can read `osv-scalibr/Debian/all.zip` under
`OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` in the mounted snapshot. Changing the
refresh configuration alone does not update an existing snapshot.

With a missing Debian archive, a mixed source scan can report both `malware`
and `deps` as `missing_advisory_data` while retaining valid matches. Those
codes alone don't identify the missing archive. Repeat the same offline job
with the rebuilt snapshot and check `failed_scopes` in JSON or SARIF. An
SBOM recheck can verify `deps`, but cannot establish source malware coverage.

OSV publishes no offline database for Git commits, so a Git-sourced package,
such as a pnpm `github:` dependency, is not missing advisory data: its
lockfile is named with `unsupported_dependency_file` and `deps` reports
`unsupported_input`.

## Published scanner images

Pull requests run Rust formatting, Clippy, tests and the Docker regression
suite on native Linux amd64 and arm64 runners. Other pushes to `main` run
only the Rust checks. A release commit, one that changes the release
manifest, stages both builds in GHCR by digest and runs the same
regressions against those digests. The [publish job](.github/workflows/ci.yml)
combines the passing builds, including their SPDX SBOMs, into one image index. GitHub Actions
signs build provenance for that digest using Sigstore. No advisory databases
are baked into the image; [refresh snapshots separately](#offline-worker-snapshots).

The parity job summary reports installed regular-file bytes for the whole
image, `/usr/lib/jvm` and `/zap` on each architecture, not download size.
It counts `java` and `zap.sh` executables, JVM libraries, Java archives,
class files, shared class archives, module images and ZAP add-ons. The
[image workflow](.github/workflows/scanner.yml) fails if any of these
remain. To run the same check on a flattened Linux image:

```sh
(
    id=$(docker create --network none paikata:test) || exit 1
    trap 'docker rm -v "$id" >/dev/null' EXIT
    docker export "$id" | python3 tests/runtime-footprint.py --require-java-free
)
```

The image contains no ZAP, JVM or Java runtime, and live web jobs need
none. The check looks at paths, not embedded runtimes or remote services.
Docker parity also imports a saved web report with an empty `PATH` and no
network, including a missing report after a successful import.

For a local [gzip and Zstandard comparison](tests/small-jobs.md#comparing-transport-compression),
check the expanded layer digests and the SPDX and provenance subjects for
both exports. This does not verify a release signature.

- `ghcr.io/mokto/paikata:sha-<full-commit>` identifies the verified index.
  The workflow refuses to move commit or version tags to another digest.
- Don't deploy `candidate`; it is a temporary staging tag used before
  signature verification.
- A stable Git tag such as `v1.2.3` adds image tags `v1.2.3` and `1.2.3`
  to that same signed index, without rebuilding it. A tag on an unpublished
  commit fails.
- There is no `latest` tag; pin a version or, better, a digest.

Use the index digest in the publish job summary for hosted workers. Verify
it against the expected main commit before rolling out a new worker pool:

```sh
image="ghcr.io/mokto/paikata@$DIGEST" # DIGEST includes sha256:
gh attestation verify "oci://$image" --repo Mokto/paikata \\
  --signer-workflow Mokto/paikata/.github/workflows/ci.yml \\
  --source-ref refs/heads/main --source-digest "$COMMIT"
docker buildx imagetools inspect "$image" --format '{{json .SBOM}}'
docker pull "$image"
```

This publishes a scanner image, not a deployment to customer infrastructure.
The package owner controls GHCR visibility separately from repository visibility.

### Releases

After the Rust checks pass on `main`,
[Release Please](release-please-config.json) opens or updates a release PR.
Use conventional commit titles on `main` (including squash merges): `feat:`
for features, `fix:` for fixes, `perf:` for performance improvements and
`feat!:` for a breaking feature change.

The release PR updates `Cargo.toml`, `Cargo.lock`, the release manifest and
`CHANGELOG.md`. Review and merge it to approve the release. Once CI publishes
the signed image for that merge, Release Please creates a GitHub Release and
a `vMAJOR.MINOR.PATCH` tag, which triggers the image promotion above.

Before enabling releases, set the Actions repository secret
`RELEASE_PLEASE_TOKEN` to a fine-grained token scoped to this repository with
read/write access to Contents, Pull requests and Issues. The default
`GITHUB_TOKEN` would not trigger the tag workflow. The Release Please job runs
only after successful publication on `main`, never on a pull request or tag.

After signed version tags are promoted, CI notifies the deployment repository.
Set `DISPATCH_TARGET` to its GitHub workflow dispatch URL and `DISPATCH_TOKEN`
to a separate fine-grained token with Actions write access only there. The
receiver gets the stable version without `v`, not a trusted digest or cluster
credentials. It verifies provenance and compatibility before rollout. Rerun a
failed dispatch after correcting the secrets; no image rebuild is required.

## Local scans

Build from this checkout on Linux/amd64 or Linux/arm64 with Docker BuildKit:

```sh
docker build -t paikata:local .
mkdir -p "$PWD/paikata-results"
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD:/workspace:ro" -v "$PWD/paikata-results:/reports" \
  paikata:local scan /workspace --target my-project --out /reports
```

Use a fresh output directory per run. Prefer a separate mount outside the
checkout to avoid scanning old reports. Only mount the checkout and required
inputs. Do not mount the Docker socket. For a local image, use an archive.

For a native install on macOS or Linux, install a C compiler and Rust 1.100
or newer, then
`cargo install --locked --path .`. This installs **only the CLI**. Install
the external tools below for the checks you use. Secret and history checks
need none: they run in Rust, and `GITLEAKS_BIN` no longer has any effect.
Static analysis and OSV advisories need none either, and `OPENGREP_BIN` and
`OSV_SCANNER_BIN` have no effect.
Absolute paths in `TRIVY_BIN`,
`GIT_BIN` (external checkout and history reference),
`OPENSSL_BIN`, `PAIKATA_PSA_BIN`,
`PAIKATA_TRIVY_BIN` and `PAIKATA_TYPESCRIPT_BIN` override PATH for
one-shot commands. Use the Docker image for `worker`; its child processes
use the image tools. `psa` and source non-root checks run in Rust and need
no helper. The [Go reference](psa/main.go) is a test oracle only; set
`PAIKATA_PSA_BIN` to compare against it.
For source IaC scans, build `paikata-trivy` using the pinned Trivy module and
commands in the [Dockerfile](Dockerfile) `warm` stage. It generates the rule
metadata the image provides to Rust at `/usr/share/paikata/trivy-rules.json`.
Without that file, Dockerfiles, Kubernetes manifests and Terraform go to
Trivy. The Go decoder `paikata-decode` is a test oracle in the `reference`
build stage, not part of the image; set `PAIKATA_DECODE_BIN` to compare
against it.
`PAIKATA_TRIVY_BIN` supplies the download-disabled `config` fallback;
`TRIVY_BIN` supplies the other Trivy commands and takes precedence for
package checks when set. The image installs one binary under both names.
Keep the `trivy` and `paikata-trivy` names when copying it: the invocation
name selects the CLI or the helper.

```sh
paikata scan . --target my-project --out reports --fail-on high
paikata sbom . --out inventory
paikata sbom inventory/sbom.cdx.json --target my-project --out recheck --enrich
paikata image "$IMAGE_DIGEST_REF" --out image-results
docker save my-app:ci -o my-app.tar
paikata image --archive my-app.tar --out archive-results
paikata cluster --kubeconfig ./read-only.config --target staging --out cluster-results
paikata psa ./rendered --level restricted --minor 34 --offline --out policy-results
paikata deployed pods.json --sbom image-results/sbom.cdx.json --target staging --out deployed-results
paikata web http://127.0.0.1:8081 --out web-results
paikata web http://127.0.0.1:8081 --zap-report fixtures/json/web.json --out imported
```

- `scan` runs all source checks, including git history and SBOM generation.
  Use a full checkout. Missing or shallow history, or a missing commit or
  file in the scanned range (as in a bundle made from a shallow clone), is
  incomplete, not clean.
- `image` inventories the image once, then checks the inventory. Prefer
  `registry/repository@sha256:…` over mutable tags. Tags are accepted as given.
  Rust can [pull supported images over HTTPS](#registry-images). `--archive`
  reads an image tar instead. With cached databases, Rust handles supported
  Debian, Ubuntu and Alpine archives in one pass
  ([native image checks](#native-image-checks)).
- `sbom` on a directory generates an inventory. On a CycloneDX JSON file it
  rechecks packages, licences and lifecycle **without source or image access**.
  Keep package URLs, component properties and dependency edges intact. Pass the
  same `--target` as the original scan for comparable fingerprints. Directory
  inventories use a licence-only Trivy pass and OSV extraction with matching
  disabled. Neither needs an advisory database. Rechecking an inventory
  does need the corresponding snapshots. To [reduce memory use](tests/small-jobs.md#standalone-inventory-recheck-memory),
  the file reader parses each top-level component in full, then releases
  its `description` string and `externalReferences` array. When the native
  readers don't need the original bytes for eligibility checks, rechecks
  can keep the [dependency graph](tests/small-jobs.md#saved-dependency-graph-memory)
  as ordered references rather than JSON objects and release unused
  [library fields](tests/small-jobs.md#saved-library-component-memory).
  The original file stays intact for external readers and byte comparisons.
- `cluster` accepts a single trusted kubeconfig file via flag or `KUBECONFIG`.
  Use a least-privilege read-only identity for its current context. No node
  collectors or image pulls. As with Trivy, this scans across namespaces;
  the current context's default namespace is not an access boundary.
  See [live Kubernetes collection](#live-kubernetes-collection) for supported
  credentials and fallback. Trusted kubeconfigs can invoke credential helpers
  through Trivy.
- `web` accepts a bare HTTP(S) origin with optional port, not credentials,
  paths, queries or fragments. Without `--zap-report`, use a disposable
  test site. The [passive web baseline](#passive-web-baseline) runs in Rust.
  A single-thread spider issues real requests for up to one minute, depth 3,
  at most 15 children per node. No form submission, authentication or
  active scan. Unsafe GET handlers can still change state. A start URL that
  is unreachable or does not answer 200 OK leaves the `web` scope
  incomplete. Only the matching site's rule
  identifiers, alert names and risk levels are used, not instances, URLs,
  cookies, tokens, attack strings or evidence.
- `web ORIGIN --zap-report FILE` imports an existing ZAP JSON report in
  Rust. It makes no network requests and conflicts with `--enrich`. The
  file must be a regular file, not a symlink, at most 16 MiB. Exactly one `site` entry must have `@name` equal to the
  normalized origin. The shared web report reader accepts up to 4,096
  alerts for that site. Each needs a numeric, optionally hyphenated
  `alertRef` (up to 64 bytes), an `alert` title (up to 512 bytes, no
  control characters) and a string `riskcode` from `0` to `3`.
  Use exports with non-sensitive titles, which appear in both outputs.
  An import does not verify how or when the site was checked.
  Missing, ambiguous or malformed input never triggers a live check.

### Signed build provenance

```sh
paikata verify app.tar --statement statement.json --signature statement.sig \
  --key /trust/release-public.pem --builder https://build.example/release \
  --target release/app --out verified
```

This offline gate accepts an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
with a [SLSA provenance v1](https://slsa.dev/provenance/v1) predicate.
Supply the trusted public key and expected builder ID independently of
the repository and artifact. Paikata verifies a detached binary
`openssl dgst -sha256` signature over the **exact JSON bytes**, in process
with [AWS-LC](https://github.com/aws/aws-lc) ([licences](engine/src/aws-lc.LICENSE)),
which is linked into the binary. Supply a single PEM or DER public key:

- RSA (PKCS#1 v1.5), RSA-PSS and DSA.
- EC on P-224, P-256, P-384, P-521, secp256k1 and the Brainpool `r1` curves
  of 224 bits and more.

A key on any other curve, such as `secp160r1`, `sect233k1` or
`brainpoolP256t1`, makes the check incomplete. The image contains no OpenSSL.
To check such a key, set `OPENSSL_BIN` to an OpenSSL executable you supply; it
then checks every signature. A signature mismatch never triggers a retry.
Paikata then checks the builder ID, requires a build type and streams the artifact
through SHA-256. At least one signed subject must match its bytes.
Use immutable input files; don't substitute a different artifact after verification.

A mismatch is HIGH. Missing tools, unreadable inputs or an unsupported
statement make `provenance:<target>` incomplete. **Both cases exit nonzero**
regardless of `--fail-on`. Limits: 4 MiB statement, 64 KiB each for key
and signature. This profile requires SHA-256 on every subject. It doesn't
verify DSSE, Sigstore certificates, transparency logs, source revisions,
build isolation or a SLSA level. A valid signature only authenticates what
the trusted signer asserted. Neither the artifact nor its build runs.

### Cloud export review

```sh
paikata cloud aws-rds db.json --target prod-us --out db-results
paikata cloud azure-storage accounts.json --target prod-eu --out storage-results
paikata cloud gcp-bucket buckets.json --target prod-eu --out bucket-results
paikata cloud hetzner-server servers.json --target prod-eu --out server-results
```

Use a complete provider JSON response (up to 32 MiB), not a Terraform file,
CLI table or credentials. Use one stable, non-sensitive target per account,
region and resource selection. These checks are offline; they don't collect
account data, infer access from IAM or establish what is deployed now.

| Kind | Collection and resource identity | Explicit settings assessed |
| --- | --- | --- |
| `aws-rds` | DescribeDBInstances: `DBInstances[].DBInstanceArn` | Storage encryption, standalone instance deletion protection, public endpoint setting |
| `aws-ebs` | DescribeVolumes: `Volumes[].VolumeId` | Volume encryption |
| `azure-storage` | ARM Storage Accounts list: `value[].id` | HTTPS-only, shared key, anonymous blob access and public network defaults |
| `azure-vault` | ARM Key Vault list: `value[].id` | Purge protection (Azure omits the setting until enabled, so absent counts as off) and Azure RBAC |
| `gcp-bucket` | Cloud Storage JSON API: `items[].selfLink` | Uniform bucket-level access and versioning |
| `gcp-sql` | Cloud SQL Admin API: `items[].selfLink` | Primary backups, deletion protection and public IPv4 |
| `hetzner-server` | [List Servers](https://docs.hetzner.cloud/reference/cloud#tag/servers): `servers[].id` | Deletion and rebuild protection, automatic backups, public Primary IPs |
| `hetzner-volume` | [List Volumes](https://docs.hetzner.cloud/reference/cloud#tag/volumes): `volumes[].id` | Deletion protection |
| `hetzner-load-balancer` | [List Load Balancers](https://docs.hetzner.cloud/reference/cloud#tag/load-balancers): `load_balancers[].id` | Deletion protection, public interface, public HTTP listeners |

For [Hetzner Cloud](https://docs.hetzner.cloud/reference/cloud), use the raw
list response, not a CLI array. The eight checks are Paikata hardening
policies, not a compliance assessment. All findings are MEDIUM.

| Rule ID | Evidence that triggers a finding |
| --- | --- |
| `hetzner-server-deletion` | `protection.delete: false` |
| `hetzner-server-rebuild` | `protection.rebuild: false` |
| `hetzner-server-backups` | `backup_window: null` explicitly shows that Hetzner automatic backups are disabled; a UTC window such as `22-02` shows they are configured, not that any restore would succeed |
| `hetzner-server-public-address` | A Primary IPv4 address or IPv6 network in `public_net.ipv4.ip` or `public_net.ipv6.ip`; explicit nulls for both families mean neither is assigned |
| `hetzner-volume-deletion` | `protection.delete: false` |
| `hetzner-load-balancer-deletion` | `protection.delete: false` |
| `hetzner-load-balancer-public-interface` | `public_net.enabled: true`, even when no listeners are configured |
| `hetzner-load-balancer-public-http` | `services[].protocol: http` with `public_net.enabled: true`; one finding per load balancer, pointing to its first explicit HTTP listener |

Server backups do not cover attached volumes or reveal independent backups.
List Volumes exposes neither encryption nor backup configuration; neither is
assessed or inferred from the filesystem format or attachment status. A
public address or interface is not proof of reachability. The HTTP check
assesses the client-facing listener, not application redirects, generic TCP
payloads, certificate validity or backend encryption. A disabled public
interface makes the public HTTP rule non-matching without inspecting services.
Firewall rules, separate Floating IP inventories, and guest SSH configuration
are outside these exports.

IDs must be JSON integers from 1 through 9007199254740991. A complete review
requires a single page with `meta.pagination` showing page 1, no previous or
next page and a page size that covers the collection (at most 50). `last_page`
and `total_entries` may be null; otherwise they must agree with the response.
A partial page still yields findings. The scanner never fetches other pages.
An unknown IP family or an unsupported listener on a public load balancer
marks the scope incomplete without suppressing a finding proved by another
family or listener.

The following checks flag explicit network settings, not successful access:

- [RDS API 2014-10-31](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBInstance.html):
  `PubliclyAccessible: true` configures a public endpoint. Security groups
  and routing can still block traffic.
- [Azure Storage ARM 2024-01-01](https://learn.microsoft.com/en-us/rest/api/storagerp/storage-accounts/list?view=rest-storagerp-2024-01-01):
  `properties.publicNetworkAccess: Enabled` with
  `properties.networkAcls.defaultAction: Allow` permits public network traffic
  by default. `Disabled` or `Enabled` with `Deny` passes this check. A network
  security perimeter or missing required setting leaves it unknown.
- [Cloud SQL Admin v1](https://cloud.google.com/sql/docs/mysql/admin-api/rest/v1/instances):
  `settings.ipConfiguration.ipv4Enabled: true` assigns a public IP; authorized
  networks and database authentication are separate.

Reports include a `cloud` summary (kind, identified resources and evaluated
settings). Findings point to the JSON field by array position. Resource IDs
contribute to fingerprints but aren't printed. Missing or malformed
settings, duplicate identities, empty or malformed collections and continuation
tokens mark `cloud-<kind>:<target>` incomplete without discarding independent
checks. RDS cluster deletion protection and Cloud SQL replica backups need
separate evidence and are also incomplete. A setting that permits public
access doesn't prove any object is public. Review `failed_scopes` even on
exit 0; a snapshot can't prove the exporter included every page.

### Live Kubernetes collection

In the scanner image, `cluster` uses a [read-only Rust client](engine/src/cluster/native.rs)
for direct HTTPS origins with an inline cluster CA and either a static bearer
token or an inline client certificate and key. Plain HTTP is supported only
for anonymous loopback fixtures. The native client verifies TLS, refuses
redirects and follows pagination only on fixed list endpoints. It never
fetches Secrets or image pull credentials. It does contact the requested API
even with `--offline`.

The client lists the 19 workload, configuration, node and RBAC resource
kinds selected by the pinned Trivy version, skipping built-in workloads'
owned children and nodes that aren't Ready. It uses stable API versions
rather than discovery-selected URLs. It reads `/version` for the sysctl
allowlist and GKE-specific RoleBinding check. An unavailable or unsupported
server version marks both scopes incomplete without dropping independent
results. The budget is 256 pages per kind,
16 MiB per response, 128 MiB of responses overall and 32,768 retained
resources. A denied or incomplete list, malformed entry or failed local
check marks the affected `k8s` or `rbac` scope incomplete. Valid results
survive. A collection failure that can't be attributed fails both scopes.
Raw API diagnostics are not included in reports.

The client shares the [Rust Kubernetes checks](engine/src/scanners/trivy/pods.rs)
with source analysis but keeps live resource identities. RBAC checks cover
individual grants and ordered grant pairs within a role, not the effective
privileges of a principal across roles. The pinned subject checks for
anonymous, authenticated and `system:masters` bindings match RoleBinding but
miss ClusterRoleBinding. The admin role reference check covers both.
See [RBAC comparisons](tests/small-jobs.md#kubernetes-rbac).

Unsupported objects (for example Pods with more than 64 regular and init
containers combined) go to a single local Trivy config pass in a private
temporary directory. This does
not re-fetch the cluster.
Other kubeconfig forms, proxy settings requiring external handling, explicit
`TRIVY_BIN` overrides and installations without the image's pinned rule
metadata use `trivy k8s` from the start. The metadata is generated by
`paikata-trivy metadata` in the Docker build. See [measurements](tests/small-jobs.md#live-kubernetes).

### Kubernetes Pod Security

Use `psa` for a specific Kubernetes Pod Security Standard. Choose
`--level baseline` or `--level restricted` (default) and the Kubernetes 1.x
**policy** minor version with `--minor 0` through `--minor 34` (default).
The separate `scan` and `cluster` commands still report Trivy hardening
recommendations, which can be stricter than admission policy. For example,
an explicit default proc mount can pass admission but trigger a recommendation.

Supply one rendered manifest or a directory of YAML and JSON manifests.
Supported workloads: v1 Pods and ReplicationControllers, apps/v1 Deployments,
DaemonSets, ReplicaSets and StatefulSets, batch/v1 Jobs and CronJobs, and
OpenShift DeploymentConfigs (apps.openshift.io/v1 or legacy v1).
Multi-document YAML, Lists and PodLists are supported. Paikata evaluates
Pod specs or templates locally; it doesn't render charts, contact a cluster,
validate the entire Kubernetes schema or model admission mutations, exemptions
or cluster feature gates. Workload templates are evaluated as prospective Pods.

The [Rust evaluator](engine/src/psa/policy.rs) applies the versioned checks
after bounded YAML decoding and Kubernetes 1.34 PodSpec decoding. There is no
runtime fallback. The [decoder](engine/src/psa/native.rs) follows the pinned
Go helper: YAML 1.1 booleans and octal integers, bounded anchors, aliases and
merge keys, integral floats in integer fields, numeric resource quantities,
null fields as unset, and case-insensitive workload envelopes with the last
value winning. PodSpec fields stay case-sensitive and strict.

The Rust decoder cannot reproduce every Go spelling. Mixed-case words such as
`tRue`, invalid octal integers such as `08`, a tab after a block indicator and
null list entries make the scope incomplete instead. An unknown PodSpec field
also does, though recognized fields of that workload still report
violations. Every other document is evaluated independently and keeps its
document number and list position. Setting `PAIKATA_PSA_BIN` runs the pinned
Go helper instead, for comparisons only.

JSON and SARIF run properties include a `pod_security` summary (level,
version, workload count). A violation is a MEDIUM finding with an upstream
check ID, file, document and optional list position. Raw diagnostic details
and resource names are not included. Scope includes level and version, e.g.
`psa-restricted-v1.34:demo`. Use `--fail-on medium` to gate on violations.
Always check `failed_scopes` too: no supported workloads, incomplete lists,
links inside the input, unreadable or malformed manifests, unknown PodSpec
fields and files over 16 MiB make the result incomplete. Other successfully
evaluated workloads still contribute findings. Keep reports outside the input.

### Deployed image inventory

`deployed` accepts a saved Kubernetes PodList (or a List of Pods) and one or
more trusted local container SBOMs via repeated `--sbom` flags. It doesn't call
the Kubernetes API, pull images or run workloads. Supply a complete snapshot.
A minimal export needs only namespace, Pod name, names in `spec.containers`
and `name` and `imageID` in `status.containerStatuses`. Include the corresponding
init and ephemeral lists when present. Don't retain full Pod specs with secrets.

Paikata [parses one Pod at a time](tests/small-jobs.md#saved-podlist-memory)
even when the export includes extra top-level fields. It keeps only container
identities and coverage information from each Pod. The input file still
occupies memory during parsing. A generic `List` requires an explicit
`kind: Pod` on each entry; a `PodList` also accepts entries without a kind.

Each observed SHA-256 digest is checked once, regardless of replica count.
The digest must match the CycloneDX root container name pinned by digest or
Trivy's ImageID, RepoDigest or Reference property. Tags, layers and requested
images aren't evidence of what ran. Image config, platform manifest and
multi-platform index digests aren't interchangeable. Supply inventories from
a trusted source for the deployed platform; this is not signature verification.

When indexing [inventories over 16 MiB](tests/small-jobs.md#large-deployed-inventory-indexes),
Paikata validates the JSON and releases component and dependency rows as it
reads them. A digest match still triggers a separate recheck of the original
file. Indexing alone does not establish package coverage.

The optional `deployments` map in JSON and SARIF run properties associates
`<target>/sha256:<hash>` with sorted `namespace/pod/container` names. Use that
same target for a standalone `sbom` recheck to preserve image, licence and
lifecycle fingerprints. Missing status, incomplete pages, invalid inventories
and ambiguous or absent matches mark `deployed:<target>` incomplete. Unmatched
known digests also fail the three corresponding scopes. Other images still
get checked. Offline lifecycle data can remain incomplete independently.

### Optional GitHub Actions

Use the composite action from a trusted checkout on a Linux runner with Docker.
It builds the local Dockerfile, mounts the workspace read-only, and returns a
runner-local `directory` output. This example assumes the action itself is at
the checkout root; for other repositories use a separately checked-out,
trusted revision. Never run untrusted changes to the action with privileges.

```yaml
permissions:
  contents: read
steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
      persist-credentials: false
  - uses: ./
    id: audit
    with:
      fail-on: high
      enrich: 'false'
  - if: always()
    env:
      REPORTS: ${{ steps.audit.outputs.directory }}
    run: test -s "$REPORTS/findings.json"
```

The action does not publish artifacts. To display source alerts in GitHub
code scanning, explicitly upload `findings.sarif` in your workflow with
`security-events: write`. Review report sensitivity before sharing.

## Output contract

The default directory is `paikata-results/`. Each command writes
`findings.json` and `findings.sarif` (SARIF 2.1.0). Source, directory inventory
and image runs also write `sbom.cdx.json` when inventory succeeds. Cluster,
web, PSA, deployed, cloud, verify and inventory rechecks do not create an inventory.
A saved ZAP report uses the same `web` scope, rule IDs and fingerprints as
live output. Invalid alerts leave that scope incomplete in JSON and SARIF;
valid alerts from the matching site are retained.

```json
{
  "schema_version": 1,
  "findings": [],
  "failed_scopes": ["malware:my-project"],
  "diagnostics": [
    {
      "scope": "malware:my-project",
      "code": "missing_advisory_data",
      "message": "Required advisory data was unavailable. Refresh the advisory snapshot and verify its mount and ecosystem coverage."
    }
  ]
}
```

Changed-file reports include `changes: {base, merge_base, files, full}` in
JSON and SARIF run properties. The first two fields are full commit SHAs.
`files` counts the added or modified files checked for secrets and, where
supported, static policies; it can be zero when a pull request only removes
files. `full` lists the scope kinds checked across the whole revision, in
a fixed order, from `sast`, `iac`, `agent`, `deps`, `license`, `malware`,
`sbom`, `remediation` and `eol`. `history` always covers the PR commits.
These reports include an SBOM only when `full` contains `sbom`. Never
interpret an empty `failed_scopes` or missing finding in such a report as
coverage of unchanged files or of a scope kind outside `full`. A full
fallback omits `changes`.

A report whose history was limited by `--history-base` includes
`history: {base}` in JSON and SARIF run properties. A report without it has
full history. A failed `history` scope means even the range is unknown; a
missing finding says nothing about commits before the base.

Each finding has a SHA-256 `fingerprint`, `issue_id`, `scope` (`kind:target`), `title`,
`severity` (UNKNOWN, LOW, MEDIUM, HIGH, CRITICAL), `detail`, `remediation`, `tool` and
`rule_id`. Optional fields: `package`, `installed_version`, `fixed_version`,
`dependency`, [`upgrade`](#grouped-package-upgrades), `ids` (advisories and aliases; the CWE for source
policies), `file`, one-based
`line`, `epss` (probability) and `kev` (boolean). An IaC check Trivy cannot place
in a file, such as a property an ARM or Terraform resource omits, has no `file`
or `line`; Trivy reports it once per scan even when several resources fail it.
Split scope on the first colon only. The default target
is the input basename, image reference or web origin. Set `--target` to a
stable non-sensitive identifier when mounts, filenames or tags change.

`tool` identifies the policy family, not a process log. Matches of
[rules.yaml](rules.yaml) keep `tool: opengrep`. Native-only Rust and Perl policies use
`tool: paikata`, so an issue ID stays stable when a rule's implementation changes.

#### Occurrences and issues

Use `fingerprint` to reconcile individual occurrences, never `issue_id`.
The original fingerprint is unchanged: lowercase SHA-256 of compact JSON
`[scope, rule_id, package, file, discriminator]` (missing values are null).
It doesn't include line text or severity. Repeated static or credential matches use occurrence
order within a file and rule; inserting another match can change that order.
Repeated Trivy configuration matches without distinct resource identifiers
keep the first fingerprint and distinguish later occurrences in report order.
History also uses the commit. Raw matches, secret
values, commit messages and source snippets aren't copied to reports. Scanner
output is not echoed. Treat package inventories, paths and resource names as
sensitive operational data.

Use `issue_id` for grouping **within a tenant and the intended project or
asset selection**. It excludes the target, file, line, resource, ordinal,
commit, wording, severity, fixes and remediation. The same issue can occur
in multiple repositories. It is lowercase SHA-256 of the UTF-8 compact JSON
array `["paikata/issue/v1", key]`, with these keys:

| Finding | Key |
| --- | --- |
| Source or image vulnerability | `["vulnerability", [ecosystem, name, installed_version], advisory]` |
| Malicious package | `["malware", [ecosystem, name, installed_version], MAL-ID]` |
| Licence | `["license", rule_id, package]` (null package for a file-only licence) |
| End of life | `["eol", product, release_cycle]` |
| Current or historical credential | `["credential", tool, rule_id]` |
| Static analysis, infrastructure, cluster, PSA, cloud, agent, provenance and web | `[scope_kind, tool, rule_id]` |

Scope kind is the prefix before the first colon, including any policy
level/version. For rule-based findings the issue groups violations of the
same rule, not proven instances of the same root cause or the same secret.
Neither identifier uses a credential value or a digest of one.

Package coordinates use [OSV ecosystem names](engine/src/scanners/osv.rs) where mapped,
otherwise the reported package type or an empty string. Go drops a leading
`v` from versions, PyPI names are lowercased with `_` and `.` mapped to
`-`, NuGet names are lowercased and Debian uses its major suite from 7 on.
Prefer a unique CVE, then a unique GHSA, otherwise the primary advisory ID.
Conflicting IDs at the preferred level fall back to the primary ID. An
updated feed can supply a previously unknown alias and change the grouping
key; retain the occurrence fingerprint for continuity.

For example, lodash 4.17.10 affected by CVE-2019-10744 in three lockfiles
yields three fingerprints and one issue ID:
`9ce2b5b8daa927f7af94d33bd20daf785d9de2c95c53751dbdba33c5872c160c`.
Equivalent package reports merge only within the same scope and location,
before assigning dependency paths and upgrade guidance. A flat inventory's
package-only advisory can corroborate each matching occurrence, never
combine different files. When a supplemental Cargo component produces a
matching Trivy advisory without a file, keep the OSV lockfile occurrence
and fingerprint. Record both sources if Trivy adds aliases or differs on
severity or fixes. Keep unmatched Trivy advisories even if OSV failed.
For matches at the same location the primary Trivy fingerprint wins over OSV;
among equivalent records prefer the canonical rule ID, then lexical rule ID.
`ids` retains aliases. When merged, `sources` records tool, rule ID, severity,
reported fixes if available and any original occurrence fingerprint. A
corroborating advisory that never had its own occurrence has no fingerprint.
SARIF keeps `partialFingerprints["wipSec/v1"]` and adds `issue_id`, `ids` and
`sources` to result properties where applicable. No grouping is done across
files, scopes or rule families.

#### Configuration issues

Source scans (`scan`, `run` and worker jobs) put input problems in the optional
`configuration_issues` array in JSON and SARIF run properties. Entries have a
relative `file`, a fixed `code` and a one-based `line` when available. They
are not security findings, have no severity and do not count toward `--fail-on`.

| Code | Meaning |
| --- | --- |
| `invalid_kubernetes_syntax` | A Kubernetes YAML or JSON candidate could not be decoded. |
| `invalid_terraform_syntax` | Terraform/OpenTofu HCL, JSON or variable file could not be parsed. |
| `kubernetes_containers_required` | A Pod or workload template lacks a nonempty list of container objects. |
| `terraform_versioning_block_required` | A Google Storage bucket uses an HCL attribute instead of a `versioning { ... }` block. |
| `skipped_helm_chart` | Helm could not load, render or finish checking a chart. The file is its `Chart.yaml` or the chart archive. |
| `unevaluated_configuration_file` | Trivy crashed evaluating this IaC file. Paikata skipped it and kept the rest of the scan. |
| `unlocked_dependencies` | A dependency file declares packages without a supported lockfile or exact registry pins. |
| `unsupported_dependency_file` | A recognized dependency file or entry has no advisory source Paikata can check. |
| `unreadable_dependency_file` | A dependency manifest or lockfile could not be parsed. |
| `dependency_limit_reached` | A dependency file exceeded its size limit or the package count limit. |
| `unparsed_source_file` | Static analysis could not read, parse or fully evaluate a source file; `line` is the first skipped line when known. |
| `source_analysis_limit_reached` | Static analysis reached its file size limit (512 KiB for C#, normally 1,000,000 bytes otherwise), time or memory limit. |

Syntax failures also mark `iac` incomplete. The four dependency codes name
the files behind a `deps` scope gap, and behind an `sbom` gap when `sbom` inventories a
directory: manifests Paikata reads itself,
lockfile entries without a checkable version, registry coordinate or
advisory source (such as CocoaPods and conda), and lockfiles or folders it
can't read. The
two source codes name the files behind a `sast` or `reachability` scope gap,
one entry per file and code. Valid files that the parser rejects are listed too, so the
list shows where coverage is missing, not only invalid input. A file that
neither `iac` nor `sast` can parse is listed under both codes. Other gaps,
such as a scanner failure, have a `diagnostics` entry without a file.
Like other configuration issues they are absent from SBOM rechecks. The two structural checks run on
parsed inputs and do not by themselves mean the scan failed. An invalid
versioning assignment is not evidence that versioning is disabled: Paikata
withholds `GCP-0078` at that resource's declaration, not other checks or
other buckets. These checks are not a complete API or provider validator.

#### Incomplete coverage

`diagnostics` is an array in JSON and SARIF run properties. Join by `scope`,
not array index. Each failed scope has at least one entry; multiple distinct
codes can apply. A complete report has an empty array. Older schema-1
reports may lack the array and `issue_id`. Branch on the stable `code`, not
the human-readable `message`. Messages come from a fixed catalogue, never
from source, paths or subprocess output. The scope reuses the existing
target, so keep target identifiers non-sensitive.

| Code | Meaning |
| --- | --- |
| `missing_advisory_data` | Required feed or offline database unavailable |
| `offline_lookup_disabled` | Offline operation prevents a required lifecycle lookup |
| `unresolved_python_version` | A Python package has no resolved version to check |
| `unresolved_dependency` | A declaration needs a supported lockfile or an exact registry pin |
| `unsupported_input` | Unsupported format, package coordinate or checkout |
| `extraction_failed` | Input or tool output could not be fully read or parsed |
| `timeout` | Analysis deadline exceeded |
| `resource_limit` | Known input, memory, disk or file limit reached |
| `tool_unavailable` | Required executable missing or not executable |
| `internal_error` | Unclassified failure; do not infer an OOM or missing feed |

`skipped_scopes` is an optional array, present in JSON and SARIF run
properties when nonempty. It lists the failed scopes whose only gaps are
files named in `configuration_issues`: the analysis ran, at least one other
file was analysed completely, and only the named files were not. Every
entry is also in `failed_scopes`, so a consumer that ignores the field keeps
treating the scope as incomplete. A scope with any other failure, such as a
timeout, missing advisory data or an error without a file, is never listed.
It is used for:

- `deps` and `malware`: unlocked, unsupported, unreadable or oversized
  dependency files, when at least one package was read from another file.
- `sast`: source files that couldn't be fully parsed or are too large,
  when it fully parsed another file.
- `iac`: Kubernetes or Terraform files with invalid syntax, isolated configuration
  crashes or skipped Helm charts. This doesn't require another valid file.

Other scopes, and SBOM rechecks, which no longer know the files, never list
a scope as skipped.

OSV can return matches and an error together. Source matching covers both
malware and vulnerabilities, so the same cause can affect both scopes.
A worker killed before writing a report cannot diagnose its own failure.

**A failed scope is unknown, never fixed.** Missing binaries, scanner failures,
timeouts and malformed reports do not stop independent checks. Partial matches
can coexist with failed scopes. Only compare scopes covered by the same
command. Inspect `failed_scopes` even on exit 0. Bad inputs, inability to
write the final reports, or a finding at or above `--fail-on` exit nonzero.
The threshold never filters reports. `--timeout` is per subprocess in seconds
(default 600); feed calls are capped at 45 seconds. Trivy gets a longer limit of
its own, because at that limit it can drop the remaining Helm charts and still
exit 0. `--ignore-unfixed` opts
into fix-only vulnerability results from both feeds. There is no platform policy or
severity filter.

Source jobs run up to four scanners at a time. The working-tree credential
scan, OSV and history checks start together. Configuration and source
policy checks start once the native history screen finishes or after two
seconds, and on workers with up to two CPUs only after the credential scan
or OSV finishes. Trivy configuration checks use a process-local memory
cache and run alongside dependency analysis. Source policies start after
configuration checks. Dependency usage can run as soon as package
matching finishes, without waiting for unrelated checks. Trivy commands
that use vulnerability databases stay serialized. Report ordering doesn't
depend on which scanner finishes first.
Workers detect the available CPUs before sandboxing, when the Linux cgroup
quota is still visible. Full-history secret checks use up to that many
threads, and the worker's Go tools default to it for `GOMAXPROCS`.
An explicit `GOMAXPROCS` takes precedence. Static analysis uses the detected count
up to 16 threads. These are per-process limits, not a shared CPU budget.

Budget memory for simultaneous processes. Unless you set `GOGC` or
`GOMEMLIMIT`, Trivy filesystem and configuration scans and indexed OSV
lookups use `GOGC=200` with a 200 MiB soft Go memory limit per process,
not an RSS cap. A scan with no supported package sources is a successful
empty OSV result; extraction failures still mark the malware and dependency
scopes incomplete.

Source scans skip configuration analysis when discovery finds no potential
infrastructure files. `scan`, `run` and `worker` can evaluate the pinned
Trivy checks in Rust for single- or multi-document Kubernetes YAML and
single-object Kubernetes JSON:
`v1` Pods, Services and ReplicationControllers; `apps/v1` Deployments,
DaemonSets, ReplicaSets and StatefulSets; and `batch/v1` Jobs and CronJobs.
Legacy workload versions include `apps/v1beta2`, `apps/v1beta1` Deployments
and StatefulSets, `extensions/v1beta1` Deployments, DaemonSets and ReplicaSets,
and `batch/v1beta1` CronJobs. The same path accepts `v1` Endpoints,
Namespaces, PersistentVolumes, PersistentVolumeClaims, Secrets and
ServiceAccounts, `storage.k8s.io` StorageClasses and `policy` PodDisruptionBudgets
(both `v1` and `v1beta1`), `autoscaling/v1`, `v2` and `v2beta2`
HorizontalPodAutoscalers, `networking.k8s.io` IngressClasses, admission
webhook configurations (`v1` and `v1beta1`), `v1` Lists and
`networking.k8s.io/v1`, `networking.k8s.io/v1beta1` and `extensions/v1beta1`
Ingresses. Trivy's checks match a List itself, so its items are not checked.
When a manifest omits the networking group and says `v1` for an Ingress, the
decoder still requires the networking v1 schema.

Any other kind that no pinned check names, such as a custom resource or a
CustomResourceDefinition, needs no schema: Trivy can report only its use of
`kube-system`. It goes to Trivy if its `spec` has `containers`,
`initContainers` or `automountServiceAccountToken`, or if its header isn't one
Helm can read. See [Kubernetes kinds without a schema](tests/small-jobs.md#kubernetes-kinds-without-a-schema).

[Control-plane checks](engine/src/scanners/trivy/kcv.rs) inspect the declared
commands and arguments of API server, controller manager, scheduler and etcd
containers. They also check selected NGINX Ingress annotations. The scanner
does not run commands, resolve images or read files named in flags. The
registry check uses the ECR suffixes embedded in the pinned policies.
Workload checks cover regular and init containers. As in Trivy 0.77 they do
not inspect ephemeral containers; [Pod Security Admission](#kubernetes-pod-security)
does. See [policy comparisons and limitations](tests/small-jobs.md#kubernetes-workloads-and-ingress).

The native path also handles `rbac.authorization.k8s.io/v1` roles and
bindings, `v1` ResourceQuotas, LimitRanges and ConfigMaps, standard
`networking.k8s.io/v1` NetworkPolicies with a Pod selector, ServiceMonitors,
PrometheusRules, APIServices, PodSecurityPolicies and InitializerConfigurations.
Ambiguous rule locations and malformed ConfigMap data fall back to Trivy.
Outside the [supported Helm subset](#helm-charts), the native path treats
template markers in YAML strings as literal data.

[ConfigMap checks](engine/src/scanners/trivy/configmap.rs) inspect `data` keys
and string values for secret assignments and sensitive content. A reference
alone is not a literal assignment, but a literal default can be. A key name
can trigger a finding independently. Missing or null `data` contains no
entries; this does not inspect `binaryData`. As in Trivy, findings identify
the affected resource or file, not each matching key or line. Reports never
include matched keys or values. See [compatibility checks](tests/small-jobs.md#kubernetes-configmaps).

The [Rust manifest decoder](engine/src/scanners/trivy/yaml.rs) reads supported
Kubernetes manifests once for the IaC checks, including source locations,
private user namespaces and non-root evidence. With the image's pinned rule
metadata this needs no Kubernetes helper process. Other scanner families
still run independently. Limits are 4 MiB per YAML file, 1 MiB per JSON file,
8 MiB per batch, 8,192 documents, 250,000 parser events and 64 nesting levels.

The decoder checks JSON syntax even for a `.yaml` file starting with `{`.
JSON locations refer to opening braces, not parent keys. Trivy reads an octal
mode such as `0440` as the decimal 440, and its policies compare that value.
Tabs in the indentation make its YAML parser fail, so those files go to Trivy. On a single line,
Trivy can merge repeated fixed messages but keep distinct container names.
The decoder validates shared fields of legacy APIs against the corresponding
stable schema without changing the API used for non-root or private user
namespace evidence. Beta Ingress rules and backends need the reference path.
Integral floats compare as integers, as in Trivy's Rego. An unquoted RFC 3339
timestamp or date reads as the RFC 3339 string Trivy passes to Rego, without
fractional seconds; other timestamp layouts and a timestamp as a map key go
to Trivy. Resource quantities
may be numbers or strings in the Kubernetes quantity grammar.

Uncertain scalar types, aliases, explicit tags, duplicate fields, and unknown
fields on kinds that a check names defer the **whole file**, not just the
uncertain document. Such files go to Trivy config and manifest review. Other supported
files still use Rust. See
[JSON and legacy API comparisons](tests/small-jobs.md#kubernetes-json-and-legacy-apis).
Custom policy caches still require Trivy. This is not
API server validation: for legacy FC, RBD, ScaleIO and StorageOS Pod volumes
and StorageOS persistent volumes, Trivy checks the source type, not the
plugin's options. See [decoder comparisons](tests/small-jobs.md#kubernetes-source-decoding).

Reports keep Trivy IDs, locations and fingerprints. Trivy 0.77 counts document
separators in file locations and leaves checks without a source range unlocated.
Source analysis doesn't assume a cluster version or replace versioned `psa`.

Rust also evaluates supported Dockerfiles and Containerfiles. A
[Rust parser](engine/src/scanners/trivy/docker.rs) follows BuildKit's line
joining, comments, `syntax` and `check` directives, heredocs, word splitting and
instruction checks as Trivy applies them strictly, including the flags BuildKit
accepts, quoted or not, on `FROM`, `COPY`, `ADD`, `RUN` and `HEALTHCHECK CMD` and their parse-time checks. The evaluator ports each default
`trivy-checks` Dockerfile policy: base images, including variables resolved
from `ARG` defaults before the first `FROM`, stage aliases, users, ports,
working directories, copies, instruction counts, package-manager commands
and credential names and commands. Policies that read shell words use a
reader that finds the same commands as mvdan.cc/sh, Trivy's parser. It covers
lists, pipelines, subshells, `if`, `for`, `while` and `case`, nested commands
in `$( )` or backquotes, redirects, here-documents, assignments, `export`,
comments and the common `${ }` forms. Functions, arrays, `[[ ]]`, extended patterns, process
substitution and array or indirect expansions use Trivy, but only when the text
names a package manager, because otherwise no such policy can match. See the
[parser comparisons](tests/stateless.md#heredocs-ansible-and-small-format-gaps).

Trivy joins the lines of a plain heredoc such as `RUN <<EOF` with ` ; `. A
blank line, or a block such as `if` over several lines, then fails its shell
parser, and the policies that read shell words report nothing for that
instruction. Paikata reproduces this. A heredoc starting with `#!` is the
input of a shell that Trivy doesn't read, except for commands in `$( )` or
backquotes, so otherwise only policies matching plain text apply to it.

A custom `escape` directive, `ONBUILD`, a partly quoted or expanded heredoc
name, a `# check=` comment after the first instruction, which crashes Trivy,
`HEALTHCHECK` durations other than plain `ns` to `h` terms, inline ignore
rules (any text with `trivy:` or `tfsec:`; Trivy matches those prefixes
exactly, so a comment that only says "ignore" stays native), two secret names on one line, secret
file paths and ambiguous instructions also use Trivy.

Trivy evaluates every Dockerfile in a scan as one batch, and a policy that
fails to evaluate on one file reports nothing for any of them. Conflicting
`ARG` defaults before `FROM` do this to the base-image check. Paikata applies
the same rule, and when Trivy must read any Dockerfile it reads all of them.
Files Trivy wouldn't treat as Dockerfiles, by name or because its parser
rejects them, are inert. The scanner never builds an image or runs a
Dockerfile instruction.

For Terraform and OpenTofu, Rust parses every eligible `.tf`, `.tofu` and
`.tfvars` file and groups files by module directory. Rust ports of the
pinned Trivy HCL parser, evaluator and provider adapters supply defaults,
relationships and source locations, and the [supported checks](#terraform-coverage)
run on that state. User and custom data, and ECS environment values, are
matched against the default rules of Trivy's
[Squealer 1.2.12](https://github.com/owenrumney/squealer) (Apache-2.0),
which Rust embeds; the state keeps a boolean, not the value. A file Rust can't
parse exactly like `hclsyntax`, such as one with template directives or
provider functions, sends every Terraform file to Trivy. An expression,
conversion or adapter input whose exact Trivy result Rust can't vouch for
sends its configuration to Trivy. See [Terraform without the Go decoder](tests/small-jobs.md#terraform-without-the-go-decoder).
The scanner never invokes Terraform, initializes providers, executes
data sources or downloads modules. Full Trivy fallback uses the same pinned
build with module downloads and shared module cache resolution disabled.
Only local evidence is assessed, not the contents of missing modules.
Terraform's `path.cwd` evaluates to a fixed virtual `/.paikata` in all modes.
Otherwise temporary directory names can change findings, for example when
a bucket name derives from the working directory.

A Terraform configuration includes every file in a module directory and
all directories connected by local module calls. When two roots use the
same child, all three stay together. Unsupported resources, remote dependencies,
cyclic calls, ignore directives, uncertain relationships or an
unsupported expression send the **whole connected configuration** to Trivy.
Independent configurations can still run natively. Missing or computed
module sources, file-reading functions, override files, Terraform JSON,
plans or incomplete discovery can prevent splitting the repository at all.

An [isolated registry call](fixtures/terraform-registry) can coexist with
native checks of local resources. All calls in that configuration must use
literal `namespace/name/provider` addresses (optionally with a `//subdir`)
and literal version constraints. Inputs may use declared variables and
`random_string` results. A root output may refer to a declared module's
output. If a local resource or local value refers to a module or variable,
the configuration goes to Trivy. Neither path inspects the registry module.

The native path handles nested blocks, known variables and locals, typed
objects and collections, indexed references, conditionals, negation, simple
interpolation and selected pure functions including `lookup`, `merge`,
`zipmap` and `toset`. A root output can refer directly to a computed field
on an existing, unexpanded resource. This exception does not apply to
child outputs or policy inputs.

Single-directory configurations can derive `count`, map or string-set
`for_each` and simple `dynamic` blocks from literal defaults and locals
based on those defaults. The product of resource copies and nested
expansion is bounded before evaluation. Local calls require literal
`./` or `../` sources inside the scan and at most four levels. Each call
to a shared child counts against the expansion budget. Each root gets
its own adapter state with its own inputs. If any root needs fallback,
none of the connected files are excluded from Trivy. Limits include 64
instances per declaration, 128 directories and 250,000 normalized nodes.

The native path accepts static declarations for AWS caller identity, region,
partition, availability zones, AMIs and IAM policy documents, Google Storage
project service accounts and Azure client configuration. It accepts static
`jsonencode` expressions and uses the pinned adapters for IAM attachments,
ECS task definitions and Nifcloud certificate expiry (RSA, ECDSA and Ed25519
certificates; others go to Trivy). Unresolved policy inputs
and composed IAM documents using `source_policy_documents` or
`override_policy_documents` still require Trivy. Neither path retrieves
provider values or validates a provider schema.

Literal HCL `.tfvars` files are syntax checked, **not applied as overrides**.
This matches pinned Trivy without `--tf-vars`, including for `terraform.tfvars`.
A file cannot supply an otherwise missing required variable. If the scanner
inherits `TF_VAR_*` environment variables, Terraform goes to Trivy rather
than assuming defaults. A native ID does not imply support for every
resource variant.

For CloudFormation, Rust ports Trivy's template parser and AWS adapters and
evaluates the same cloud checks as for Terraform. A YAML or JSON template is
native when every resource type the adapters read is supported: EC2 (instances,
launch templates and configurations, security groups and rules, network ACLs,
subnets, VPCs, flow logs and volumes), IAM, S3 buckets and bucket policies,
Lambda, CloudWatch log groups, SNS, SQS, Secrets Manager, EFS, DynamoDB and DAX,
and Application, Network and Gateway Load Balancers. Others, such as ECS,
CloudFront, RDS and SAM's Serverless resources, send the template to Trivy.
Intrinsic functions resolve as in Trivy, including its quirks: string
`Fn::Sub` replaces pseudo parameters only, and `Fn::And` is true when all its
operands agree. Trivy resolves functions lazily and marks a failed one, so an
enclosing function can resolve differently the next time; a failure inside
another function's arguments, a map mixing a function name with other keys,
Go's random map order, anchors, other detectors' markers, several documents,
inline ignores and `Fn::Cidr` send the template to Trivy. A function that fails
as a property's direct value is unresolvable, as in Trivy. Locations follow
yaml.v3 and Trivy's JSON reader: a resource starts one line above its YAML
mapping, a tagged node at its tag and a block scalar at its indicator. See
[CloudFormation without Trivy](tests/small-jobs.md#cloudformation-without-trivy).

#### Helm charts

Trivy renders each chart with Helm and checks the result. It also checks the
raw YAML files as Kubernetes manifests. If Helm can't load or render a chart,
Paikata keeps the raw checks and other charts' results, marks the IaC scope
incomplete and reports [`skipped_helm_chart`](#configuration-issues). The
[Trivy helper](trivy/helm.patch) records failed attempts per scan, including
errors checking rendered manifests. It reports an archive only after finding
its chart metadata. An empty successful render, a disabled subchart or an
archive skipped as a duplicate isn't a failure. No template error text is
included in reports.

The most common reason is a dependency that `Chart.yaml` declares but the
repository doesn't include, because `helm dependency build` was never run.
[Rust recognizes this](engine/src/scanners/trivy/helm.rs) when `dependencies`
names more charts than `charts/` has entries, and checks only the raw files,
including those of charts inside it. A `requirements.yaml`, a chart in a folder
that sorts before `Chart.yaml`, or a file it can't read exactly as Go does
leaves the chart to Trivy.

A raw template is inert when Go can't decode it because of an unquoted
`{{ … }}` or `{{- … }}`, or a quoted one that contains the same quote. Rust
checks each part between `---` lines. CloudFormation ignores unknown fields, so
a template that mentions `Resources` must also have a syntax error, which an
unquoted `{{ … }}` alone isn't.

Rust renders independent, unpacked application charts with their default
values. The [interpreter](engine/src/scanners/trivy/helm/exec.rs)
covers Go's template language and the Sprig and Helm functions charts use most,
such as `include`, `tpl`, `toYaml`, `nindent`, `default`, `dict`, `merge` and
`semverCompare`. Rust can sort the result of `keys` with `sortAlpha`, but leaves
charts that depend on Go's random map order to Trivy. Each chart has one of
three outcomes:

- **Rendered:** Rust checks every manifest at its template's path, counting
  lines from the `# Source:` header that Helm adds. Like Trivy, it leaves out
  hooks.
- **Rejected by Helm:** for example a `required` value has no default. Trivy
  skips the chart. Rust reports the same gap and checks the raw files.
- **Unsure:** Trivy gets the entire chart, including its raw files. Rust can
  still exclude other charts it checked in full. Nested charts, shared inputs
  or unsafe exclusions can keep the whole project with Trivy.

Rust never generates credentials. It can stand in for `randAlphaNum`,
`randAlpha`, `randNumeric`, `genCA`, `genSignedCert` and `genSelfSignedCert`
when their output is a whole quoted or base64-encoded value in Secret `data`
or `stringData`, or a webhook `clientConfig.caBundle`. The pinned checks
ignore those fields. Uncertain arguments, generated names or conditions,
multiple documents with generated output and unsupported uses go to Trivy.

Trivy passes Helm only YAML, JSON, `.tpl`, `.helmignore` and archive files, so a
template that reads any other file gets an empty string. A `values.schema.json`
must consist of [keywords Rust knows](engine/src/scanners/trivy/helm/schema.rs),
without `format` or remote references. If Trivy can read both the raw and the
rendered form of a template, the raw one wins.

Only the Kubernetes checks see rendered text. Source, secret and history checks
still read the original files. Rendering a chart is bounded to 20,000 directory
entries, 512 KiB per file, 4 MiB of input, 2 million steps and 64 MiB of
generated text. It uses no Helm executable, plugins, cluster or network access.
See the [comparison with Helm](tests/stateless.md#rendering-helm-templates-in-rust).

#### Mixed configuration files

In mixed repositories, Rust handles supported files and Trivy scans the
original tree excluding only those files. If any document or instruction
needs Trivy, the entire file goes to Trivy. Helm charts, and Ansible projects
that need Trivy, stay together. The native path is bounded to 8,192 YAML documents,
Dockerfile instructions and Terraform resources combined, 4 MiB per YAML
file, 1 MiB per other file, 8 MiB total and 64 containers per Pod. JSON up to 16 MiB per file and 64 MiB
total can still be shown inert, and larger JSON, up to 1 GiB, is searched for
the detectors' keys in chunks. Unsafe exclusions, oversized
skip lists and cached policy bundles can send the whole tree to Trivy.

Trivy treats any folder that holds `roles`, `inventory`, `playbooks`,
`group_vars` or `host_vars` as an Ansible project, even in a Java or web
application. Its Ansible checks read one module, `s3_bucket`. The
[Rust loader](engine/src/scanners/trivy/ansible.rs) follows playbooks, roles,
role dependencies and includes. It skips the Ansible check only when none of
the files Trivy could load has a bucket task and the loader can finish normally.
For simple templates Rust checks every matching path, or none if the variable
is undefined and Trivy would skip the include. It never runs Ansible.

A reachable bucket, an ambiguous include, a cycle, an empty task or an
unrecognized `ansible.cfg` keeps Trivy in the scan. Trivy can fail on the last
three, which must stay reported gaps. Rust does not read external inventories
or roles. An absolute inventory path, a literal absolute role name, host Ansible
configuration or an explicit `DEFAULT_ROLES_PATH` also keeps Trivy in the scan.

Trivy's built-in checks cover only Kubernetes, Dockerfile and cloud inputs,
so other YAML and JSON produce no configuration findings. Rust marks a file
the decoder declines **inert** only when it can prove that none of Trivy's
detectors matches: it is not a Kubernetes, CloudFormation, Azure ARM or
Terraform plan document. The detectors need keys such as `apiVersion`, `kind`
and `metadata`, or `Resources`. In YAML, Rust looks for them in every scalar
of the whole stream, so a key Trivy finds in a `---`-separated part, behind
an escape or through a merge can't be missed, while comments don't count;
tags, invalid UTF-8 or YAML Rust can't parse fall back to the raw text, where a
key must appear literally unless a line other than a comment holds a numeric
escape, an escaped line break or a tag that could mean `!!binary`; a tag such
as `!<org.demo.Listener>` can't. ERB
templates and custom tags such as `!ENV` are typical. A JSON file is inert when
its text holds none of the detectors' keys in quotes, nor an escape that could
spell one, whether or not it is valid. Otherwise it is parsed and
matched the way Go's `encoding/json` does, including case-insensitive
struct fields. An ARM parameters file or template without resources is inert
too: the Azure checks evaluate resources only. JSON with comments or a byte
order mark is invalid for every detector except ARM's, which needs a
`schema.management.azure.com` schema. GitHub workflows, linter settings and
`tsconfig.json` are typical, also beside Terraform modules; Terraform's own
JSON forms stay with Trivy. A Dockerfile is inert when Trivy wouldn't read it
by name or BuildKit rejects an unknown instruction, such as a template's
`{{`. Anything Rust can't prove stays unhandled, and Trivy reads it.
See [classifying declined files](tests/small-jobs.md#declined-files-without-the-go-decoder).
A tree of inert and native files needs no `trivy config` run. Extensionless and `.ini` files feed only
Ansible, and Helm templates, `NOTES.txt` and `.helmignore` only charts, so
they are inert without an Ansible project that needs Trivy or a chart that [Helm
can load](#helm-charts). Trivy
looks for charts in `.tgz` and `.tar.gz` archives; Rust unpacks up to 32 MiB of
them per scan and leaves the tree to Trivy only if one contains the name
`Chart.yaml` or can't be unpacked. One without a gzip header is ignored, as in Trivy. Trivy ignores plain `.tar` files.
A YAML file whose first document is a list containing a `hosts` key, a merge
key or an alias could be a playbook that pulls neighbouring files into a
project. One with a `tasks`, `pre_tasks` or `post_tasks` key counts too, because
Trivy crashes on an empty task there. Rust checks the first document for a
possible play list. If it finds one or can't read the file, Trivy scans the
whole tree without exclusions unless Rust can rule out Ansible findings and
loader failures. Inert files are never passed as skip-files; when Trivy runs
for another reason it reads them too. YAML with other names can be decoded but
not excluded, so Trivy rescans it and Paikata drops its native findings.

When Trivy runs, `paikata-trivy` reviews YAML, JSON, `.tf`, `.tofu` and
`.tfvars` files (16 MiB per file, 128 MiB total, 500,000 tree entries).
YAML and JSON without both `apiVersion` and `kind` can't be Kubernetes
manifests: they are skipped and don't count towards the 128 MiB, only
towards 1 GiB of bytes read, so recorded test cassettes don't exhaust the
review. A larger YAML or JSON file is searched for both markers in chunks;
with both it stays unread and a gap.
This second pass is skipped when there are no such files or Rust has already
shown it would find nothing. Terraform must pass the Rust review. A Kubernetes
file checked in full by Rust needs no second pass unless the fallback needs
private user namespace suppressions. A declined YAML or JSON file must lack
at least one marker, be a Helm template, or pass the
decoder's syntax checks without a kind whose pod spec the review inspects.
Package metadata without both markers doesn't count. In mixed trees it uses the same Kubernetes review on
YAML and JSON. A parse error, unread file, invalid bucket versioning assignment,
legacy DeploymentConfig or private namespace suppression keeps the diagnostic
pass.
Failed configuration scans or reviews mark `iac` incomplete without discarding
independent findings. Run `tests/kubernetes.py` in the scanner image to
compare JSON and SARIF byte for byte with forced full Trivy.

Paikata builds CycloneDX from the package report without rescanning the
source tree. Even when `trivy fs` reads the packages, the Rust writer can
serialize [compatible reports](tests/small-jobs.md#mixed-source-inventories)
from the pinned Trivy version, including mixed npm, pnpm, Yarn, Bun,
pip, Poetry, uv, Composer, Bundler, Pub, Cargo, Maven, Gradle, NuGet and
Go module results. This skips `trivy convert`, not `trivy fs`.
`metadata.tools` identifies Paikata as the writer. An empty Trivy package
report does not suppress OSV extraction or manifest review.

The writer preserves package IDs, direct and indirect labels, pnpm peer
sets and Trivy's distinction between omitted and empty dependency rows.
Each Go module must have one unversioned root that lists every dependency
exactly once, with at most one `go-module-h1` SHA-256 checksum per dependency.
Custom Trivy settings, ambiguous identities, unsupported package metadata
or an unsupported manifest keep the whole report on `trivy convert`.
If conversion fails, Paikata requests a fresh inventory instead. Rechecks
that need `trivy sbom` use a fixed output template to avoid writing unused
advisory fields.

### Native package checks

For `scan --offline`, hosted `run` and bundle workers, the [Rust package
reader](engine/src/deps/native.rs) can replace `trivy fs` on trees of
`requirements.txt`, `poetry.lock`, `uv.lock`, `composer.lock`,
`pom.xml`, `Gemfile.lock`, `pubspec.lock`, `gradle.lockfile`
and `buildscript-gradle.lockfile` entries, NuGet locks and package
declarations, `go.mod`, npm v1–v3
`package-lock.json`, pnpm v9
`pnpm-lock.yaml`, Yarn Classic and Berry `yarn.lock`, Bun v1 text
`bun.lock`, `Cargo.lock`, `Package.resolved`, `mix.lock` and `Podfile.lock` files.
It preserves manifest paths, package IDs, recorded relationships and
matching module checksums from `go.sum`. Go modules can have no requirements,
pseudo-versions, `+incompatible` versions or versioned `gopkg.in` paths.
Paikata applies `replace`, leaves out a module replaced by a local folder and
ignores `exclude`, `retract`, `tool` and `toolchain`, as Trivy does. Before Go
1.17, `go.mod` could omit indirect modules, so they come from `go.sum` at the
highest version it lists.

When the full tree walk finds no package inputs, Paikata writes an empty
CycloneDX inventory without running `trivy fs` or `trivy convert`. A Go
module with no requirements keeps its manifest and root component, but
there are no dependency versions to look up. Both the source check and
saved inventory recheck handle that case without starting Trivy. Offline
checks still validate the Trivy snapshot. Missing data, ambiguous inputs
and custom Trivy settings retain the external path. Generating a directory
inventory with `sbom --offline` needs no advisory lookup.

For nested npm locks, each dependency resolves to the nearest recorded
installation, including scoped, peer and optional dependencies. In v2 and
v3 a root declaration marks only the top-level installation as direct.
The v1 `requires` graph does not establish directness. Two versions
of one package keep separate paths. Copies of the same version merge into
one package whose edges are the union of every copy's, so it can depend on
two versions of one child. Trivy keeps only the edges of whichever copy Go's
map iteration reaches first, so its graph for such a lock changes between
runs; the union contains each of them and is the same every run.

A path through that union can switch copies halfway through. For v2/v3
`package-lock.json` files with conflicting copies, Paikata follows the
physical installations instead. It saves affected paths as application
properties (`paikata:dependency:npm-path`) and checks the direct root and
all edges against the inventory on recheck. A target alone records that no
path was proved. If the lock cannot be resolved within the limits, an
`paikata:dependency:npm-ambiguous` property marks each repeated package.
Paikata withholds parent advice through those copies, not the finding.
Older inventories
without this evidence still have only the collapsed graph.

A licence missing from one copy is taken from another, as Trivy does, but two
different licences use the reference tools. `package.json` next to the lock
is not a second set of installed versions. OSV and remediation still inspect
declarations independently.

An alias such as `string-width-cjs` names the package after its `name`
field in both tools, while Trivy's dependency edge keeps the folder name.
CycloneDX drops that edge, as `trivy convert` does, and omits a package whose
every edge was dropped from the dependency graph.
Bundled packages (`inBundle`) count as ordinary installations, and an
dependency that the lock doesn't install, such as an optional one for another
platform, is dropped from the edges. A linked folder takes the place of its
`link` entry, and a linked workspace member also becomes a direct dependency.
One without a version stays in the inventory without an advisory check. A link
without its folder, or folders linked inside each other, use the reference
tools. Platform filters (`os`, `cpu`, `libc`) and a dependency's own
`workspaces` field are ignored.
Uppercase names, which older npm versions published, are kept as written and
lowercased in the package URL, as Trivy does; two names differing only in
case use the reference tools. A saved inventory names such a package after
its package URL and keeps the case in its ID, so a recheck reports Trivy's
`haraka` beside OSV's `Haraka`, natively as with Trivy.

The [licence reader](engine/src/deps/license.rs) handles npm, Yarn, Composer
and Maven declarations: strings, legacy `type` objects and lists of up to four.
It uses the same [port of Trivy's licence code](engine/src/image/licensing.rs)
as image scans, so `The Apache Software License, Version 2.0` becomes
`Apache-2.0`. It evaluates `AND` at the higher severity and `OR` at the lower,
with `AND` binding more tightly. Either side with unknown risk makes the result
unknown. Equal severities keep the left category. This is Trivy-compatible
reporting, not legal advice.

A compound licence is one finding, not a finding per alternative. Source
reports keep the expression spelling; CycloneDX and saved rechecks use the
normalized expression. For example, `(MIT OR GPL-2.0+)` becomes
`MIT OR GPL-2.0-or-later`. `UNLICENSED` remains an unknown-risk name, not
the SPDX identifier `Unlicense`. A name Trivy doesn't know keeps its spelling
in the source report and gets hyphens for spaces in CycloneDX and saved
rechecks, for example `Business-Source-License-1.1`, not the SPDX ID
`BUSL-1.1`. Its risk is unknown. See [the comparison with
Trivy](tests/stateless.md#licence-names). For npm's
`SEE LICENSE IN <file>`, Rust never opens the file.
The reader bounds each npm or Composer declaration at 16 KiB, each Maven name
at 1 KiB and each expression at 4 KiB. Names outside ASCII go to Trivy.

The [Bun reader](engine/src/deps/bun.rs) accepts v1 text locks with one
root workspace and registry installations. It resolves each dependency
from the nearest installation, keeping scoped names together. Only after
walking production dependencies does it combine copies of a package ID,
including their distinct children and source locations. This follows
Trivy's Bun parser, not the npm duplicate-lock exception. Generated trailing
commas are supported, and overrides, catalogs and patched or trusted packages
are ignored. Comments, escapes, additional workspaces, aliases,
local sources and missing installations keep the tree on Trivy. See the [mixed Bun comparison](tests/stateless.md#mixed-bun-source-inventories).

The [pnpm and Yarn readers](engine/src/deps/node.rs) require registry
versions and a complete graph. In pnpm v9 locks, all importers contribute
direct dependencies. A production import takes precedence over a development
import of the same version, across all its peer sets. Each `packages` entry
must have at least one `snapshots` entry. A peer suffix, which can nest or
be a hash, stays in the snapshot ID and dependency edges, not in the installed
version. Platform filters, deprecation notices, peer ranges and metadata,
`optional` and `transitivePeerDependencies` are ignored, as both tools
ignore them. Trivy drops an aliased dependency such as `b-cjs: b@1.0.0`
from the edges; a package reached only that way stays a development
dependency. Workspace `link:` values never cause a filesystem lookup or
create registry packages. Specifiers, `overrides` and catalogs are ignored in
favour of the resolved versions. For pnpm 11, the reader validates a separate
package-manager environment document but only inventories project snapshots.
See the [workspace
comparison](tests/stateless.md#workspace-and-installed-directory-inventories).

For Yarn, selectors must resolve to unique lock entries. Trivy
files an alias, and every other selector of its entry, under the alias's name,
and leaves out an entry for another protocol such as Git; the reader does the
same. Only `dependencies` in a lock entry
supplies Trivy edges, not `optionalDependencies`. Without `package.json`
the reader leaves directness unknown. With a named root it
matches declared selectors and preserves the root and its licence in the
inventory. A direct dev
dependency also reached through a production dependency is transitive in
Yarn's production walk but stays direct in pnpm. Multiple peer contexts,
workspace members, Berry aliases, one version in several entries, conflicting
lock types in one directory and unsupported resolutions or syntax use the reference tools.

Berry ranges are matched as text, as Trivy matches them, so locks up to
version 10 can use `latest`, `*` or comparator ranges. Trivy reads only
`version` and `dependencies` in a block, and skips a `patch:` block such as
Yarn's built-in `fsevents` patch; OSV extraction skips it too. A dependency
pattern that `resolutions` left without a block becomes an empty edge in
Trivy, so the package it pointed to can have no relationship; Paikata keeps
both. A root range matches each locked version of that name that the range
admits, as node-semver decides, or that its pattern names. A version the
reader can't compare uses the reference tools.

In `requirements.txt`, an exact pin with simple extras such as
`requests[socks,security]==2.21.0` contributes the base package at the
original line. Only `==` versions become Trivy
packages. An unpinned name adds no package, as in Trivy. OSV extraction lists it
without a version, which leaves the `deps` and `malware` scopes, or
`sbom`, incomplete with `unresolved_python_version`.

The [Python lock readers](engine/src/deps/python.rs) require normalized package
names, and Poetry one version of each. Poetry uses `pyproject.toml`
for directness when present. `[project]` dependencies and extras take
precedence over `[tool.poetry.dependencies]`; named Poetry groups also
supply direct dependencies. Without that manifest directness is unknown.
The reader checks locked parent ranges independently of upgrade advice.

For uv v1 the reader follows normal, optional and development edges from
a virtual or editable root. Both roots belong in CycloneDX. OSV matching
includes the editable root but not the virtual one. Without a root, no package is promoted
to direct. When uv locks several versions of a name, every edge to it leads to
the last one, as in Trivy. Dynamic versions, workspaces, sources other than a
registry and unsupported ranges or metadata use the reference tools.

The [Composer reader](engine/src/deps/composer.rs) includes both `packages`
and `packages-dev`. It resolves `require` edges by locked package name,
skipping platform requirements such as `php` and `ext-json` but keeping
vendor-prefixed names such as `ext-vendor/lib`. The adjacent `composer.json`
sets directness through `require` and `require-dev`; without it directness
is unknown. It preserves `v` prefixes, package locations and supported
licence lists. A requirement that another package replaces or provides adds no
edge. Duplicate names, aliases and installed vendor trees use the reference
tools. Infrastructure
discovery can skip a `composer.json` with only recognized metadata fields
(up to 256 KiB, within the first 512 manifests). Unknown fields and Kubernetes
markers send it to the decoder like other JSON. Malformed JSON sends the whole
tree to Trivy.

Offline Packagist matching uses the locked version, not the distribution
commit. As in OSV-Scanner, registry-qualified advisories can match an
unqualified package, but only exact ecosystem records supply fix versions.
Packagist sorts `1.2` before `1.2.0`; Trivy treats them as equal.

The [Maven reader](engine/src/deps/maven.rs) resolves a POM as Trivy does
offline, without running Maven. A POM inherits coordinates, licences,
properties, `dependencyManagement` and dependencies from a parent in the
repository, found through `relativePath` or in the folder above. Properties
can refer to each other. An aggregator also lists its modules' packages, each
with an ID from its own file. Non-optional compile and runtime dependencies
form the graph. Without a local Maven repository, Trivy never finds a remote
parent or an imported BOM. A dependency whose version only those set, or that
has a version range, stays in the inventory without a version or a Trivy
advisory check.

OSV [reads each POM itself](engine/src/scanners/osv/extract/jvm.rs). It also checks
test, provided, system and optional dependencies. Those extra coordinates stay in the
inventory as OSV properties, not production edges. Numeric `-SNAPSHOT` versions retain their
suffix and are never proposed as upgrades. A snapshot sorts before its release,
as in [Trivy's comparer](tests/stateless.md#installed-prerelease-advisories).

Each POM is limited to 1 MiB and 100,000 XML nodes. The reader rejects DTDs and
does not resolve external entities. Parent loops, a parent or module outside
the repository or behind a symbolic link, `${env.*}` properties, repeated
elements, an uppercase group ID, a licence given only as a URL, `MAVEN_HOME`
and an existing `~/.m2` use the reference tools. See
[Maven parity](tests/stateless.md#maven-projects-on-unseen-repositories) and
[timings](tests/small-jobs.md#maven-timings).

The [NuGet reader](engine/src/deps/nuget.rs) resolves `packages.lock.json`
v1 and v2 edges within each target framework before merging installations
of the same version. It keeps all declaration locations and the original
casing in the graph and package URLs. Both advisory feeds compare IDs
case-insensitively. A versionless `Project` entry is local code. Missing
edges, conflicting roles, ambiguous casing, unsupported versions and local
licence enrichment (`NUGET_PACKAGES` or `~/.nuget/packages`) require fallback.

`packages.config` and `Directory.Packages.props` do not establish directness.
OSV includes development entries from `packages.config` but reads
`PackageReference`, not `PackageVersion`, in central package files. Explicit
`PackageReference` attributes in `.csproj`, `.fsproj` and `.vbproj` files retain
their own OSV source path. Trivy doesn't read project files. Paikata never runs MSBuild or restores
packages. See [NuGet parity](tests/stateless.md#native-nuget-checks).

The [Bundler reader](engine/src/deps/bundler.rs) uses the resolved versions
in `Gemfile.lock`, not the requirements in `Gemfile`. It preserves direct
declarations even when another gem depends on them. Of a gem's platform
variants, the last supplies the version and source line. Repeated constraints retain repeated edges. `BUNDLED WITH` identifies
the resolver, not an installed gem. Rust also reads the legacy HTTP
RubyGems source spelling, private registries, gems from Git or a local path,
unresolved names, an absent `bundler` child without `BUNDLED WITH` and
[prereleases](tests/stateless.md#saved-bundler-prereleases). A gem with its own source is written `name!` under
`DEPENDENCIES`, which Trivy doesn't recognize as direct. Plugin sources stay
with the reference tools. No Ruby code runs.

The [CocoaPods reader](engine/src/deps/cocoapods.rs) reads the `PODS` of a
`Podfile.lock`, with a subspec such as `Demo/Core` as its own package. Versions
follow the RubyGems rules. OSV has no CocoaPods advisories, so these projects
remain [incomplete](#configuration-issues) for it.

The [Dart and Flutter reader](engine/src/deps/dart.rs) accepts hosted and
SDK entries in `pubspec.lock`. Main and development dependencies are direct.
Transitive entries retain their role without inventing parent edges. An SDK
constraint is not an installed version, so `0.0.0` stays `0.0.0`. Git and path
packages keep their locked version. A local Pub cache may supply edges. It
triggers fallback, as do custom registries. Paikata never runs `pub get`. See the [Bundler and Pub
comparisons](tests/stateless.md#native-bundler-and-pub-checks).

When the pinned Trivy filesystem analyzers get no packages from an unpaired
`package.json`, `composer.json`, `Gemfile`, `pyproject.toml`,
`pubspec.yaml` or `go.sum`, it doesn't trigger `trivy fs`. Paikata still
reviews declarations for exact pins and gaps. An empty Trivy inventory is
not evidence of an empty OSV inventory. Trivy reads other `package.json` files
only for a Yarn workspace, and the Yarn reader rejects workspace declarations.
Trivy skips root-level `proc`, `sys` and `dev` directories, so the reader does
too, while OSV extraction reads them. Nested directories with those names are
walked normally. See [unpaired source
manifests](tests/stateless.md#unpaired-source-manifests).

OSV checks Gradle test configurations as well as runtime ones. For Go it
includes indirect requirements, not the root module or a standard-library
version inferred from the `go` directive.

The [Cargo reader](engine/src/deps/cargo.rs) supports v3 and v4 `Cargo.lock`
files in any directory. Without a `Cargo.toml` beside the lock, all entries
have unknown directness. With one, it follows Trivy's rules: normal and
`target.*` dependencies of the root and its workspace members, member globs
using `*`, inherited versions and dependencies, renamed crates, and Git or path
dependencies resolved through the lock. Development and build dependencies are
left out of the inventory, but OSV still checks the entire lock. Only crates.io
registry entries qualify for [supplemental components](#dependency-ecosystem-coverage).
Ambiguous edges,
`[patch.unused]` entries and requirements that differ between platforms use
the reference tools. Trivy identifies a workspace root without a package by a
hash of its manifest; Paikata computes the same ID with a port of
hashstructure v2 ([MIT](engine/src/deps/hashstructure.LICENSE)) for the
relationship labels and leaves the nameless entry out of the inventory.

The [Swift](engine/src/deps/swift.rs) and [Elixir](engine/src/deps/mix.rs)
readers keep Trivy's package names and line ranges, without edges. A Swift pin
to a branch stays on Trivy. Trivy reads the commit of a Git dependency with
several options in `mix.lock` as its version; the reader does the same. Pub
locks can include Git dependencies.

The [native encoder](engine/src/deps/cyclonedx.rs) emits CycloneDX 1.7
with Paikata in `metadata.tools`. It preserves Trivy-compatible package
properties and gives repeated package URLs separate references per manifest.
Offline `sbom` directory inventories use the reader and encoder without
advisory matching.

Offline `sbom` file and worker rechecks can use the same matcher and
licence rules on saved source inventories. The reader accepts Paikata's
JSON serialization of CycloneDX 1.7 from either writer, up to 16 MiB,
512 manifests, 50,000 libraries and 100,000 edges. It checks each component
against its package URL, version and properties and requires every library
reference to belong to exactly one manifest. A reachable npm or Yarn library
can lack its own `dependencies` row when none of its child keys resolved.
The reader keeps the library and its incoming paths without adding edges or
assuming it has no dependencies. The root and each manifest still need a row.
Unresolved references and rows without a component fall back to Trivy.
See [rechecks with omitted dependency rows](tests/stateless.md#rechecks-with-omitted-dependency-rows).

A saved `bun.lock` application keeps its Bun package IDs and npm package
URLs. It needs a complete graph, including a row for each library. A
`deno.lock` can instead supply flat npm packages, even without an application
in the graph. A flat package must not duplicate a graph package. Trivy groups those
packages under `Node.js`; OSV keeps the lock path. Neither adds a dependency
path. See [Bun and Deno rechecks](tests/stateless.md#saved-bun-and-deno-inventories).
Binary `bun.lockb` files are not parsed.

The same applies to the [other ecosystems matched in
Rust](tests/stateless.md#installed-prerelease-advisories) and any file Trivy doesn't read, such as
`libs.versions.toml`, `build.gradle`, `.csproj` or `requirements-dev.txt`.

Flat packages, those the OSV inventory lists outside Trivy's graph, are read from
their own component. Trivy ignores the inventory's OSV properties, which OSV's
lookup uses to restore each file. Trivy skips packages without a version, so flat npm and PyPI components for
unresolved `package.json` ranges and unpinned requirements add no Trivy
package. Trivy also ignores `paikata:manifest:incomplete` properties. OSV's
lookup still reports both as incomplete coverage. A workspace member without a
version keeps its licence and gets no advisory check. A pnpm package installed
with several peer sets, or a Yarn package with aliases, is checked once per ID,
as in Trivy; a pnpm peer can be a workspace package written as its path, such
as `vue@packages+vue`. The reader never trusts a generator name, reads source
paths or imports a vulnerability verdict. The two feeds are checked again,
without source reachability evidence.

Image inventories, reformatted JSON, extra evidence, ambiguous graphs and
unsupported package shapes use the existing Trivy recheck. The exact JSON
check prevents duplicate keys from being silently collapsed. A failed
native lookup retries the complete inventory with Trivy.

For saved `Gemfile.lock` applications the reader also preserves three-part
versions ending in `.alpha`, `.beta` or `.rc`, optionally followed by digits.
These are not stable releases and never become upgrade candidates; the
[prerelease comparison](tests/stateless.md#installed-prerelease-advisories) checks them. If the
validated inventory contains only Bundler applications and no licence
evidence, a Trivy fallback requests only advisories. A licence declaration
or an unsupported shape keeps the combined Trivy check. See the [Brakeman
comparison](tests/stateless.md#saved-bundler-prereleases).

Source extraction requires the **entire tree** to be accounted for.
Unsupported Trivy inputs, local caches that may supply licences or edges,
installed modules, links and ambiguous syntax leave the tree to Trivy.
The [file rule](engine/src/scanners/providers.rs) is a superset of the
pinned `trivy fs --scanners vuln,license` analyzers'
`Required` checks: other lock files, SBOMs, other .NET inputs such as
`*.deps.json`, OS package databases under `etc/`, `usr/`, `var/` and `root/`, Yarn caches and
egg metadata. Files only OSV reads, such as `*requirements*.txt`,
`Directory.Build.props`, `npm-shrinkwrap.json` and `gems.locked`, don't need
Trivy. Any other file, including executables, is inert for both: Trivy
disables binary analysis for `fs`, and OSV extraction reads none.
Under `node_modules` or `vendor`, a `package.json`, a Composer file or a
JavaScript lock needs Trivy. So does a licence, notice or README file when the
repository has a `go.mod` or `yarn.lock`, because Go and Yarn read licence
evidence there. Other files are inert. OSV still extracts the tree. See the [oracle comparison](tests/stateless.md#reference-file-coverage).
Neither tool follows symbolic links, so the reader skips them. The
reader also falls back above 100,000 directory entries, 512 manifest and
companion files, 4 MiB per file, 16 MiB total or 50,000 package records
before merging; the fallback metric labels the last `limit`. Cargo allows 100,000 edges and 10,000 production dependency
declarations. Each npm lock is limited to 100,000 edges and 200,000
resolution attempts. The legacy dependency tree in v1 and v2 also has a
16 MiB parsing budget counting nested records at each level. Online scans
retain Trivy's normal database refresh behavior.

Rust matches the installed versions against Trivy DB and selects the vendor
severity, aliases and original fixed versions. These are still `tool: "trivy"`
findings. Go module advisories are not filtered by the scanner host's
OS or architecture. Uncertain range comparisons go to `trivy sbom` in a
single batch when advisory records need matching.
A failed lookup or incomplete fallback batch retries the whole tree with `trivy fs`.
OSV still runs independently. See the [differential checks](tests/ecosystems.py)
and [measurements](tests/stateless.md#native-inventory-and-range-coverage),
including [Cargo parity](tests/stateless.md#cargo-workspace-and-inventory-parity).

<a id="installed-prerelease-advisories"></a>Rust matches versions with
[ports](engine/src/upgrade/advisories/exact.rs) of the comparers Trivy 0.77.0
uses: go-npm-version with prereleases included, go-gem-version,
go-pep440-version, go-mvn-version, and go-version for the other ecosystems (all
[Apache-2.0](engine/src/image/trivy.LICENSE), the same text as Trivy's). This
covers forms such as `33.7.2-jre`, `2.9.0.post0`, `v29.3.0+incompatible` and
`3.x-dev`. The ports keep the libraries' quirks. For example, `^1.2.3` admits
`2.0.0-beta` because the bump becomes `2.0.0` rather than node-semver's
`2.0.0-0`, and RubyGems splits `beta10` into `beta` and `10`, so it sorts after
`beta2`. Trivy reports nothing for a version or range its library rejects, such
as the branch name `dev-main`. The Composer, Swift and Python ports reproduce
that; elsewhere such input stays on Trivy. So do versions that select another
advisory bucket: Seal Security's `-spN` and `+spN`, and Echo's `+echo.N`. See the
[differential comparison](tests/stateless.md#exact-version-matching).

Packages that OSV finds in files Trivy doesn't read, such as `deno.lock`,
Gradle version catalogs and `.csproj` files, are checked in Rust as Trivy checks
them: unreferenced components grouped by ecosystem. This covers npm, Maven,
PyPI, RubyGems, Cargo, Composer, Hex, NuGet and Pub. If one package has another
ecosystem or a version the matcher declines, all of them go to `trivy sbom`. An
ecosystem without a known advisory bucket always falls back; it is never read as
having no advisories. See the
[fallback panels](tests/stateless.md#fallbacks-on-unseen-repositories).

### Native image checks

With cached databases, `paikata image --archive` reads supported single-image
Docker and OCI tar archives [in Rust](engine/src/image.rs). For supported
Debian, Ubuntu, Alpine, Rocky Linux and AlmaLinux images, including installed
Node.js packages, Python distributions and Go binaries, Rust builds the
CycloneDX inventory and checks advisories and licences without running
`trivy image` or `trivy sbom`. For Fedora images, or if Rust declines an
advisory check, it still builds the inventory and `trivy sbom` rechecks all
of it. Rust reads smaller upper layers first and the base layer last, so a
small layer can trigger fallback before a large one is decompressed. It
applies the results in manifest order.

The reader follows Trivy 0.77.0 for whiteouts and opaque directories,
`/etc/debian_version`, `lsb-release`, `alpine-release` and `os-release`, the
dpkg `status` and `available` files, `/usr/share/doc/*/copyright` licences,
the apk installed database, the layer that first installed each package,
image labels and sizes, and the source package, epoch and repository class
of each package. The OS check reads Trivy's Debian, Ubuntu and Alpine
advisory buckets from the prewarmed database, compares versions as go-deb-version and
go-apk-version do, drops third-party dpkg packages, applies Debian's
package severities and Trivy's severity sources, and classifies licences
with a port of Trivy's licence normalization, SPDX lists and categories
([Apache-2.0](engine/src/image/trivy.LICENSE)). The check uses the licence
names Trivy would read back from the inventory, so a recheck of the saved
inventory agrees with it. Trivy checks images with Root.io or Seal Security
OS packages against the supplier's own feed, so those keep the `trivy sbom`
recheck.

For split dpkg databases, the reader treats each regular file directly under
`var/lib/dpkg/status.d/` as a separate status file or `.md5sums` list. It
resolves dependencies within that file, not across fragments, and applies
whiteouts by path. Each status fragment must yield one package. Repeated
package names, mixed databases or an `available` file in the fragment's layer
require Trivy. Fragments count against the shared 16 MiB metadata budget,
including the path and 4 KiB per fragment.

Language packages use the same [advisory matcher](engine/src/upgrade/advisories.rs)
and version rules as [source dependencies](#installed-prerelease-advisories).
Each installation keeps its own findings: a Node.js or Python finding names
the installed manifest, and a Go finding names the binary. If the matcher can't
compare one of a package's advisories, Trivy checks that package alone. A name
or version it can't look up sends the whole inventory to `trivy sbom`.
See [library comparisons](tests/small-jobs.md#language-packages-in-images).

The [RPM reader](engine/src/image/rpm.rs) looks for `rpmdb.sqlite` under
`/var/lib/rpm` or `/usr/lib/sysimage/rpm`. The same layer must include an
`os-release` and a matching distribution release file. It reads the
`Packages` table directly without running SQL, following links or executing
package scripts. RPM headers supply the vendor, declared licence, source
package, epoch and architecture. The stored signature MD5 is inventory
metadata, not a verification of package authenticity. `Requires` entries
link to the last installed provider of each capability in database order.
A vendor package suppresses a separate language installation only for an
exact file path it owns in that layer.

The reader accepts 4 KiB SQLite pages, the standard RPM table schema, up to
2,048 packages and 2 MiB per row. It supports the Fedora Project, Rocky
Enterprise Software Foundation and AlmaLinux vendors plus `gpg-pubkey`
records. Other vendors, modular packages, Berkeley DB, NDB, a nonempty WAL,
unsupported headers or unresolved ownership of `.egg-info` files send the
whole inventory to Trivy. See [RPM archive checks](tests/small-jobs.md#sqlite-rpm-image-inventories).

Rocky Linux and AlmaLinux advisories use the OS major version and **binary**
package name, not the source RPM. Paikata compares the installed epoch,
version and release with each fix using a [Rust port](engine/src/image/rpm/version.rs)
of [go-rpm-version](https://github.com/knqyf263/go-rpm-version/tree/1815e1f1b790)
([MIT](engine/src/image/rpm/version.LICENSE)). Rocky entries must list the
installed architecture; older records without entries use the top-level fix.
AlmaLinux has no architecture filter and, like Trivy, skips releases containing
`.module_el` without a module label. Signing keys contribute licences only.
If the database bucket or source is missing, a record is unsupported or a
binary name repeats, Trivy rechecks the inventory. Trivy 0.77.0 has no standard
Fedora advisory driver. Fedora keeps its existing Trivy recheck; a licence
result does not establish Fedora vulnerability coverage.

The [Node.js reader](engine/src/image/node.rs) reads regular `package.json`
files directly from layers, including outside `node_modules`. It follows Go's
JSON decoding: a file without a name or version, or with a wrongly typed
field, adds no package. Licences can be a string or npm's older object and
array forms. The component name is lowercase, as in its package URL, and the
package ID keeps the original spelling. Trailing data, repeated fields and
versions with characters outside `0-9A-Za-z.+_-` require Trivy. The reader
does not execute scripts, follow links, install packages or infer installed
dependencies from declared ranges.

The [Python reader](engine/src/image/python.rs) reads regular
`*.dist-info/METADATA` files and Python eggs. It requires `Name` and a
numeric, dot-separated `Version` that agree with the distribution name and
version in the path. A single `aN`, `bN`, `rcN` or `.postN` suffix is
allowed, where `N` is one or more digits. The component keeps
the original name. Its PyPI URL uses lowercase letters and replaces underscores
with hyphens. `Requires-Dist` is not evidence of installation.
For licences, `License-Expression` takes precedence over licence classifiers,
then `License`. If only `License-File` supplies evidence, Trivy looks for that
file name directly beside `METADATA`. Newer wheels keep it under `licenses/`,
where Trivy doesn't find it, so the package has no licence. If the file is
beside `METADATA`, Trivy reads the inventory instead. A folded `License`
field needs a higher-priority field to supply the licence. If a continuation
contains a form feed, Trivy's MIME parser stops before the whole `License`
field. Paikata keeps only the preceding headers, which must already include
the name and version. The hash still covers the full file.
Other folded headers, duplicate identity fields and unsupported versions
require Trivy unless the OS package manager owns the file.

For `name-version-pyX.Y.egg`, Paikata reads `EGG-INFO/PKG-INFO` either in
an unpacked directory or as a ZIP member. The hash covers the metadata bytes
in both cases. The package path is the metadata file for an unpacked egg and
the archive itself for a zipped egg. The ZIP reader accepts up to 256 entries
and a 64 KiB central directory, checks header consistency and reads just the
metadata into memory. Both the ZIP and the expanded metadata count toward
the archive budget. Ambiguous metadata, unsupported layouts and eggs that
need a separate licence file go to Trivy.

For both languages, each installation is a leaf under the image root with its path,
manifest SHA-1 (for CycloneDX compatibility only) and first matching layer
for that path, name and version. The latest matching manifest supplies the
hash and licence. Repeated package URLs keep distinct component references.

Paikata excludes Python metadata shipped by the OS only when the file is
listed in the same layer. On Debian and Ubuntu the installed package must
not be a third-party package. Its `.md5sums` file takes precedence over
`name:architecture.md5sums`. On Alpine the `F:` directory and `R:` file
records supply the path. A directory alone never establishes ownership.
Unowned `.egg-info` files still require Trivy.

Paikata also reads the flat CycloneDX 1.4 inventory at
`pip/_vendor/bom.cdx.json` produced by `vendoring` 1.4.0. It accepts at most
64 KiB and 128 PyPI dependencies with numeric releases and matching package
URLs. The unversioned pip root is not an installation. The bundled libraries
are leaves under the image root with a package ID and layer, not a file hash
or installation path. A bundled copy and an installed copy may share a
package URL but keep distinct references and findings. Two bundled copies
with the same URL or a nested graph still require Trivy.

Like Trivy 0.77.0, the archive reader does not import wheel SBOMs under
`.dist-info/sboms/` as independent inventories or infer installed packages
from `Cargo.toml` alone. Other embedded SBOMs and `Cargo.lock` still go to
Trivy. Ruby gemspecs under `specifications/` require Trivy even with a
trailing suffix such as `.gemspec.bak`. A template outside that directory
is not an installed gem. See the [pip comparisons](tests/small-jobs.md#os-owned-python-metadata-and-pip-inventories)
and [egg and wheel comparisons](tests/small-jobs.md#python-eggs-and-wheel-metadata).

The [Go reader](engine/src/image/go.rs) accepts little-endian 64-bit x86 and
Arm ELF executables with inline Go build information. It verifies that the
`.go.buildinfo` section and its mapped address point to the same bytes. Each
binary is an application named by its path. Its main module links to the
standard library and all listed dependencies, or the application links to
them directly if the record names no main module. Replaced modules use the
replacement's path and version. A local replacement such as `./api` or
`../pkg/push` stays in the graph without a version or package URL. Paikata
never opens that path. Build information does not establish which dependencies
were direct. Module checksums come from `h1:` records, not the executable.
Each module keeps its own layer of origin.

The Go linker itself contains the build marker as a string. The reader looks
for the inline record header and verifies its location rather than treating
that literal as a record. For versions such as `v0.13.4+dirty`, the advisory
comparison ignores the build suffix, but the inventory and findings keep it.

If the main module has no version or a pseudo-version, Rust looks for one in
the recorded `-ldflags`, with Trivy's parsing and priorities. If that fails
and the required bytes are available, Rust checks the ELF symbol
table for a single valid version in a `.version.str` or `.ver.str` symbol.
Multiple candidates, compressed symbol tables and unsupported layouts go to
Trivy. Rust reads at most 1,048,576 symbols and searches at most 64 MiB of
symbol names, counting repeated reads.

For larger files Rust streams the executable once, retaining the first 4 KiB
for ELF headers, the section names and build record, and up to 64 KiB before
a section table at the end of the file. For a terminal section table with a
Go note marker in the header, it can instead retain up to 64 MiB from the
start and up to 32 MiB from the build record through the table. This lets it
check a version string that precedes its symbol without staging the file on
disk. If required bytes are missing, Trivy reads the image.

The reader also accepts images without an OS if it finds Go applications
and the only regular files are executables at the root or directly under
`bin/`, `usr/bin/` or `usr/local/bin/`, plus an optional
`etc/ssl/certs/ca-certificates.crt`. It checks the Go packages without
inventing an OS component or OS advisories. Other files, including a package
repository configuration, keep such images on Trivy.

Each manifest or Go build information section is limited to 1 MiB. The
language readers share a 16 MiB archive budget with the RPM database and
its distribution release file. It counts metadata bytes, paths and 1 KiB per
manifest or Go module, including overwritten files.
Unsupported or ambiguous metadata, duplicate manifest paths within a layer
and limit overruns send the entire inventory to Trivy. Paikata checks `.exe`
files such as pip's bundled Windows launchers for Go and Rust build information
even without a Unix execute bit. It never runs those files. See
[Node.js](tests/small-jobs.md#installed-nodejs-packages-in-image-archives),
[Python](tests/small-jobs.md#installed-python-packages-in-image-archives)
and [Go archive checks](tests/small-jobs.md#go-binaries-in-image-archives),
including [local modules and ELF symbols](tests/small-jobs.md#local-go-modules-and-elf-symbols).

For a `docker save` tar, `manifest.json` takes precedence even if the tar also
contains an OCI index. Repeated layers normally require Trivy. Docker archives
can repeat a gzip blob that expands to exactly two zero blocks if the blob
and uncompressed digests match and any duplicate copies are byte-identical.
Each occurrence counts toward the image size and layer limits.

For an OCI-only tar, Paikata follows one image through
up to four single-entry indexes, starting at `index.json` in an OCI 1.0.0
layout. It checks descriptor sizes and SHA-256 digests for the referenced
indexes, manifest, config and layer blobs. It does not interpret annotations
as repository tags or digests. Multi-image indexes and external blobs are
unsupported: Paikata does not choose a platform or fetch missing content.

Trivy 0.77.0 accepts OCI directories, not OCI-only tars. When a supported OCI
layout needs Trivy, Paikata copies only the layout metadata and referenced
blobs into a temporary directory, never extracting the layer files. It restores
the original archive name in the inventory. This fallback uses a fresh in-memory
Trivy layer cache unless `TRIVY_CACHE_BACKEND` is set: recompression can
change the blob digest without changing Trivy's cache key.

For archives and [native registry pulls](#registry-images), the `image` fallback
metric records why Rust handed inventory generation to Trivy, not whether
`trivy sbom` ran. Examples include conflicting outer file names, other
distributions, files another analyzer would read (unsupported `package.json`
or Python metadata, Java archives, other SBOM files, unsupported RPM databases),
unsupported Go binaries, Rust build information, Ubuntu ESM status,
ambiguous dpkg fragments, a malformed dpkg file list and text outside ASCII in a
licence or version.

The reader allows 4,096 outer tar headers, 8 MiB of PAX and GNU long-name
records, 256 layers and 2 GiB of expanded layer data per archive. It decodes
gzip with [flate2](https://github.com/rust-lang/flate2-rs) (MIT or Apache-2.0)
and [zlib-rs](https://github.com/trifectatechfoundation/zlib-rs) (Zlib).
It buffers a single gzip member when its compressed and expanded buffers
**together** fit in 192 MiB. This is a buffer budget, not a process memory
limit. A gzip blob of at least 16 MiB streams instead if its compressed size
is at least 75% of the size in its trailer. Larger layers and multi-member
gzip streams also use the streaming decoder. Uncompressed
layers stream directly. Zstandard layers stream through the Rust decoder
[zstd-native](https://github.com/zcsizmadia/zstd-native) ([BSD-3-Clause](engine/src/image/zstd.LICENSE))
with a maximum 64 MiB decoder window. OCI layer blobs are also limited to
2 GiB in total before expansion. See [archive measurements](tests/small-jobs.md#native-image-archives)
and [OCI and zstd parity](tests/small-jobs.md#oci-and-zstd-archives), including
[streaming and fallback timings](tests/small-jobs.md#streaming-and-fallback).

### Registry images

`paikata image` can pull Docker schema 2 and OCI images [in Rust](engine/src/image/registry.rs).
It uses HTTPS and the system trust roots, or `SSL_CERT_FILE` for a custom
PEM bundle. An unqualified name uses Docker Hub and an omitted tag means
`latest`. `--offline` never uses this client: a reference goes to the local
Docker daemon through Trivy. Use `--archive` to avoid both.

Paikata preserves the default search order. It leaves resolution to Trivy
when it detects a local daemon socket or connection settings, a Docker or
Podman credential store, a proxy, a cloud credential provider or custom
Trivy settings. `TRIVY_IMAGE_SRC=remote` explicitly bypasses local daemons.
Other source orders, custom platforms and registries such as Quay, GitLab.com
and registry.k8s.io that use other issuers or redirects stay with Trivy.

Use credentials only with trusted references. The client supports anonymous
pulls, one `TRIVY_USERNAME`/`TRIVY_PASSWORD` pair and `TRIVY_REGISTRY_TOKEN`.
It responds to Basic or Bearer challenges and requests only `pull` for the
named repository. The token issuer must be on the registry origin, or
`auth.docker.io` for Docker Hub. Blob downloads allow one HTTPS redirect on
the same origin or to specific Docker Hub and GHCR download hosts, without
forwarding authorization. The client never follows arbitrary token realms,
manifest redirects or external descriptor URLs.

The pull follows up to four indexes, selecting the first Linux amd64 entry
(or an entry without a platform) like pinned Trivy. The inventory keeps the
**top-level** digest, even when the selected manifest has a different one.
A supplied digest pins the response bytes; a tag only records what the
registry served. Neither is signature verification. Indexes and manifests
are capped at 1 MiB each, the config at 8 MiB and the 256 layers at 2 GiB
combined before expansion. The pull and inventory share a deadline of at
most 600 seconds. Descriptor sizes and SHA-256 digests are checked before
using downloaded blobs. A TLS, authentication, integrity or unsupported
response error leaves the inventory incomplete, without retrying the tag.

The same package reader handles archives and registry layers. If it declines
an image, Trivy reads the verified, temporary OCI directory, not the remote
reference. Each scan gets fresh storage. The scanner never executes files
from the image. Online scans still check the inventory with `trivy sbom`
and OSV; skipping `trivy image` does not skip advisory updates. See the
[loopback comparisons](tests/small-jobs.md#registry-image-pulls).

### Saved image inventories

`sbom` and `deployed` can read CycloneDX 1.7 inventories written by Paikata
and Trivy for Debian, Ubuntu, Alpine, Fedora, Rocky Linux and AlmaLinux,
including installed Node.js packages, installed Python distributions or Go
binaries alongside OS packages. An inventory without an OS must contain only
Go applications and their modules, with every module owned by one application.
The [Rust decoder](engine/src/image/saved.rs) rebuilds the same OS package
records as the archive reader, including source
versions, epochs, layer attribution, licences and dependency edges. It checks
package IDs against component names and versions, regenerates each package
URL and resolves graph references independently of component order. It does
not require an image archive, registry access or a local container daemon.

With `--offline` and default Trivy settings, `sbom` and `deployed` recheck
licences in Rust for supported saved images. They use the archive reader's
licence classifier, preserving the original licence spelling and ordering
packages by name. The archive matcher also checks their OS and language
advisories, except on Fedora. An OS version other than dotted numbers, an
unfamiliar document header or a declined advisory check still uses
`trivy sbom` for advisories. If that call fails, the image and licence scopes
remain incomplete.

For RPMs, the decoder checks the component version against the source epoch,
the package ID without the epoch and the package URL with its architecture
and epoch qualifiers. It expects one licence choice per package. Official
packages need a supported vendor, source package and matching `rpm-sigmd5`
metadata. A `gpg-pubkey` record instead has `arch=None`, an empty architecture
in its ID and no supplier or signature digest. Inconsistent package records keep
the combined Trivy check for the entire inventory. See [saved RPM checks](tests/small-jobs.md#saved-rpm-licence-rechecks)
and [RPM advisory comparisons](tests/small-jobs.md#rpm-advisory-matching).

The native image licence check accepts compact or indented JSON, including
trailing newlines. It ignores whitespace between tokens, not inside strings.
Duplicate keys and noncanonical string escapes keep the combined Trivy check.
The file must be at most 16 MiB, with an unambiguous graph and unique OS
package names. The limits of 16,384 licence entries and 1 MiB of combined
package and licence names apply across all groups. Application target names
are separately bounded to 1 MiB across emitted rows.

An inventory can combine application ecosystems. Licence rows follow Trivy's
order: Go binaries by path, then Node.js, then Python.

- Installed `node-pkg` and `python-pkg` libraries must be direct children of
  the image root with no outgoing edges. Each needs a matching package URL,
  file hash and distinct install path. Node.js requires a matching package ID,
  version and `package.json` path. Python requires a matching wheel or egg
  path and a supported release, prerelease or post-release. The report keeps the component's name
  and each installation, sorting by name, version string and
  install path under `Node.js` or `Python` after `OS Packages`.
- Bundled `python-pkg` leaves without an install path must have a matching
  `name@version` ID, case-preserving component reference, normalized PyPI URL
  and layer diff ID. They have no licence or hash fields. Paikata checks
  their advisories without attributing them to the installed pip package.
- Each `gobinary` application must have a distinct relative binary path and
  at least one module. The saved graph assigns each module to its binary. Licence
  rows use that binary's path as the target and sort by module name and
  version string. Missing, cyclic, shared or unowned module references keep
  the whole check on Trivy. Local modules without a package URL must be leaves
  with a matching package ID, a UUID reference and no version, hash or licence.
  They contribute no advisory or licence rows.

No manifest or binary is opened. Unsupported ecosystems, ambiguous metadata,
unsupported expressions and repeated licence choices within a package also
keep the whole licence check on Trivy. See
[saved licence checks](tests/small-jobs.md#saved-image-licence-rechecks).

The lifecycle check reads component names and versions directly, without
rebuilding the graph a second time. `deployed` first indexes root metadata
without materializing every component in inventories up to 16 MiB. Digest
matching rules are [unchanged](#deployed-image-inventory).

### Dependency ecosystem coverage

Paikata checks package vulnerabilities against Trivy's and OSV's advisories. An OSV
advisory matching an existing ID or alias for the same ecosystem, package,
version and manifest adds aliases without changing the Trivy fingerprint.
Additional advisories use `tool: "osv-scanner"` in `deps` or `image`. OSV group
scores use CVSS severity bands; missing severity remains unknown. MAL-
findings stay in the source-only `malware` scope.

The [ecosystem](tests/ecosystems.py) and [package manager](tests/managers.py)
tests check these inputs end to end. Each row describes tested formats,
not every file a package manager can generate.

| Ecosystem | Language or platform | Tested input |
| --- | --- | --- |
| npm | Node.js, JavaScript, TypeScript | `package-lock.json`, `npm-shrinkwrap.json`, Yarn Classic and Berry `yarn.lock`, Yarn PnP `.pnp.data.json`, `pnpm-lock.yaml`, `bun.lock`, npm entries in `deno.lock` (including keys with resolved peers), `deno.json` npm imports, `package.json` pins |
| crates.io | Rust | `Cargo.lock`, explicit `=` pins in `Cargo.toml` |
| Go | Go | `go.mod`, `vendor/modules.txt` |
| PyPI | Python | `requirements.txt`, other `*requirements*.txt`, `==` pins in `requirements/*.txt`, `requirements*.in` and conda `environment.yml` `pip:` lists, `Pipfile.lock`, `poetry.lock`, `pdm.lock`, `uv.lock`, `pylock.toml`, PyPI entries in `pixi.lock` and `conda-lock.yml`, `Pipfile` and `pyproject.toml` pins |
| Maven | JVM (Java, Kotlin, Scala, Clojure) | `pom.xml`, `gradle.lockfile`, `buildscript-gradle.lockfile`, rules_jvm_external `maven_install.json`, `libs.versions.toml`, literal Gradle, sbt, `deps.edn` and Leiningen declarations |
| NuGet | .NET (C#, F#, VB) | `packages.config`, `packages.lock.json`, `.csproj`, `Directory.Packages.props`, `project.assets.json`, `paket.lock` |
| Packagist | PHP | `composer.lock`, `vendor/composer/installed.json`, `composer.json` pins |
| RubyGems | Ruby | `Gemfile.lock`, `gems.locked`, literal `Gemfile` and `gems.rb` pins |
| CPAN | Perl | Carton `cpanfile.snapshot` v1 distributions, installed `lib/perl5/*/.meta/*/install.json`, `cpanfile` `==` pins, CycloneDX `pkg:cpan/name@version` |
| ConanCenter | C/C++ | `conan.lock` (Trivy; OSV requires a separate snapshot) |
| Hex | Elixir, Erlang, Gleam | mix.lock, rebar.lock, Gleam manifest.toml |
| Pub | Dart, Flutter | pubspec.lock |
| Hackage | Haskell | cabal.project.freeze, stack.yaml.lock |
| CRAN | R | renv.lock |
| Julia | Julia | Manifest.toml |
| opam | OCaml | .opam-switch/install |
| SwiftURL | Swift | Package.resolved |
| Debian | Distribution packages | CycloneDX files inside a repository, Debian 10.13 and 12 |

These are dependency checks, not source-code analysis for every language.
Prefer resolved versions. The scanner doesn't build projects, resolve ranges
online or infer dependencies from imports. Unrecognized files may yield no
packages. A recognized Conan package needs a ConanCenter snapshot, which
was unavailable from OSV during testing. The C/C++ Conan fixture verifies
that Trivy matches survive and coverage is marked incomplete.

Trivy names a transitive `yarn.lock` entry after its alias, so
`string-width-cjs@npm:string-width@^4.2.0` would be inventoried and matched
as `string-width-cjs`. Paikata renames such entries to the installed package,
taken from Berry's `resolution` or the Classic pattern, drops the advisories
Trivy matched against the alias and rechecks the installed package offline.
It leaves an entry unchanged when a Classic alias names no version, which
could be a dist-tag, or when two entries share the alias name and version.

Trivy's pnpm v9 parser looks up importer and snapshot dependencies by their
alias name. Paikata reads the lockfile's project document and restores what
it drops: a direct `npm:` alias or an importer's optional dependency is
labelled direct, not transitive, and a snapshot's aliased dependency keeps
its edge, so the dependency path and blocking parents still lead to it.
Older lockfile versions are left as Trivy reports them.

#### Declarations, inventories and coverage gaps

`scan`, `run`, `worker` and directory `sbom` read additional manifests
[without executing them](engine/src/scanners/osv/manifests.rs). A companion lockfile or
installed inventory with extracted packages takes precedence in the same
directory. Workspace members share the root lockfile when the root lists
them: Cargo `[workspace]` members, `package.json` `workspaces` for npm, Yarn
and Bun, uv `[tool.uv.workspace]` members, `deno.json` `workspace` members
beside a `deno.lock`, and the importers that `pnpm-lock.yaml` records.
Manifest entries match exact member paths, with or without a leading `./`,
and a trailing `/*`; Cargo and uv `exclude` and npm `!` patterns are honoured, and
members matched by other glob shapes stay unresolved. A Cargo crate outside
the members is locked too when another `Cargo.toml` names its directory as a
`path` dependency and the enclosing `Cargo.lock` lists a local package with
its name and version. This does not validate lockfile freshness. Bun lists workspace members as `workspace:` versions;
these are project code and are skipped, as are `uv.lock` packages without a
version whose `editable`, `virtual` or `directory` source is inside the
repository (uv omits a workspace member's dynamic version), `workspace:` dependencies
in a `package.json` and `file:`, `link:` or relative path dependencies on a
directory inside the repository. The same applies to `bun.lock` entries
that install such a directory, like a Phoenix app's `file:../deps/phoenix`,
whose code Mix fetches into `deps/`. Tarballs and paths outside the
repository stay unresolved. A gemspec is locked by a `Gemfile.lock` beside it or
one that lists its directory as a `PATH` source (relative, without `..`), or
by a `PATH` source that lists the gem by name, when the gemspec sits in the
source directory or up to two levels below it, as Bundler searches.
Bundler's `vendor/cache` beside a `Gemfile.lock` holds third-party gem
sources and is not searched for manifests.

Only OSV extraction reads .NET project files. A NuGet version written as the
exact range `[1.2.3]` or `[1.2.3, 1.2.3]` counts as `1.2.3`; other ranges,
floating versions and `$(Property)` expressions are unsupported unless the
`packages.lock.json` beside the project file resolves that package. Its
`Project` entries are project references and are skipped.

Without a lockfile, exact pins can still produce findings. For example,
`"lodash": "4.17.10"` is checked, but `"^4.17.10"` is not evidence that
4.17.10 was installed. JSON and SARIF mark these declaration-only findings
with `dependency.declared: true`. For these rows `installed_version` is the
**declared pin**, not an observed installation. A successful declaration
check does not cover unlisted transitive packages. Supplemental CycloneDX
libraries backed only by declarations have `paikata:manifest:declared=true`.
A registry package listed without a version leaves `deps` incomplete with
`unresolved_dependency`. A Maven dependency whose version a remote parent
POM or imported BOM manages is resolved from the snapshot's
[POM mirror](#offline-worker-snapshots), following Maven's precedence: the
POM's own and inherited `dependencyManagement`, interpolated with the
module's properties, then imported BOMs in order. In-repository parents are
read through `relativePath`. If a parent or BOM that could set the version
isn't mirrored, the version stays unresolved. Profiles and repositories
declared in the POM are not read.

The fallback reads npm runtime, development, optional and peer declarations
(including literal npm aliases), Composer requirements, Cargo dependencies,
Python `==` pins (including build requirements, extras and environment markers, which are not evaluated) and literal Poetry versions. Gradle support includes catalog
versions and `dependencies` blocks, at any depth, with one literal coordinate
per line in Groovy or Kotlin, in any `implementation`, `api`, `runtimeOnly`
or `compileOnly` configuration including variants such as
`debugImplementation`. A `project(':module')` entry is project code.
Plugins and `buildscript` classpath entries are build tools, not shipped
libraries: `plugins` blocks, `apply plugin:` and the Flutter SDK's
`flutter.gradle` declare nothing, and a literal classpath coordinate is
inventoried while one with a variable is skipped. A script applied with
`apply from:` from inside the repository is read with the same rules; a
missing or remote one leaves the file unresolved. So does any other mention
of `dependencies`, such as `project.dependencies.add`, and a `platform(...)`,
`files(...)` or variable entry. A catalog entry does not prove use. Gemfiles
must use simple quoted `gem` declarations and an optional public source.
Build scripts are never run. An unlocked `setup.py` is read from its syntax
tree: `install_requires`, `setup_requires`, `tests_require` and
`extras_require` of its single `setup()` call count when they are literal
lists, tuples, strings or dicts, or a module-level name assigned once and
used once. `setup(**options)` is followed to a module-level `dict(...)` or
dict literal whose other uses only set unrelated literal keys. Requirement
strings follow the `requirements.txt` rules, so ranges stay unresolved.
Function calls, file reads, mutations, f-strings, escapes, several `setup()`
calls or a syntax error leave `deps` incomplete. A file that mentions
neither `setup` nor a dependency option, such as a stub that exits, adds
nothing. Dependency-bearing `setup.cfg`, unparsed `deno.jsonc` and
`Brewfile` are coverage gaps. A binary `bun.lockb` is reported as
`unsupported_input` unless a text `bun.lock`, which Bun prefers, is beside it. A standalone `go.sum` is not a dependency selection. A Go
workspace is checked through its modules, not by resolving `go.work`.

A pip requirements file inside a `requirements` directory, or a
`requirements*.in` without a compiled `.txt` of the same name, contributes
its `name==version` lines (extras, environment markers, hashes and
`-r`/`-c`/index options are allowed). A local project such as `-e .` or
`./core`, which stays inside the repository from both the file and the root,
is project code and skipped. Other lines, including ranges, other editable
installs and URLs, leave `deps` incomplete with `unresolved_dependency`.
An environment marker is not evaluated, so a pin for another platform
still counts. An unpinned project in another `*requirements*.txt`, such as
`base_requirements.txt`, counts as resolved only when a `requirements.txt`
in the same directory pins it; otherwise it leaves `deps` incomplete with
`unresolved_python_version`.

These inputs are recognized but not read, so they leave `deps` incomplete
with `unsupported_input`: Carthage `Cartfile.resolved`, Crystal
`shard.lock`, Nix `flake.lock`, `MODULE.bazel.lock`, `build.zig.zon`,
LuaRocks `*.rockspec` (no advisory source), Bower `bower.json` with
dependencies, the legacy Go `Gopkg.lock` and `glide.lock`, and
opam `*.opam` and `*.opam.locked` files, because the pinned OSV matcher
cannot order opam versions outside an advisory's listed releases. For the
same reason, an `.opam-switch/install` release newer than an advisory's
fix can abort the OSV pass, which then leaves `deps` incomplete.
These declarations need a lockfile or build tool, so they leave it
incomplete with `unresolved_dependency`: a `Podfile` without
`Podfile.lock`, `gleam.toml` without `manifest.toml`, `pixi.toml` without
`pixi.lock`, `*.nimble`, Apache Ivy `ivy.xml`, an Elixir `mix.exs` without
`mix.lock` in its directory or above, `rebar.config` without `rebar.lock`,
`Package.swift` without `Package.resolved`, a Dart `pubspec.yaml` without
`pubspec.lock` in its directory or above (or a `pubspec.lock` that installs
it with `source: path`), a Julia `Project.toml` without `Manifest.toml`, a
Crystal `shard.yml` without `shard.lock`, a Mill `build.sc` or `build.mill`
with `ivy"…"` or `mvn"…"` coordinates, a Cabal `*.cabal` package
without a `cabal.project.freeze` with constraints in its directory or above
(a `stack.yaml.lock` pins only `extra-deps`, not the resolver snapshot), a `*.gemspec` without `Gemfile.lock` or
`gems.locked`, and an R
package `DESCRIPTION` with `Depends`, `Imports` or `LinkingTo` but no
`renv.lock`. The Elixir, Erlang, Swift, Dart, Julia, Crystal, Mill and Bower
files only count when they name a dependency; a Flutter `sdk: flutter` entry
comes with the toolchain and doesn't. The check is lexical, so a marker in a
comment also counts.

A Hex `:git` entry in `mix.lock`, or a `Package.resolved` pin with a full
commit `revision` and no `version`, is a Git dependency pinned to that
commit. It has no registry release for advisories to match, so it is
skipped without leaving `deps` incomplete. Registry entries in the same
file are still checked. A Git entry without a full commit SHA leaves `deps`
incomplete with `unresolved_dependency`.

Manifests and lockfiles under a test data directory are still checked, but
one that can't be read or resolved doesn't leave `deps` or `malware`
incomplete and gets no configuration issue. A test data directory is any
directory named `fixture`, `fixtures`, `__fixtures__` or `testdata`, in any
case, or Maven's `src/test/resources`, `src/test/resources-*` or
`src/test/projects` directories. Scaffolding templates get the
same treatment: a directory named `template` or `templates`, or starting with
`template-`, inside a `create-*` package, such as
`packages/create-vite/template-react/package.json`. Static analysis excuses
the same directories: a source file there that can't be fully parsed
doesn't leave `sast` incomplete, and its matches are still reported.

`pixi.lock` (versions 4 to 7) and conda-lock v1 `conda-lock.yml` or
`*.conda-lock.yml` are read with a strict reader for generated YAML.
Anchors, aliases, tags, block scalars and multi-line values give
`extraction_failed`. A PyPI entry counts only when its HTTPS file URL names
the same release, as wheels and source archives do. Git, direct archive and
other URLs leave `deps` incomplete; local project paths and pixi
`conda_source` builds from local paths are project code and are skipped.
Conda packages have no advisory feed here, so they are listed as
`pkg:conda/name@version` inventory and leave `deps` incomplete with
`unsupported_input`. Conda virtual packages (`__glibc`, `__osx`) are host
descriptions and are skipped. A conda-forge build of a Python library is
not matched against PyPI advisories.

A conda `environment.yml` or `environment.yaml` is read by Trivy, which lists
every entry as a conda package. Paikata also reads its `pip:` list with the
same reader and the same rules as a requirements file, so `==` pins are
matched as PyPI releases and other pip entries leave `deps` incomplete with
`unresolved_dependency`. The pip packages stay in the inventory as conda
packages too, and the conda entries keep the file incomplete.

A Gleam `manifest.toml` is read only next to `gleam.toml`. Hex packages
are matched as Hex releases, `local` packages are project code, and `git`
packages leave `deps` incomplete.

rules_jvm_external `maven_install.json` (v1 `dependency_tree`, v2 artifact
map and v4 rows) is read as resolved Maven artifacts. Clojure and Scala
build files are read statically as declarations, never evaluated:

- `deps.edn`: `:mvn/version` coordinates under `:deps`, `:extra-deps`,
  `:replace-deps`, `:override-deps` and `:default-deps`, including aliases.
  A symbol without a group uses its name as the group. Git and
  `:local/root` coordinates leave `deps` incomplete.
- `project.clj`: literal `[lib "version"]` vectors under `:dependencies`,
  including profiles. A versionless entry takes a literal
  `:managed-dependencies` version. Plugins are build tooling and not read.
  Other top-level forms or unquoted (`~`) values leave `deps` incomplete.
- `build.sbt`: literal `"group" % "artifact" % "version"` entries in
  `libraryDependencies += / ++= Seq(...)`, with an optional configuration.
  `%%` needs exactly one literal `scalaVersion` and no
  `crossScalaVersions`. Variables, interpolation, `%%%`, other `%`
  expressions, `dependencyOverrides` and any `project/*.scala` file leave
  `deps` incomplete.

The reader handles comments, `#_` discards and metadata. Unbalanced forms,
odd-length maps and lists in key position leave `deps` incomplete. Transitive
dependencies resolved by tools.deps, Leiningen or sbt are not covered.

Perl distribution releases are checked against the pinned [CPAN Security
Advisory database](#checks-and-third-party-software), not OSV. Findings use
`tool: "cpansa"` and include the advisory ID and upstream aliases. Decimal
versions use Perl's fractional groups (`1.2` is `v1.200.0`, not `v1.2.0`).
A single inclusive fix boundary can populate `fixed_version`; it is not
a verified upgrade. Unsupported bounds and missing or corrupt advisory
snapshots leave `deps` incomplete.
CPANSA does not provide malware coverage: `malware` stays incomplete on
source scans with CPAN packages or `cpanfile` requirements.

A `cpanfile.snapshot` takes precedence over an installed Carton or
`local::lib` tree (`<root>/<dir>/lib/perl5/<arch>/.meta/<dist>/install.json`), which in turn
takes precedence over `cpanfile`, `Build.PL` and `Makefile.PL` in `<root>`.
The `cpanfile` reader is static and accepts only literal
`requires`-family statements, `on <phase> => sub { ... }` and `feature`
blocks. An `== version` pin on a distribution's main module (as
CPANSA's `module2dist` and `main_module` record it) is matched as that
distribution release and marked `dependency.declared`. A range on an affected
distribution leaves `deps` incomplete with `unresolved_dependency`. A pin
on another module of an affected distribution leaves it incomplete with
`unsupported_input`, because module and distribution versions can differ.
Modules that CPANSA does not map to any affected distribution have no
possible advisory and appear in the SBOM by name only, without a purl.
`module2dist` covers modules in current releases; a module dropped from an
affected distribution's latest release is treated as unaffected. `perl`
itself is skipped. Conditionals, `git`/`dist`/`mirror` sources, `do` files
and anything else unparsed leave `deps` incomplete. `Build.PL` and
`Makefile.PL` remain coverage gaps. None of these files are executed.

These additional inputs provide **inventory only**, not vulnerability clearance:

| Manager | Evidence | Limitation |
| --- | --- | --- |
| C/C++ vcpkg | `vcpkg/status` installed core ports, triplets and port versions | `vcpkg.json` dependency names alone have no resolved version. |
| Fish shell / Fisher | `fish_plugins` GitHub references with literal SemVer tags | No branch resolution or inference from shell commands. |

There is no matching advisory feed for these inputs in this scanner. Missing
versions, unsupported formats recognized by the fallback and parse failures
keep independent matches and mark `deps` and `malware` incomplete on source
scans. Directory inventories mark `sbom` incomplete. Keep the
`paikata:manifest:incomplete` metadata properties: a source-free recheck
uses them to keep `deps` incomplete. Lockfile packages OSV cannot match,
such as npm packages installed from Git, add the same property because the
SBOM lists them as registry versions. Common npm ranges can retain a
versionless library. No range is converted to a minimum installed release.

The extra reader skips `.git`, `node_modules` and `.venv`, never follows
links, and limits discovery to 500,000 entries and 8,192 candidate files.
It reads at most 32 MiB, 1 MiB per declaration or installed metadata file, or 8 MiB per Deno lock,
Carton snapshot or vcpkg status file, and accepts at most 16,384 package
entries. These limits are separate from the Trivy and OSV readers.

Trivy still checks OS packages in registry images and in archives or saved
image SBOMs the Rust advisory matcher declines.
For Debian coordinates extracted from SBOMs **inside a source tree**, warm
the OSV `Debian` database too (`python3 tests/ecosystems.py --warm` includes
it), then rebuild the snapshot. Paikata maps numeric point releases to
OSV suites 7–14, e.g. `Debian:10.13` to `Debian:10`. It keeps the package
name and installed Debian version intact and saves the suite for rechecks.
It doesn't infer source-package names from binary names, apply SemVer
upgrades or assume historical OSV data covers all advisories for EOL releases.
Unknown suites and missing databases leave coverage incomplete.

When OSV supplies a PyPI name and package URL but no version, Paikata keeps
one versionless CycloneDX library per normalized name. It does not choose a
release or issue advisories for that entry. Exact pins are still checked.
`unresolved_python_version` marks `deps` and `malware` incomplete on source
scans, `sbom` on directory inventories and `deps` on inventory rechecks.
Supply exact versions and rescan the source. Older inventories that omitted
unresolved packages cannot recover them in a recheck.

Keep CycloneDX package URLs, versions, graph edges and properties intact.
When Trivy omits a language package or its manifest association, Paikata
records its ecosystem, name, version and relative path in a
`paikata:osv:package` metadata property for later rechecks. Other SBOM
consumers may not read these properties, so packages from lockfiles that
only OSV extraction reads (`renv.lock`, `stack.yaml.lock`,
`cabal.project.freeze`, Julia `Manifest.toml`, `rebar.lock`,
`*requirements*.txt` other than `requirements.txt`, `npm-shrinkwrap.json`,
`pdm.lock` and .NET project files) are also written as standard CycloneDX
libraries. No advisory verdicts are cached.

For crates.io packages in `Cargo.lock` missing from Trivy's components,
the scanner also writes a standard CycloneDX library with its Cargo
package URL. This includes development dependencies. The registry source
must be explicit: a local workspace member, Git dependency or alternative
registry does not qualify. Existing Trivy components are unchanged.
One additional component can cover several lockfiles; the properties above
retain their paths without inventing dependency edges.

Warm the OSV snapshots for **all represented ecosystems**, including for
offline image and SBOM jobs. Missing data can leave `deps` or `image`
incomplete alongside valid findings. Inventory rechecks run OSV and the
Trivy feed check concurrently. Use [indexed offline snapshots](#offline-worker-snapshots)
to avoid repeated full archive reads, particularly for npm.

### Dependency paths and remediation

Package advisories, malicious packages and licences have a `dependency` object.
For example, the nested lockfile in the Docker test produces fields like:

```json
{
  "file": "nested/package-lock.json",
  "package": "lodash",
  "installed_version": "4.17.10",
  "dependency": {
    "kind": "transitive",
    "path": ["@fixture/parent@1.0.0", "lodash@4.17.10"]
  }
}
```

- `direct` means the application depends on the package itself.
- `transitive` means another dependency brings it in. The path shows **one**
  shortest recorded route, starting at a direct dependency. Other paths may
  need updates too. An explicit direct relationship takes precedence.
- `unknown` means evidence was missing or ambiguous. For example, an OS
  package inventory isn't a list of application dependencies. A licence
  finding without a version needs a unique match in that manifest.
- The path is omitted if the chain can't be established or exceeds 64
  packages. A package can be explicitly indirect without a recorded parent.
  Dependency paths describe inventory relationships, not runtime reachability.

`scan` and `run` reuse the package report's relationships and CycloneDX graph.
Paikata saves direct, indirect and root package IDs as
`paikata:dependency:*` properties on the corresponding application component.
This keeps different lockfiles separate during source-free rechecks.
Without those labels, the scanner can follow explicit CycloneDX application
edges and structured npm/pnpm graphs but doesn't treat flat Trivy package
lists as proof of direct dependencies.

Every finding includes remediation guidance. `fixed_version` is the scanner's
original suggestion for **one advisory**, not a safe version across branches
or other advisories. For transitive packages, check the blocking parents
below. When those are unknown, start with the first dependency in the path.
Don't set the parent to the affected package's version.

### Static dependency reachability

`scan`, `run` and `worker` automatically check static usage for Go, npm, PyPI, Cargo and
Composer dependency findings. JSON `reachability` and SARIF
`properties.reachability` show the strongest evidence found for that advisory.
The original finding stays on the manifest. For example:

```json
{"level":"affected_call","file":"app/main.go","line":3,"symbol":"Parse"}
```

- `affected_call`: a direct call to a function named for this advisory.
- `package_call`: a call through the imported package, without an affected
  symbol match. A call to a different export does not clear an advisory.
- `imported`: a literal import, without a resolved call.
- `unknown`: no positive evidence, including ambiguous or indirect dependencies.

Paikata parses source locally with Tree-sitter and, for Python, Ruff. It never
loads an imported package, runs a build or resolves a dependency online.
For Go, Paikata uses exact import
paths and package functions in OSV's `ecosystem_specific.imports` for one
matching affected block. With a single dot import it only attributes an
unqualified call if OSV lists the symbol for that exact import path and
there is no competing binding. It doesn't resolve receiver methods.
JavaScript and TypeScript support static ES imports and top-level literal
CommonJS `const` and `var` bindings. Calls through `var` must follow the
initializer and the binding must not be reassigned or shadowed.
[Reviewed mappings](engine/src/reachability.rs) cover selected lodash family,
validator and jsonwebtoken advisories, including direct lodash subpath
imports. [GHSA-vghf-hv5q-vc2g](https://github.com/advisories/GHSA-vghf-hv5q-vc2g)
names validator's `isLength`, not other validators. Unmapped calls stay at
package level.

Python supports static imports, aliases and named imports, including
function-local imports. An import inside a conditional branch only supports
later calls within that branch. For simple `from` imports with a single
`ImportError` or `ModuleNotFoundError` fallback, both paths must bind the
same names from the same package. Different exports or submodules support
package evidence only. Reading a module with `getattr` doesn't invalidate
a separate direct call or count as one. Selected advisories name PyYAML's `full_load`,
[PyYAML's `load`](https://github.com/advisories/GHSA-rprw-h62v-c2w7),
NumPy's `load` and [Pillow's `PIL.ImageFont.truetype`](https://github.com/advisories/GHSA-8ghj-p4vj-mr35)
via a named import or module alias.

Rust supports crate-qualified calls, explicit `extern crate` declarations, top-level and
block-local `use` paths, aliases and simple grouped imports. It recognizes
direct qualified calls in arguments to standard formatting macros such as
`println!`, without expanding macros. It matches free functions from OSV's
RustSec `ecosystem_specific.affects.functions` on a single matching affected
block **and** requires the installed stable Cargo version to match a
[pinned function requirement](engine/src/reachability/rustsec.json) for the same
RustSec ID and path. Missing requirements or unsupported versions leave the
call at package level.

For Cargo.lock findings with direct dependency evidence, a neighboring
Cargo.toml limits call attribution to matching registry declarations. The
source name can differ from the package (`package =`, hyphens, inherited
workspace declarations). Explicit workspace members and one trailing
`/*` are supported, with corresponding exclusions. The default `build.rs`
uses build dependencies separately. Optional, development and target-specific
dependencies can have static evidence; this does not establish that a feature,
test or platform is active. Conflicting aliases, patches and unsupported
workspace patterns can leave usage unknown. This does not reclassify a
dependency or remove an advisory.

In `.php` files, names are resolved with PHP's compile-time rules: the namespace,
`use` imports (including groups, aliases and `use function`) and fully
qualified names. A name belongs to the package whose PSR-4 or PSR-0 prefix
in `composer.lock` is the longest match; a prefix shared by two packages,
`classmap`, `files` and the empty fallback prefix attribute nothing. `new`,
static calls and qualified or imported function calls are package calls.
`use`, type declarations, `extends`, `implements`, `instanceof`, attributes,
traits and class constants are imports. Unqualified functions without
`use function` are not attributed, because PHP falls back to a global
function at runtime. Method calls on variables, `new $class`, string class
names, configuration files and templates give no evidence. PHP advisories
have no reviewed function mappings yet, so calls stay at package level.
No language resolves dynamic loading, re-exports or a full module graph.

Candidates are direct dependencies in the enclosing module or lockfile,
plus unambiguous exact `requirements.txt` pins where the relationship is
unknown. Matching a pin does not relabel the dependency as direct.
Nested manifests stop inheritance. Ambiguous JS lockfiles, dynamic imports,
type-only imports and calls through uncertain bindings don't establish an
affected call. Tests and dead code can contain calls. This is **not** an
entry-point call graph, runtime observation or proof of exploitability.
Evidence never changes severity, fingerprints, exit thresholds or whether a
finding is reported. It isn't stored in CycloneDX or inferred on SBOM rechecks.

The pass skips `.git`, `node_modules`, `vendor` and `.yarn` (Yarn's own
release, plugins and cache), and Yarn's generated `.pnp.cjs` and
`.pnp.loader.mjs`. An unreadable, malformed,
overly nested, symlinked or oversized candidate source file leaves
`reachability:<target>` incomplete without discarding other findings, and
is named in `configuration_issues` without a line. A Go `new(...)` whose
argument is an expression rather than a type (Go 1.26) is parsed as an
ordinary call. TypeScript variance annotations (`<in out T>`) and `import("m").T` types
after `as` or `satisfies` are blanked before parsing, as is a NUL byte in a
string, which Tree-sitter reads as the end of input. Long unions or
operator chains, such as generated string literal types, don't count toward
the nesting limit. An
oversized Python, JavaScript, TypeScript or Go file that never mentions
`import` (or `require` for JavaScript and TypeScript), such as a generated
data table, can't reference a package and is skipped. Limits:
1 MiB per file, 128 MiB of source, 250,000 directory entries and at most
600 seconds (or a shorter `--timeout`). `--metrics` records this stage separately.

The JavaScript and TSX parsers reject two valid JSX shapes: an attribute
named by a reserved word (`<div class="x">`, common in Preact and Solid) and
an `&` that starts no character reference (`href="/?a=1&b=2"`,
`Terms & Conditions`). Where the first parse failed, Paikata reparses with
those names capitalised and those `&` replaced, keeping every offset, and
uses the result only if every edit lands in a JSX attribute name, a string
or JSX text. The TypeScript parser predates `export type * from "m"`; these
type-only re-exports are blanked, so they never count as usage. It also
rejects `typeof import("m")` as a call's first type argument
(`importOriginal<typeof import("m")>()` in Vitest mocks), which is blanked
the same way, and inserts a missing `!` into tagged templates with object
type arguments (``styled.div<{ a?: T }>`...` ``); a tree whose only fault is
that insertion is accepted. Otherwise the file stays a gap.

### Grouped package upgrades

An optional `"upgrade": {"version": "1.2.10", "advisories": 3}` proposes a
**candidate for the affected package**. The count is the number of distinct
advisories for the installed version, using the same alias identity as `issue_id`. The planner considers
eligible versions across the package ecosystems above; the same ecosystem,
package and installed version share a check across manifests. Paths and advice remain specific to each finding.
SARIF result properties mirror JSON. Guidance doesn't affect fingerprints,
severity or exit thresholds.

- Candidates come from stable three-part fix versions or inclusive lower
  bounds, including RubyGems `~>` bounds. PyPI, RubyGems and Maven versions
  can have one to four numeric parts, as in `5.4` or `7.0.4.1`, and compare
  with missing parts as zero. A Maven `.Final` or `.RELEASE` qualifier must
  match the installed version's and stays in the candidate. Candidates must increase
  the version without changing the major, or the minor for `0.x`. No `0.0.x`,
  prerelease, other qualifiers, build metadata or OS package guesses.
- Paikata verifies candidates with OSV and, for ecosystems with Trivy's
  SBOM matching support, the Trivy feed. Checks include unfixed advisories
  even with `--ignore-unfixed`. The installed findings must reproduce,
  the candidate must be accounted for by each applicable check, and it must
  have no matches. If it introduces another advisory, the planner can follow
  that advisory's fix. It chooses the lowest passing version in the first
  successful round, not necessarily the smallest available patch. Maximum:
  three rounds of 10,000 distinct coordinates each.
- For npm, Cargo, PyPI, Go, Composer, NuGet, RubyGems, Pub and Maven, the [Rust verifier](engine/src/upgrade/advisories.rs)
  checks installed and proposed releases against the same Trivy DB v2
  snapshot. It reuses raw records from the job's native source or inventory
  lookup or reads them directly. The [read-only Rust reader](engine/src/upgrade/advisories/bolt.rs)
  supports the little-endian v2 format with 4 KiB pages used by the pinned
  [bbolt 1.5.0](https://github.com/etcd-io/bbolt/blob/v1.5.0/LICENSE) (MIT).
  It holds a shared lock, validates both transaction headers, reads the latest
  transaction and bounds page reads to 128 MiB per lookup. Only advisory
  buckets for the requested ecosystems and matching package names are queried.
  As with Trivy, use trusted snapshots: data pages have no checksums. Rust checks
  affected, patched and unaffected ranges and follows applicable fixes.
  npm partial bounds compare only the stated prefix; Cargo, Composer and Go pad
  omitted parts with zeros. Padded Maven versions retain their published spelling and do
  not become upgrade candidates.
  An unsupported bound or supplier sends the whole package to `trivy sbom`.
  An unsupported snapshot, incomplete lookup or custom `TRIVY_*` settings other
  than `TRIVY_CACHE_DIR` send the batch to Trivy. Reusing raw records
  does not reuse an installed verdict or replace OSV verification.
- The [Rust OSV matcher](engine/src/scanners/osv/native.rs) checks releases
  against the independent, indexed OSV snapshot in hosted and offline jobs. It compares all requested versions of a package
  together, including explicit version lists, unfixed ranges and inclusive
  `last_affected` bounds. It skips withdrawn records. It ignores
  informational notices. The planner needs only the union of matching IDs,
  aliases and fixes, not severity or grouping. A range Rust can't order, a failed
  read or an exceeded limit fails the batch.
- With indexed snapshots, Rust checks simple npm and Cargo SemVer intervals
  to batch likely follow-up fixes into the first verification call. Predictions
  never approve upgrades. Only complete package-only OSV checks are reused
  within the job. A failed speculative batch retries the required versions alone.
- Failed verification marks `remediation:<target>` incomplete. Findings
  survive and unverified suggestions are withheld. An absent `upgrade`
  doesn't mean no fix exists.

For npm candidates, `scan`, `run` and `worker` also report
`upgrade.manifest_compatibility` in JSON and SARIF `properties.upgrade`:

- `in_range`: the declared range accepts the candidate.
- `manifest_change_required`: the range excludes the candidate. Change the
  declaration before refreshing the lockfile.
- `unknown`: the evidence is missing, ambiguous or unsupported. This includes
  transitive paths, shared workspaces, aliases, overrides affecting the
  package and hyphen ranges.

This static check requires a direct dependency with the same declaration in
`package.json` and the adjacent v2/v3 `package-lock.json` root, and one matching
installation at `node_modules/<name>`. The range must accept the installed version.
Paikata checks `dependencies`, `devDependencies` and `optionalDependencies`.
It supports `*`, versions with an optional `=`, `^`, `~`, `<`, `<=`, `>` or
`>=` prefix, space-separated comparisons and `||` alternatives. A space can
separate the operator and version, as in `>= 4.21.0`. Versions can be partial,
as in `^1`, `1.2` or `3.x`, and can carry a prerelease tag, as in `^7.0.0-0`.
Candidates and installed versions are always stable releases. Hyphen ranges,
tags such as `latest`, build metadata and `npm:`, `file:` or Git specifiers stay
unknown.
The result is per lockfile and doesn't change candidate selection or detection.

For transitive npm candidates, `manifest_compatibility` stays `unknown`:
the project doesn't directly declare this installation. Instead, source
reports can include `upgrade.blocking_parents` in JSON and SARIF:

- A list such as `["body-parser@1.20.2", "express@4.19.2"]` names the
  immediate parents that exclude the candidate. Upgrade them or the
  dependencies that bring them in before refreshing the lockfile.
- `[]` means every recorded incoming range accepts the candidate. Try
  refreshing the lockfile without changing those ranges.
- An absent field means unknown or not applicable. Image scans and
  source-free SBOM rechecks omit both compatibility fields.

Direct npm candidates with an `in_range` or `manifest_change_required`
verdict also get `blocking_parents`: installed packages that use the same
root installation and exclude the candidate. The project's own
declaration is never listed. `in_range` alone doesn't mean the candidate
replaces every copy: with `["express@4.21.1"]`, which pins `body-parser`
1.20.3, npm would install 1.20.9 at the root and keep 1.20.3 nested under
Express. Upgrade the listed packages too.

Paikata follows npm's nearest `node_modules` installation for each regular
or optional dependency in a v2/v3 lockfile, including scoped names and hoisted
packages. Every matching installation needs a parent and every relevant
range must accept the installed version. The root dependency maps must
match the adjacent manifest. When the project declares a package directly,
Paikata checks other versions nested under parents separately. The root
installation must be unambiguous and satisfy the declaration. Direct and
nested copies of the same version remain unknown.

Installed packages' `peerDependencies` also constrain upgrades, including
optional peers. A peer must resolve alongside the declaring package or
higher in the tree. A private copy underneath that package cannot satisfy
the peer. Missing or misplaced peers leave the result unknown for that
name. Paikata doesn't infer compatibility from root peer declarations.

An alias, a bundled installation or workspace metadata on an installed
package leaves the result unknown for that package and version and for
candidates it directly constrains, not for unrelated packages. Both the
alias and the underlying package name count. A `file:` link, or a lockfile
entry outside `node_modules` such as a link target, leaves the result unknown
for the names it installs and every name it declares in any dependency map.
Root workspaces still prevent parent checks across the lockfile. Ambiguous or unsupported
constraints, paths deeper than 32 packages or longer than 2,048 bytes,
and more than eight distinct blockers can leave the result unknown. The
list is sorted and deduplicated; it never includes raw dependency declarations.

For root `package.json` overrides, Paikata treats every package named
in a selector as potentially overridden, even in nested rules and
version-specific selectors. For `npm:name@range` replacements, this also
includes the replacement package. Paikata leaves compatibility unknown
for those names and omits the parent verdict when an immediate parent
is among them. It does not simulate npm's override resolution.

Override ranges use the syntax above. An alias replacement can also
specify a major version, as in `npm:@scope/fork@1`. Unsupported replacements
(including tags and `$dependency` references), duplicate keys or nesting
beyond 16 levels leave compatibility unknown for the manifest. The
findings and upgrade candidates remain.

Composer candidates get the same fields from `composer.json` and the adjacent
`composer.lock`, which records every locked package's requirements. A direct
package needs one declaration in `require` or `require-dev` that accepts the
locked version. For a transitive package, `blocking_parents` lists locked
packages, including `packages-dev`, whose `require` excludes the candidate.
Every requiring package must accept the locked version. Constraints support
exact versions, `=`, `==`, `!=`, `<>`, `<`, `<=`, `>`, `>=`, `^`, `~`,
wildcards such as `1.2.*`, comma or space conjunctions and `|` or `||`
alternatives, with an optional `v` prefix. Stability flags, `dev-` branches,
`as` aliases, hyphen ranges, prerelease suffixes and four-part versions stay
unknown. A package that is replaced, provided, in conflict or aliased
anywhere in the project, locked more than once or blocked by more than eight
packages stays unknown. Locked
`v`-prefixed versions such as Symfony's `v5.4.45` are compared without the
prefix, and candidates are reported without it.

Direct Cargo candidates get `manifest_compatibility` from the `Cargo.toml`
next to `Cargo.lock`, its workspace members and the path dependencies they
reach. Members can be exact paths or end in `/*`; `exclude` is honoured.
Every `dependencies`, `dev-dependencies` and `build-dependencies` table
counts, including target-specific ones, renames through `package` and
`workspace = true` inheritance. Each declaration of the crate must accept the
locked version, and the crate must be locked once; the result is `in_range`
when all of them accept the candidate. Requirements follow Cargo's syntax,
where a bare version means `^`. Git, path and alternative-registry
declarations, other glob shapes, path dependencies outside the checkout,
`[patch]` entries for the crate and `[replace]` leave the result `unknown`.
`Cargo.lock` doesn't record each crate's requirements, so transitive Cargo
candidates never get `blocking_parents`.

RubyGems candidates get both fields from `Gemfile.lock` alone, which records
the Gemfile's requirements under `DEPENDENCIES` and every locked gem's own
requirements. Paikata doesn't evaluate the Gemfile, which is Ruby code. A
direct gem needs a `DEPENDENCIES` requirement that accepts the locked version.
A direct gem with a verdict, like a transitive gem, gets `blocking_parents`.
For a transitive gem, `blocking_parents` lists locked gems, including those
from git and path sources, whose requirement excludes the candidate; every
requirement must accept the locked version. Requirements support `=`, `!=`,
`>`, `>=`, `<`, `<=` and `~>` with comma conjunctions and release versions of
any length. Prerelease versions, gems from git, path or plugin sources, gems
locked at several versions (platform variants of one version count once),
malformed lockfiles and more than eight blockers leave the result unknown.

PyPI candidates get `manifest_compatibility` from `poetry.lock` with the
adjacent `pyproject.toml`, or from `uv.lock` alone, which records the
requirements of the project and its workspace members. Poetry reads
`[project]` dependencies, optional dependencies and dependency groups, and
`[tool.poetry]` dependency tables including groups; every declaration of the
package must accept the locked version. Direct and transitive `poetry.lock`
candidates also get `blocking_parents` from each locked package's requirements; `uv.lock`
doesn't record them, so uv candidates have none. Constraints
support PEP 440 operators including `~=` and `.*` wildcards, and Poetry's `^`,
`~` and `||`. Environment markers are ignored, so a constraint for another
platform still counts. Prereleases, epochs, local versions, `===`, git, path,
URL and named-index declarations, packages not from a package index, uv
overrides, packages locked at several versions, malformed files and more
than eight blockers leave the result unknown. `Pipfile.lock`, `pdm.lock`
and requirements files are not checked.

Paikata doesn't run package managers, contact registries, check the candidate's
whole dependency tree or guarantee that the release exists. Confirm availability
and compatibility, regenerate the lockfile, test and rescan. Database gaps can
affect recommendations.

## Checks and third-party software

Scanners run as separate executables. The Dockerfile pins the official
multi-architecture images by digest. The [runtime image](tests/small-jobs.md#headless-scanner-image)
uses Debian Bookworm slim. It contains no ZAP, JVM, Java runtime or
browser. It runs as uid 1000, user `zap`, with `HOME=/home/zap`; the name
is kept for compatibility with existing deployments.

The image contains no Opengrep. The Dockerfile's `opengrep` target supplies
the official standalone release as a [test reference](#native-analysis-engine).
If the release URL fails, the build
requests the same asset by GitHub release asset ID. Both paths verify the
same architecture-specific SHA-256 before making it executable.
The image contains the unmodified JSON and Artistic License 2.0 from
[CPANSA-DB 20261214.001](https://github.com/briandfoy/cpan-security-advisory/releases/tag/release-20261214.001)
under `/usr/share/cpansa/`. No Perl code from the archive runs. For a local
binary, install the same `cpan-security-advisory.json` there. To refresh,
update the archive SHA-256 in `Dockerfile` and the JSON digest in
[`engine/src/scanners/osv/cpan.rs`](engine/src/scanners/osv/cpan.rs) together, then rerun the package
manager controls. Scanning never downloads this database.

Secret checks need no Gitleaks executable. [Rust code](engine/src/scanners/gitleaks/detect.rs)
ports the detection of Gitleaks 8.28.0 with its default settings, which
decode nothing and skip archives. It runs the unchanged
[default policy](engine/src/scanners/gitleaks/default.json) (MIT,
[licence](engine/src/scanners/gitleaks/LICENSE)) plus the
[YAML check](gitleaks.toml), and keeps upstream's read boundaries, file-type
exclusions, line numbers and rule precedence. As before, a `.gitleaksignore`
file in the scanned repository excludes the fingerprints it lists. Findings
still name `gitleaks` as their tool, so fingerprints don't change.

History reads the checkout's single pack directly. It resolves each blob
once along its delta chain, reusing a zlib-rs decoder per thread. Each
stream must consume exactly its pack entry and produce the declared size.
A Rust tree diff lists the same changes as `git log --raw --no-renames`. Whole
blobs are screened with the working-tree literal database. A delta
inherits its base's result and is screened only around bytes that
changed, with four non-separator lines of context: no windowed rule's
match spans more than three. A delta edited every few lines is screened
whole. Rules whose match need not contain a keyword, or can span unlimited
lines, recheck the whole blob once a keyword appears. The detector then
reads zero-context patches of the candidate files.
Rust generates these patches from Git objects, without passing commit messages
or invoking configured diff drivers. A possible rename target keeps every
added, deleted and type-changed path of its commit. An exact rename adds no
lines. Loose objects, several packs, alternates, grafts, replacement refs,
linked worktrees, `diff`, `log` or `color` Git configuration and full shallow
scans take the full history path instead. That path streams patches for all
commits in scope to the same detector and checks object availability separately.
Missing objects, incomplete history and timeouts are not clean results.

The image compiles the policy's keywords into a literal database at build time
with [Vectorscan](https://github.com/VectorCamp/vectorscan) on arm64 or
[Hyperscan](https://github.com/intel/hyperscan) on amd64 (BSD-3-Clause;
notices in `/usr/share/doc/hs/copyright`). The Rust working-tree check reads
original bytes, including text outside SAST, and runs the detector on
candidate files. A file the filter cannot classify is a candidate. A standalone
Cargo build matches the same keywords with the `aho-corasick` crate. The default
rules and the YAML check are pinned together: review the screen before updating
either.

The image builds one Trivy executable from the checksum-pinned Go module.
`trivy` runs the upstream CLI entry point, including its SQLite driver,
error handling and exit codes. `paikata-trivy` is a relative symlink used
for the worker protocol, rule metadata, manifest review and `config`.
Both names share the patched Terraform packages. The unmodified upstream
image is a separate `trivy` build target for reference comparisons only.
The runtime includes Trivy's licence and notice in `/usr/share/doc/trivy/`.

The [Terraform fallback patch](trivy/roots.patch) lets the pinned Trivy
helper parse and evaluate at most two roots concurrently, bounded by
`GOMAXPROCS`. Each parser has its own options and evaluation context.
Policy evaluation stays in Trivy's original root order. The [IAM adapter
correction](trivy/iam.patch) restores singleton wildcard resources for the
pinned AWS-0346 check in Terraform fallback. The [DNSSEC adapter
correction](trivy/dnssec.patch) reads a Google DNS zone's `dnssec_config`
without `state` as off, where stock Trivy panics. If Trivy panics on another
input, the warm helper answers that request as crashed and keeps serving, so the
worker skips the file as `unevaluated_configuration_file` like a CLI scan does.
The helpers disable Trivy's deferred log buffer before processing inputs.

| Scope | Tool and licence | Coverage |
| --- | --- | --- |
| deps, license | [Native package checks](#native-package-checks), [roxmltree 0.20](https://crates.io/crates/roxmltree/0.20.0) · MIT or Apache-2.0, and [Trivy 0.77.0](https://github.com/aquasecurity/trivy) · Apache-2.0 | Filesystem vulnerabilities and detected licences, including development dependencies where supported. Licence coverage depends on manifest metadata. |
| secrets, history | [Gitleaks 8.28.0](https://github.com/gitleaks/gitleaks) policy and detection, ported to Rust · MIT | Working tree and Git history, default rules plus an original YAML credential check. |
| sast | Paikata · MIT, with [Tree-sitter grammars and other parsers](#static-policy-coverage) · MIT or Apache-2.0 | [Original MIT rules](#static-policy-coverage) for application code, GitHub Actions, Kubernetes, Terraform, shell, Dockerfiles and npm. |
| provenance | Paikata and [AWS-LC](https://github.com/aws/aws-lc) · [ISC, Apache-2.0 and others](engine/src/aws-lc.LICENSE) | [Detached statement signature, builder and artifact digest](#signed-build-provenance). |
| cloud-… | Paikata · MIT | [AWS, Azure, Google Cloud and Hetzner Cloud snapshots](#cloud-export-review). |
| agent | Paikata · MIT | [Agent settings](#agent-settings), tool approvals, MCP transport and launcher version pins. |
| deps, image, malware | [Native matching](#offline-worker-snapshots) following [OSV-Scanner](https://github.com/google/osv-scanner) and [OSV-Scalibr](https://github.com/google/osv-scalibr) · Apache-2.0, with [polycvss 0.4.0](https://crates.io/crates/polycvss/0.4.0) · MIT-0 | Offline advisory matching for [application dependencies](#dependency-ecosystem-coverage). MAL- reports only for source scans. |
| iac | Trivy config, native Kubernetes, Dockerfile, Terraform and CloudFormation checks, [Helm chart rendering](#helm-charts) following [Helm 4.3.2](https://github.com/helm/helm/tree/v4.3.2) · Apache-2.0, [Sprig 3.3.0](https://github.com/Masterminds/sprig/tree/v3.3.0) · MIT and [go-yaml 2.4.4](engine/src/scanners/trivy/helm/go-yaml.LICENSE) · Apache-2.0/MIT, and Ansible discovery following [Trivy 0.77.0](https://github.com/aquasecurity/trivy/tree/v0.77.0/pkg/iac/scanners/ansible) · Apache-2.0; [granit-parser](https://crates.io/crates/granit-parser) · MIT/Apache-2.0 and [k8s-openapi](https://crates.io/crates/k8s-openapi) · Apache-2.0 | Dockerfiles, Terraform, CloudFormation, Helm and Kubernetes manifests. |
| image, sbom | Native CycloneDX reader and writer, [native image checks](#native-image-checks) with licence data from Trivy · Apache-2.0, aws-lc-rs · ISC AND (Apache-2.0 OR ISC), Trivy image/fs, convert and sbom | CycloneDX inventory and source-free rechecks. |
| deployed | Paikata · MIT | [Match observed Pod image digests to saved container SBOMs](#deployed-image-inventory) for image, licence and lifecycle checks. |
| eol | [endoflife.date](https://endoflife.date/docs/api/v1/) | Recognized component names and numeric image tags for Debian, Ubuntu, Alpine, Node.js, Python, Go, Ruby and PHP. LOW within 90 days, MEDIUM within 30, HIGH at or after EOL. Unrecognized products are not assessed. |
| k8s, rbac | Rust with [ureq](https://crates.io/crates/ureq) · MIT/Apache-2.0 and [rustls](https://crates.io/crates/rustls) · Apache-2.0/ISC/MIT; Trivy fallback | Workload configuration and RBAC. |
| psa-… | Rust with [serde-saphyr](https://crates.io/crates/serde-saphyr) · MIT/Apache-2.0 and [k8s-openapi](https://crates.io/crates/k8s-openapi) · Apache-2.0; policy behavior pinned to [Kubernetes Pod Security Admission v0.34.13](https://github.com/kubernetes/pod-security-admission/tree/v0.34.13) · Apache-2.0 | [Versioned Baseline and Restricted policy checks](#kubernetes-pod-security). |
| web | [OWASP ZAP 2.17.0](https://github.com/zaproxy/zaproxy) core and [add-ons](https://github.com/zaproxy/zap-extensions) (pscanrules, pscan, spider, network, authhelper, soap, retire, commonlib) · Apache-2.0 | Ported to Rust: spider, HTTP client behaviour, passive scanner and passive rules. |
| web | [Jericho HTML Parser 3.4](https://jericho.htmlparser.net/) · EPL-1.0, LGPL or Apache-2.0; used under Apache-2.0 | Ported to Rust. |
| web | [htmlunit-csp 5.6.0](https://github.com/HtmlUnit/htmlunit-csp) · Apache-2.0 | CSP parser, ported to Rust for rule 10055. |
| web | [Retire.js](https://github.com/RetireJS/retire.js) repository as shipped in ZAP retire 0.68.0 · Apache-2.0 | Embedded data for rule 10003. |
| web | [grammars-v4 `JavaScriptLexer.g4`](https://github.com/antlr/grammars-v4/tree/master/javascript/javascript) · MIT | JavaScript lexer for rule 10027, ported to Rust. |
| web | PHP known-vulnerabilities data from ZAP pscanrules, generated from [php-src security advisories](https://github.com/php/php-src/security/advisories) · Apache-2.0 | Embedded data for rule 20020. |
| web | [bin-list-data](https://github.com/venelinkochev/bin-list-data) · CC BY 4.0 | Card issuer data for the PII and referrer rules, as ZAP commonlib ships it. |
| epss, kev | [FIRST EPSS](https://www.first.org/epss/) and [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Optional CVE metadata; no severity changes. Missing data is not a negative result. |

The upstream [Opengrep rules licence](https://github.com/opengrep/opengrep-rules/blob/f1d2b562b414783763fd02a6ed2736eaed622efa/LICENSE)
includes a Commons Clause restriction. No upstream rule pack is bundled or
downloaded. This project's code and original rules are [MIT](LICENSE).
External tools and data retain their own licences.

### Passive web baseline

`paikata web ORIGIN` runs a Rust port of the passive baseline that ZAP 2.17
ran from an Automation Framework plan. The port is in
[engine/src/web/](engine/src/web/baseline.rs). The plan uses context
`<origin>/`, the traditional spider limited to the origin (depth 3, 15
children per node, one minute, one thread, no forms), passive scanning of
in-scope messages only, a two-minute passive scan wait, and the traditional
JSON report converted to findings. The port covers ZAP's spider, HTTP
client behaviour, passive scanner and the 62 passive rules that plan ran.
It is not browser automation and runs no active rules.

Findings keep the `web` scope, tool `zap`, ZAP alert references as rule
IDs, severities, fingerprints and order. On every recorded test site, JSON
and SARIF are byte-identical to the former ZAP-backed scanner. Input the port cannot evaluate exactly
as ZAP would leaves the `web` scope incomplete instead of guessing. This
includes responses that would reach ZAP's GraphQL, OpenAPI or WSDL spider
parsers, Brotli-encoded bodies, some Java-specific edge cases and results
that depend on timing between ZAP's spider and passive scanner. A start URL
that is unreachable or does not answer 200 OK also leaves the scope
incomplete, as ZAP's non-zero exit did.

ZAP 2.17 is a test-only oracle; it is not in the image. `cargo test`
replays answers recorded under [tests/web/](tests/web/): `expected/` holds
real ZAP runs of the production plan against test sites, `rules/` per-rule
cases, `jericho/` HTML parser cases and `oracle/` message, cookie, URI and
passive scanner cases. [Docker parity](tests/docker-parity.sh) runs the
check against a loopback fixture with external networking disabled.
`--zap-report` still imports a saved ZAP JSON report instead.

### Static policy coverage

`scan`, `run` and `worker` apply [rules.yaml](rules.yaml) under the `sast`
scope, including the `terraform-*` rules, and the native
[Perl policies](docs/sast-coverage.md#engine-assessment) and [Rust checks](tests/rust-analysis.md).
Trivy checks infrastructure separately under `iac`.

The [JavaScript and TypeScript front end](engine/src/scanners/opengrep/formats/javascript.rs)
runs all 36 policies from `rules.yaml` on the shared Rust matcher and taint
engine. Findings keep `tool: opengrep` and the same fingerprint scheme.
Syntax errors and analysis limits leave `sast` incomplete. A damaged file
can still contribute matches. See [the JS/TS comparison](tests/small-jobs.md#javascript-and-typescript-on-the-shared-engine).

All 51 Terraform, YAML, Bash, Dockerfile and JSON policies, the 12 for C and
C++, the 31 for Java and Kotlin and the 21 for Go also run in Rust.
Instead of a provider per policy, a [matcher](engine/src/scanners/opengrep/formats/matcher.rs)
reads their patterns from rules.yaml, so changing one needs no Rust change
beyond the pinned digest. YAML uses the existing granit parser, Dockerfiles
and JSON small parsers of their own, and the others
[tree-sitter-bash](https://github.com/tree-sitter/tree-sitter-bash),
[tree-sitter-c](https://github.com/tree-sitter/tree-sitter-c),
[tree-sitter-cpp](https://github.com/tree-sitter/tree-sitter-cpp),
[tree-sitter-go](https://github.com/tree-sitter/tree-sitter-go),
[tree-sitter-java](https://github.com/tree-sitter/tree-sitter-java),
[tree-sitter-kt](https://github.com/joowani/tree-sitter-kotlin) (MIT) and
[tree-sitter-hcl](https://github.com/tree-sitter-grammars/tree-sitter-hcl)
(Apache-2.0). A file that doesn't parse, or exceeds the matching budget, is a
gap that leaves `sast` incomplete. [Recorded Opengrep results](engine/src/scanners/opengrep/formats.tsv)
for awkward input are checked by `cargo test`. The new code also reads some
files Opengrep rejects or misreads, such as Cyrillic text in YAML, YAML with a
byte order mark and `LABEL a=` in a Dockerfile. A C or C++ file that a macro
keeps from parsing is only a gap if a function that a policy names
[wasn't read](docs/sast-coverage.md).

Twelve of the Java and Kotlin policies and eight of the Go policies follow
untrusted data. The matcher finds their sources, sanitizers and sinks, and one
[engine](engine/src/scanners/opengrep/formats/taint.rs) follows values between
them within a file, through calls, fields, collections and lambdas. It repeats
Opengrep's choices, with [known differences](docs/sast-coverage.md) mostly in
functions that call each other in a circle.

The [C# provider](engine/src/scanners/opengrep/csharp.rs) evaluates all 33
C# policies in Rust on a Tree-sitter syntax tree, without the .NET toolchain.
It mirrors Opengrep's intrafile taint analysis: flow-sensitive state per
function, summaries for the file's own methods resolved by name, field and
literal-key paths, and each policy's sanitizers and allowlist guards.

The report retains
`tool: opengrep` for identity compatibility. Syntax errors, unresolved flows
or constants, exhausted budgets, files over 512 KiB and `.ashx` and `.asmx`
handlers leave `sast` incomplete. See `configuration_issues` for the affected
files. If custom ignore files or uncertain discovery prevent C# target
selection, the scope fails with `unsupported_input` rather than guessing
which files to include. Findings from completed files are retained.
See [C# parity and limitations](tests/small-jobs.md#native-c-policies).

#### Native analysis engine

All analysis lives in the `paikata-engine` library under
[engine/](engine/src/lib.rs): checks, legacy tool wrappers, parsers, reports,
hosted checkout and the worker. The `paikata` executable in
[src/bin/paikata.rs](src/bin/paikata.rs) only calls `engine::main`.

```text
engine/src/parsers/       grammars, syntax trees and source repairs by language
engine/src/scanners/      external scanners and native providers by tool
engine/src/reachability/  dependency usage analysis over those parsers
```

`parsers/js.rs`, `ts.rs`, `py.rs`, `go.rs`, `php.rs`, `perl.rs` and
`rust.rs` own each language's grammar and repair entry point. Shared tree
walks and byte-preserving recovery stay in `parsers/syntax.rs`, so the
JavaScript and TypeScript paths use the same implementation where their
grammars overlap. `scanners/opengrep/`, `trivy/`, `osv/` and `gitleaks.rs`
hold tool-backed analysis; native checks without a legacy tool remain
top-level analysis modules.

[engine/src/scanners/providers.rs](engine/src/scanners/providers.rs) moves legacy tools' policies
to Rust. A provider answers some of a tool's policies, one file at a time,
with the tool's own results. Native providers share a target walk and
read each selected file once. The scanner omits their policies from the
main tool run. A selected file that can't be analysed leaves a coverage
gap.

The JavaScript and TypeScript provider first uses a bounded
[Oxc](https://github.com/oxc-project/oxc) parse
([MIT licence](engine/src/parsers/js/oxc.LICENSE)). It can finish a file
only when the parsed tokens rule out all 36 policies. Possible matches,
parser errors, known grammar differences and files outside the size or
complexity limits still take the Tree-sitter path. No parse survives the
file. This screen does not skip npm reachability analysis.

The provider lowers one Tree-sitter tree for 26 structural policies and
ten taint policies. It evaluates constant arguments, imports and
configuration expressions. The [flow pass](engine/src/scanners/opengrep/formats/javascript/program.rs)
follows request data through bindings, calls, returns and callbacks
within the file. Repairs preserve byte offsets in the original source.

All 45 Python policies run on the
[shared matcher](engine/src/scanners/opengrep/formats/matcher.rs) and
[taint engine](engine/src/scanners/opengrep/formats/taint.rs), which read
their patterns from `rules.yaml`. Once selected by Rust, a Python file
never falls back to Opengrep. A file that doesn't parse, is too large or
takes too long leaves `sast` incomplete.

The [Python project pass](engine/src/scanners/opengrep/python/project.rs)
links direct calls and returns between functions and instance methods
in scanned `.py` modules. It uses a bounded [Ruff](https://github.com/astral-sh/ruff)
parse ([license notices](engine/src/parsers/py/ruff.LICENSE)) to record
parameter, call and sink locations. It tracks fields per construction
and follows string formatting, concatenation and path building without
storing source text or evaluating Python.
Relative imports resolve within the package; absolute imports start at
the scan root. Findings still point to the argument in the receiving
file and use the existing rule IDs and severity. A matching file-local
result is reported only once.

- Django: literal `urlpatterns` lists and tuples using `django.urls.path`
  bind named string, slug and path captures to function views and
  `View.as_view()` handlers. REST framework views also expose request
  data and query parameters. Flask and Blueprint routes bind string and
  path captures. Integer, UUID and unknown converters are not treated
  as unrestricted strings.
- FastAPI: `FastAPI` and `APIRouter` endpoints can receive values from
  `Depends` and `Security`, including `Annotated` and nested dependencies.
  A direct use of a dependency parameter can be cleared only with complete
  SAST coverage and evidence of a fixed or validated return. An unresolved
  dependency never clears a finding. Direct Pydantic model fields are
  tracked separately, so a validated count does not clear a string field.
- SQL: a numeric-only interpolation can be cleared when all its inputs
  are accounted for. A mixed or unresolved interpolation stays reportable.
  Django raw queries and `extra` clauses are checked separately from bound values.
- A literal allowlist protects the tested name in the matching branch
  or after a negative test that returns a literal or raises. Django host
  checks protect redirect targets only. HTML escaping protects HTML
  responses only. Reassigning the name replaces its previous evidence.

The pass follows up to six calls. It does not import packages, run
decorators or evaluate dynamic dispatch. It keeps at most 8,192
module summaries covering 16 MiB of input and 150,000 summary entries.
The interpreter has a 500,000-step job budget. Exceeding these job
budgets marks SAST incomplete.
See [coverage and limitations](docs/sast-coverage.md#python-project-flows).

Before reporting Flask debug and Paramiko host-key candidates, the scanner
checks the receiver against the bounded Ruff parse. It excludes calls to
an unshadowed import of `asyncio.run` and standalone calls immediately
after the receiver was assigned a scalar literal in the same block.
It also recognises a direct or immediately assigned instance of a
plain local class defining the matching method. Inherited, decorated,
shadowed and unknown receivers stay reportable. Missing or unsupported
source leaves the candidate intact.

SAST, PyPI reachability and literal `setup.py` requirement extraction can
share one Ruff parse for identical bytes within a job. A negative SAST
screen says nothing about package usage. When SAST runs first it can
hand off import and call offsets instead of retaining the tree. Nested
imports and uncertain bindings still use Tree-sitter. The job can hold
up to 1,024 documents covering 1 MiB of source, 150,000 fallback nodes
and 150,000 usage records across 4,096 handoffs. Full caches cost another
parse, never a skipped check. No trees or evidence survive the job.

The [PHP front end](engine/src/scanners/opengrep/formats/php.rs) uses the
same [Tree-sitter grammar](https://github.com/tree-sitter/tree-sitter-php)
([MIT licence](engine/src/parsers/php.LICENSE)) as Composer reachability.
The shared matcher runs all 12 structural and eight taint policies on
`.php`, `.phtml`, `.tpl` and executable PHP scripts. The
[flow engine](engine/src/scanners/opengrep/formats/php/program.rs) follows
assignments, branches, arguments, returns and fields within the file.
Syntax errors and exceeded budgets leave `sast` incomplete.
See [PHP parity and timings](tests/small-jobs.md#php-policies-on-the-shared-engine).

The [Ruby front end](engine/src/scanners/opengrep/formats/ruby.rs) reads the
original source with [Prism 2.3.0](https://crates.io/crates/ruby-prism/2.3.0)
([MIT licence](engine/src/parsers/ruby.LICENSE)). The shared matcher and
taint engine run all 26 policies from `rules.yaml` on selected `.rb` files
and extensionless Ruby executables. No application code runs. Syntax errors
and analysis limits leave SAST incomplete. See [Ruby coverage](docs/sast-coverage.md#ruby-brakeman-test-applications).

The [Rust provider](engine/src/scanners/opengrep/rust.rs) uses the
[shared matcher](engine/src/scanners/opengrep/formats/rust.rs) for both
TLS policies from `rules.yaml` alongside 33 native-only checks. A bounded syntax pass using
[ra_ap_parser](https://crates.io/crates/ra_ap_parser/0.0.372) (MIT or Apache-2.0)
can finish files that parse cleanly and contain no candidate APIs or sources.
Candidates and uncertain files use the cancellable Tree-sitter analysis.
For a recognized Rust 2015 `try!(expr)` parse error it retries at the same
byte offsets, without rewriting the scanned file. TLS calls with literals,
local constants and simple boolean expressions are matched. Incomplete syntax or analysis leaves the SAST scope incomplete even if
the matcher found other calls.
With Cargo.lock present, SAST shares syntax validation for up to 4,096 source
digests with reachability (at most 1,024 trees, 2 MiB of source, 400,000 nodes).
A possible crate reference still needs the usage parser.
Separately, identical Rust files can reuse completed local checks in the
same scan (4,096 source digests, 1,024 matches). Each path keeps its own
findings and fingerprints. A miss costs another parse. Paikata never invokes
Cargo, rustc, build scripts or procedural macros on scan inputs.
See [Rust validation and benchmarks](tests/rust-analysis.md).

To port a policy, add or extend a provider, then compare it with the tool
on pinned trees and review every difference:

```sh
tests/native-parity.sh TREE...
```

The script builds the Dockerfile's `opengrep` target, runs Opengrep with every
policy in rules.yaml, then
[engine/examples/parity.rs](engine/examples/parity.rs) compares matches
by file, policy and byte range. It lists files the tool reported errors
for and files a provider left to the tool, and exits 1 on any difference.
Run the image checks in [Verification](AGENTS.md#verification) as well:
findings must stay identical, fingerprints included.

Each provider keeps a corpus whose expectations are the tool's own matches.
The [Go test](engine/tests/go.rs) requires native results on the annotated
Go fixtures and compares them with [recorded byte ranges](engine/tests/go.tsv).
The [Python test](engine/tests/python.rs) does the same for every Python
policy with [its corpus](engine/tests/python/).
[engine/tests/javascript.rs](engine/tests/javascript.rs) checks the
JavaScript provider in `cargo test` against Opengrep's byte ranges in
`engine/tests/javascript/`, including configuration forms, data flows,
callbacks, sanitizers and imports. It also checks the provider against the
`tests/sast` annotations, damaged and truncated input, uncertainty,
thread counts and an expired deadline. To add cases, add files,
confirm `tests/native-parity.sh engine/tests/javascript` agrees, then
record Opengrep's matches with
`RECORD=1 tests/native-parity.sh engine/tests/javascript`. Keep each
file small: Opengrep times out or stops at "too many matches" on large
ones, and a file with tool errors is left out of the expectations.
The comparison also fails when Rust and Opengrep select different files.
[tests/native.rs](tests/native.rs) scans whole repositories with a stub
Opengrep that fails the test if anything starts it.

In the offline Linux scanner image, [the execution check](tests/native_execution.py)
runs each language's fixtures separately through `scan`, bundle `run` and
`worker`. It requires complete, matching reports. To compare a candidate on
`PATH` with a trusted same-version reference, mount the reference binary
read-only:

```sh
python3 /tests/native_execution.py --baseline /usr/local/bin/paikata-before
```

This checks JSON and SARIF byte for byte against the reference in each
mode. The image check in [Docker parity](tests/docker-parity.sh) fails if the
image contains Opengrep.

The source job also runs `python3 /tests/native_execution.py --file-coverage`.
It checks one fixture file per repository, preserving its relative path, then
all files together in one repository. Reports must be complete and agree
across `scan`, `run` and `worker`. The check also fails if a language has
fewer fixture files than `MIN_FILES` lists. It supplements the full fixture
suite; it does not replace it.

After the infrastructure discovery walk, static analysis and infrastructure
checks run concurrently. Trivy and the manifest
review read regular files only and never follow a link, so links and
anything behind them are invisible to configuration checks. A file whose
path Trivy's skip list can't name is rescanned by Trivy when it runs, and
its native findings are dropped.

#### Files that static analysis reads

[Rust selects the files](engine/src/scanners/opengrep/files.rs) with the
rules of Opengrep 2.1, and nothing starts Opengrep. A file's extension
decides its language. An executable without an extension is read as Shell,
Python, PHP, Ruby, JavaScript (`node`) or TypeScript (`ts-node`) when its
first line names that program. Unlike Opengrep, that includes `dash`, `ksh`
and programs after `env` options such as `env -i`. Links are never followed. A directory or
ignore file that can't be read, or a selected file whose name isn't UTF-8,
leaves `sast` incomplete.

Without a root `.semgrepignore`, static analysis
leaves out version-control folders, `build/`, `dist/`, `vendor/`,
`node_modules/`, `.venv/`, `.env/`, `.tox/`, `.npm/`, `.yarn/`, `_opam/`,
`_build/`, `_cargo/`, `test/`, `tests/`, `testsuite/` at any depth,
`*_test.go` and `*.min.js` (Opengrep 2.1's built-in list; the Perl analysis
also skips `t/`, `xt/`, `blib/` and `local/`). `.git` and Yarn Plug'n'Play's
generated `.pnp.cjs`, `.pnp.js` and `.pnp.loader.mjs` are always left out.
These paths are outside the scope, not gaps.

A root `.semgrepignore` replaces the built-in list, except for the Perl
analysis. It uses gitignore patterns, matched byte by byte, and the last
match wins. Files in subdirectories add rules for their own directory.
`:include FILE` reads the patterns of another file in the repository. An
include or a linked ignore file outside the repository is not read, so
nothing it names is left out. An ignore file above the scanned directory isn't read
either. Opengrep never read `.opengrepignore`, and neither does Paikata.
[Recorded Opengrep selections](engine/tests/semgrepignore.json) are checked
by `cargo test`.

Source files over 1,000,000 bytes are not analysed: each
is named with `source_analysis_limit_reached` and leaves `sast` incomplete.
JSON and YAML files up to 8,000,000 bytes that a rule reads (npm manifests
and lockfiles, workflows, YAML with a `kind` key) are analysed, and larger ones that no rule reads are not gaps. Analysing them
was measured and rejected: on OrchardCore, whose oversized files are bundled
JavaScript, it took 832 s instead of 49 s and 9.3 GB of memory for 8 more
findings.

| Source | Checks |
| --- | --- |
| GitHub Actions | Event interpolation, write-all and workflow-wide contents write access, persisted checkout credentials, mutable action, reusable workflow and Docker action references |
| Python | Request data flowing into shell commands, `eval`/`exec`, SQL (including formatted SQL reaching DB-API, Django `raw`/`RawSQL`/`extra`, SQLAlchemy `text` and pandas), file paths, outgoing requests, redirects, template compilation and HTML responses (Flask, Django, FastAPI, AWS Lambda); `mark_safe`/`Markup` and disabled Jinja2 autoescaping; pickle-family, PyYAML, PyTorch and NumPy deserialization; lxml and SAX external entities; weak hashes, password hashing, obsolete ciphers and `random` secrets; unverified and literal-key JWTs; literal Flask and Django secret keys; Flask debug mode; CORS any origin with credentials; paramiko host key auto-accept; `tempfile.mktemp`; secrets in logs; Requests and HTTPX verification and timeouts, urllib3 verification, legacy SSL protocols and defaults, Django and Flask cookie settings, Django production debug mode, HTTPS redirects and HSTS |
| JavaScript and TypeScript | Request data flowing into shell commands, code evaluation, SQL, MongoDB filters, file paths, outgoing requests, redirects, HTML responses and regular expressions (Express, Koa, Fastify, hapi, NestJS, Next.js route handlers and AWS Lambda events); browser DOM XSS, React `dangerouslySetInnerHTML` and Angular sanitizer bypasses; weak hashes, password hashing, obsolete ciphers and `Math.random` secrets; JWT `none`, ignored expiry and literal keys; literal session secrets and insecure cookie flags; CORS origin reflection with credentials, disabled Helmet protections, `postMessage` to any origin and insecure Electron windows; unverified TLS options in any client, `node-serialize` and XXE parsing; secrets in logs and in browser-exposed environment variables; dynamic function construction and HTTPS agent TLS minimums |
| PHP | Request data flowing into shell commands, `eval`/`assert`/`call_user_func`, `include`/`require`, SQL (mysqli, PDO, pgsql, Laravel `DB` and raw query builder methods), file paths, outgoing requests, redirects and echoed output (superglobals, Laravel and Symfony requests); `unserialize`, `extract` on request data, libxml entity flags, weak hashes, password hashing, obsolete ciphers and predictable tokens, disabled stream and HTTP client verification, `display_errors`, insecure cookie flags, cURL peer and host verification |
| Go | Request data flowing into SQL (database/sql, sqlx, GORM, pgx, plus formatted or concatenated SQL), process commands, file paths, outgoing requests, redirects, HTML responses and template parsing (net/http, gorilla/mux, chi, httprouter, Gin, Echo, Fiber); shells running built command strings; zip and tar entry names used as extraction paths; text/template rendering web pages; `math/rand` in secret contexts; MD5, SHA-1, DES, 3DES, RC4 and Blowfish; JWT `none` and literal signing keys; HTTP servers without read timeouts; Gin debug mode; insecure cookie flags; CORS any origin with credentials; world-writable `os.Chmod`; TLS verification and minimum versions |
| Ruby | Request data flowing into SQL (ActiveRecord string conditions and legacy finder options, `connection.execute`, pg, mysql2, sqlite3, Sequel, plus interpolated or concatenated SQL), shell commands and backticks (plus shell strings built at run time), `eval`/`instance_eval`/`load`, `constantize`/`send`, file paths, outgoing requests, redirects, HTML responses, template compilation, deserialization and regular expressions (Rails, Sinatra, Rack); `html_safe`/`raw` on interpolated strings; YAML, Marshal, Oj and CSV loading; Nokogiri and LibXML external entities; `permit!` mass assignment; disabled CSRF protection; `rand` secrets, MD5/SHA-1 and obsolete ciphers; unverified and literal-key JWTs; literal Rails secrets; insecure cookies and session stores; CORS any origin with credentials; production exception pages (Rails, Sinatra); TLS peer verification (Net::HTTP, OpenSSL, Faraday, HTTParty, RestClient, Excon, Typhoeus) and Rails production HTTPS |
| Rust | Request flows from Axum, Actix Web, Rocket and Hyper, including one same-file helper call, to process and shell commands, SQLx, Diesel and Postgres SQL, file paths, Reqwest, redirects, HTML, unchecked UTF-8 and rkyv access; TLS, JWT and session settings; weak hashes, ciphers and predictable credentials (including process IDs); logged secrets; predictable temporary files and archive paths; specific uninitialized values, null pointers, unchecked raw-slice lengths and dangling CString pointers |
| Perl (native Rust, tree-sitter-perl) | Request data flowing into shell commands, backticks and two-argument or piped `open`, string `eval`, `require` and Mojolicious inline templates, file paths, redirects and printed or rendered responses (CGI, Mojolicious, Dancer, Plack); DBI SQL built by interpolation or concatenation; disabled TLS verification in LWP, IO::Socket::SSL, HTTP::Tiny and Mojo::UserAgent; Storable thaw; XML::LibXML entity expansion; MD5/SHA-1 and fast password hashes; `rand` secrets; `mktemp`/`tmpnam`; literal Mojolicious secrets; insecure cookie flags |
| Java and Kotlin | Request data flowing into JDBC, JdbcTemplate, JPA, Exposed and R2DBC SQL (plus concatenated SQL and Kotlin string templates), process commands, file paths, outgoing requests, redirects and HTML responses (Spring MVC, JAX-RS, Micronaut, Servlet API, Ktor routes and kotlinx.html `unsafe`); Java serialization, XMLDecoder, Jackson default typing, SnakeYAML and XStream; JAXP parser factories without XXE hardening; weak hashes and ciphers, trust-all certificate checks and verifier lambdas, Spring Security CSRF disabled (including the Kotlin DSL) and CORS any origin with credentials, insecure cookie flags, literal JWT keys and `none`, Android WebView debugging and mixed content |
| C# | Request data flowing into SQL (ADO.NET commands and `CommandText`, EF and EF Core raw SQL, Dapper, NHibernate, plus interpolated, concatenated or `string.Format` SQL), process commands (plus shell command strings built at run time), Roslyn and CodeDom compilation, type and assembly loading, file paths, outgoing requests, redirects, HTML responses, LDAP filters, XPath, regular expressions, Razor templates and MongoDB filters (ASP.NET Core controllers, Razor Pages, minimal APIs and SignalR hubs, classic ASP.NET); BinaryFormatter-family deserializers and Json.NET `TypeNameHandling`; DTD processing and XML resolvers; XSLT scripts; certificate callbacks that accept everything and legacy TLS; MD5/SHA-1, DES/3DES/RC2, ECB, short RSA keys and weak PBKDF2; `System.Random` secrets; disabled JWT signature checks; literal keys and connection-string passwords; insecure cookies; CORS any origin with credentials; developer exception pages outside development; disabled antiforgery and request validation; `TryUpdateModel` without a property list; .NET cookie transport and HTTP-only settings, HTTPS metadata |
| C and C++ | Shell commands built at run time (`system`, `popen`, `execl` of `sh -c`), non-literal `printf`-family formats, `gets`, unbounded `strcpy`/`strcat`/`sprintf %s`/`scanf %s`/`cin >>` into arrays, temporary file names (`tmpnam`, `mktemp`), `access` checks followed by opening the file, `rand` secrets, MD5/SHA-1 and DES/3DES/RC4/ECB (OpenSSL, CryptoAPI, CNG, mbed TLS), disabled certificate checks and legacy TLS (OpenSSL, libcurl, mbed TLS), world-writable `chmod` and `umask(0)` |
| Shell | `curl`/`wget` output piped or substituted into a shell, disabled TLS checks (curl, wget, git, npm, yarn and environment switches), disabled SSH host key checks, `eval` of a variable, world-writable `chmod`, `mktemp -u` |
| Dockerfile | Tagged or qualified base images without a SHA-256 digest, HTTP downloads and HTTPS `ADD` without a checksum |
| npm | `*` and `latest` in dependencies and devDependencies, HTTP(S) downloads without an integrity field in package-lock and npm-shrinkwrap JSON |
| Kubernetes YAML | RBAC wildcards, Pod non-root overrides and legacy CephFS, workload revision history, StatefulSet claim retention, disruption budgets, CronJob failure history and ConfigMap mutability |
| AWS Terraform | RDS and EBS final snapshots, regional EBS encryption defaults, RDS, DynamoDB and load balancer deletion protection, forced removal of S3 buckets, ECR repositories and backup vaults |
| Azure Terraform | Blob versioning, shared storage keys, registry admin accounts, SQL encryption, PostgreSQL backup redundancy and AKS local accounts |
| Google Cloud Terraform | Deletion safeguards for Cloud Storage, Cloud SQL, BigQuery, GKE, Compute Engine, Cloud Run and projects |

Pinning rules check syntax, not the contents of remote references, integrity
values or registry signatures. Bare Docker stage names are ambiguous and
aren't treated as tagged images. Use `verify` separately for signed artifacts.

These are targeted policies, not comprehensive language analysis. The
[source coverage matrix](docs/sast-coverage.md) lists what each language
covers, the measured fixture counts, known false negatives and positives,
and the remaining gaps. Most non-taint policies check explicit settings.
Opengrep injection policies use taint mode with intra-file inter-procedural
flow (`taint_intrafile`): sources are request objects named by convention
(`req`, `request`, `ctx`, `event`), NestJS parameter decorators and FastAPI
route parameters. Python SQL policies also treat string formatting as a source.
The native [Python project pass](docs/sast-coverage.md#python-project-flows)
adds flows through direct imports, Django URL captures and FastAPI dependencies.
Other languages don't follow data across files. Destructured request
parameters remain a gap.
For applicable Opengrep policies, allowlist checks, prefix checks on
normalized paths and Django's URL validators clear a value in the branch
they guard. Every source policy has a CWE in `ids`. Native-only Rust pairs
run in [tests/coverage.py](tests/coverage.py). For the annotated fixtures in
[tests/sast](tests/sast), run
`python3 tests/sast.py --local` with `paikata` and `git` on `PATH` for
an exact rule, file and line comparison. The timeout rules distinguish Requests (no default timeout)
from HTTPX (finite default) and don't assume an unpacked options dictionary
omits the timeout. The AWS load balancer rules distinguish a missing deletion
protection setting from explicit false and leave variable expressions alone.
They don't resolve overrides or effective cloud state. No cloud credentials
or Terraform execution are needed.

Source scans use Trivy's Pod template checks for OpenShift DeploymentConfigs.
Trivy recognizes `apps.openshift.io/v1` directly; the helper normalizes only
legacy `v1` objects in memory. An explicit `hostUsers: false` on a Pod or
template requests a private user namespace. Paikata then omits the host UID
collision warning (`KSV-0020`) for its containers, not the non-root checks
or warnings for other workloads in the same file.

For Trivy's `KSV-0012` in source scans, Rust checks Pod and container UID
inheritance, using the same decoder as `psa` for files handled by Trivy
fallback. The scanner drops the warning only when every document is a
supported workload and every container, including init and ephemeral
containers, has a positive effective UID or requires non-root execution with
no UID specified. An incomplete file or a single unknown container retains
the warnings. This does not change
`cluster` or `psa`: a positive UID alone does not satisfy Restricted admission.

### Agent settings

`scan` and `run` check strict JSON at the checkout root: `.mcp.json`, `mcp.json`,
`.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json` and
`.claude/settings{,.local}.json`. This is a static policy review, not runtime
monitoring. The scanner never starts an MCP server, fetches a package or
reads the operator's home configuration. The agent checks don't emit server
names, URLs, arguments or environment values.

The six checks cover non-loopback HTTP, blanket tool approval, unpinned
packages in common npx, npm exec, pnpm/yarn dlx and uvx forms, automatic
project server approval, bypass mode and broad tool grants. They don't
resolve shell wrappers, effective inherited permissions or package trees.
Normal dependency scans still cover supported manifests and lockfiles.
Unreadable files, symlinks, invalid JSON and files over 1 MiB make the agent
scope incomplete without discarding findings from other files.

## Network and attribution

Source analysis runs locally. No repository submission, remote source
matching or product telemetry. Standalone scans can refresh Trivy databases
and OSV ecosystem dumps unless `--offline` is set. Hosted `run` always uses
cached databases. Lifecycle requests use fixed product names; `--enrich`
sends validated CVE IDs to FIRST and downloads the CISA catalogue. Image
references may contact registries; cluster and live web checks contact their
supplied targets. Only provide trusted tools and scanner settings.

OSV archive downloads use the same proxy and certificate settings as the feeds
below, and `--timeout` up to 10 minutes.

Lifecycle and enrichment feeds share a Rust `ureq` client within each job.
Requests require HTTPS and HTTP 200, do not follow redirects, and stream
at most 16 MiB of JSON. Each request uses the shorter of `--timeout` and
45 seconds. The client uses the first available system PEM bundle at
`/etc/ssl/certs/ca-certificates.crt` or `/etc/ssl/cert.pem`, or bundled
WebPKI roots if neither exists. Set `CURL_CA_BUNDLE` or `SSL_CERT_FILE`
to a trusted PEM bundle (up to 4 MiB) to replace those roots.

The Rust client supports `https_proxy` and `all_proxy` (including uppercase
names). The image does not include the curl executable. For curl-specific
settings such as `SSL_CERT_DIR`, set `CURL_BIN` to a caller-supplied
curl-compatible executable. Failed Rust requests never retry through curl.

`--offline` disables database refresh and external feed lookups and conflicts
with `--enrich`. Warm the Trivy and OSV caches first and reuse them (set
`TRIVY_CACHE_DIR` and `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` to persistent
mounts). Missing data or a required lifecycle lookup marks the scope
incomplete. For network isolation, run source scans or image archives with
Docker `--network none`; the flag is not an OS-level firewall. Cluster and live
web checks still need connectivity to their target; they need no ZAP or
Java. Use `--zap-report` to import a saved report offline; `--offline` alone
does not select file input.

Advisory data includes [OSV](https://osv.dev/) and the
[GitHub Advisory Database](https://github.com/github/advisory-database)
([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)), normalized into
findings. Individual upstream sources may have additional terms. Lifecycle
dates are from [endoflife.date](https://endoflife.date/).

The offline function table extracts advisory IDs, crate-level function
paths and nonempty version requirements from the [RustSec database](https://github.com/RustSec/advisory-db/tree/9af89d8dc6de67777f9d58b78106c8add835ea2b)
([CC0 with exceptions](https://github.com/RustSec/advisory-db/blob/9af89d8dc6de67777f9d58b78106c8add835ea2b/LICENSE.txt)).
RUSTSEC-2026-0333 adapts [GHSA-4xcc-23fx-w2wj](https://github.com/advisories/GHSA-4xcc-23fx-w2wj)
from the GitHub Advisory Database under CC BY 4.0.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

### Scala syntax check

```sh
paikata scala-syntax Example.scala
paikata scala-syntax src --timeout 60
paikata scala-syntax - < Example.scala
```

The Rust [syntax checker](engine/src/parsers/scala.rs) uses the combined
Scala 2 and 3 grammar from [tree-sitter-scala 0.26.15](https://github.com/tree-sitter/tree-sitter-scala)
([MIT licence](engine/src/parsers/scala.LICENSE)). It checks grammar acceptance,
not compiler compatibility or security. It never runs Scala, sbt or external
scanners. It writes one JSON object to stdout, not a findings report.

For directories it reads `.scala` files recursively, skipping `.git` directories
and never following symlinks. `accepted` and `rejected` count grammar results;
`unchecked` counts input or traversal errors, not syntax errors. `diagnostics`
contains the first 100 affected paths in lexical order. A syntax error includes
the one-based line and byte column of the first invalid region, not source text.
Exit 0 means every input was accepted, 1 means syntax errors only, and 2 means
no inputs or incomplete coverage, even if other files parsed successfully.

Files must be UTF-8 without NUL bytes and at most 512 KiB each. The walk is
limited to 100,000 entries and 64 levels. Each file gets up to two seconds
within the overall `--timeout` (default 600 seconds). Cancellation is cooperative
and cannot interrupt a blocking stdin read.

#### Scala grammar compatibility

[The compatibility test](tests/scala.py) downloads four SHA-256-pinned source
JARs from Maven Central, checks every `.scala` file without building the
projects, and compares the rejected paths and positions with the baseline.

```sh
cargo build --locked --release --bin paikata
python3 tests/scala.py target/release/paikata
```

| Published sources | Library accepted | Compiler accepted | Unchecked |
| --- | ---: | ---: | ---: |
| Scala 2.13.16 | 543/543 | 438/439 | 0 |
| Scala 3.3.6 | 96/96 | 555/555 | 0 |

The grammar rejects `CommentFactoryBase.scala` at line 498, byte column 29.
Scala 2 uses `inline` as a method name there; the combined grammar interprets
it as a keyword. The test measures unmodified sources. These results are not
an estimate of compatibility across all Scala projects.

### Finding regression tests

`cargo test --test parity` runs the CLI against recorded scanner responses.
It also runs as part of `cargo test`. Neither requires network access or scanners
after Cargo dependencies are cached. The test compares complete findings by
fingerprint across local and hosted scans, severity gates, enrichment and SBOM
rechecks. It checks JSON against SARIF and verifies that losing a scanner
marks its scope incomplete without dropping unrelated results.

`tests/findings.txt` pins the expected scope, rule, severity and fingerprint for
each recorded finding. Review changes to this file individually: a fingerprint
change can break continuity with earlier reports. Do not regenerate the baseline
just to make a failing test pass.

The runtime image contains no Python interpreter, Git CLI or OpenSSL.
The test mount supplies all three outside the scanner's `PATH` for fixture
generation and reference comparisons. For in-image test commands
shown as `python3 /tests/...`, use [the test wrapper](tests/docker-test.sh)
from the repository root instead of `docker run --rm --entrypoint python3`.
It exports the Dockerfile's `test-python` stage and mounts it read-only at
`/test-python`, outside the scanner's `PATH`. For example:

```sh
./tests/docker-test.sh --network none --cap-drop ALL \
  -v "$PWD/tests:/tests:ro" -v "$PWD/fixtures:/fixtures:ro" \
  --add-host endoflife.date:127.0.0.1 \
  --add-host osv-vulnerabilities.storage.googleapis.com:127.0.0.1 paikata:local /tests/feeds.py
```

Run `./tests/docker-parity.sh` after changing scanners, flags or the Dockerfile.
CI runs it as four parallel shards per architecture; pass `parity`, `source`,
`heldout` or `kubernetes` as the second argument to run one.
The worker checks require a Linux Docker host with Landlock ABI 3 or newer.
The suite downloads databases for a local fixture scan, verifies the prepared OSV
snapshot and runs a hosted bundle scan and a source-free SBOM recheck offline.
It requires the known source rules but allows new advisories from the feeds.
Only dependencies, licences and lifecycle checks can be reproduced from a
source SBOM. The fixture packages are never installed.

The [language suite](tests/ecosystems.py) checks a known advisory per ecosystem
in an external CycloneDX inventory and a mixed source tree. It deletes the
checkout before comparing full findings from both generated inventories.
This is a regression test, not a precision estimate. Run it separately with
`python3 tests/ecosystems.py --offline` in a worker with the databases warmed.

The same script runs [the static policy benchmark](tests/coverage.py) through
the offline CLI and compares the full findings across a local checkout and a
hosted Git bundle. Each original rule needs a matching example and a contrasting
control. The test checks paths, multiplicity, severity and line availability, plus
context controls such as development settings and unrelated workflow actions.
For Trivy the benchmark checks only the named rule for each pair: a minimal
Terraform or Kubernetes fixture can legitimately trigger unrelated checks.
The summary reports scan time and case counts, not real-world precision or
recall. The generated examples are never built or executed.

### Dockerfile and Terraform parity

The [paired fixtures](fixtures/iac) exercise all 27 default Dockerfile checks
in Trivy 0.77.0. The inventory below uses the numeric part of each `DS-` ID.

| Area | Policy IDs and conditions |
| --- | --- |
| Image and user | 1 latest or implicit tag; 2 missing or root user |
| Ports and directories | 4 SSH port; 8 port above 65535; 9 relative workdir; 30 system workdir |
| Stages and files | 5 unnecessary ADD; 6 COPY from current stage; 11 multiple sources without directory destination; 12 duplicate alias |
| Instructions | 7 repeated ENTRYPOINT; 16 repeated CMD; 22 MAINTAINER; 23 repeated HEALTHCHECK; 26 missing HEALTHCHECK |
| Commands | 10 sudo; 13 cd; 14 wget and curl in one stage; 17 update without install |
| Package managers | 15 yum, 19 dnf, 20 zypper and 27 microdnf cleanup; 21 apt-get confirmation; 25 apk cache; 29 apt-get recommendations |
| Credentials | 31 possible secret exposure |
| Not enabled | 24 deprecated dist-upgrade check; 3, 18 and 28 are absent from this catalog |

### Terraform coverage

The [policy matrix](tests/terraform.tsv) inventories the 366 cloud policies
in Trivy 0.77.0's embedded `trivy-checks` revision `671ed08f30d4`. **All 320
default policies mapped to Terraform have paired native controls.**
No policy family alone requires fallback. Individual configurations still can.
The separate Kubernetes Terraform adapter is for network policies, not
Kubernetes YAML. Oracle means classic `opc_compute_ip_address_reservation`, not
modern `oci_*`. There is no Alibaba Terraform adapter in this pin.

| Provider | Paired native | Unsupported | Disabled | Deprecated |
| --- | ---: | ---: | ---: | ---: |
| AWS | 131 | 10 | 27 | 7 |
| Azure | 72 | 1 | 0 | 0 |
| Google | 74 | 0 | 0 | 1 |
| DigitalOcean | 9 | 0 | 0 | 0 |
| Nifcloud | 21 | 0 | 0 | 0 |
| OpenStack | 5 | 0 | 0 | 0 |
| GitHub | 4 | 0 | 0 | 0 |
| Kubernetes | 2 | 0 | 0 | 0 |
| CloudStack | 1 | 0 | 0 | 0 |
| Oracle | 1 | 0 | 0 | 0 |

The [historical measurements](tests/terraform-performance.md) predate native
AMI and API Gateway checks. They cover small and large inputs, all ten
providers, mixed IaC, fallback and three public
snapshots. All three required fallback. The [follow-up measurements](tests/terraform-performance.md#fallback-follow-up)
also cover a public S3 backend example, local modules and the cost of
configurations that still need Trivy. The [configuration benchmarks](tests/terraform-performance.md#independent-configurations)
measure partial fallback and concurrent root evaluation. The
[shared module measurements](tests/terraform-performance.md#shared-modules-and-root-outputs)
separate native coverage gains from changes in Trivy fallback cost.
Both paths use the same pinned HCL evaluator with a per-key object merge
that avoids sorting attributes and copying an intermediate map. When ordering
blocks, the [parser patch](trivy/references.patch) extracts references once
per `count` or `for_each` expression instead of once per candidate block.
Trivy still matches each reference and orders the blocks. See the
[iteration measurements](tests/terraform-performance.md#iteration-references).

The matrix lists representative resources, inputs and joins, not a provider
schema. `omitted` is the pinned verdict on the [defaults corpus](fixtures/terraform/defaults),
not a claim about a deployed resource. A PASS can mean the check had no
applicable instance. For presence-only checks the contrasting control omits
the offending resource. The build reads the AWS TLS policies, Azure Monitor
region set and Nifcloud cipher identifiers from the pinned checks. The
decoder scans ECS environment values with Squealer and passes a boolean
instead of the value. Unsupported means SAM or missing adapter evidence
(IAM last access and Azure contact activation);
disabled means a non-default framework. Neither is counted as native.

**AWS-0346 differs from stock Trivy.** Its IAM adapter serializes `"*"` as
`["*"]`, but the pinned policy expects a scalar. Rust accepts either form.
For Terraform fallback, Paikata converts only singleton wildcard resources
in standalone and role policy statements back to scalars before running
the unchanged policy. The [positive controls](fixtures/terraform/fail/services.tf)
grant both `s3:Get*` and `s3:Put*` in one Allow statement. A bucket ARN,
a Deny statement or actions split across statements do not trigger the check.

The audit requires both findings from Paikata and its fallback. It also
checks that stock Trivy still returns PASS and accounts for exactly those
two extra findings, including their locations and fingerprints. An upstream
fix fails the audit so the correction can be reviewed.

The [nightly audit](.github/workflows/kubernetes-fallbacks.yml) resolves both
binaries' policy modules by checksum, checks the inventory and cloud library
drift, and requires explicit FAIL and PASS verdicts per paired native ID. It checks
omitted inputs, overrides, file handling and complete finding records against
both pinned and latest stable Trivy. It compares pinned JSON and SARIF bytes
against forced fallback and checks [a mixed fallback case](fixtures/terraform-fallback)
where a resource using `for_each` on a later declaration goes to Trivy
alongside an unsupported expression. The independent OpenTofu root must
expand a multi-variable `count` natively. The [Linux checks](tests/docker-parity.sh) also compare
ordinary source, bundle and worker scans. Hosted JSON adds the verified
`source` envelope; worker and bundle bytes must match including that envelope.

The audit also checks [six pinned public inputs](tests/terraform.py).
It verifies archive checksums, extracts only Terraform inputs and compares
automatic and forced fallback JSON and SARIF. The report counts files by
the first reason their configuration was rejected, not every unsupported
construct. A drop below the recorded native file count fails the audit.
Known fallback keeps the tracker open without failing parity. The
[registry benchmark](tests/terraform-performance.md#isolated-registry-calls)
distinguishes coverage of local declarations from analysis of remote code.

The default-branch workflow maintains a separate Terraform issue. It reopens
and pins it on drift, missing controls, audit failure or remaining fallback
coverage. It closes and unpins only on verified full coverage. The Kubernetes
tracker is independent. Latest stable is a test reference only.

### Nightly Kubernetes coverage

The [nightly audit](.github/workflows/kubernetes-fallbacks.yml) probes
public YAML files from `kubernetes/examples`, including archived examples,
one at a time. It selects files with top-level `apiVersion:` and `kind:`
lines. The Rust scanner decides whether it needs full Trivy for each file.
The audit then scans the supported files together and requires byte-identical
JSON and SARIF from Rust and forced Trivy fallback. The fallback count
measures native coverage, not missing findings or repository-wide performance.

The audit verifies the latest stable Trivy release archive against GitHub's
SHA-256 digest. It compares Rust with that release on native files and the
pinned CLI with that release on fallback files. Both use embedded checks.
The report separates missing, extra, location-only and other changed findings
by rule. It compares Kubernetes rule IDs in each binary's `trivy-checks`
module, verified against the embedded Go module checksum, separately from
IDs observed in passing and failing checks. An ID match alone does not prove
behavioral parity. Files missing a result from either version are counted
separately, not treated as clean. The tracker distinguishes invalid Kubernetes
syntax reported by the manifest decoder from unexplained omissions.

The [synthetic controls](fixtures/kubernetes) exercise 47 additional policies
through Trivy fallback: LimitRange and ResourceQuota (`KSV-0039` and `KSV-0040`)
and simulated NodeInfo data (`KCV-0048` through `KCV-0092`). Each ID must
explicitly fail in `fail.yaml` and pass in `pass.yaml` on both versions.
A missing check is not a pass. These fixtures neither inspect live nodes nor
count toward native coverage. Trivy 0.77.0 excludes four deprecated registry
checks (`KSV-0032` through `KSV-0035`) and a CIS-only check (`KCV-0013`)
from its default profile.

Default-branch runs close and unpin [the tracker](https://github.com/Mokto/paikata/issues/22)
when the rule inventories and findings match, pinned reports are byte-identical,
the controls pass and every default policy is exercised. Rust must cover every
public example with a Trivy result. Only confirmed syntax errors may lack
results from both versions. Drift or unexplained gaps reopen and pin the same
issue. An incomplete audit keeps it open and marks the last report stale.
Pinned parity failures still fail the job; latest-release drift is advisory
and never changes the production pin. Manual runs on other branches only
produce a job summary. The audit uses no customer data.

### Offline performance

See the [small-job measurements](tests/small-jobs.md) for Gitleaks startup
costs, scheduling trade-offs, the [former Opengrep costs](tests/small-jobs.md#opengrep-parsing-and-retry-costs)
and report parity checks. See [Rust analysis](tests/rust-analysis.md) for
parser comparisons, isolated SAST timings and offline worker measurements
against the two-policy Opengrep baseline.

Run `python3 /tests/performance.py --repeat 5` inside the Linux worker
with `tests` and `fixtures` mounted at `/tests` and `/fixtures`, a warm Trivy
cache and an indexed npm snapshot. Add `--baseline /path/to/old-paikata`
to compare two binaries with the same scanners and data. The benchmark
checks byte-identical JSON and SARIF across repetitions and builds, times
a synthetic monorepo (`--manifests 250`), its saved inventory and an
inventory with 5,000 distinct package names. Add `--iac` to include a
Dockerfile and require infrastructure findings. Peak RSS is the largest
individual process, not concurrent memory usage. Timings exclude cache
preparation, worker startup and cloning.

Use `python3 /tests/worker.py --repeat 5` with the same mounts to compare
one-shot and warm bundle scans. This test times readiness and the first
bundle separately, checks helper reuse across repositories, tests failed
requests and stops the helper mid-session to verify timeout recovery.

### Real repository benchmarks

See the [full-history baseline](tests/history.md) for a reproducible synthetic
comparison with identical tip trees, separate cgroups and fixed snapshots.
The [full scan and recheck measurements](tests/stateless.md) compare job
latency, CPU cost and memory for one-shot processes and warm workers.
See also the [Gitleaks and OSV comparison](tests/stateless.md#keyword-and-advisory-matching).

Run the following inside a fresh Linux worker container with cgroup v2,
networking disabled, prewarmed read-only databases and authorized full Git
bundles. Use one trust domain and GitHub owner per worker.

```sh
python3 /tests/bundles.py acme --repeat 10 \
  --repo api "$API_COMMIT" /inputs/api.bundle \
  --repo web "$WEB_COMMIT" /inputs/web.bundle
```

For source-free timings, replace the `--repo` arguments with one or more
`--sbom api /inputs/api.cdx.json` arguments. The driver hashes staged files
before timing; worker verification is included in job latency.

Each mode runs the inputs in order for each repetition, up to 10,000
jobs per mode. The default compares fresh `run` or `sbom` processes with a
single warm worker. The driver checks byte-identical JSON and SARIF for each
input across repetitions and modes, then removes each job's reports. A failed
request, partial scan, OOM event or changed report fails the benchmark. No
findings or repository metadata are printed. The driver enables `--metrics`
in both modes.

For a 1,000-job endurance run, use the two `--repo` arguments above with
`--mode warm --repeat 500`. Only the benchmark raises `--max-jobs` to the
request count; the normal worker still retires after 100 requests. The driver
checks for clean scratch space and no helper until the first configuration
request, then verifies helper reuse. The final JSON includes windows of up
to 100 jobs, including short runs. Runs of at least 100 jobs also emit these
windows to stderr.
Idle RSS (bytes) and file descriptor counts are sampled between requests,
not after retirement.
Compare cgroup anonymous memory with file cache separately: an increasing
cache alone doesn't establish a leak.

Latency, throughput, CPU and stage statistics cover complete jobs only.
`seconds`, `job_cpu_seconds` and `stage_seconds` report medians and nearest-rank
p95/p99. Job time includes local checkout, report writes and, for the first
bundle that needs it, helper startup. Worker readiness is separate. Wall
time includes startup, all attempts, validation and retirement.
Neither measure includes remote fetch, scheduling or database preparation.
Stages overlap, so don't add their medians. For a clean run, divide
`cpu_seconds` by `jobs` and then by 3.6 for CPU hours per 1,000 similar scans.

The kernel cgroup peak includes the driver, bundles, cache and report validation.
`cgroup_sampled_max_bytes` gives separate anonymous and file maxima sampled
about every 50 ms during the modes. They can miss spikes and need not coincide.
Run `--mode cold` and `--mode warm` in separate fresh containers to isolate peaks.
Small samples and demo repositories aren't production estimates.

### External accuracy scorecards

The Docker suite also runs checksum-pinned benchmarks. Run each script
with Python 3.11+ in a worker with warm databases. For network-isolated
runs, pass the pinned archive as a positional argument (a directory of
archives for Rust source, usage evidence or whole repositories). Scans are offline and
never run upstream code. An incomplete scan is not a negative result.

After each release, [the evaluation workflow](.github/workflows/eval.yml) scores
the published image against held-out golden sets kept in a private repository.
Its log shows progress only and the scores stay private, so rule changes cannot
be tuned against those sets. It needs the `PAIKATA_EVAL_TOKEN` secret.

- [Checkov fixtures](tests/accuracy.py) compare Paikata with independent
  Dockerfile, Kubernetes and Terraform labels from [Checkov](https://github.com/bridgecrewio/checkov/tree/cff67cf32c09a4d481a096b2b8e0d3ac8ef04f50/tests)
  (Apache-2.0). The original 102 file cases remain a separate score. The
  37 additional AWS, Azure and Google Cloud cases isolate one resource each,
  using the upstream tests' literal pass/fail sets without executing them.
  Only mapped rules count for each family. The Dockerfile UpdateNotAlone
  failure fixture has a stray final `~` removed so it parses. Its instructions
  and label are unchanged. Both the previous and current scanner detect it
  after this correction; this is not a detection improvement. Review new
  [disagreements](tests/accuracy-baseline.txt) individually. The
  [case-by-case review](tests/accuracy-review.md) explains the six false
  positives and three misses against the pinned labels.
- [Python policy fixtures](tests/source_accuracy.py) use five
  [Ruff Markdown tests](https://github.com/astral-sh/ruff/tree/bab77822f0922be81b6a7eb80601c5638b75a3aa/crates/ruff_linter/resources/mdtest/flake8-bandit)
  (MIT). Each call line or function default is scored against the upstream
  diagnostic annotations for that family. The 116 cases cover certificate
  verification, timeouts and legacy TLS settings. Duplicate or misplaced
  hits fail the test. These are externally labelled regression examples
  used during development, not a held-out estimate of production accuracy.
  The same test independently scores direct calls in 94 pinned NumPy and
  Requests snippets using reviewed call-line labels, not Ruff's diagnostics.
  The conditional NumPy fallback now resolves to package evidence only.
  These measure static package calls, not affected functions or exploitability.
- [Rust source history](tests/rust_history.py) compares a source file from
  each of seven RustSec-affected crate releases with its patched counterpart.
  Checksums pin all 14 crates.io archives; the test reads only the selected
  Rust file, not package metadata. [Reviewed cases and disagreements](tests/rust-analysis.md#published-rustsec-fixes)
  cover uninitialized memory, not all Rust policies. All seven affected
  examples and their fixed controls now match the reviewed labels. These
  are regression tests, not an independent production accuracy estimate.
- [Whole teaching repositories](tests/repositories.md) compare 880 package/version
  entries from six complete source snapshots with CycloneDX components and
  Paikata's supplementary inventory. Check 15 reviewed advisory controls
  separately on source scans and SBOM rechecks. Two controls are unscored
  because unversioned requirements leave coverage incomplete.
- [npm upgrade scorecard](tests/remediation.md) checks three pinned teaching
  projects' manifest pairs and five synthetic declarations. It separates
  advisory clearance, publication and acceptance by the currently locked
  parents. A clean package recheck does not establish that an upgrade fits.
  Five two-project [holdouts](tests/remediation.md#first-parent-constraint-holdout)
  compare transitive parent guidance with npm's virtual dependency
  graph, counting abstentions separately from errors.
- [Dependency usage evidence](tests/usage/README.md) measures package calls
  separately from advisory-listed calls in Go, npm, Python and Rust. The
  first run used 18 whole upstream files and 32 original controls.
  The [second evaluation](tests/usage/README.md#second-reserve-and-new-upstream-files)
  adds 13 test, example and benchmark files from four other repositories
  and a second set of 20 controls. All 103 scored cases are now regression
  data. The Docker suite never scores the next 20 reserved cases. The
  [inventory check](tests/ecosystems.py) separately pairs six affected
  versions with fixed controls. See the [scorecard](tests/usage/score.py) for per-language
  confusion matrices, abstentions, incomplete cases and location checks.
  The [nightly audit](.github/workflows/usage-gaps.yml) rescans the published
  cases against their labels and updates one GitHub issue with missed calls,
  overclaims and incorrect evidence locations. It closes the issue at zero
  gaps and reopens it if gaps return. Incomplete runs leave the last report
  intact. Manual runs off the default branch only produce a job summary.
- [Cargo boundaries](tests/advisories.py) derive two synthetic versions per
  [RustSec advisory](https://github.com/RustSec/advisory-db/tree/9af89d8dc6de67777f9d58b78106c8add835ea2b/crates)
  with one simple `>=` patch boundary, no unaffected ranges and a nonzero
  patch number. Match the ID or an alias immediately below and at the fix.
  These coordinates need not have been published. The script checks every
  proposed target against **all** selected boundaries for that crate, not
  only the advisory that suggested the upgrade. It reports abstentions via
  flagged versus proposed counts. Trivy and OSV can share upstream data with
  RustSec, so this is a feed and remediation consistency check, **not** a
  second independent precision estimate. The same script checks 25 pairs
  of listed and unlisted Rust calls against simple function bounds in that
  archive, plus two pairs where only one of two listed functions is affected
  at the installed version. It checks the embedded requirements against the
  archive; mount `engine/src/reachability/rustsec.json` at `/engine/src/reachability/rustsec.json`
  when running the script from `/tests`. Scores can change with the database.
  The initial Trivy-only run had 188 TP, 271 TN, 2 FP and 85 FN. With both
  feeds, all 273 affected versions were detected. Three fixed boundaries
  still matched GitHub advisories. The test names these disagreements and
  fails on any new disagreement, lost detection or below-boundary upgrade.

[The Kubernetes benchmark](tests/kubernetes.py) downloads the checksum-pinned
[upstream Pod Security Admission fixtures](https://github.com/kubernetes/pod-security-admission/tree/19952357ab51452af2381095446cfe15ad47d742/test/testdata)
(Apache-2.0) or accepts the same local archive as its argument. It scans
without applying manifests. The `psa` test checks all 4,093 pass/fail labels
at their declared level and policy version with the helper off PATH. It then
compares JSON and SARIF byte for byte with the forced upstream evaluator.
This is compatibility evidence, not independent validation: versions repeat
manifests, and the fixtures and reference evaluator come from the same project.

The general `scan` comparison is separate. Files identical within a policy family and
pass/fail label count once across versions. Only the mapped rule family
counts for each fixture. The script prints disagreements, excludes unmapped
families and base examples from scoring, and fails on lost matches, increased
false positives or duplicate fingerprints. These policies are not an exact
implementation of admission control. Some Trivy recommendations are stricter
than Kubernetes. The fixtures informed rule development, not a held-out test.

[Cluster tests](tests/cluster.py) compare native and forced Trivy JSON
and SARIF on a loopback API with seven workload kinds and four RBAC kinds.
They exercise TLS, mutual TLS, current-context selection, version-dependent
checks, pagination, denied lists, malformed resources, redirect rejection,
mixed fallback and deployed versus standalone image
rechecks. They require neither real cluster credentials nor registry access.

`fixtures/json/` contains reduced Docker scanner outputs and public feed
samples. `fixtures/repo/` is intentionally unsafe and has a nonfunctional
test key. Copy it to a temporary full git checkout for history coverage.
`fixtures/malware/` and `fixtures/transitive/` contain only synthetic lockfile
metadata: **do not install it**. The Docker suite checks that the same package
can be direct in one lockfile and transitive in another, including on recheck.
`fixtures/image/` is a synthetic scratch image, `fixtures/cluster/` serves a
loopback mock Kubernetes API, and `fixtures/web/` is a static test site.
