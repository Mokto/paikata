# Checkov disagreement review

The [scorecard](accuracy.py) compares mapped rules with [Checkov's pinned labels](https://github.com/bridgecrewio/checkov/tree/cff67cf32c09a4d481a096b2b8e0d3ac8ef04f50/tests), not with live deployments. All four offline runs completed on the same 139 cases. No labels or rule mappings changed. [Local controls](coverage.py) are independent of these scores.

| Scanner change | TP | TN | FP | FN |
| --- | ---: | ---: | ---: | ---: |
| [Before](https://github.com/Mokto/paikata/commit/90a83ac8c4c8eb8b262cbf2f93d287c87304917c) | 66 | 63 | 7 | 3 |
| Recognize legacy DeploymentConfig | 67 | 63 | 7 | 2 |
| Account for private user namespaces | 67 | 63 | 7 | 2 |
| Separate malformed configurations | 66 | 64 | 6 | 3 |

The [remaining disagreements](accuracy-baseline.txt) are seven intentional policy differences and two fixture problems. The score counts only security findings, not configuration issues.

## Misses (3 → 3)

| Fixture | Classification | Evidence |
| --- | --- | --- |
| `AllowPrivilegeEscalation/oc-deploymentConfig-FAILED.yml` | Previously unsupported, now detected | The container omits `allowPrivilegeEscalation: false`. Trivy recognizes [DeploymentConfig](https://github.com/openshift/api/blob/release-4.18/apps/v1/types.go#L18-L34) under [apps.openshift.io/v1](https://github.com/openshift/api/blob/release-4.18/apps/v1/register.go#L12-L13). Normalizing the legacy `v1` API in memory now produces `KSV-0001`. |
| `AllowedCapabilitiesSysAdmin/pod-FAILED2.yaml` | Fixture problem | `spec.containers:` is null. A [Pod requires at least one container](https://github.com/kubernetes/api/blob/v0.34.0/core/v1/types.go#L4115-L4125). Paikata reports `kubernetes_containers_required`. There is no `add: [SYS_ADMIN]` for `KSV-0005` to report. |
| `CloudStorageVersioningEnabled/google_storage_bucket.fail` | Fixture problem | The assignment `versioning = { enabled = false }` is invalid, just like its `true` counterpart below. Both now produce `terraform_versioning_block_required` rather than a security verdict. This changes a label match to a miss. The valid omitted-block case (`fail2`) still triggers `GCP-0078`. |
| `BigQueryTableDeletionProtection/google_bigquery_table.fail` | Intentional policy difference | Checkov requires explicit protection. The [Google provider defaults it to true](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/google/services/bigquery/resource_bigquery_table.go#L1579-L1584). With the field [unset or true](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/website/docs/r/bigquery_table.html.markdown#L200-L203), Terraform blocks deletion. `terraform-gcp-database-deletion` reports explicit `false` (the separate `fail2` case). This is not protection against deletion outside Terraform. |

## False positives (7 → 6)

| Fixture | Classification | Evidence |
| --- | --- | --- |
| `CloudStorageVersioningEnabled/google_storage_bucket.pass` | Fixture problem | `versioning = { enabled = true }` assigns an object. The [Google provider requires a nested block](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/website/docs/r/storage_bucket.html.markdown#L331-L333): `versioning { enabled = true }`. Reporting the invalid assignment separately removes this false positive. `GCP-0078` still distinguishes enabled and disabled blocks. |
| `DropCapabilities/pod-drop-NET_RAW-capabilities-PASSED.yaml` | Intentional policy difference | Dropping `NET_RAW` satisfies the narrower check. `KSV-0003` recommends dropping `ALL`, consistent with [Restricted](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted), which permits adding back only `NET_BIND_SERVICE`. |
| `RootContainersHighUID/rootContainersHighUIDPASSED.yaml` | Intentional policy difference | `KSV-0020` now flags one of four Pods, so the file still disagrees. Pod 1 inherits UID 10000; Checkov accepts that boundary, Trivy requires **above** 10000. Pod 4 omits the UID with `hostUsers: false`; [user namespaces](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/) remap host IDs. Its collision warning is gone, but the non-root recommendation remains. The two containers specifying 12000 pass, including the [override](https://github.com/kubernetes/api/blob/v0.34.0/core/v1/types.go#L3071-L3075) of Pod UID 180. The threshold is a hardening recommendation, not a Kubernetes requirement. |

### Seccomp: four intentional policy differences

All four use only the Pod annotation `seccomp.security.alpha.kubernetes.io/pod`. [Kubernetes 1.27 removed support](https://github.com/kubernetes/kubernetes/blob/v1.27.0/CHANGELOG/CHANGELOG-1.27.md#L1050) after deprecation in 1.19. Keep the recommendation to set `securityContext.seccompProfile.type` to `RuntimeDefault` or `Localhost` with a local profile. A missing field does not prove that the node runs containers unconfined.

| Fixture | Annotation value | Mapped findings |
| --- | --- | --- |
| `Seccomp/cronjob-seccomp-PASSED.yaml` | `runtime/default` on the job's Pod template | `KSV-0104`. The fixture also uses [batch/v1beta1, removed in 1.25](https://kubernetes.io/docs/reference/using-api/deprecation-guide/#cronjob-v125). |
| `Seccomp/pod-seccomp-PASSED.yaml` | `docker/default` on the Pod | `KSV-0030`, `KSV-0104` |
| `Seccomp/pod-seccomp-PASSED2.yaml` | `runtime/default` on the Pod | `KSV-0104` |
| `Seccomp/pod-seccomp-PASSED6.yaml` | `docker/default` on a Deployment's Pod template | `KSV-0030`, `KSV-0104` |
