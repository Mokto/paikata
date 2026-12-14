# Checkov disagreement review

The [scorecard](accuracy.py) compares mapped rules with [Checkov's pinned labels](https://github.com/bridgecrewio/checkov/tree/cff67cf32c09a4d481a096b2b8e0d3ac8ef04f50/tests), not with live deployments. The [0.2.0 scanner](https://github.com/Mokto/paikata/commit/895f5cfdefb627c1ede68b9854a9c07033fcb789) scored the same 139 cases offline before and after adding [local controls](coverage.py): **66 TP, 63 TN, 7 FP and 3 FN**. Both runs completed with exactly the [baseline disagreements](accuracy-baseline.txt).

Of the ten disagreements, seven are intentional policy differences, two are fixture problems and one is unsupported input. None confirmed a detection bug. The unsupported workload is still a coverage gap.

## Misses (3 → 3)

| Fixture | Classification | Evidence |
| --- | --- | --- |
| `AllowPrivilegeEscalation/oc-deploymentConfig-FAILED.yml` | Unsupported input | The container omits `allowPrivilegeEscalation: false`, but `KSV-0001` does not inspect this `v1` `DeploymentConfig`. This is an OpenShift workload, not a Kubernetes Deployment. OpenShift defines [DeploymentConfig](https://github.com/openshift/api/blob/release-4.18/apps/v1/types.go#L18-L34) under [apps.openshift.io/v1](https://github.com/openshift/api/blob/release-4.18/apps/v1/register.go#L12-L13). No match does not establish that the template is safe. |
| `AllowedCapabilitiesSysAdmin/pod-FAILED2.yaml` | Fixture problem | `spec.containers:` is null. A [Pod requires at least one container](https://github.com/kubernetes/api/blob/v0.34.0/core/v1/types.go#L4115-L4125). There is no `add: [SYS_ADMIN]` for `KSV-0005` to report. |
| `BigQueryTableDeletionProtection/google_bigquery_table.fail` | Intentional policy difference | Checkov requires explicit protection. The [Google provider defaults it to true](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/google/services/bigquery/resource_bigquery_table.go#L1579-L1584). With the field [unset or true](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/website/docs/r/bigquery_table.html.markdown#L200-L203), Terraform blocks deletion. `terraform-gcp-database-deletion` reports explicit `false` (the separate `fail2` case). This is not protection against deletion outside Terraform. |

## False positives (7 → 7)

| Fixture | Classification | Evidence |
| --- | --- | --- |
| `CloudStorageVersioningEnabled/google_storage_bucket.pass` | Fixture problem | `versioning = { enabled = true }` assigns an object. The [Google provider requires a nested block](https://github.com/hashicorp/terraform-provider-google/blob/v8.12.0/website/docs/r/storage_bucket.html.markdown#L331-L333): `versioning { enabled = true }`. `GCP-0078` distinguishes enabled and disabled blocks. The sibling `fail` also uses the invalid assignment, so its label agreement is not evidence of valid syntax handling. |
| `DropCapabilities/pod-drop-NET_RAW-capabilities-PASSED.yaml` | Intentional policy difference | Dropping `NET_RAW` satisfies the narrower check. `KSV-0003` recommends dropping `ALL`, consistent with [Restricted](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted), which permits adding back only `NET_BIND_SERVICE`. |
| `RootContainersHighUID/rootContainersHighUIDPASSED.yaml` | Intentional policy difference | `KSV-0020` flags two of four Pods. Pod 1 inherits UID 10000; Checkov accepts that boundary, Trivy requires **above** 10000. Pod 4 omits the UID with `hostUsers: false`; [user namespaces](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/) remap host IDs but do not specify an in-container UID. The two containers specifying 12000 pass, including the [override](https://github.com/kubernetes/api/blob/v0.34.0/core/v1/types.go#L3071-L3075) of Pod UID 180. The threshold is a hardening recommendation, not a Kubernetes requirement. |

### Seccomp: four intentional policy differences

All four use only the Pod annotation `seccomp.security.alpha.kubernetes.io/pod`. [Kubernetes 1.27 removed support](https://github.com/kubernetes/kubernetes/blob/v1.27.0/CHANGELOG/CHANGELOG-1.27.md#L1050) after deprecation in 1.19. Keep the recommendation to set `securityContext.seccompProfile.type` to `RuntimeDefault` or `Localhost` with a local profile. A missing field does not prove that the node runs containers unconfined.

| Fixture | Annotation value | Mapped findings |
| --- | --- | --- |
| `Seccomp/cronjob-seccomp-PASSED.yaml` | `runtime/default` on the job's Pod template | `KSV-0104`. The fixture also uses [batch/v1beta1, removed in 1.25](https://kubernetes.io/docs/reference/using-api/deprecation-guide/#cronjob-v125). |
| `Seccomp/pod-seccomp-PASSED.yaml` | `docker/default` on the Pod | `KSV-0030`, `KSV-0104` |
| `Seccomp/pod-seccomp-PASSED2.yaml` | `runtime/default` on the Pod | `KSV-0104` |
| `Seccomp/pod-seccomp-PASSED6.yaml` | `docker/default` on a Deployment's Pod template | `KSV-0030`, `KSV-0104` |
