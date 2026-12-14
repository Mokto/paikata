"""Exercise cloud exports and detached signatures offline. Run inside the scanner image."""

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path


def run(*args, code=0, failed=None, **env):
    result = subprocess.run(["wip-sec", *args, "--offline", "--target", "fixture", "--metrics",
                             "--out", "out"], capture_output=True, env={**os.environ, **env})
    assert result.returncode == code, (args[0], result.returncode)
    report = Path("out/findings.json").read_bytes()
    sarif = Path("out/findings.sarif").read_bytes()
    metrics = Path("out/metrics.prom").read_bytes()
    assert b"SENTINEL" not in result.stdout + result.stderr + report + sarif + metrics
    doc = json.loads(report)
    sarif_run = json.loads(sarif)["runs"][0]
    assert doc["failed_scopes"] == sarif_run["properties"]["failed_scopes"] == ([failed] if failed else [])
    assert doc.get("cloud") == sarif_run["properties"].get("cloud")
    status = "partial" if failed else "complete"
    assert f'operation="{args[0]}",status="{status}"'.encode() in metrics
    assert len(doc["findings"]) == len(sarif_run["results"])
    for row, item in zip(doc["findings"], sarif_run["results"]):
        assert item["partialFingerprints"]["wipSec/v1"] == row["fingerprint"]
        assert row["remediation"] and row["remediation"] == item["properties"]["remediation"]
    return doc


def cloud(kind, data, **kwargs):
    Path("export.json").write_text(json.dumps(data))
    return run("cloud", kind, "export.json", **kwargs)


def exports():
    cases = [
        ("aws-rds", "DBInstances", "DBInstanceArn",
         {"StorageEncrypted": True, "DeletionProtection": True}, ["encryption", "deletion"]),
        ("aws-ebs", "Volumes", "VolumeId", {"Encrypted": True}, ["encryption"]),
        ("azure-storage", "value", "id",
         {"properties": {"supportsHttpsTrafficOnly": True, "allowSharedKeyAccess": False,
                         "allowBlobPublicAccess": False}}, ["https", "shared-key", "blob-public"]),
        ("azure-vault", "value", "id",
         {"properties": {"enablePurgeProtection": True, "enableRbacAuthorization": True}}, ["purge", "rbac"]),
        ("gcp-bucket", "items", "selfLink",
         {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}, "versioning": {"enabled": True}},
         ["uniform", "versioning"]),
        ("gcp-sql", "items", "selfLink",
         {"settings": {"backupConfiguration": {"enabled": True}, "deletionProtectionEnabled": True}},
         ["backups", "deletion"]),
    ]

    def invert(obj):
        return not obj if isinstance(obj, bool) else {k: invert(v) for k, v in obj.items()}

    for kind, field, key, good, suffixes in cases:
        bad = invert(good)
        bad[key] = "SENTINEL-a"
        good[key] = "SENTINEL-b"
        data = {field: [good, bad]}
        doc = cloud(kind, data)
        assert doc["cloud"] == {"kind": kind, "resources": 2, "checks": 2 * len(suffixes)}
        assert [f["rule_id"] for f in doc["findings"]] == [kind + "-" + s for s in suffixes]
        assert all(f"/{field}/1/" in f["detail"] for f in doc["findings"])
        again = cloud(kind, {field: [bad, good]})
        assert [f["fingerprint"] for f in doc["findings"]] == [f["fingerprint"] for f in again["findings"]]
        partial = cloud(kind, {field: [bad, {}, bad]}, failed=f"cloud-{kind}:fixture")
        assert partial["findings"] == again["findings"]
    scope = "cloud-aws-rds:fixture"
    for data in ({}, {"DBInstances": []}, {"DBInstances": [None]}, {"DBInstances": [{"DBInstanceArn": 123}]}):
        assert not cloud("aws-rds", data, failed=scope)["findings"]
    mixed = {"DBInstances": [{"DBInstanceArn": "SENTINEL", "StorageEncrypted": "true", "DeletionProtection": False}]}
    assert len(cloud("aws-rds", mixed, failed=scope)["findings"]) == 1
    member = dict(DBInstanceArn="SENTINEL", DBClusterIdentifier="cluster",
                  StorageEncrypted=False, DeletionProtection=False)
    doc = cloud("aws-rds", {"DBInstances": [member]}, failed=scope)
    assert [f["rule_id"] for f in doc["findings"]] == ["aws-rds-encryption"]
    row = {"VolumeId": "SENTINEL", "Encrypted": False}
    for page in ("NextToken", "Marker", "nextLink", "nextPageToken"):
        partial = cloud("aws-ebs", {"Volumes": [row], page: "SENTINEL"}, failed="cloud-aws-ebs:fixture")
        assert len(partial["findings"]) == 1
    run("cloud", "aws-ebs", "export.json", "--fail-on", "medium", code=1, failed="cloud-aws-ebs:fixture")
    Path("alias").symlink_to("export.json")
    run("cloud", "aws-ebs", "alias", failed="cloud-aws-ebs:fixture")
    Path("export.json").write_text("{")
    run("cloud", "aws-ebs", "export.json", failed="cloud-aws-ebs:fixture")
    print("Cloud: six resource families, 12 paired controls, partial coverage and identity checks")


def provenance():
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True)

    def sign(body):
        statement.write_bytes(body)
        openssl("dgst", "-sha256", "-sign", "private.pem", "-out", "sig", "statement")

    def verify(*rules, builder="SENTINEL", incomplete=False, **env):
        doc = run("verify", "artifact", "--key", "public.pem", "--signature", "sig",
                  "--statement", "statement", "--builder", builder, code=int(bool(rules) or incomplete),
                  failed="provenance:fixture" if incomplete else None, **env)
        assert [f["rule_id"] for f in doc["findings"]] == ["provenance-" + r for r in rules]

    openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", "private.pem")
    openssl("pkey", "-in", "private.pem", "-pubout", "-out", "public.pem")
    artifact = Path("artifact")
    artifact.write_bytes(b"SENTINEL")
    statement = Path("statement")
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    data = {"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{"digest": {"sha256": "0" * 64}}, {"digest": {"sha256": digest}}],
            "predicate": {"runDetails": {"builder": {"id": "SENTINEL"}},
                          "buildDefinition": {"buildType": "https://example.invalid/build"}}}
    original = json.dumps(data).encode()
    sign(original)
    verify()
    verify("builder", builder="other")
    artifact.write_bytes(b"different")
    verify("digest")
    verify("builder", "digest", builder="other")
    statement.write_bytes(original + b" ")
    verify("signature")
    for body in [b"{}", original.replace(b"provenance/v1", b"provenance/v0"),
                 original.replace(b'"id":', b'"id":"OTHER","id":')]:
        sign(body)
        verify(incomplete=True)
    sign(original)
    verify(incomplete=True, OPENSSL_BIN="/missing")
    artifact.unlink()
    artifact.symlink_to("statement")
    verify(incomplete=True)
    print("Provenance: signed statement, changed artifact, wrong builder, tampering and missing evidence")


with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    exports()
    provenance()
