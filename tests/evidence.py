"""Exercise cloud exports and detached signatures offline. Run inside the scanner image."""

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path


def run(*args, code=0, failed=None, **env):
    result = subprocess.run(["paikata", *args, "--offline", "--target", "fixture", "--metrics",
                             "--out", "out"], capture_output=True, env={**os.environ, **env})
    assert result.returncode == code, (args[0], result.returncode)
    report = Path("out/findings.json").read_bytes()
    sarif = Path("out/findings.sarif").read_bytes()
    metrics = Path("out/metrics.prom").read_bytes()
    output = result.stdout + result.stderr + report + sarif + metrics
    assert b"SENTINEL" not in output and b"9007199254740991" not in output
    doc = json.loads(report)
    sarif_run = json.loads(sarif)["runs"][0]
    assert doc["failed_scopes"] == sarif_run["properties"]["failed_scopes"] == ([failed] if failed else [])
    assert doc.get("cloud") == sarif_run["properties"].get("cloud")
    status = "partial" if failed else "complete"
    assert f'operation="{args[0]}",status="{status}"'.encode() in metrics
    assert len(doc["findings"]) == len(sarif_run["results"])
    for row, item in zip(doc["findings"], sarif_run["results"]):
        assert item["partialFingerprints"]["wipSec/v1"] == row["fingerprint"]
        assert item["properties"]["issue_id"] == row["issue_id"] and row["issue_id"]
        assert row["remediation"] and row["remediation"] == item["properties"]["remediation"]
    return doc


def cloud(kind, data, **kwargs):
    Path("export.json").write_text(json.dumps(data))
    return run("cloud", kind, "export.json", **kwargs)


def exports():
    cases = [
        ("aws-rds", "DBInstances", "DBInstanceArn",
         {"StorageEncrypted": True, "DeletionProtection": True, "PubliclyAccessible": False},
         ["encryption", "deletion", "public-endpoint"]),
        ("aws-ebs", "Volumes", "VolumeId", {"Encrypted": True}, ["encryption"]),
        ("azure-storage", "value", "id",
         {"properties": {"supportsHttpsTrafficOnly": True, "allowSharedKeyAccess": False,
                         "allowBlobPublicAccess": False, "publicNetworkAccess": "Disabled",
                         "networkAcls": {"defaultAction": "Deny"}}},
         ["https", "shared-key", "blob-public", "public-network"]),
        ("azure-vault", "value", "id",
         {"properties": {"enablePurgeProtection": True, "enableRbacAuthorization": True}}, ["purge", "rbac"]),
        ("gcp-bucket", "items", "selfLink",
         {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}, "versioning": {"enabled": True}},
         ["uniform", "versioning"]),
        ("gcp-sql", "items", "selfLink",
         {"settings": {"backupConfiguration": {"enabled": True}, "deletionProtectionEnabled": True,
                       "ipConfiguration": {"ipv4Enabled": False}}},
         ["backups", "deletion", "public-ipv4"]),
    ]

    def invert(obj):
        if isinstance(obj, str):
            return {"Disabled": "Enabled", "Deny": "Allow"}[obj]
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
        for original, moved in zip(doc["findings"], again["findings"], strict=True):
            assert original["fingerprint"] == moved["fingerprint"]
            assert original["issue_id"] == moved["issue_id"]
        partial = cloud(kind, {field: [bad, {}, bad]}, failed=f"cloud-{kind}:fixture")
        assert partial["findings"] == again["findings"]
        page = {"aws-rds": "Marker", "azure-storage": "nextLink", "gcp-sql": "nextPageToken"}.get(kind)
        if page:
            paged = cloud(kind, {field: [bad], page: "SENTINEL"}, failed=f"cloud-{kind}:fixture")
            assert paged["findings"] == again["findings"]
            pair = cloud(kind, {field: [bad, bad | {key: "SENTINEL-b"}]})
            assert len({f["fingerprint"] for f in pair["findings"]}) == 2 * len(suffixes)
            assert len({f["issue_id"] for f in pair["findings"]}) == len(suffixes)

    for complete, network in [
        (True, {"publicNetworkAccess": "Disabled"}),
        (True, {"publicNetworkAccess": "Disabled", "networkAcls": {"defaultAction": "Allow"}}),
        (True, {"publicNetworkAccess": "Enabled", "networkAcls": {"defaultAction": "Deny"}}),
        (False, {}),
        (False, {"publicNetworkAccess": "Enabled"}),
        (False, {"publicNetworkAccess": "SecuredByPerimeter", "networkAcls": {"defaultAction": "Allow"}}),
        (False, {"publicNetworkAccess": "Enabled", "networkAcls": {"defaultAction": "SENTINEL"}}),
    ]:
        props = dict(supportsHttpsTrafficOnly=True, allowSharedKeyAccess=True, allowBlobPublicAccess=False, **network)
        doc = cloud("azure-storage", {"value": [{"id": "SENTINEL", "properties": props}]},
                    failed=None if complete else "cloud-azure-storage:fixture")
        assert doc["cloud"]["checks"] == (4 if complete else 3)
        assert [f["rule_id"] for f in doc["findings"]] == ["azure-storage-shared-key"]
    for config in ({}, {"ipConfiguration": {"ipv4Enabled": "true"}}):
        settings = dict(backupConfiguration={"enabled": True}, deletionProtectionEnabled=True, **config)
        doc = cloud("gcp-sql", {"items": [{"selfLink": "SENTINEL", "settings": settings}]},
                    failed="cloud-gcp-sql:fixture")
        assert doc["cloud"]["checks"] == 2 and not doc["findings"]
    scope = "cloud-aws-rds:fixture"
    for data in ({}, {"DBInstances": []}, {"DBInstances": [None]}, {"DBInstances": [{"DBInstanceArn": 123}]}):
        assert not cloud("aws-rds", data, failed=scope)["findings"]
    instance = dict(DBInstanceArn="SENTINEL", StorageEncrypted=True, DeletionProtection=True)
    for endpoint in ({}, {"PubliclyAccessible": "false"}):
        doc = cloud("aws-rds", {"DBInstances": [instance | endpoint]}, failed=scope)
        assert doc["cloud"]["checks"] == 2 and not doc["findings"]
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
    print("Cloud: six resource families, 15 paired controls, partial coverage and identity checks")


def hetzner():
    page = dict(page=1, per_page=25, previous_page=None, next_page=None, last_page=1, total_entries=2)
    for kind, field, settings in [
        ("hetzner-server", "servers", {"delete": "deletion", "rebuild": "rebuild"}),
        ("hetzner-volume", "volumes", {"delete": "deletion"}),
        ("hetzner-load-balancer", "load_balancers", {"delete": "deletion"}),
    ]:
        good = dict(id=1, protection=dict.fromkeys(settings, True))
        bad = dict(id=9007199254740991, name="SENTINEL", protection=dict.fromkeys(settings, False))
        meta = {"pagination": page}
        doc = cloud(kind, {field: [good, bad], "meta": meta})
        assert doc["cloud"] == {"kind": kind, "resources": 2, "checks": 2 * len(settings)}
        for finding, (setting, suffix) in zip(doc["findings"], settings.items(), strict=True):
            assert finding["rule_id"] == f"{kind}-{suffix}"
            assert finding["detail"].startswith(f"/{field}/1/protection/{setting} is false.")
        pair = cloud(kind, {field: [bad, bad | {"id": 1}], "meta": meta})["findings"]
        assert len({f["fingerprint"] for f in pair}) == 2 * len(settings)
        assert len({f["issue_id"] for f in pair}) == len(settings)
        assert [f["fingerprint"] for f in pair[:len(settings)]] == [f["fingerprint"] for f in doc["findings"]]
        duplicate = cloud(kind, {field: [bad, bad], "meta": meta}, failed=f"cloud-{kind}:fixture")
        assert duplicate["findings"] == pair[:len(settings)]

    scope = "cloud-hetzner-server:fixture"
    rows = [{"id": 1, "protection": {"delete": False, "rebuild": True}}]
    page["total_entries"] = 1
    unknown_totals = dict(page, last_page=None, total_entries=None)
    expected = cloud("hetzner-server", {"servers": rows, "meta": {"pagination": unknown_totals}})["findings"]
    assert [f["rule_id"] for f in expected] == ["hetzner-server-deletion"]
    for pagination in [None, {}, {k: v for k, v in page.items() if k != "next_page"},
                       dict(page, page=2), dict(page, next_page=2), dict(page, previous_page=1),
                       dict(page, last_page=2), dict(page, total_entries=2), dict(page, per_page=0),
                       dict(page, per_page=51), dict(page, total_entries="1")]:
        doc = cloud("hetzner-server", {"servers": rows, "meta": {"pagination": pagination}}, failed=scope)
        assert doc["findings"] == expected
    for protection in [{"delete": False}, {"delete": False, "rebuild": "false"}]:
        doc = cloud("hetzner-server", {"servers": [{"id": 1, "protection": protection}],
                                      "meta": {"pagination": page}}, failed=scope)
        assert doc["cloud"]["checks"] == 1 and doc["findings"] == expected
    for invalid in [None, "1", True, 0, -1, 1.5, 9007199254740992]:
        doc = cloud("hetzner-server", {"servers": [rows[0] | {"id": invalid}],
                                      "meta": {"pagination": page}}, failed=scope)
        assert doc["cloud"]["resources"] == 0 and not doc["findings"]
    print("Hetzner Cloud: four paired controls, numeric identities, partial settings and pagination")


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
    hetzner()
    provenance()
