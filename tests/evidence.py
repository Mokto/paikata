"""Exercise cloud exports and detached signatures offline. Run inside the scanner image."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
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
    assert all(value not in output for value in (b"SENTINEL", b"9007199254740991", b"192.0.2.1", b"2001:db8::"))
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
    for purge in ({}, {"enablePurgeProtection": None}):
        vault = {"id": "SENTINEL", "properties": {"enableRbacAuthorization": True, **purge}}
        doc = cloud("azure-vault", {"value": [vault]})
        assert doc["cloud"]["checks"] == 2
        assert [f["rule_id"] for f in doc["findings"]] == ["azure-vault-purge"]
    doc = cloud("azure-vault", {"value": [{"id": "SENTINEL", "properties": {"enablePurgeProtection": True}}]},
                failed="cloud-azure-vault:fixture")
    assert doc["cloud"]["checks"] == 1 and not doc["findings"]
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
    private = {"ipv4": None, "ipv6": None}
    ipv4 = {"ip": "192.0.2.1", "dns_ptr": "SENTINEL"}
    ipv6 = {"ip": "2001:db8::/64"}
    server = {"public_net": private, "backup_window": "22-02"}
    balancer = {"public_net": {"enabled": False}, "services": [{"protocol": "http", "listen_port": 80}]}
    for kind, field, good, bad, evidence in [
        ("hetzner-server", "servers", server,
         {"public_net": {"ipv4": ipv4, "ipv6": ipv6}, "backup_window": None},
         {"deletion": "/protection/delete is false.", "rebuild": "/protection/rebuild is false.",
          "backups": "/backup_window is null (automatic backups disabled).",
          "public-address": "/public_net is configured with Primary IPv4 and IPv6 addresses."}),
        ("hetzner-volume", "volumes", {}, {}, {"deletion": "/protection/delete is false."}),
        ("hetzner-load-balancer", "load_balancers", balancer, balancer | {"public_net": {"enabled": True}},
         {"deletion": "/protection/delete is false.", "public-interface": "/public_net/enabled is true.",
          "public-http": "/services/0/protocol is http while public_net.enabled is true."}),
    ]:
        settings = {"delete": True} | ({"rebuild": True} if field == "servers" else {})
        good = dict(good, id=1, protection=settings)
        bad = dict(bad, id=9007199254740991, name="SENTINEL", protection=dict.fromkeys(settings, False))
        meta = {"pagination": page}
        doc = cloud(kind, {field: [good, bad], "meta": meta})
        assert doc["cloud"] == {"kind": kind, "resources": 2, "checks": 2 * len(evidence)}
        assert [f["rule_id"] for f in doc["findings"]] == [f"{kind}-{suffix}" for suffix in evidence]
        for finding, detail in zip(doc["findings"], evidence.values(), strict=True):
            assert finding["detail"].startswith(f"/{field}/1{detail}") and finding["severity"] == "MEDIUM"
        count = len(evidence)
        pair = cloud(kind, {field: [bad, bad | {"id": 1}], "meta": meta})["findings"]
        assert len({f["fingerprint"] for f in pair}) == 2 * count
        assert len({f["issue_id"] for f in pair}) == count
        assert [f["fingerprint"] for f in pair[:count]] == [f["fingerprint"] for f in doc["findings"]]
        duplicate = cloud(kind, {field: [bad, bad], "meta": meta}, failed=f"cloud-{kind}:fixture")
        assert duplicate["findings"] == pair[:count]

    scope = "cloud-hetzner-server:fixture"
    rows = [dict(server, id=1, protection={"delete": False, "rebuild": True})]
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
        doc = cloud("hetzner-server", {"servers": [rows[0] | {"protection": protection}],
                                      "meta": {"pagination": page}}, failed=scope)
        assert doc["cloud"]["checks"] == 3 and doc["findings"] == expected
    for invalid in [None, "1", True, 0, -1, 1.5, 9007199254740992]:
        doc = cloud("hetzner-server", {"servers": [rows[0] | {"id": invalid}],
                                      "meta": {"pagination": page}}, failed=scope)
        assert doc["cloud"]["resources"] == 0 and not doc["findings"]

    def check(field, kind, row, checks, rules, partial=False):
        doc = cloud(kind, {field: [dict(row, id=1)], "meta": {"pagination": page}},
                    failed=f"cloud-{kind}:fixture" if partial else None)
        assert doc["cloud"] == {"kind": kind, "resources": 1, "checks": checks}
        assert [f["rule_id"] for f in doc["findings"]] == [f"{kind}-{rule}" for rule in rules]
        return doc["findings"]

    def check_server(row, checks, *rules, partial=False):
        return check("servers", "hetzner-server", row | {"protection": rows[0]["protection"]},
                     checks, ("deletion", *rules), partial)

    for window in [{}, *({"backup_window": v} for v in [True, "", "SENTINEL", "22-25", "2-06"])]:
        assert check_server({"public_net": private} | window, 3, partial=True) == expected
    for network in [{}, *({"public_net": n} for n in [None, "SENTINEL", {"ipv6": None},
                    {"ipv4": None}, private | {"ipv4": {"ip": "SENTINEL"}},
                    private | {"ipv6": {"ip": "2001:db8::/129"}}])]:
        assert check_server({"backup_window": "02-06"} | network, 3, partial=True) == expected
    for family, address in [("ipv4", ipv4), ("ipv6", ipv6)]:
        configured = {"public_net": private | {family: address}, "backup_window": "22-02"}
        full = check_server(configured, 4, "public-address")
        assert check_server(configured | {"public_net": {family: address}}, 4,
                            "public-address", partial=True) == full

    def check_balancer(row, checks, *rules, partial=False):
        return check("load_balancers", "hetzner-load-balancer", row | {"protection": {"delete": True}},
                     checks, rules, partial)

    for public in [{}, {"public_net": {}}, {"public_net": {"enabled": "true"}}]:
        check_balancer({"services": balancer["services"]} | public, 1, partial=True)
    public = {"public_net": {"enabled": True}}
    for services in [[], [{"protocol": "https", "http": {"redirect_http": True}}, {"protocol": "tcp"}]]:
        check_balancer(public | {"services": services}, 3, "public-interface")
    for settings in [{}, *({"services": v} for v in [None, {}, [{}], [{"protocol": False}],
                     [{"protocol": "SENTINEL"}]])]:
        check_balancer(public | settings, 2, "public-interface", partial=True)
    public_http = public | {"services": balancer["services"]}
    full = check_balancer(public_http, 3, "public-interface", "public-http")
    assert check_balancer(public | {"services": [*balancer["services"], {}, {"protocol": "http", "listen_port": 8080}]},
                          3, "public-interface", "public-http", partial=True) == full
    moved = check_balancer(public | {"services": [{"protocol": "https"}, *balancer["services"]]},
                           3, "public-interface", "public-http")
    assert moved[-1] == full[-1] | {
        k: full[-1][k].replace("/services/0/", "/services/1/") for k in ("detail", "remediation")
    }
    print("Hetzner Cloud: eight paired controls, numeric identities, partial settings and pagination")


def provenance():
    reference = shutil.which("openssl") or "/test-python/bin/openssl"

    def openssl(*args):
        subprocess.run([reference, *args], check=True, capture_output=True)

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
    Path("paikata").symlink_to(Path(shutil.which("paikata")).resolve())
    native = {"PATH": str(Path.cwd())}
    verify(**native)
    public = Path("public.pem").read_bytes()
    Path("public.pem").write_bytes(public.replace(b"\n", b"\r\n"))
    verify(**native)
    Path("public.pem").write_bytes(b"\xef\xbb\xbf" + public)
    verify(**native)
    for unusable in (public + public, b"text " + public, public[:100], b"", Path("private.pem").read_bytes()):
        Path("public.pem").write_bytes(unusable)
        verify(incomplete=True, **native)
    for form, encoding in [("-pubout", "DER"), ("-RSAPublicKey_out", "DER"), ("-RSAPublicKey_out", "PEM")]:
        openssl("rsa", "-in", "private.pem", form, "-outform", encoding, "-out", "public.pem")
        verify(**native)
        verify(OPENSSL_BIN=reference)
    Path("public.pem").write_bytes(public)
    verify(OPENSSL_BIN=reference)
    verify(incomplete=True, OPENSSL_BIN="/missing")
    verify("builder", builder="other")
    artifact.write_bytes(b"different")
    verify("digest")
    verify("builder", "digest", builder="other")
    statement.write_bytes(original + b" ")
    verify("signature", **native)
    verify("signature", OPENSSL_BIN=reference)
    Path("sig").write_bytes(b"")
    verify(incomplete=True, **native)
    for body in [b"{}", original.replace(b"provenance/v1", b"provenance/v0"),
                 original.replace(b'"id":', b'"id":"OTHER","id":')]:
        sign(body)
        verify(incomplete=True)
    artifact.write_bytes(b"SENTINEL")
    curves = ["P-224", "P-256", "P-384", "P-521", "secp256k1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"]
    pss = "rsa_keygen_bits:2048 rsa_pss_keygen_md:sha256 rsa_pss_keygen_mgf1_md:sha256 rsa_pss_keygen_saltlen:20"
    openssl("genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", "dsa_paramgen_bits:1024", "-out", "dsa")
    for algorithm, options in [("RSA", "rsa_keygen_bits:1024"), ("RSA-PSS", "rsa_keygen_bits:2048"), ("RSA-PSS", pss),
                               ("DSA", ""), *(("EC", "ec_paramgen_curve:" + curve) for curve in curves)]:
        source = ["-paramfile", "dsa"] if algorithm == "DSA" else ["-algorithm", algorithm]
        openssl("genpkey", *source, *(arg for option in options.split() for arg in ("-pkeyopt", option)),
                "-out", "private.pem")
        openssl("pkey", "-in", "private.pem", "-pubout", "-out", "public.pem")
        sign(original)
        verify(**native)
        verify(OPENSSL_BIN=reference)
        statement.write_bytes(original + b" ")
        verify("signature", **native)
        verify("signature", OPENSSL_BIN=reference)
        statement.write_bytes(original)
        if not algorithm.startswith("RSA"):
            Path("sig").write_bytes(b"garbage")
            verify(incomplete=True, **native)
            verify(incomplete=True, OPENSSL_BIN=reference)
    # AWS-LC has no such curve, so the check is incomplete rather than failed.
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp160r1", "-out", "private.pem")
    openssl("pkey", "-in", "private.pem", "-pubout", "-out", "public.pem")
    sign(original)
    verify(incomplete=True, **native)
    verify(OPENSSL_BIN=reference)
    artifact.unlink()
    artifact.symlink_to("statement")
    verify(incomplete=True)
    print("Provenance: signed statement, changed artifact, wrong builder, tampering and missing evidence")


with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    exports()
    hetzner()
    provenance()
