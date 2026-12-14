"""Check the Terraform matrix against both checksum-verified Trivy policy modules."""

import csv
import os
import re
from pathlib import Path


def inventory(root):
    policies = {}
    for path in sorted((root / "cloud").rglob("*.rego")):
        if path.name.endswith("_test.rego"):
            continue
        assert not path.is_symlink() and path.stat().st_size <= 1 << 20
        source = path.read_text()
        fields = dict(re.findall(r"^#   (id|severity|provider): (\S+)$", source, re.M))
        key = fields["id"]
        assert re.fullmatch(r"[A-Z]+-\d{4}", key) and key not in policies
        status = "active"
        if "#   deprecated: true" in source:
            status = "deprecated"
        elif "#   frameworks:" in source and "#     default:" not in source:
            status = "disabled"
        policies[key] = (fields["provider"], path.parent.name, fields["severity"], path.stem, status)
    return policies


expected = {}
with open("tests/terraform.tsv") as matrix:
    for row in csv.DictReader(matrix, delimiter="\t"):
        status = row["coverage"]
        if status in {"native", "adapter-blocked", "fallback-only", "unsupported"}:
            status = "active"
        expected[row["id"]] = (row["provider"], row["service"], row["severity"], row["check"], status)

for key in ("PINNED_CHECKS", "LATEST_CHECKS"):
    observed = inventory(Path(os.environ[key]).parent)
    changed = sorted(k for k in observed.keys() | expected.keys() if observed.get(k) != expected.get(k))
    if changed:
        raise SystemExit(f"{key} Terraform inventory drift: {', '.join(changed)}")
    print(f"{key}: {len(observed)} Terraform catalog entries matched")
