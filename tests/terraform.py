"""Check the Terraform matrix against both checksum-verified Trivy policy modules."""

import csv
import hashlib
import io
import os
import re
import subprocess
import tarfile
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
        if status in {"native", "fallback-only", "unsupported"}:
            status = "active"
        expected[row["id"]] = (row["provider"], row["service"], row["severity"], row["check"], status)

for key in ("PINNED_CHECKS", "LATEST_CHECKS"):
    observed = inventory(Path(os.environ[key]).parent)
    changed = sorted(k for k in observed.keys() | expected.keys() if observed.get(k) != expected.get(k))
    if changed:
        raise SystemExit(f"{key} Terraform inventory drift: {', '.join(changed)}")
    print(f"{key}: {len(observed)} Terraform catalog entries matched")

examples = {
    "aws": ("terraform-aws-modules/terraform-aws-s3-bucket",
             "65413ddedcd584e8e7601bc72792a827ec773c23",
             "3bb2a08717cbe345e71d67bc77ee1bfa9aa72ed73c2dc4ae3888e6d3c63b0efa"),
    "azure": ("Azure/terraform-azurerm-vnet",
               "042b225e3d7e2e26cea6633eeacc6b022420815e",
               "87e61d9f6c0397f3adb556301f13af7e36d420912dc69c543fbaf67e6d8c65f4"),
    "gcp": ("terraform-google-modules/terraform-google-cloud-storage",
             "c7effc0be0f4de78ae45d8d9d426f8478cc397ca",
             "4038d71535a0aea64d91588f06fdfeae8eba89fa447996b93b8cb2059c68c632"),
    "credentials": ("hashicorp-education/learn-terraform-dynamic-credentials",
                     "d4051bd2bbebf6ef8f9eb8e8d84d696261aaf768",
                     "75e30ada3f9319071e1d4a5523630667f2d0f1b7a9ae25598491a8c67257c432"),
    "dependencies": ("hashicorp-education/learn-terraform-dependencies",
                      "436091a824458d9a280e1c3aa9bb23fc53a78874",
                      "d7d4044dbc1330ccc1b8c8c379186d644b3c61b6a1797f555062b512d647736c"),
    "expressions": ("hashicorp-education/learn-terraform-expressions",
                     "824d07a1bb99d31f2b3a4408709609619bf47ac6",
                     "4bef6e30c1e0f997649208de25cecfdfee9df620a2ac52e5fa82eaf5709cbadd"),
}


def prepare_examples(directory):
    directory.mkdir()
    for name, (project, revision, digest) in examples.items():
        url = f"https://codeload.github.com/{project}/tar.gz/{revision}"
        data = subprocess.check_output(["curl", "--proto", "=https", "-fsSL", "--retry", "3",
                                        "--max-time", "60", "--max-filesize", "8388608", url])
        if hashlib.sha256(data).hexdigest() != digest:
            raise SystemExit(f"{name} Terraform snapshot checksum mismatch")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            remaining = 8 << 20
            for index, member in enumerate(archive):
                path = Path(member.name)
                if index >= 5000 or path.is_absolute() or ".." in path.parts or not (member.isdir() or member.isfile()):
                    raise SystemExit(f"{name} unsafe archive")
                if not member.isfile() or path.suffix not in {".tf", ".tofu", ".tfvars"}:
                    continue
                remaining -= member.size
                if remaining < 0 or member.size > 1 << 20 or len(path.parts) < 2:
                    raise SystemExit(f"{name} invalid Terraform input")
                target = directory / name / Path(*path.parts[1:])
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as out:
                    out.write(archive.extractfile(member).read())


if root := os.environ.get("TERRAFORM_EXAMPLES"):
    prepare_examples(Path(root))
