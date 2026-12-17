"""Score published RustSec fixes against whole source files, without building any crate."""

import hashlib
import io
import sys
import tarfile
from pathlib import Path
from urllib.request import urlopen

from rust_panel import scan


pairs = [
    ("2021-0032", "byte_struct", "src/lib.rs", [415, 436],
     ("0.6.0", "3bde2e17424d6d3042b950f39de519dfd398c2e08adb1402d3fc10232a17564e"),
     ("0.6.1", "33dcff959f58ae723ad7fd3086dfd4c79a10f2f647ac48b69a33c2a9c737e772")),
    ("2022-0022", "hyper", "src/proto/h1/role.rs", [120, 873],
     ("0.14.11", "0b61cf2d1aebcf6e6352c97b81dc2244ca29194be1b276f5d8ad5c6330fffb11"),
     ("0.14.12", "13f67199e765030fa08fe0bd581af683f0d5bc04ea09c2b1102012c5fb90e7fd")),
    ("2020-0026", "linked-hash-map", "src/lib.rs", [1137],
     ("0.5.2", "ae91b68aebc4ddb91978b11a1b02ddd8602a05ec19002801c5666000e05e0f83"),
     ("0.5.3", "8dd5a6d5999d9907cda8ed67bbd137d3af8085216c2ac62de5be860bd41f304a")),
    ("2022-0067", "lzf", "src/compress.rs", [58],
     ("0.3.1", "17e5be0eb77da2184c83107a92e19f0e1881214ac3b4776f8db2823411300d00"),
     ("0.3.2", "1f9674f6652083228a33cf3e8a7b5d47880c40bb9f8e86c18e89b594119e5a83")),
    ("2021-0014", "marc", "src/lib.rs", [110],
     ("1.0.0", "dd7e0164f156f68de85d691b4c9454c7581a72872018d478bbba5c1d650762f8"),
     ("2.0.0", "fe64e04162cf64d8498413d3b89be57ca8ac067d08405097205bc6cec43b054b")),
    ("2018-0018", "smallvec", "lib.rs", [409, 450, 654, 720, 1044],
     ("0.6.12", "533e29e15d0748f28afbaf4ff7cab44d73e483a8e50b38c40bd13b7f3d48f542"),
     ("0.6.13", "f7b0758c52e15a8b5e3691eae6cc559f08eee9406e548a4477ba4e67770a82b6")),
    ("2018-0022", "temporary", "src/lib.rs", [145, 145],
     ("0.6.3", "b634ddc8429dbab3bfa84158c1ffdb6cf5a24f518fb7ab5459b493b2bc791bfc"),
     ("0.6.4", "acd7ed303e9bfb202712600e621300c9dfacfdc4be55735e61bd2f26932892d2")),
]


def source(name, path, version, digest):
    stem = f"{name}-{version}"
    filename = stem + ".crate"
    url = f"https://static.crates.io/crates/{name}/{filename}"
    with ((Path(sys.argv[1]) / filename).open("rb") if len(sys.argv) > 1 else urlopen(url, timeout=30)) as f:
        data = f.read(2 << 20)
    if hashlib.sha256(data).hexdigest() != digest:
        sys.exit(f"Unexpected checksum for {filename}")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        member = archive.getmember(f"{stem}/{path}")
        if not member.isfile() or not 0 < member.size <= 512 << 10:
            sys.exit(f"Unexpected member in {filename}")
        return archive.extractfile(member).read()


for advisory, name, path, sites, before, after in pairs:
    for affected, release in [(True, before), (False, after)]:
        report = scan([source(name, path, *release)])
        label = f"RUSTSEC-{advisory} {name} {release[0]}"
        findings = sorted((r["rule_id"], r["line"]) for r in report["findings"] if r["scope"].startswith("sast:"))
        assert not report["failed_scopes"], label
        expected = []
        if affected:
            rule = "rust-uninitialized-vector" if name == "marc" else "rust-uninitialized-value"
            expected = [(rule, line) for line in sites]
            related = {"hyper": [118, 870], "linked-hash-map": [174]}
            expected.extend(("rust-uninitialized-value", line) for line in related.get(name, []))
            if name == "lzf":
                expected.append(("rust-uninitialized-vector", 48))
        assert findings == sorted(expected), (label, findings)
        print(label, "detected" if affected else "fixed control")
