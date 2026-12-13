"""Repack a complete, idle OSV cache for read-only offline workers."""

import argparse
import json
import struct
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_STORED, ZipFile, ZipInfo


def keys(data):
    for affected in json.loads(data).get("affected", []):
        name = affected.get("package", {}).get("name", "")
        if not name or not name.isascii():
            yield bytes(8)
        else:
            normalized = name.lower().encode().translate(None, b"-_.")
            yield sha256(normalized).digest()[:8]


def prepare(source, destination):
    if destination.exists():
        raise FileExistsError(destination)
    catalogs = sorted((source / "osv-scalibr").iterdir())
    if not catalogs:
        raise ValueError("No cached ecosystems")
    with TemporaryDirectory(dir=destination.parent) as tmp:
        for directory in catalogs:
            target = Path(tmp) / "osv-scalibr" / directory.name / "all.zip"
            target.parent.mkdir(parents=True)
            with ZipFile(directory / "all.zip") as src, ZipFile(target, "x") as out:
                entries = src.infolist()
                if not any(item.filename.endswith(".json") for item in entries):
                    raise ValueError(f"No advisories in {directory.name}")
                rows = []
                for item in entries:
                    data = src.read(item)
                    out.writestr(ZipInfo(item.filename), data, compress_type=ZIP_STORED)
                    if item.filename.endswith(".json"):
                        offset = out.fp.tell() - len(data)
                        record = struct.pack("<QI", offset, len(data)) + sha256(data).digest()[:12]
                        rows.extend(key + record for key in set(keys(data)))
                index = b"".join(sorted(rows))
                target.with_suffix(".idx").write_bytes(index)
                out.comment = b"paikata-v1:" + sha256(index).hexdigest().encode()
            print(f"{directory.name}: {len(entries)} entries", flush=True)
        (Path(tmp) / "osv-scalibr" / "paikata-v1").touch()
        Path(tmp).rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    prepare(args.source, args.destination)
