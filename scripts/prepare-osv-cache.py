"""Repack a complete, idle OSV cache for read-only offline workers."""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_STORED, ZipFile, ZipInfo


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
                for item in entries:
                    out.writestr(ZipInfo(item.filename), src.read(item), compress_type=ZIP_STORED)
            print(f"{directory.name}: {len(entries)} entries", flush=True)
        Path(tmp).rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    prepare(args.source, args.destination)
