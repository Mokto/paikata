"""Measure Scala grammar acceptance on pinned Maven Central source archives."""

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.request
import zipfile


SOURCES = [
    ("scala-library", "2.13.16", "c02edc324e7db59c52115214a6ef36e2d78d0a50dff635eda4dcee5502b1dea5"),
    ("scala-compiler", "2.13.16", "e922dc2f97d545fdc083f2fcf2915eb00c7647f3770b95489de0bc9ef7b54a3e"),
    ("scala3-library_3", "3.3.6", "89343fda46af260e3c1f0e150d306dc01db1e9b85d0197011d3b8fb32a661454"),
    ("scala3-compiler_3", "3.3.6", "12e193a44e958573b7e28269a55df57bbd5dc886283a505e7375c4afcdcb488e"),
]


REJECTIONS = {
    "scala-compiler": {
        "scala/tools/nsc/doc/base/CommentFactoryBase.scala": {
            "reason": "syntax", "line": 498, "byte_column": 29,
        },
    },
}


def measure(binary, name, version, digest):
    url = f"https://repo.maven.apache.org/maven2/org/scala-lang/{name}/{version}/{name}-{version}-sources.jar"
    with urllib.request.urlopen(url, timeout=30) as response:
        data = response.read(16 << 20)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"{name}: unexpected archive digest")
    with tempfile.TemporaryDirectory() as directory, zipfile.ZipFile(io.BytesIO(data)) as archive:
        sources = {}
        for entry in archive.infolist():
            if entry.filename.endswith(".scala"):
                filename = f"{len(sources)}.scala"
                sources[filename] = entry.filename
                Path(directory, filename).write_bytes(archive.read(entry))
        proc = subprocess.run([binary, "scala-syntax", directory, "--offline"],
                              stdout=subprocess.PIPE, timeout=90)
    result = json.loads(proc.stdout)
    accepted, rejected = result["accepted"], result["rejected"]
    assert proc.returncode == int(rejected != 0) and not result["unchecked"], name
    assert accepted + rejected == len(sources) and len(result["diagnostics"]) == rejected, name
    print(f"{name} {version}: {accepted}/{len(sources)} accepted ({accepted / len(sources):.2%})", flush=True)
    actual = {sources[key]: issue for key, issue in result["diagnostics"].items()}
    assert actual == REJECTIONS.get(name, {}), (name, actual)


if __name__ == "__main__":
    for source in SOURCES:
        measure(sys.argv[1], *source)
