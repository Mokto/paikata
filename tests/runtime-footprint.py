"""Summarize a flattened Docker filesystem without extracting or running it."""

import sys
import tarfile

sizes = {"/usr/lib/jvm": 0, "/zap": 0}
markers = {"java": 0, "libjvm.so": 0, "zap.sh": 0}
total = 0
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|", bufsize=1024 * 1024) as archive:
    for entry in archive:
        if not entry.isfile():
            continue
        total += entry.size
        path = "/" + entry.name.removeprefix("./").lstrip("/")
        for root in sizes:
            if path.startswith(root + "/"):
                sizes[root] += entry.size
        name = path.rsplit("/", 1)[-1]
        if name in markers and (name == "libjvm.so" or entry.mode & 0o111):
            markers[name] += 1

if not total:
    sys.exit("No regular file payload in image export")

print("| Installed files | Bytes |")
print("| --- | ---: |")
print(f"| All regular files | {total:,} |")
for root, size in sizes.items():
    print(f"| `{root}` | {size:,} |")
print(f"\nExecutables: `java`: {markers['java']}, `zap.sh`: {markers['zap.sh']}. "
      f"Libraries: `libjvm.so`: {markers['libjvm.so']}.")
