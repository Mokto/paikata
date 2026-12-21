"""Summarize a flattened Docker filesystem without extracting or running it."""

import argparse
import sys
import tarfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--require-java-free", action="store_true",
                    help="fail if the export contains Java or ZAP runtime artifacts")
args = parser.parse_args()

sizes = {"/usr/lib/jvm": 0, "/zap": 0}
markers = {"java": 0, "libjvm.so": 0, "zap.sh": 0}
artifacts = dict.fromkeys((".jar", ".zap", ".jmod", ".class", ".jsa", "/lib/modules", "/libjli.so"), 0)
links = 0
total = 0
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|", bufsize=1024 * 1024) as archive:
    for entry in archive:
        if not (entry.isfile() or entry.islnk() or entry.issym()):
            continue
        path = "/" + entry.name.removeprefix("./").lstrip("/")
        lower = path.lower()
        for suffix in artifacts:
            if lower.endswith(suffix):
                artifacts[suffix] += 1
        name = path.rsplit("/", 1)[-1]
        if not entry.isfile():
            if name in markers:
                links += 1
            continue
        total += entry.size
        for root in sizes:
            if path.startswith(root + "/"):
                sizes[root] += entry.size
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
print(f"Links named `java`, `zap.sh` or `libjvm.so`: {links}.")
print("Java and ZAP paths: " + ", ".join(f"`{key}`: {count}" for key, count in artifacts.items()) + ".")

if args.require_java_free and (links or any(sizes.values()) or any(markers.values()) or any(artifacts.values())):
    sys.exit("Java or ZAP runtime artifacts remain in the image")
