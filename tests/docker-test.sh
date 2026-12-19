#!/bin/sh
set -eu
python=$(mktemp -d)
trap 'rm -rf "$python"' EXIT
chmod 755 "$python"
docker build --target test-python --output "type=local,dest=$python" "$(dirname "$0")/.." >&2
docker run --rm -v "$python:/test-python:ro" --entrypoint /test-python/bin/python3 "$@"
