#!/bin/sh
# Record what the pinned ZAP baseline reports for fixture sites.
# Usage: tests/web/oracle.sh IMAGE OUT SITES_DIR [NAME...]
# Writes OUT/<name>/{requests.jsonl,zap.json,findings.json,findings.sarif,oracle.log}.
set -eu
image=$1 out=$2 sites=$(cd "$3" && pwd)
shift 3
[ $# -gt 0 ] || set -- $(ls "$sites")
mkdir -p "$out"
out=$(cd "$out" && pwd) here=$(cd "$(dirname "$0")" && pwd)
python=${TEST_PYTHON:-/tmp/paikata-stream-io.KLQvT4WW/python}
printf '%s\n' "$@" | xargs -P "${JOBS:-6}" -I{} sh -c '
    mkdir -p "$3/$1" && chmod 777 "$3/$1"
    docker run --rm --network none --tmpfs /tmp:rw,exec,nosuid,nodev \
        -v "$4/$1:/site:ro" -v "$5:/harness:ro" -v "$3/$1:/out" -v "$6:/test-python:ro" \
        --entrypoint /test-python/bin/python3 "$2" /harness/record.py > "$3/$1/oracle.log" 2>&1 ||
        { echo "$1 failed"; tail -5 "$3/$1/oracle.log"; exit 1; }
' sh {} "$image" "$out" "$sites" "$here" "$python"
