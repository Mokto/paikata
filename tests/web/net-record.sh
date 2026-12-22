#!/bin/sh
# Record ZAP's HttpSender against raw network scenarios (tests/web/sites/net-*).
# Usage: tests/web/net-record.sh IMAGE [NAME...]
# Writes tests/web/expected/<name>/{requests.jsonl,zap.jsonl}: the raw requests net-server.py
# received and, per scenario, what ZAP held after sending (net-probe.js).
set -eu
image=$1
shift
here=$(cd "$(dirname "$0")" && pwd)
python=${TEST_PYTHON:-/tmp/paikata-stream-io.KLQvT4WW/python}
[ $# -gt 0 ] || set -- $(cd "$here/sites" && ls -d net-*)
for name in "$@"; do
    out=$here/expected/$name
    mkdir -p "$out" && chmod 777 "$out" && rm -f "$out/requests.jsonl" "$out/zap.jsonl"
    docker run --rm --network none --tmpfs /tmp:rw,exec,nosuid,nodev \
        -v "$here/sites/$name:/site:ro" -v "$here:/harness:ro" -v "$out:/out" -v "$python:/test-python:ro" \
        --entrypoint sh "$image" -c '
            /test-python/bin/python3 /harness/net-server.py /site 8082 /out/requests.jsonl &
            cd /tmp && zap.sh -cmd -silent -notel -dir /tmp/home -script /harness/net-probe.js 2>&1 |
                sed -n "s/^ORACLE //p" > /out/zap.jsonl'
    echo "$name: $(wc -l < "$out/zap.jsonl") scenarios, $(wc -l < "$out/requests.jsonl") requests"
done
