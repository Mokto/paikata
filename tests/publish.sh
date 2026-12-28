#!/usr/bin/env bash
set -euo pipefail

cargo metadata --locked --offline --no-deps --format-version 1 |
    jq -e --slurpfile config release-please-config.json --slurpfile manifest .release-please-manifest.json '
        .workspace_root as $root |
        (.packages[] | select(.manifest_path == $root + "/Cargo.toml")) as $crate |
        $config[0].packages["."] as $release |
        $release["release-type"] == "rust" and
        $release["package-name"] == $crate.name and
        $manifest[0]["."] == $crate.version and
        ([.packages[].version] | unique) == [$crate.version] and
        $config[0]["include-component-in-tag"] == false
    ' >/dev/null

for parser in $(sed -n 's/^\(tree-sitter[a-z-]*\) = .*/\1/p' engine/Cargo.toml); do
    [ "$parser" = tree-sitter-kt ] && parser=tree-sitter-kotlin
    grep -q "^COPY .*LICENSE /usr/share/doc/$parser/copyright$" Dockerfile ||
        { echo "the image has no licence for $parser" >&2; exit 1; }
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

root="$tmp/root"
mkdir -p "$root/usr/lib/jvm/bin" "$root/zap" "$root/opt"
printf metadata > "$root/opt/java"
footprint() {
    COPYFILE_DISABLE=1 tar -C "$root" -cf - . | python3 tests/runtime-footprint.py "$@" > "$tmp/footprint"
}
reject_java() {
    if footprint --require-java-free 2> "$tmp/error"; then exit 1; fi
    grep -Fxq 'Java or ZAP runtime artifacts remain in the image' "$tmp/error"
}
footprint --require-java-free
grep -Fxq "Executables: \`java\`: 0, \`zap.sh\`: 0. Libraries: \`libjvm.so\`: 0." "$tmp/footprint"
mkdir -p "$root/opt/lib"
for path in opt/app.JAR opt/plugin.zap opt/runtime.jmod opt/Main.class opt/classes.jsa \
    opt/lib/modules opt/lib/libjli.so opt/lib/libjvm.so usr/lib/jvm/release zap/metadata; do
    printf data > "$root/$path"
    reject_java
    rm "$root/$path"
done
ln -s usr/lib/jvm/bin/java "$root/java"
reject_java
printf java > "$root/usr/lib/jvm/bin/java"
printf jvm > "$root/opt/libjvm.so"
printf shell > "$root/zap/zap.sh"
chmod +x "$root/usr/lib/jvm/bin/java" "$root/zap/zap.sh"
reject_java
footprint
diff -u - "$tmp/footprint" <<'EXPECTED'
| Installed files | Bytes |
| --- | ---: |
| All regular files | 20 |
| `/usr/lib/jvm` | 4 |
| `/zap` | 5 |

Executables: `java`: 1, `zap.sh`: 1. Libraries: `libjvm.so`: 1.
Links named `java`, `zap.sh` or `libjvm.so`: 1.
Java and ZAP paths: `.jar`: 0, `.zap`: 0, `.jmod`: 0, `.class`: 0, `.jsa`: 0, `/lib/modules`: 0, `/libjli.so`: 0.
EXPECTED

export IMAGE=ghcr.io/example/scanner GITHUB_REPOSITORY=example/scanner
export GITHUB_OUTPUT="$tmp/output" GITHUB_STEP_SUMMARY="$tmp/summary"
export GITHUB_SHA=0123456789012345678901234567890123456789
AMD64=sha256:$(printf 'a%.0s' {1..64})
ARM64=sha256:$(printf 'b%.0s' {1..64})
index=sha256:$(printf 'c%.0s' {1..64})
export AMD64 ARM64 index SIGNED_DIGEST=$index RUNNER_TEMP=$tmp
export GITHUB_REF_NAME=v1.2.3
export tmp

docker() {
    case "$3" in
        inspect)
            if [[ -f $tmp/${4##*:} ]]; then
                cat "$tmp/${4##*:}"
            else
                echo "ERROR: $4: ${error:-not found}" >&2
                return 1
            fi ;;
        create)
            echo "$*" >> "$tmp/writes"
            if [[ $4 == --metadata-file ]]; then
                jq -n --arg digest "$index" '{"containerimage.descriptor":{digest:$digest}}' > "$5"
            else
                echo "$index" > "$tmp/${5##*:}"
            fi ;;
        *) return 1 ;;
    esac
}
gh() {
    case "$1" in
        attestation) [[ $3 == "oci://$IMAGE@$index" && $* == *"--source-digest $GITHUB_SHA"* && -z ${unsigned:-} ]] ;;
        *) return 1 ;;
    esac
}
export -f docker gh

reject() {
    if bash scripts/publish.sh "$1" 2>/dev/null; then exit 1; fi
}

reject release
error=unauthorized reject index
bash scripts/publish.sh index
grep -Fq "$IMAGE@$AMD64 $IMAGE@$ARM64" "$tmp/writes"
grep -Fxq "digest=$index" "$GITHUB_OUTPUT"
: > "$tmp/writes"
unsigned=1 reject commit
[[ ! -s $tmp/writes ]]
bash scripts/publish.sh commit
grep -Fq "$IMAGE:sha-$GITHUB_SHA $IMAGE@$index" "$tmp/writes"
: > "$tmp/writes"
bash scripts/publish.sh index
SIGNED_DIGEST=$AMD64 reject commit
GITHUB_REF_NAME=v01.2.3 reject release
echo "$ARM64" > "$tmp/1.2.3"
reject release
[[ ! -s $tmp/writes ]]
rm "$tmp/1.2.3"
bash scripts/publish.sh commit
bash scripts/publish.sh release
grep -Fq "$IMAGE:v1.2.3 -t $IMAGE:1.2.3 $IMAGE@$index" "$tmp/writes"
! grep -Fq "$IMAGE:latest" "$tmp/writes" || exit 1
