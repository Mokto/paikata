#!/usr/bin/env bash
set -euo pipefail

commit="$IMAGE:sha-$GITHUB_SHA"

digest() {
    local value
    value=$(docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}' 2>&1) || {
        if [[ $value == "ERROR: $1: not found" ]]; then return 0; fi
        echo "$value" >&2
        return 1
    }
    [[ $value =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
    echo "$value"
}

sha=$(digest "$commit")
if [[ $1 == index ]]; then
    if [[ -z $sha ]]; then
        [[ $AMD64 =~ ^sha256:[0-9a-f]{64}$ && $ARM64 =~ ^sha256:[0-9a-f]{64}$ && $AMD64 != "$ARM64" ]]
        docker buildx imagetools create --metadata-file "$RUNNER_TEMP/index.json" \
            -t "$IMAGE:candidate" "$IMAGE@$AMD64" "$IMAGE@$ARM64"
        sha=$(jq -er '."containerimage.descriptor".digest' "$RUNNER_TEMP/index.json")
        [[ $sha =~ ^sha256:[0-9a-f]{64}$ ]]
        echo "created=true" >> "$GITHUB_OUTPUT"
    fi
    echo "digest=$sha" >> "$GITHUB_OUTPUT"
    exit 0
fi

if [[ $1 == latest ]]; then
    [[ -z $sha || $sha == "$SIGNED_DIGEST" ]] || { echo "Refusing to move $commit" >&2; exit 1; }
    sha=$SIGNED_DIGEST
elif [[ -z $sha ]]; then
    echo "Wait for the main build of $commit before releasing." >&2
    exit 1
fi
gh attestation verify "oci://$IMAGE@$sha" --repo "$GITHUB_REPOSITORY" \
    --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/ci.yml" \
    --source-ref refs/heads/main --source-digest "$GITHUB_SHA"

case "$1" in
    latest)
        docker buildx imagetools create -t "$commit" "$IMAGE@$sha"
        head=$(gh api "repos/$GITHUB_REPOSITORY/commits/main" --jq .sha)
        if [[ $head != "$GITHUB_SHA" ]]; then exit 0; fi
        docker buildx imagetools create -t "$IMAGE:latest" "$IMAGE@$sha"
        ;;
    release)
        number='(0|[1-9][0-9]*)'
        [[ $GITHUB_REF_NAME =~ ^v$number\.$number\.$number$ ]] || {
            echo "Expected a stable vMAJOR.MINOR.PATCH tag." >&2
            exit 1
        }
        tags=()
        for tag in "$GITHUB_REF_NAME" "${GITHUB_REF_NAME#v}"; do
            current=$(digest "$IMAGE:$tag")
            if [[ -z $current ]]; then
                tags+=(-t "$IMAGE:$tag")
            elif [[ $current != "$sha" ]]; then
                echo "Refusing to move $IMAGE:$tag" >&2
                exit 1
            fi
        done
        if ((${#tags[@]})); then
            docker buildx imagetools create "${tags[@]}" "$IMAGE@$sha"
        fi
        ;;
    *) exit 1 ;;
esac
echo "Pin \`$IMAGE@$sha\` in the hosted worker configuration." >> "$GITHUB_STEP_SUMMARY"
