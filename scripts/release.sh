#!/usr/bin/env bash
# release.sh — push this repository's modules so they are actually installable.
#
#   ./scripts/release.sh v0.2.2            dry run; prints what it would push
#   ./scripts/release.sh v0.2.2 --push     create the tags and push them
#
# Order matters. The consistency check runs first because the module proxy
# caches a version permanently: a bad tag cannot be withdrawn, only retracted.

set -euo pipefail

readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly VERSION="${1:-}"
readonly DO_PUSH="${2:-}"

# The modules that are published. Examples and samples are illustrations and
# are never tagged; a reader gets them by cloning.
readonly PUBLISHED=(jip vault kernel agentkit console signal-bridge monitor room-agent room-view)

if [ -z "$VERSION" ]; then
    echo "usage: $0 <version> [--push]     e.g. $0 v0.2.2 --push" >&2
    exit 2
fi

cd "$ROOT"

echo "==> checking go.mod consistency against $VERSION"
./scripts/check-publishable.sh consistency "$VERSION"

echo "==> building, vetting and testing every module"
for m in "${PUBLISHED[@]}"; do
    (cd "$m" && go build ./... && go vet ./... && go test ./... >/dev/null)
    printf '    ok %s\n' "$m"
done

commit="$(git rev-parse HEAD)"
echo "==> tagging at $commit"

if [ "$DO_PUSH" != "--push" ]; then
    echo "    (dry run — re-run with --push to create and push)"
    for m in "${PUBLISHED[@]}"; do printf '    would tag %s/%s\n' "$m" "$VERSION"; done
    printf '    would tag %s   (the release tag)\n' "$VERSION"
    exit 0
fi

tags=()
for m in "${PUBLISHED[@]}"; do
    git tag -a "$m/$VERSION" "$commit" -m "publish $m at $VERSION"
    tags+=("$m/$VERSION")
done
# The bare tag marks the release. It publishes no module on its own, because
# the repository root has no go.mod; the path-prefixed tags above do that.
git tag -a "$VERSION" "$commit" -m "J3nna Mesh $VERSION"
tags+=("$VERSION")

git push origin "${tags[@]}"

echo "==> verifying every module resolves as a stranger gets it"
./scripts/check-publishable.sh resolve "$VERSION"

echo "==> $VERSION published."
