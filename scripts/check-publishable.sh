#!/usr/bin/env bash
# check-publishable.sh — prove every module in this repository is installable.
#
# This repository is a multi-module Go repository. Go publishes a module that
# lives in a subdirectory ONLY through a path-prefixed tag such as jip/v0.2.2.
# A bare tag (v0.2.2) publishes the module at the repository root, and there is
# no go.mod there, so a bare tag alone publishes nothing at all.
#
# That is not hypothetical. Every module here was unpublishable at v0.2.0 and
# v0.2.1 for exactly that reason, and nobody noticed because every check we ran
# was run from inside this repository, where go.work and replace directives
# make everything resolve.
#
# The module proxy caches a version permanently. A broken version cannot be
# withdrawn, only retracted. So these checks run BEFORE a tag is pushed.
#
# Modes:
#   ./scripts/check-publishable.sh consistency          (default; no network)
#   ./scripts/check-publishable.sh consistency v0.2.2   pin the expected version
#   ./scripts/check-publishable.sh resolve     v0.2.2   after tags are pushed
#
# consistency — every internal require names ONE version, and no module keeps a
#   replace directive pointing at a sibling. A consumer ignores a dependency's
#   replace, so a sibling replace hides a version skew until someone outside
#   this repository tries to build. That is how agentkit shipped requiring
#   jip v0.2.0 while its own source needed symbols that only exist in v0.2.1.
#
# resolve — every module resolves and builds from a clean module cache, as a
#   stranger gets it. Run after pushing tags, before announcing a release.

set -uo pipefail

readonly ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly MODE="${1:-consistency}"
readonly WANT="${2:-}"

fail=0
note() { printf '  %-52s %s\n' "$1" "$2"; }
bad()  { fail=1; printf '  %-52s FAIL — %s\n' "$1" "$2"; }

# Every module directory, in repository order.
mapfile -t mods < <(cd "$ROOT" && find . -name go.mod -not -path './.git/*' \
    | xargs -n1 dirname | sed 's#^\./##' | sort)

check_consistency() {
    echo "check-publishable: consistency over ${#mods[@]} module(s)"
    local versions=()

    for m in "${mods[@]}"; do
        local gomod="$ROOT/$m/go.mod"
        local published=1
        # Examples and samples are illustrations. They are never tagged, so a
        # reader gets them by cloning, and their sibling replaces are how they
        # build against the tree they were cloned with. Both checks below apply
        # to published modules only.
        case "$m" in examples/*|samples/*) published=0 ;; esac

        # For a PUBLISHED module, a replace pointing at a sibling is invisible
        # to consumers and therefore hides a skew.
        if [ "$published" -eq 1 ] && grep -qE '^\s*replace\s+github\.com/J3nnaAI/mesh/' "$gomod"; then
            bad "$m" "keeps a sibling replace; consumers ignore it, so it hides version skew"
        fi

        [ "$published" -eq 0 ] && continue

        while read -r dep ver; do
            [ -z "$ver" ] && continue
            versions+=("$ver")
            if [ -n "$WANT" ] && [ "$ver" != "$WANT" ]; then
                bad "$m -> $dep" "requires $ver, expected $WANT"
            fi
        done < <(grep -oE 'github\.com/J3nnaAI/mesh/[a-z-]+ v[0-9]+\.[0-9]+\.[0-9]+' "$gomod" \
                 | awk '{print $1, $2}')
    done

    # Without an expected version supplied, at least insist they agree.
    if [ -z "$WANT" ] && [ "${#versions[@]}" -gt 0 ]; then
        local distinct
        distinct=$(printf '%s\n' "${versions[@]}" | sort -u | tr '\n' ' ')
        if [ "$(printf '%s\n' "${versions[@]}" | sort -u | wc -l)" -ne 1 ]; then
            bad "internal requires" "disagree across modules: $distinct"
        else
            note "internal requires" "all at ${distinct% }"
        fi
    fi

    [ "$fail" -eq 0 ] && note "sibling replaces" "none"
}

check_resolve() {
    if [ -z "$WANT" ]; then
        echo "check-publishable: resolve mode needs a version, e.g. resolve v0.2.2" >&2
        exit 2
    fi
    echo "check-publishable: resolving ${#mods[@]} module(s) at $WANT from a clean cache"

    # Not local: the EXIT trap runs outside this function, so a local would be
    # unset by the time cleanup fires.
    probe="$(mktemp -d)"
    # Go writes its module cache read-only; make it removable again.
    trap 'chmod -R u+w "${probe:-}" 2>/dev/null; rm -rf "${probe:-}"' EXIT

    export GOMODCACHE="$probe/cache" GOFLAGS=-mod=mod
    (cd "$probe" && go mod init publishprobe >/dev/null 2>&1)

    # proxy.golang.org and sum.golang.org ingest a new tag asynchronously, and
    # they do it per module: one module can be fully indexed while its sibling
    # is still a 404. Checking once, immediately after a tag is pushed, reports
    # a correct release as broken. Measured on the v0.2.2 push: kernel was
    # serving within seconds while jip had not been listed at all.
    #
    # So retry. Failing here must mean the release is wrong, not that Google
    # was slow, or the check trains everyone to ignore it.
    local attempts="${RESOLVE_ATTEMPTS:-10}"
    local delay="${RESOLVE_DELAY:-30}"

    for m in "${mods[@]}"; do
        # Examples and samples are illustrations, not published modules.
        case "$m" in examples/*|samples/*) continue ;; esac
        local path="github.com/J3nnaAI/mesh/$m"
        local out ok=0 i

        for ((i = 1; i <= attempts; i++)); do
            if out=$( (cd "$probe" && go get "$path@$WANT" 2>&1) ); then ok=1; break; fi
            [ "$i" -lt "$attempts" ] && sleep "$delay"
        done

        if [ "$ok" -eq 1 ]; then
            note "$path@$WANT" "ok$([ "$i" -gt 1 ] && echo " (after $i attempts)")"
        else
            bad "$path@$WANT" "still unresolvable after $attempts attempts: $(echo "$out" | tail -1)"
        fi
    done
}

case "$MODE" in
    consistency) check_consistency ;;
    resolve)     check_resolve ;;
    *) echo "usage: $0 [consistency|resolve] [version]" >&2; exit 2 ;;
esac

if [ "$fail" -ne 0 ]; then
    cat <<'EOF'

check-publishable: FAILED. Do not tag.

"unknown revision <module>/<version>" means the module needs a path-prefixed
tag at the release commit:

    git tag -a <module>/<version> <commit> -m "publish <module> at <version>"
    git push origin <module>/<version>

A version skew or a sibling replace means a consumer will get a different
sibling version than this repository builds against. Fix the go.mod before
tagging: the proxy caches a version permanently and a bad one can only be
retracted, never withdrawn.
EOF
    exit 1
fi

echo "check-publishable: ok."
