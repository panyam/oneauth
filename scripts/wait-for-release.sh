#!/bin/bash
# Waits until the module proxy and the checksum database serve release V
# of the root module and every published sub-module.
#
# Why: pushing V's tags starts the tag workflows within seconds. The proxy
# fetches each module from GitHub on first request, and until it has, a
# lookup of that module at V fails with a 404 from sum.golang.org. Each
# module becomes available on its own, so waiting on the root alone isn't
# enough: the v0.3.26 tag scan read stores/gae@v0.3.26 but not
# stores/gorm@v0.3.26 (issue 580).
#
# Retries every WAIT_INTERVAL seconds (default 10), up to WAIT_TRIES times
# (default 30) per module, and exits 1 naming the module that never
# appeared.

set -euo pipefail
V="${1:?usage: wait-for-release.sh vX.Y.Z}"
TRIES="${WAIT_TRIES:-30}"
INTERVAL="${WAIT_INTERVAL:-10}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

PUBLISHED=$(awk '/^PUBLISHED=\(/{f=1;next} f&&/^\)/{f=0} f{gsub(/[" ]/,""); print}' "$REPO_ROOT/scripts/verify-submodule-deps.sh")

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for mod in . $PUBLISHED; do
    path="github.com/panyam/oneauth"
    [ "$mod" = . ] || path="$path/$mod"
    for i in $(seq 1 "$TRIES"); do
        # go mod download checks the module against the checksum database,
        # as an importer's build would.
        if (cd "$tmp" && GOWORK=off GOFLAGS= go mod download "$path@$V") >/dev/null 2>&1; then
            echo "[wait-release] $path@$V"
            break
        fi
        if [ "$i" = "$TRIES" ]; then
            echo "[wait-release] the proxy doesn't serve $path@$V after $TRIES tries; rerun later" >&2
            exit 1
        fi
        sleep "$INTERVAL"
    done
done
