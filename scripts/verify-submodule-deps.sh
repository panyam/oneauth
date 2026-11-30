#!/bin/bash
# Verifies that every published oneauth module points at one version of
# every other oneauth module, and builds against this checkout.
#
# Rules, for each published module (PUBLISHED below):
#
#   1. Every require of a github.com/panyam/oneauth* module, direct or
#      indirect, has an unversioned replace to that module's folder in this
#      repo, and the go.mod has no other oneauth replace. A GOWORK=off
#      build, such as dagbump's after a dependency update, then compiles
#      the sibling from this checkout rather than its last tag (issue 583).
#      dagbump release strips these replaces from the tagged commit, so
#      `go install <module>@vX` still works. It strips only the replaces
#      that exist before the release starts, so a missing one would end up
#      in the tag.
#   2. Every such require names EXPECTED: the version being released when
#      RELEASING is set (the release's pre_tag hook), otherwise the latest
#      root tag.
#
#   3. Each unpublished module (tests/*, docs/site) resolves with
#      GOWORK=off, so its oneauth requires haven't fallen behind.
#
# A release commit sets every such require to the version it is about to
# tag, so stores/gorm@vX requires oneauth@vX and cmd/oneauth-server@vX
# requires stores/gorm@vX. Between releases the requires keep naming the
# last tag.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# Modules that are tagged and published, besides the root. .dagbump.yaml
# lists the same modules. Test harnesses under tests/ and docs/site are not
# published.
PUBLISHED=(
    "stores/gorm"
    "stores/gae"
    "saml"
    "grpc"
    "oauth2"
    "sshkeys"
    "cmd/oneauth"
    "cmd/oneauth-server"
    "cmd/demo-hostapp"
    "cmd/demo-resource-server"
)

EXPECTED="${RELEASING:-}"
if [ -z "$EXPECTED" ]; then
    EXPECTED="$(cd "$REPO_ROOT" && git tag -l 'v*' --sort=-v:refname | head -1)"
fi
if [ -z "$EXPECTED" ]; then
    echo "FAIL: no root tag found and RELEASING not set"
    exit 1
fi

# Unpublished modules: every go.work module that is neither the root nor in
# PUBLISHED, such as tests/keycloak and docs/site. They aren't tagged.
unpublished_modules() {
    awk '/^use[[:space:]]*\(/{f=1;next} f&&/^\)/{f=0} f{sub(/^\.\//,"",$1); print $1}' "$REPO_ROOT/go.work" |
        while read -r m; do
            [ -z "$m" ] || [ "$m" = "." ] && continue
            case " ${PUBLISHED[*]} " in *" $m "*) continue ;; esac
            echo "$m"
        done
}
if [ "${1:-}" = "--unpublished" ]; then
    unpublished_modules
    exit 0
fi

fail=0
for sub in "${PUBLISHED[@]}"; do
    gomod="$REPO_ROOT/$sub/go.mod"
    if [ ! -f "$gomod" ]; then
        echo "FAIL: $sub/go.mod not found"
        fail=1
        continue
    fi

    # 1. Sibling replaces: one per oneauth require, each to its own folder.
    if ! (cd "$REPO_ROOT/$sub" && go mod edit -json) | python3 -I -c '
import json, os, sys
sub, root = sys.argv[1], sys.argv[2]
prefix = "github.com/panyam/oneauth"
mod = json.load(sys.stdin)
want = {}
for r in mod.get("Require") or []:
    p = r["Path"]
    if p == prefix or p.startswith(prefix + "/"):
        want[p] = os.path.relpath(os.path.join(root, p[len(prefix):].lstrip("/")), os.path.join(root, sub))
have = {}
ok = True
for r in mod.get("Replace") or []:
    old, new = r["Old"], r["New"]
    if not (old["Path"] == prefix or old["Path"].startswith(prefix + "/")):
        continue
    if old.get("Version"):
        path, ver = old["Path"], old["Version"]
        print(f"FAIL: {sub}/go.mod replaces {path} {ver}; the replace must not name a version, or it stops applying at the next release")
        ok = False
    have[old["Path"]] = new["Path"]
for p, d in sorted(want.items()):
    if p not in have:
        print(f"FAIL: {sub} requires {p} with no replace; add: replace {p} => {d}")
        ok = False
    elif os.path.normpath(have[p]) != os.path.normpath(d):
        print(f"FAIL: {sub}/go.mod replaces {p} => {have[p]}, want {d}")
        ok = False
for p in sorted(set(have) - set(want)):
    print(f"FAIL: {sub}/go.mod replaces {p} but does not require it")
    ok = False
sys.exit(0 if ok else 1)
' "$sub" "$REPO_ROOT"; then
        fail=1
    fi

    # 2. Every require line naming a oneauth module, single-line or in a block.
    while read -r module version; do
        [ -z "$module" ] && continue
        if [ "$version" != "$EXPECTED" ]; then
            echo "FAIL: $sub requires $module $version, want $EXPECTED"
            fail=1
        fi
    done < <(awk '
        /^require[[:space:]]+github\.com\/panyam\/oneauth[^[:space:]]*[[:space:]]+v/ { print $2, $3; next }
        /^require[[:space:]]*\(/ { inblock = 1; next }
        inblock && /^\)/ { inblock = 0; next }
        inblock && $1 ~ /^github\.com\/panyam\/oneauth/ { print $1, $2 }
    ' "$gomod")
done

# 3. Each unpublished module resolves its requirements under GOWORK=off
#    without editing go.mod. Such a module replaces oneauth modules with
#    this checkout, and a replaced published module can require a newer
#    oneauth than the unpublished module names. Go then stops with "updates
#    to go.mod needed", which broke make testkcl after v0.3.17 (issue 553).
#    A dagbump release bumps those requires (pin_followers: all), and this
#    catches drift from any other source. It doesn't use go mod tidy -diff, which also fails on stale
#    go.sum lines that do no harm.
for sub in $(unpublished_modules); do
    if ! out=$(cd "$REPO_ROOT/$sub" && GOWORK=off go list -mod=readonly -deps -test ./... 2>&1 >/dev/null); then
        echo "FAIL: $sub doesn't resolve with GOWORK=off:"
        echo "$out" | head -5 | sed 's/^/    /'
        fail=1
    fi
done

if [ $fail -ne 0 ]; then
    echo ""
    echo "Fix by hand, or cut a release with: make release V=vX.Y.Z"
    exit 1
fi
echo "All published modules require oneauth modules at $EXPECTED, each replaced with this checkout."
echo "All unpublished modules resolve with GOWORK=off."
