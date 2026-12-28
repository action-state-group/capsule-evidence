#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The light downstream check (#968): evidencebook's capsulectl-book plugin
# (module evidencebook/report/go, where evidencebook moved it, #1293)
# answers `capsulectl verify --history` for a standard_history card, so a change
# to capsulectl or the stores that breaks that route breaks evidencebook's CI
# with no signal here (PR 963 removed the built-in check; evidencebook's ard-demo
# failed from the next run on, evidencebook#2088).
#
# This builds the core capsulectl and evidencebook's capsulectl-book launcher
# from this checkout (a temporary -modfile replaces capsule-evidence/capsulectl
# and /go; evidencebook's own go.mod is untouched), then, in an isolated HOME:
#   1. with no plugin installed, the standard_history/1 staple vector of
#      evidencebook's testdata/staple/staples.json is NOT_ACCEPTED (exit 3),
#      so a core that checks the token itself again fails here;
#   2. with the launcher installed it is ACCEPTED (exit 0) and the vector "another
#      holder" is refused (exit 1, responder_trust FAIL);
#   3. evidencebook's `go test ./internal/book -run HistoryCheck` passes against
#      the replaced modules.
# It takes about a minute with a warm module cache. Heavy end-to-end runs stay on
# main and nightly (evidencebook's ard-demo).
#
# Usage: scripts/evidencebook-canary.sh [path to an evidencebook checkout]
# Without a path it clones evidencebook's main (public) into a temporary folder.
# EVIDENCEBOOK_REF names another ref to clone.
set -euo pipefail
export CAPSULECTL_JSON=1 # capsulectl prints JSON at a terminal too

here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

eb=${1:-}
if [[ -z "$eb" ]]; then
  eb=$tmp/evidencebook
  git clone --quiet --depth 1 --branch "${EVIDENCEBOOK_REF:-main}" https://github.com/action-state-group/evidencebook.git "$eb"
fi
# Go resolves a replacement's path from the module directory, so it must be absolute.
eb=$(cd "$eb" && pwd)
eb_sha=$(git -C "$eb" rev-parse HEAD) || { echo "FAIL: cannot resolve the evidencebook commit in $eb" >&2; exit 1; }
echo "evidencebook at $eb_sha"

# A -modfile copy of a module's go.mod that replaces capsule-evidence's two
# modules with this checkout. $1 is the module directory, $2 the new file.
modfile() {
  cp "$1/go.mod" "$2"
  cp "$1/go.sum" "${2%.mod}.sum"
  (cd "$1" && go mod edit -modfile="$2" \
    -replace "github.com/action-state-group/capsule-evidence/go=$here/go")
  if [[ "$1" != "$here/capsulectl" ]]; then
    # evidencebook's report/go module pins evidencebook's root module and its
    # internal/plugin module at versions; the working tree is what the check is
    # about.
    (cd "$1" && go mod edit -modfile="$2" \
      -replace "github.com/action-state-group/capsule-evidence/capsulectl=$here/capsulectl" \
      -replace "github.com/action-state-group/evidencebook=$eb" \
      -replace "github.com/action-state-group/evidencebook/internal/plugin=$eb/internal/plugin")
  fi
}

bin=$tmp/bin
mkdir -p "$bin"
modfile "$here/capsulectl" "$tmp/core.mod"
(cd "$here/capsulectl" && GOFLAGS=-mod=mod go build -modfile="$tmp/core.mod" -o "$bin/capsulectl" ./cmd/capsulectl)
modfile "$eb/report/go" "$tmp/book.mod"
(cd "$eb/report/go" && GOFLAGS=-mod=mod go build -modfile="$tmp/book.mod" -o "$bin/capsulectl-book" ./cmd/capsulectl-book)

# The two staples, written the way `verify --history` reads them: the vector's
# request and reply as the raw text that was signed.
python3 - "$eb/testdata/staple/staples.json" "$tmp" <<'PY'
import json, sys
vectors = {v["name"]: v for v in json.load(open(sys.argv[1]))}
for name, out in (("standard_history/1", "good"), ("another holder", "other")):
    v = vectors[name]
    wrap = lambda s: {"media_type": "application/json", "octets_text": s}
    history = "standard_history/1"
    open(f"{sys.argv[2]}/{out}.json", "w").write(json.dumps(
        {"history": history, "request": wrap(v["request"]), "reply": wrap(v["reply"])}))
    open(f"{sys.argv[2]}/{out}.holder", "w").write(v["holder"])
PY

home=$tmp/home
mkdir -p "$home"
verify() { # verify <staple> -> prints the output, returns capsulectl's exit status
  HOME=$home PATH="$bin:/usr/bin:/bin" CAPSULECTL_PLUGIN_ROOTS='' \
    "$bin/capsulectl" verify --history "$tmp/$1.json" --holder-key "$(cat "$tmp/$1.holder")"
}
expect() { # expect <exit status> <text in output> <staple>
  local out status=0
  out=$(verify "$3" 2>&1) || status=$?
  if [[ "$status" != "$1" ]] || ! grep -q -- "$2" <<<"$out"; then
    echo "FAIL: verify $3: want exit $1 with \"$2\", got exit $status:" >&2
    echo "$out" >&2
    exit 1
  fi
  echo "ok: verify $3: exit $status, \"$2\""
}

expect 3 '"verdict":"NOT_ACCEPTED"' good # no plugin: the core checks no token itself
mkdir -p "$home/.local/lib/capsulectl/plugins"
cp "$bin/capsulectl-book" "$home/.local/lib/capsulectl/plugins/capsulectl-book"
chmod 0755 "$home/.local/lib/capsulectl/plugins/capsulectl-book"
expect 0 '"verdict":"ACCEPTED"' good
expect 1 '"responder_trust":"FAIL"' other

(cd "$eb/report/go" && go test -modfile="$tmp/book.mod" ./internal/book -run HistoryCheck -count=1)
echo "evidencebook canary: ok"
