#!/usr/bin/env bash
# check-release-set.sh -- no shared Go module of this repository is behind or off
# the release set release-set.pin names (release-set-pins.json). capsule-cli is
# itself in that set, so a newer released tag or a newer commit on a module's
# main passes; an older, replaced, unmerged or non-version pin fails.
#
# The set's manifest and its checker are public files of the repository that
# publishes release sets, read at check time: no Go dependency. The checker is
# fetched at the one commit named here; the manifest is the release-set/vN
# release asset, held to the digest in release-set.pin. Needs git, curl, go,
# python3 and network access to github.com. Touches nothing outside a temporary
# directory.
set -euo pipefail
cd "$(dirname "$0")/.."

if (($# > 0)); then
  echo "usage: scripts/check-release-set.sh" >&2
  exit 2
fi

repo=action-state-group/evidencebook
checker=306e256e4ddd57a13f9521c2ee3718204b219460

set_no=$(sed -n 's/^release_set=\([0-9][0-9]*\)$/\1/p' release-set.pin)
if [[ -z "$set_no" ]]; then
  echo "::error::release-set.pin names no release_set"
  exit 2
fi

# Not $TMPDIR, which may point into this checkout, where the scan would read the download.
work=$(mktemp -d /tmp/release-set.XXXXXX)
trap 'rm -rf "$work"' EXIT
git -C "$work" init --quiet
git -C "$work" fetch --quiet --depth 1 "https://github.com/$repo" "$checker"
mkdir "$work/scripts" "$work/release-set"
for f in scripts/release_set_drift.py release-set/schema.json; do
  git -C "$work" show "$checker:$f" >"$work/$f"
done
curl -fsSL --retry 3 -o "$work/release-set.json" \
  "https://github.com/$repo/releases/download/release-set/v$set_no/release-set.json"

python3 -I -B "$work/scripts/release_set_drift.py" pins "$work/release-set.json" release-set-pins.json
