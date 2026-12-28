#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The two size numbers of this repository's Go code outside tests: lines, and duplicated lines.
# Lines are those of every tracked .go file that is not a test (nor under a test/, tests/ or *test/ directory) and not marked generated; duplicated lines are
# counted over the same files by jscpd (https://github.com/kucherenko/jscpd), pinned here, with its defaults
# (a clone is at least 5 lines and 50 tokens). Needs node.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git ls-files -z '*.go' | while IFS= read -r -d '' f; do
  case $f in *_test.go | */testdata/* | */third_party/* | test/* | */test/* | */tests/* | *test/*.go) continue ;; esac
  grep -q '^// Code generated .* DO NOT EDIT\.$' "$f" && continue
  mkdir -p "$tmp/src/$(dirname "$f")"
  cp "$f" "$tmp/src/$f"
done
echo "go lines outside tests: $(find "$tmp/src" -name '*.go' -exec cat {} + | wc -l | tr -d ' ')"
(cd "$tmp/src" && npx --yes jscpd@5.5.0 --format go --reporters json --output "$tmp/report" . >/dev/null)
python3 -c 'import json,sys; t=json.load(open(sys.argv[1]))["statistics"]["total"]; print("duplicated lines:", t["duplicatedLines"])' "$tmp/report/jscpd-report.json"
