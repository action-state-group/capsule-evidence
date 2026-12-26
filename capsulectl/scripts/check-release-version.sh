#!/usr/bin/env bash
# check-release-version.sh TAG -- the one check of a capsulectl release tag,
# run by .github/workflows/capsulectl-release.yml and, before pushing the tag,
# by the person cutting the release (docs/RELEASING.md, step 1).
#
# TAG is capsulectl/vX.Y.Z (a plain version: capsulectl releases are never
# numbered as release candidates or other pre-releases). On success it
# prints the bare version (vX.Y.Z) and exits 0; otherwise it prints why on
# stderr and exits 1. The tag is also the Go module version of the capsulectl/
# module, so besides the core's release tag policy (cli/plugin_install.go,
# releaseTagPolicy) it must be canonical semantic versioning (no leading zeros
# in a number) and the module path has no major-version suffix, so the major
# version is 0 or 1. The module's go.mod must require capsule-evidence/go at a
# release: at a pseudo-version, the binaries would hold core code no release has.
set -euo pipefail

TAG="${1:?tag, e.g. capsulectl/v0.1.0}"
VERSION="${TAG#capsulectl/}"
[ "$VERSION" != "$TAG" ] || { echo "tag $TAG has no capsulectl/ prefix" >&2; exit 1; }

num='(0|[1-9][0-9]*)'
printf '%s\n' "$VERSION" | grep -Eqx "v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?" \
  || { echo "tag $TAG does not follow the release tag policy" >&2; exit 1; }
case "$VERSION" in
  *-*) echo "tag $TAG: capsulectl releases are plain vX.Y.Z tags, never release candidates or other pre-releases" >&2; exit 1 ;;
esac
printf '%s\n' "$VERSION" | grep -Eqx "v$num\.$num\.$num" \
  || { echo "tag $TAG is not canonical semantic versioning (a leading zero in a number)" >&2; exit 1; }
case "$VERSION" in
  v0.* | v1.*) ;;
  *) echo "tag $TAG: the capsulectl module path has no major-version suffix, so only v0 and v1 can be released from it" >&2; exit 1 ;;
esac

# The go.mod beside this script, or the one GO_MOD names (the tests), as Go
# reads it: one requirement of the core, at a release, and no replacement.
GO_MOD="${GO_MOD:-$(dirname "$0")/../go.mod}"
mod="$(go mod edit -json "$GO_MOD")"
core="$(jq -r '"github.com/action-state-group/capsule-evidence/go" as $m
  | if any(.Replace[]?; .Old.Path == $m) then "a replacement"
    else [.Require[]? | select(.Path == $m) | .Version] | join(" ") end' <<<"$mod")"
[[ "$core" =~ ^v$num\.$num\.$num$ ]] \
  || { echo "tag $TAG: $GO_MOD takes capsule-evidence/go at '$core', not at a release: tag go/ first and require that version" >&2; exit 1; }
printf '%s\n' "$VERSION"
