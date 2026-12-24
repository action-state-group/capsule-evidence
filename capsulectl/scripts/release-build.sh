#!/usr/bin/env bash
# release-build.sh VERSION COMMIT OUTDIR -- the one build command for the
# capsulectl release binaries, used by .github/workflows/capsulectl-release.yml
# and for local rebuilds. Run it from the capsulectl module (the workflow's
# working directory).
#
# VERSION is the bare release version (v0.1.0), not the capsulectl/v0.1.0 tag.
# The plugins are released from their own repositories against a core release,
# so this script builds only the core.
#
# Reproducible: CGO off (SQLite is modernc.org/sqlite, pure Go), -trimpath,
# no VCS stamping, empty build id, and only VERSION/COMMIT injected. The same
# Go toolchain (go.mod's `toolchain` line; check `go env GOVERSION`) and the
# same inputs give byte-identical binaries, so anyone can rebuild a tag and
# compare against SHA256SUMS.
set -euo pipefail

VERSION="${1:?version, e.g. v0.1.0}"
COMMIT="${2:?full commit sha}"
OUT="${3:?output directory}"
PKG=github.com/action-state-group/capsule-evidence/capsulectl/cli
# shellcheck source=release-targets.sh
source "$(dirname "${BASH_SOURCE[0]}")/release-targets.sh"

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
built=()  # the files this run writes: SHA256SUMS lists only these
ldflags="-s -w -buildid= -X $PKG.CLIVersion=$VERSION -X $PKG.CLICommit=$COMMIT"
for target in "${TARGETS[@]}"; do
  os=${target%/*} arch=${target#*/}
  GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -buildvcs=false \
    -ldflags "$ldflags" -o "$OUT/capsulectl-$VERSION-$os-$arch" ./cmd/capsulectl
  built+=("capsulectl-$VERSION-$os-$arch")
done

cd "$OUT"
if command -v sha256sum >/dev/null; then
  sha256sum "${built[@]}" > SHA256SUMS
else
  shasum -a 256 "${built[@]}" > SHA256SUMS
fi
cat SHA256SUMS
