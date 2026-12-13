#!/usr/bin/env bash
# release-build.sh VERSION COMMIT OUTDIR -- the one build command for release
# binaries, used by .github/workflows/release.yml and for local rebuilds.
#
# Reproducible: CGO off (SQLite is modernc.org/sqlite, pure Go), -trimpath,
# no VCS stamping, empty build id, and only VERSION/COMMIT injected. The same
# Go toolchain (go.mod's `go` line) and the same inputs give byte-identical
# binaries, so anyone can rebuild a tag and compare against SHA256SUMS.
set -euo pipefail

VERSION="${1:?version, e.g. v0.1.0}"
COMMIT="${2:?full commit sha}"
OUT="${3:?output directory}"
PKG=github.com/action-state-group/capsule-cli/cli
TARGETS=(linux/amd64 linux/arm64 darwin/arm64)
PLUGINS=(presentation judge calibration contract discover map result settlement)

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
built=()  # the files this run writes: SHA256SUMS lists only these
ldflags="-s -w -buildid= -X $PKG.CLIVersion=$VERSION -X $PKG.CLICommit=$COMMIT"
for target in "${TARGETS[@]}"; do
  os=${target%/*} arch=${target#*/}
  GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -buildvcs=false \
    -ldflags "$ldflags" -o "$OUT/capsulectl-$VERSION-$os-$arch" ./cmd/capsulectl
  built+=("capsulectl-$VERSION-$os-$arch")
  # The page renderer and the commands outside the base verbs are plugins
  # (cmd/capsulectl-<name>), built from the same commit and ldflags so each
  # core_version matches.
  for plugin in "${PLUGINS[@]}"; do
    GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -buildvcs=false \
      -ldflags "$ldflags" -o "$OUT/capsulectl-$plugin-$VERSION-$os-$arch" ./cmd/capsulectl-"$plugin"
    built+=("capsulectl-$plugin-$VERSION-$os-$arch")
  done
done

cd "$OUT"
if command -v sha256sum >/dev/null; then
  sha256sum "${built[@]}" > SHA256SUMS
else
  shasum -a 256 "${built[@]}" > SHA256SUMS
fi
cat SHA256SUMS
