# shellcheck shell=bash
# The GOOS/GOARCH pairs a capsulectl release ships, sourced by release-build.sh
# (which builds them) and govulncheck.sh (which scans them).
TARGETS=(linux/amd64 linux/arm64 darwin/arm64)
