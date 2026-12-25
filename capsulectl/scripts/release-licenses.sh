#!/usr/bin/env bash
# release-licenses.sh OUTFILE [PACKAGE] -- the license and notice texts of
# everything linked into the capsulectl release binaries, published beside them
# by .github/workflows/capsulectl-release.yml. Run it from the capsulectl module.
#
# It reads what `go list -deps` reports for PACKAGE (default ./cmd/capsulectl)
# on every release target: the Go standard library, each linked module other
# than the main one, and any license or notice file beside linked packages and
# their embedded files (vendored schemas). It fails when a linked module has no
# license text.
set -euo pipefail
export LC_ALL=C

OUT="${1:?output file}"
PACKAGE="${2:-./cmd/capsulectl}"
# shellcheck source=release-targets.sh
source "$(dirname "${BASH_SOURCE[0]}")/release-targets.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

format='{{if not .Standard}}{{with .Module}}{{.Path}}|{{.Version}}|{{.Main}}|{{.Dir}}{{end}}|{{.Dir}}|{{range .EmbedFiles}}{{.}}|{{end}}{{end}}'
for target in "${TARGETS[@]}"; do
  GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 go list -deps -f "$format" "$PACKAGE" >> "$work/packages"
done

# notices DIR: the license and notice files directly in DIR, prefixed names
# such as GO-LICENSE included. A directory that cannot be read fails.
notices() {
  local list
  list=$(find "$1" -maxdepth 1 -type f ! -name '*.go') || return
  grep -iE '/([^/]*[._-])?(licen[cs]e|copying|unlicense|notice|copyright|patents)([._-][^/]*)?$' <<< "$list" || [ $? = 1 ]
}

# has_license LIST: one of the listed files is a license and holds text.
has_license() {
  local file
  while read -r file; do
    if grep -qiE '/([^/]*[._-])?(licen[cs]e|copying|unlicense)([._-][^/]*)?$' <<< "$file" &&
      grep -q '[^[:space:]]' "$file"; then
      return 0
    fi
  done <<< "$1"
  return 1
}

# Every sort writes a file first: a failure inside <(...) would go unnoticed.
sort -u "$work/packages" > "$work/sorted-packages"

# module|version|main|module dir|file, one line per file to publish.
: > "$work/files"
: > "$work/modules"
while IFS='|' read -r path version main root dir embedded; do
  [ -n "$path" ] || continue
  echo "$path|$version|$main|$root" >> "$work/modules"
  dirs=("$dir")
  IFS='|' read -r -a names <<< "$embedded"
  for name in ${names[@]+"${names[@]}"}; do
    dirs+=("$dir/$(dirname "$name")")
  done
  for d in "${dirs[@]}"; do
    d=${d%/.}
    while [[ "$d" == "$root"/* ]]; do
      notices "$d" | while read -r file; do echo "$path|$version|$main|$root|$file"; done >> "$work/files"
      d=$(dirname "$d")
    done
  done
done < "$work/sorted-packages"

sort -u "$work/modules" > "$work/sorted-modules"
missing=0
while IFS='|' read -r path version main root; do
  [ "$main" = true ] && continue
  found=$(notices "$root")
  if ! has_license "$found"; then
    echo "release-licenses: $path $version has no license text in $root" >&2
    missing=1
  fi
  while read -r file; do
    [ -z "$file" ] || echo "$path|$version|$main|$root|$file" >> "$work/files"
  done <<< "$found"
done < "$work/sorted-modules"
[ "$missing" = 0 ] || exit 1
sort -u "$work/files" > "$work/sorted-files"

# The Go license is in GOROOT, or one level up in some packaged installs.
goroot=$(go env GOROOT)
golicense=$goroot/LICENSE
[ -f "$golicense" ] || golicense=$goroot/../LICENSE
[ -f "$golicense" ] || { echo "release-licenses: no Go license at $goroot" >&2; exit 1; }

{
  echo "Third-party licenses and notices for the capsulectl release binaries."
  printf '\n================ Go standard library %s\n\n' "$(go env GOVERSION)"
  cat "$golicense"
  last=
  while IFS='|' read -r path version main root file; do
    if [ "$path" != "$last" ]; then
      printf '\n================ %s %s\n' "$path" "$version"
      last=$path
    fi
    printf '\n---------------- %s\n\n' "${file#"$root"/}"
    cat "$file"
  done < "$work/sorted-files"
} > "$work/out"
mv "$work/out" "$OUT"
