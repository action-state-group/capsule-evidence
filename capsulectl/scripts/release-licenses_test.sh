#!/usr/bin/env bash
# release-licenses_test.sh -- runs release-licenses.sh on a throwaway module
# tree: every expected text is written, and a linked module without a license
# fails the run.
set -euo pipefail

script=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/release-licenses.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GOWORK=off GOFLAGS=-mod=mod GOPROXY=off

put() { mkdir -p "$(dirname "$work/$1")" && printf '%s\n' "$2" > "$work/$1"; }
put app/go.mod 'module example.test/app
go 1.22
require (
	example.test/dep v0.0.0
	example.test/unused v0.0.0
)
replace example.test/dep => ../dep
replace example.test/unused => ../unused'
put app/main.go 'package main
import _ "example.test/dep/adapter"
func main() {}'
put dep/go.mod 'module example.test/dep
go 1.22'
put dep/LICENSE 'DEP-LICENSE'
put dep/NOTICE 'DEP-NOTICE'
put dep/GO-LICENSE 'GO-AUTHORS-LICENSE'
put dep/license.go 'package dep // NOT-A-LICENSE-TEXT'
put dep/adapter/adapter.go 'package adapter
import "embed"
//go:embed schema
var Schema embed.FS'
put dep/adapter/schema/v1/LICENSE 'SCHEMA-LICENSE'
put dep/adapter/schema/v1/a.json '{}'
put dep/other/LICENSE 'UNLINKED-LICENSE'
put unused/go.mod 'module example.test/unused
go 1.22'

cd "$work/app"
"$script" "$work/out.txt" .
for want in 'Go standard library' GO-AUTHORS-LICENSE DEP-LICENSE DEP-NOTICE SCHEMA-LICENSE; do
  grep -q "$want" "$work/out.txt" || { echo "FAIL: $want is missing"; exit 1; }
done
for unwanted in NOT-A-LICENSE-TEXT UNLINKED-LICENSE example.test/unused; do
  ! grep -q "$unwanted" "$work/out.txt" || { echo "FAIL: $unwanted is listed"; exit 1; }
done

# refused WHAT: the run fails and leaves no file.
refused() {
  rm -f "$work/out.txt"
  if "$script" "$work/out.txt" . 2> "$work/err"; then
    echo "FAIL: $1 passed"; exit 1
  fi
  [ ! -e "$work/out.txt" ] || { echo "FAIL: $1 left a partial file"; exit 1; }
}

# A sort that fails, and a scan of one vendored directory that fails.
put bin-sort/sort '#!/bin/sh
exit 2'
put bin-find/find "#!/bin/sh
case \$1 in */adapter/schema/v1) exit 2 ;; esac
exec $(command -v find) \"\$@\""
chmod +x "$work/bin-sort/sort" "$work/bin-find/find"
PATH="$work/bin-sort:$PATH" refused "a failing sort"
PATH="$work/bin-find:$PATH" refused "a failing schema scan"

# No license text: empty, blank, absent.
rm "$work/dep/GO-LICENSE"
: > "$work/dep/LICENSE"
refused "an empty license"
printf ' \n\t\n' > "$work/dep/LICENSE"
refused "a blank license"
rm "$work/dep/LICENSE"
refused "a module without a license"
grep -q 'example.test/dep .*has no license text' "$work/err" || { cat "$work/err"; exit 1; }
echo "release-licenses: ok"
