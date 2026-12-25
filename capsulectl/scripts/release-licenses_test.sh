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
for want in 'Go standard library' DEP-LICENSE DEP-NOTICE SCHEMA-LICENSE; do
  grep -q "$want" "$work/out.txt" || { echo "FAIL: $want is missing"; exit 1; }
done
for unwanted in NOT-A-LICENSE-TEXT UNLINKED-LICENSE example.test/unused; do
  ! grep -q "$unwanted" "$work/out.txt" || { echo "FAIL: $unwanted is listed"; exit 1; }
done

rm "$work/dep/LICENSE" "$work/out.txt"
if "$script" "$work/out.txt" . 2> "$work/err"; then
  echo "FAIL: a module without a license text passed"; exit 1
fi
grep -q 'example.test/dep .*has no license text' "$work/err" || { cat "$work/err"; exit 1; }
[ ! -e "$work/out.txt" ] || { echo "FAIL: a partial file was left"; exit 1; }
echo "release-licenses: ok"
