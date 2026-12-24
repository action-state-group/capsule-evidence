#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# guard.sh REPO_DIR RULES_FILE [BASE_REF]
#
# Compares REPO_DIR's working tree (committed, staged, unstaged and untracked)
# with its merge base against BASE_REF (default origin/main) and fails on the
# changes a pull request that promises no wire, vector or API change must not
# make:
#
#   - any change to a sealed path (pinned vector sets, schemas, other languages)
#   - a change to, or the deletion of, an existing file under a frozen path
#   - a deleted *_test.go file, or fewer Test functions in a module than before
#   - an added lint suppression (nolint, lint:ignore)
#   - a module whose go directive, toolchain line, direct requirements or
#     replacements changed, or whose requirement moved from a tagged version to
#     a pseudo-version
#   - an exported Go identifier that was removed or whose signature changed
#   - a new exported func, type or var in a "noexport" package without a change
#     to that package's parity table
#
# It lists, for a reviewer, every change to a guarded path, every added t.Skip,
# every requirement whose version changed and every exported identifier that
# was added. Those are not failures: a person decides.
#
# Exit status: 0 no failure, 1 at least one failure, 2 it could not run.
# It writes nothing in REPO_DIR. Needs bash, git, go, awk, grep, comm, sort, tar.
#
# .github/workflows/change-guard.yml runs the default branch's copy of this script
# and of the rules on pull requests from harden/ branches, so a pull request
# cannot change either for its own run. .github/guard/README.md says what
# follows from the result. To run it on a working tree:
#
#   bash .github/guard/guard.sh . .github/guard/rules
set -euo pipefail
export LC_ALL=C

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
  echo "usage: guard.sh REPO_DIR RULES_FILE [BASE_REF]" >&2
  exit 2
fi
repo=$(cd "$1" && pwd) || exit 2
rules=$2
base=${3:-origin/main}
here=$(cd "$(dirname "$0")" && pwd)
[ -f "$rules" ] || { echo "guard: no rules file $rules" >&2; exit 2; }
for c in git go awk grep comm sort tar; do
  command -v "$c" > /dev/null || { echo "guard: needs $c on PATH" >&2; exit 2; }
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
review=0
say_fail() { echo "FAIL    $*"; fail=$((fail + 1)); }
say_review() { echo "REVIEW  $*"; review=$((review + 1)); }

hash_of() {
  if command -v sha256sum > /dev/null; then sha256sum "$1" | cut -c1-12; else shasum -a 256 "$1" | cut -c1-12; fi
}

mb=$(git -C "$repo" merge-base HEAD "$base" 2> /dev/null) ||
  { echo "guard: no merge base between HEAD and $base in $repo (fetch first)" >&2; exit 2; }
head=$(git -C "$repo" rev-parse HEAD)
dirty=""
[ -z "$(git -C "$repo" status --porcelain)" ] || dirty=" +uncommitted"
echo "guard $(hash_of "$0") tool $(hash_of "$here/guardtool.go") rules $(hash_of "$rules")"
echo "repo  $repo"
echo "base  $mb"
echo "head  $head$dirty"

(cd "$here" && go build -o "$tmp/guardtool" guardtool.go) || { echo "guard: could not build guardtool" >&2; exit 2; }

# The rules, one file per kind.
for kind in module noexport sealed frozen allow-add guarded; do
  awk -v k="$kind" '$1 == k { $1 = ""; sub(/^[ \t]+/, ""); print }' "$rules" > "$tmp/rules.$kind"
done
matches() { # KIND PATH: whether PATH matches one of KIND's patterns
  local re
  while IFS= read -r re; do
    [ -n "$re" ] || continue
    if grep -Eq -- "$re" <<< "$2"; then return 0; fi
  done < "$tmp/rules.$1"
  return 1
}

# ---- changed paths ----------------------------------------------------------
# Names are read NUL-separated: git quotes a name with a quote, a backslash, a
# tab or a newline, and a quoted name matches no anchored rule. A tab or newline
# in a name is written here as "?", which keeps one path on one line.
one_line() { local p=${1//$'\t'/?}; printf '%s\t%s\n' "$2" "${p//$'\n'/?}"; }
git -C "$repo" diff -z --name-status --no-renames --no-ext-diff "$mb" > "$tmp/changed.z"
git -C "$repo" ls-files -z --others --exclude-standard > "$tmp/others.z"
{
  while IFS= read -r -d '' st && IFS= read -r -d '' p; do one_line "$p" "$st"; done < "$tmp/changed.z"
  while IFS= read -r -d '' p; do one_line "$p" A; done < "$tmp/others.z"
} > "$tmp/changed"
echo "changed paths: $(wc -l < "$tmp/changed" | tr -d ' ')"

while IFS="$(printf '\t')" read -r st path; do
  [ -n "$path" ] || continue
  if [ "$st" = D ]; then
    case "$path" in *_test.go) say_fail "test file deleted or moved: $path" ;; esac
  fi
  if [ "$st" = A ] && matches allow-add "$path"; then
    continue
  fi
  if matches sealed "$path"; then
    say_fail "sealed path changed ($st): $path"
    continue
  fi
  if matches frozen "$path" && [ "$st" != A ]; then
    say_fail "frozen file changed ($st): $path"
    continue
  fi
  if matches guarded "$path"; then
    say_review "guarded path changed ($st): $path"
  fi
done < "$tmp/changed"

# ---- added lines: suppressions and skips ------------------------------------
{
  # --text, --no-textconv: a .gitattributes that marks Go files as binary or
  # gives them a filter must not hide their added lines.
  git -C "$repo" -c core.quotePath=false diff -U0 --no-renames --text --no-ext-diff --no-textconv "$mb" -- '*.go' | awk '
    /^diff --git / { hunk = 0; next }
    !hunk && /^\+\+\+ / { f = substr($0, 7); next }
    /^@@ / { hunk = 1; next }
    hunk && /^\+/ { print f "\t" substr($0, 2) }'
  git -C "$repo" ls-files -z --others --exclude-standard -- '*.go' | while IFS= read -r -d '' f; do
    # The file is read on stdin and its name passed through the environment: awk
    # reads neither a backslash nor a "=" in either as anything but the name.
    name=${f//$'\n'/?} awk '{ print ENVIRON["name"] "\t" $0 }' < "$repo/$f"
  done
} > "$tmp/added"
while IFS="$(printf '\t')" read -r f line; do
  say_fail "lint suppression added in $f: $(printf '%s' "$line" | cut -c1-120)"
done < <(grep -E "$(printf '\t').*(//[[:space:]]*nolint|//lint:(ignore|file-ignore))" "$tmp/added" || true)
while IFS="$(printf '\t')" read -r f line; do
  say_review "skip added in $f: $(printf '%s' "$line" | cut -c1-120)"
done < <(grep -E "$(printf '\t')(.*[^A-Za-z0-9_])?[tb]\.Skip(f|Now)?\(" "$tmp/added" || true)

# A build constraint added to or taken from a file that was there can leave its
# tests out of the run, or its exports out of the build, with the text unchanged.
# Only the lines before the package clause constrain the build: the same text in
# a raw string further down is data.
constraints() { awk '/^package[ \t]/ { exit } /^\/\/(go:build| \+build)/ { sub(/\r$/, ""); print }'; }
while IFS= read -r -d '' f; do
  [ -f "$repo/$f" ] || continue
  if [ "$(git -C "$repo" show "$mb:$f" | constraints)" != "$(constraints < "$repo/$f")" ]; then
    say_fail "build constraint changed in ${f//$'\n'/?}"
  fi
done < <(git -C "$repo" diff -z --name-only --no-renames --diff-filter=M --no-ext-diff "$mb" -- '*.go')

# A new file may be for one platform; moved tests or exports in it can also be
# left out of every run.
{
  git -C "$repo" diff -z --name-only --no-renames --diff-filter=A --no-ext-diff "$mb" -- '*.go'
  git -C "$repo" ls-files -z --others --exclude-standard -- '*.go'
} > "$tmp/newgo.z"
while IFS= read -r -d '' f; do
  [ -f "$repo/$f" ] || continue
  if [ -n "$(constraints < "$repo/$f")" ]; then
    say_review "new file with a build constraint: ${f//$'\n'/?}"
  fi
done < "$tmp/newgo.z"

# ---- modules ----------------------------------------------------------------
# The Test functions `go test ./...` would run in the module at $1: none under
# testdata, vendor, a name starting with "." or "_", or a nested module.
count_tests() {
  local root=$1
  find "$root" -mindepth 1 \( -type d \( -name testdata -o -name vendor -o -name '.*' -o -name '_*' -o -exec test -f '{}/go.mod' \; \) -prune \) -o \
    -type f -name '*_test.go' ! -name '_*' ! -name '.*' -exec cat '{}' + |
    { grep -cE '^func Test[A-Za-z0-9_]*\(([A-Za-z0-9_]+ )?\*testing\.T\)' || true; }
}
mkdir "$tmp/base"
while IFS= read -r dir; do
  [ -n "$dir" ] || continue
  echo "module $dir"
  if [ ! -f "$repo/$dir/go.mod" ]; then
    say_fail "$dir: go.mod is gone"
    continue
  fi
  if ! git -C "$repo" cat-file -e "$mb:$dir/go.mod" 2> /dev/null; then
    say_fail "$dir: a new module (no go.mod at the base)"
    continue
  fi
  git -C "$repo" archive "$mb" "$dir" | tar -x -C "$tmp/base"
  key=$(printf '%s' "$dir" | tr '/' '_')

  go mod edit -json "$tmp/base/$dir/go.mod" | "$tmp/guardtool" mods > "$tmp/$key.mods.base"
  go mod edit -json "$repo/$dir/go.mod" | "$tmp/guardtool" mods > "$tmp/$key.mods.head"
  for line in go toolchain replace; do
    if ! diff <(grep "^$line$(printf '\t')" "$tmp/$key.mods.base" | sort) <(grep "^$line$(printf '\t')" "$tmp/$key.mods.head" | sort) > "$tmp/d"; then
      say_fail "$dir/go.mod: the $line lines changed: $(grep '^[<>]' "$tmp/d" | tr '\t' ' ' | tr '\n' ';' | cut -c1-300)"
    fi
  done
  for kind in direct indirect; do
    awk -F '\t' -v k="$kind" '$1 == "require" && $2 == k { print $3 }' "$tmp/$key.mods.base" | sort > "$tmp/p.base"
    awk -F '\t' -v k="$kind" '$1 == "require" && $2 == k { print $3 }' "$tmp/$key.mods.head" | sort > "$tmp/p.head"
    changed=$(comm -3 "$tmp/p.base" "$tmp/p.head" | tr -d '\t' | tr '\n' ' ')
    if [ -n "$changed" ]; then
      if [ "$kind" = direct ]; then
        say_fail "$dir/go.mod: direct requirements added or removed: $changed"
      else
        say_review "$dir/go.mod: indirect requirements added or removed: $changed"
      fi
    fi
  done
  awk -F '\t' '$1 == "require" { print $3 "\t" $4 }' "$tmp/$key.mods.base" | sort > "$tmp/v.base"
  awk -F '\t' '$1 == "require" { print $3 "\t" $4 }' "$tmp/$key.mods.head" | sort > "$tmp/v.head"
  join -t "$(printf '\t')" "$tmp/v.base" "$tmp/v.head" | while IFS="$(printf '\t')" read -r p old new; do
    [ "$old" != "$new" ] || continue
    pseudo='[.-][0-9]{14}-[0-9a-f]{12}(\+incompatible)?$'
    if grep -Eq -- "$pseudo" <<< "$new" && ! grep -Eq -- "$pseudo" <<< "$old"; then
      echo "F $dir/go.mod: $p moved from the tag $old to the pseudo-version $new"
    else
      echo "R $dir/go.mod: $p $old -> $new"
    fi
  done > "$tmp/versions"
  while IFS= read -r l; do
    case "$l" in F\ *) say_fail "${l#F }" ;; R\ *) say_review "${l#R }" ;; esac
  done < "$tmp/versions"

  "$tmp/guardtool" api "$tmp/base/$dir" > "$tmp/$key.api.base"
  "$tmp/guardtool" api "$repo/$dir" > "$tmp/$key.api.head"
  comm -23 "$tmp/$key.api.base" "$tmp/$key.api.head" > "$tmp/$key.api.removed"
  comm -13 "$tmp/$key.api.base" "$tmp/$key.api.head" > "$tmp/$key.api.added"
  removed=$(wc -l < "$tmp/$key.api.removed" | tr -d ' ')
  added=$(wc -l < "$tmp/$key.api.added" | tr -d ' ')
  echo "  exported identifiers: $(wc -l < "$tmp/$key.api.head" | tr -d ' ') (base $(wc -l < "$tmp/$key.api.base" | tr -d ' ')), removed or changed $removed, added or changed $added"
  if [ "$removed" -gt 0 ]; then
    say_fail "$dir: $removed exported identifiers removed or changed:"
    head -n 25 "$tmp/$key.api.removed" | awk -F '\t' '{ printf "          %s %s %s  %s\n", $1, $2, $3, substr($4, 1, 110) }'
  fi
  if [ "$added" -gt 0 ]; then
    say_review "$dir: $added exported identifiers added or changed:"
    head -n 25 "$tmp/$key.api.added" | awk -F '\t' '{ printf "          %s %s %s  %s\n", $1, $2, $3, substr($4, 1, 110) }'
  fi
  while IFS= read -r spec; do
    [ -n "$spec" ] || continue
    pkgdir=${spec%% *}
    parity=${spec#* }
    case "$pkgdir" in "$dir"/*) rel=${pkgdir#"$dir"/} ;; "$dir") rel=. ;; *) continue ;; esac
    new=$(awk -F '\t' -v p="$rel" '$1 == p && ($2 == "func" || $2 == "type" || $2 == "var") { print $3 }' "$tmp/$key.api.added" | sort -u |
      while IFS= read -r n; do
        awk -F '\t' -v p="$rel" -v n="$n" '$1 == p && $3 == n { found = 1 } END { exit !found }' "$tmp/$key.api.base" || printf '%s ' "$n"
      done)
    if [ -n "$new" ]; then
      # Each new name needs its own added row: a change elsewhere in the table says nothing about it.
      git -C "$repo" diff -U0 --text --no-ext-diff --no-textconv "$mb" -- "$parity" | grep '^+' | grep -v '^+++' > "$tmp/rows" || true
      missing=""
      for n in $new; do
        grep -Fwq -- "$n" "$tmp/rows" || missing="$missing$n "
      done
      if [ -z "$missing" ]; then
        say_review "$pkgdir: new exported identifiers, with their rows in $parity: $new"
      else
        say_fail "$pkgdir: new exported identifiers without a row in $parity: $missing"
      fi
    fi
  done < "$tmp/rules.noexport"

  tb=$(count_tests "$tmp/base/$dir")
  th=$(count_tests "$repo/$dir")
  echo "  Test functions: $th (base $tb)"
  if [ "$th" -lt "$tb" ]; then
    say_fail "$dir: fewer Test functions than at the base ($th < $tb)"
  fi
done < "$tmp/rules.module"

echo
if [ "$fail" -gt 0 ]; then
  echo "GUARD: FAIL ($fail failures, $review items for review)"
  exit 1
fi
echo "GUARD: PASS ($review items for review)"
