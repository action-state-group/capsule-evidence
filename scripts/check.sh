#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The local check before push (CONTRIBUTING.md).
#
#   scripts/check.sh          The light run: the repository lints (DCO, hostname,
#                             changelog fold, anti-slop floor (when its linter is installed),
#                             messaging guard, neutrality dependencies, OTel
#                             pages, A2A offline tests), then the lint, format,
#                             vet and tests of what changed since ASG_CHECK_BASE
#                             (default: the merge base with origin/main) touches
#                             (select_lanes). The repository lints judge the whole
#                             branch either way. Pull request CI runs the
#                             rest; .asg-local-check names the jobs.
#   scripts/check.sh --full   Everything: Go (quality, coverage, race), Python
#                             3.9 and 3.12, the store core's Python package (3.10
#                             and 3.12) and shelf interlock, the inspect-ai
#                             tests, TypeScript on Node 22 and 24, Rust (test,
#                             artifact store, conformance, package), producer
#                             interoperability, clean-room install, the artifact
#                             store interlock (jsonl, sqlite, mysql, postgres), every
#                             example, the adapters' own checks (adapters/dapr and
#                             adapters/buzz), the lints, the A2A controls against the
#                             live anchor and the server image build and start, and each optional SDK's Python tests.
#   scripts/check.sh --resolve-main NAME...
#                             Only resolve action-state-group/NAME's main to
#                             its full commit, one NAME=SHA line each (the
#                             name's dashes become underscores); rust.yml's
#                             conformance job resolves its checkouts with it.
#
# Its containers are removed when it exits. Those of a run that was killed are
# removed by the next run, or by scripts/check-reap.sh, which says what it
# removes and what it only lists.
#
# It cannot run the leak lint and the neutrality term scan (their vocabulary
# is a repository secret) or the Rust tests on Linux; CI runs those.
#
# Needs: a running Docker daemon (a MySQL 8.4 container, the Go lane's own MySQL
# and Postgres 17 containers, a Postgres 17 the Python and Rust lanes share, an
# interlock MySQL started with its lane, and the TypeScript tests' own MySQL and
# Postgres containers, one Node version at a time), Go, rustup, uv (Python
# 3.9 and 3.12), git, curl and network access. It fetches Node 22 and 24, the
# agent-action-capsule commits the other workflows pin, its tag of the Go module
# release go/go.mod requires (go.yml's test and race jobs), the default branch
# heads of agent-action-capsule and checkpointed-local-log that
# producer-interop.yml takes, and the main of scitt-cose and capsule-anchor
# that rust.yml's conformance job takes (resolved once per run; the commits
# used are in the summary),
# into $CAPSULE_EMIT_CHECK_CACHE (default ~/.cache/capsule-emit-check); Node comes
# from $CHECK_NODE_DIST (default https://nodejs.org/dist). It uses the socket the
# docker CLI resolves (DOCKER_HOST or the current context), and with Colima sets
# TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE; it prints the host it used.
#
# It runs the steps in parallel lanes (see "run" below), prints each step's
# result and time and the full output of any lane that failed, and exits
# non-zero if any step failed. It leaves the working tree as it found it, except
# for git-ignored build output (rust/target, python/build). The database
# containers are small (each server runs with a few MB of buffers) and the
# steps that share one take turns, so the default 2 GiB Colima VM is enough.
set -euo pipefail

usage() { echo "usage: scripts/check.sh [--full | --resolve-main NAME... | --go-corpus-tag]" >&2; }

# resolve_ref URL REF: the full commit REF names on URL right now, on stdout,
# with "URL REF resolved to SHA" on stderr. It fails, saying why, unless
# exactly one ref of that exact name exists: there is no fallback to an older
# commit.
resolve_ref() {
  local out sha
  out=$(git ls-remote "$1" "$2") || { echo "check.sh: git ls-remote $1 $2 failed" >&2; return 1; }
  sha=$(printf '%s\n' "$out" | awk -F '\t' -v ref="$2" '$2 == ref { print $1 }')
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "check.sh: cannot resolve $2 of $1" >&2; return 1; }
  echo "$1 $2 resolved to $sha" >&2
  echo "$sha"
}

# resolve_tag URL TAG: the commit TAG names. An annotated tag is an object of
# its own; its commit is listed under TAG^{}.
resolve_tag() {
  resolve_ref "$1" "refs/tags/$2^{}" 2> /dev/null || resolve_ref "$1" "refs/tags/$2"
}

# The internal test dependencies taken at their main (asg-rules standing rule
# 3: internal CI test checkouts follow main and record the commit) live here;
# CHECK_GIT_BASE lets the tests point it at local repositories.
git_base=${CHECK_GIT_BASE:-https://github.com/action-state-group}

# resolve_main NAME: action-state-group/NAME's main, by its explicit ref so a
# changed default branch never changes what is tested.
resolve_main() {
  resolve_ref "$git_base/$1.git" refs/heads/main
}

repo=$(cd "$(dirname "$0")/.." && pwd)

# go_corpus_tag: the agent-action-capsule tag of the Go module go/go.mod
# requires. The Go tests verify that repository's vectors with that module, so
# they read the vectors of the same release: main can hold a case for a rule no
# released module checks yet.
go_corpus_tag() {
  local version
  version=$(awk '{ i = $1 == "require" ? 2 : 1 }
    $i == "github.com/action-state-group/agent-action-capsule/go" { print $(i + 1) }' "$repo/go/go.mod")
  [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
    echo "check.sh: go/go.mod requires no released agent-action-capsule/go (found '$version')" >&2; return 1; }
  echo "go/$version"
}

full=0 a2a_live=0 go_pkgs=
case "${1:-}" in
  "") ;;
  --full) full=1 ;;
  --resolve-main)
    shift
    (($#)) || { usage; exit 2; }
    for name in "$@"; do
      sha=$(resolve_main "$name") || exit 1
      echo "${name//-/_}=$sha"
    done
    exit 0
    ;;
  --go-corpus-tag) # for go.yml
    go_corpus_tag
    exit
    ;;
  -h | --help) usage; exit 0 ;;
  *) usage; exit 2 ;;
esac

cache=${CAPSULE_EMIT_CHECK_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/capsule-emit-check}
tmp=$(mktemp -d)
mkdir -p "$cache"

# Pins the workflows use; scripts/check.sh reads them so the two cannot drift.
aac_ts_pin=$(sed -n 's/^export const AAC_COMMIT = "\([0-9a-f]\{40\}\)";$/\1/p' "$repo/ts/test/aac-pin.ts")
rust_toolchain=$(sed -n 's/^ *RUST_TOOLCHAIN: "\(.*\)"/\1/p' "$repo/.github/workflows/rust.yml")
for v in aac_ts_pin rust_toolchain; do
  [[ -n "${!v}" ]] || { echo "check.sh: could not read $v from the workflows" >&2; exit 2; }
done

# shellcheck source=scripts/check-reap.sh
. "$repo/scripts/check-reap.sh"

# -v removes each container's anonymous volume with it (--rm does not once
# `rm -f` removes the container). The lock file is removed only when no
# container is left and no lane can still start one; otherwise it stays for the
# reaper.
run_token= lanes_running=0 ramdisk= ramdisk_dir= ramdisk_dev=
pids=()
# stop_lanes: ends the lanes and everything they started, so that none still
# writes to the RAM disk or starts a container while the run cleans up.
stop_lanes() {
  local tree alive pid i
  # A root counts only while it is still this run's child: an ended lane's PID
  # may belong to someone else by now.
  tree=$(ps -ax -o pid= -o ppid= | awk -v roots="$*" -v run="$$" '
    { child[$2] = child[$2] " " $1; parent[$1] = $2 }
    END {
      m = split(roots, c, " "); for (j = 1; j <= m; j++) if (parent[c[j]] == run) q[++n] = c[j]
      for (i = 1; i <= n; i++) { print q[i]; m = split(child[q[i]], c, " "); for (j = 1; j <= m; j++) q[++n] = c[j] }
    }') || return 1 # no process list: what still runs is unknown
  # shellcheck disable=SC2086 # one process id per word
  kill -TERM $tree 2> /dev/null || true
  # 10 s to end on TERM, then KILL and 5 s more. A PID once seen ended is never
  # looked at again: it may be reused.
  for i in $(seq 1 75); do
    alive=
    for pid in $tree; do
      # A zombie has ended. No `wait` here: it would block on a lane that ignores TERM.
      kill -0 "$pid" 2> /dev/null || continue
      case $(ps -o state= -p "$pid" 2> /dev/null) in Z*) ;; *) alive="$alive $pid" ;; esac
    done
    [[ -n "$alive" ]] || return 0
    tree=$alive
    # shellcheck disable=SC2086
    if ((i == 50)); then kill -KILL $tree 2> /dev/null || true; fi
    sleep 0.2
  done
  echo "check.sh: a lane did not end:$tree" >&2
  return 1
}
cleanup() {
  local ids
  trap '' HUP INT TERM # a second signal must not cut the cleanup short
  if ((lanes_running)) && ((${#pids[@]})) && ! stop_lanes "${pids[@]}"; then
    ramdisk_dev= # still in use: the next run's reaper ejects it
  fi
  if [[ -n "$run_token" ]] && ids=$(dk ps -aq --filter "label=capsule-emit-check.run=$run_token" 2> /dev/null); then
    # shellcheck disable=SC2086 # one container id per word
    if [[ -z "$ids" ]] || dk rm -f -v $ids > /dev/null 2>&1; then
      ((lanes_running)) || rm -f "$run_lock"
    fi
  fi
  if [[ -n "${ramdisk_dev:-}" ]]; then
    ramdisk_eject || echo "check.sh: could not eject the RAM disk $ramdisk_dev" >&2
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT
# A signal ends the run through the EXIT trap too.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# export_docker_host: the tests' own Docker clients (testcontainers) read
# DOCKER_HOST, not the CLI's context, so they get the socket this run resolved
# and every dk call uses. A remote context keeps its settings in the context and
# is left alone. With Colima the VM mounts its socket at /var/run/docker.sock.
export_docker_host() {
  if [[ "$docker_endpoint" == unix://* ]]; then
    export DOCKER_HOST=$docker_endpoint
    if [[ "$docker_endpoint" == *colima* ]]; then
      export TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=${TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE:-/var/run/docker.sock}
    fi
  elif [[ -n "${DOCKER_HOST:-}" && "$DOCKER_HOST" != "$docker_endpoint" ]]; then
    echo "check.sh: DOCKER_HOST is $DOCKER_HOST but the docker CLI uses $docker_endpoint; unset one" >&2
    return 1
  fi
  echo "==> docker: $docker_endpoint"
}

# On macOS the Go and Python tests keep their temporary files on a RAM disk:
# they spend most of their time flushing to disk (go/store alone: 433 s on disk,
# 26 s in memory, #676). The tests and what they assert are the same, and CI runs
# them on a real disk. Without the RAM disk they run on the normal one.
# It is mounted by this user, not by diskutil under /Volumes, which would ignore
# file ownership (a store test changes a directory's group), at a short path, for
# the tests' Unix sockets. A run ejects its own on exit, signals included. One
# left by a run killed outright (SIGKILL) is ejected by the next run
# (reap_ramdisks in check-reap.sh).
ramdisk_start() {
  local dir="/private/tmp/cec-$run_token"
  [[ "$(uname -s)" == Darwin ]] || return 0
  # 4 GiB in 512-byte sectors; memory is used only as files are written. The
  # device and the directory are recorded as soon as they exist, so the exit
  # trap frees them wherever the run is interrupted.
  ramdisk_dev=$(hdiutil attach -nomount ram://8388608 2> /dev/null | awk '{print $1}') || ramdisk_dev=
  if [[ "$ramdisk_dev" == /dev/disk* ]] && newfs_hfs -v capsule-emit-check "$ramdisk_dev" > /dev/null &&
    mkdir -m 700 "$dir" && ramdisk_dir=$dir && mount -t hfs -o nobrowse "$ramdisk_dev" "$dir" && [[ -w "$dir" ]]; then
    ramdisk=$dir
  else
    echo "check.sh: no RAM disk; the tests use the normal disk" >&2
    ramdisk_eject || true
  fi
}
# ramdisk_eject frees what this run recorded; the mount may already be gone.
ramdisk_eject() {
  local rc=0
  if [[ -n "${ramdisk_dir:-}" ]]; then umount -f "$ramdisk_dir" 2> /dev/null || true; fi
  if [[ "${ramdisk_dev:-}" == /dev/disk* ]]; then hdiutil detach "$ramdisk_dev" -force > /dev/null 2>&1 || rc=1; fi
  if [[ -n "${ramdisk_dir:-}" ]]; then rmdir "$ramdisk_dir" || rc=1; fi
  if ((rc == 0)); then ramdisk= ramdisk_dir= ramdisk_dev=; fi
  return "$rc"
}

need() {
  local missing=0
  for c in "$@"; do
    command -v "$c" > /dev/null || { echo "check.sh: needs $c on PATH" >&2; missing=1; }
  done
  return "$missing"
}
need docker go rustup cargo uv git curl tar shasum perl
docker_resolve || { echo "check.sh: cannot resolve the Docker endpoint" >&2; exit 2; }
export_docker_host || exit 2
dk info > /dev/null 2>&1 || { echo "check.sh: needs a running Docker daemon" >&2; exit 2; }
# The run's lock comes before any container; every lane inherits it.
run_lock_take || { echo "check.sh: cannot lock this run" >&2; exit 2; }
reap_containers || echo "check.sh: could not look for old containers" >&2
reap_ramdisks || echo "check.sh: an old RAM disk is still attached" >&2

# ---- what to run ------------------------------------------------------------

# changed_files: every path that differs from ASG_CHECK_BASE (asg-local-check
# sets it to this branch's last commit that passed), or from the merge base with
# origin/main when it is unset or empty, committed or not, and every untracked
# path. Each git call is checked: a failure must not look like "nothing changed".
changed_files() {
  local base diff untracked
  if [[ -n "${ASG_CHECK_BASE:-}" ]]; then
    base=$(git -C "$repo" rev-parse --verify -q "$ASG_CHECK_BASE^{commit}") &&
      git -C "$repo" merge-base --is-ancestor "$base" HEAD ||
      { echo "check.sh: ASG_CHECK_BASE=$ASG_CHECK_BASE is not a commit HEAD descends from" >&2; return 1; }
  else
    base=$(git -C "$repo" merge-base HEAD origin/main) ||
      { echo "check.sh: no merge base with origin/main; run git fetch origin" >&2; return 1; }
  fi
  diff=$(git -C "$repo" -c core.quotePath=false diff --name-only --no-renames "$base") || return 1
  untracked=$(git -C "$repo" -c core.quotePath=false ls-files --others --exclude-standard) || return 1
  printf '%s\n%s\n' "$diff" "$untracked"
}

# add_lane SPEC...: appends each lane not already selected.
add_lane() {
  local spec
  for spec in "$@"; do
    [[ " ${lanes[*]} " == *" $spec "* ]] || lanes+=("$spec")
  done
}
# has PATTERN: whether a selected lane matches the glob.
has() {
  local spec
  for spec in "${lanes[@]}"; do
    # shellcheck disable=SC2053 # $1 is a pattern
    [[ "$spec" == $1 ]] && return 0
  done
  return 1
}

# add_go_package FILE: the Go package of a file under go/: its directory, or the
# nearest one above it that holds Go files (testdata, SQL, deleted directories).
add_go_package() {
  local dir=${1%/*}
  while [[ "$dir" != go ]] && { [[ "$dir/" == */testdata/* ]] || ! compgen -G "$repo/$dir/*.go" > /dev/null; }; do
    dir=${dir%/*}
  done
  dir=".${dir#go}"
  [[ " $go_pkgs " == *" $dir "* ]] || go_pkgs="${go_pkgs:+$go_pkgs }$dir"
}

# select_lanes: reads changed paths on stdin and sets the light run's lanes,
# go_pkgs and a2a_live.
select_lanes() {
  local path entry entries go_all=0
  entries=" $(bash "$repo/.github/scripts/examples.sh" --list | tr '\n' ' ') " || return 1
  lanes=(lints) go_pkgs= a2a_live=0 py_files=()
  while IFS= read -r path; do
    case "$path" in
      # The store lane lints these with python-store's own ruff config (#768).
      python-store/*.py) ;;
      *.py)
        add_lane ruff
        if [[ -f "$repo/$path" ]]; then py_files+=("$path"); fi
        ;;
    esac
    case "$path" in
      test-vectors/* | commitment-conformance-vectors/* | go/testdata/* | go/store/testdata/*)
        go_all=1
        add_lane python:3.12 store:3.12 ts:24 rust
        # go vet and go test skip testdata, so only producer-interop.yml's
        # driver build compiles the Go programs there (#873).
        case "$path" in go/testdata/*) add_lane interop ;; esac
        ;;
      go/otelcollector/*) add_lane otel_collector ;;
      # capsulectl's tests run this plugin.
      capsulectl/* | examples/goose-hooks-capsule/*) add_lane capsulectl ;;
      go/go.mod | go/go.sum | go/scripts/*) go_all=1 ;;
      go/artifact/*/schema.sql) add_go_package "$path"; add_lane python:3.12 rust ;;
      go/*.md) ;;
      # The shared conformance suite is run by the backends' tests.
      go/artifact/artifacttest/*) add_go_package go/artifact/x; go_pkgs=${go_pkgs/%.\/artifact/.\/artifact\/...} ;;
      go/*) add_go_package "$path" ;;
      docs/store/PORT-PARITY.tsv) add_go_package go/store/x ;;
      rust/*)
        add_lane rust
        if [[ "$path" == rust/capsule-emit-store/* ]]; then add_go_package go/store/x; fi
        ;;
      python/capsule_evidence/otel* | python/pyproject.toml | python/tests/fixtures/go_collector_record.json)
        add_lane python:3.12 store:3.12 otel_collector
        ;;
      python/*) add_lane python:3.12 store:3.12 ;;
      python-store/*) add_lane store:3.12 ;;
      ts/*) add_lane ts:24 ;;
      # check_dataset.py reads the dataset; a change to either runs the dataset
      # check, and the dataset is what every OTel quickstart's agent reads.
      .github/scripts/check_dataset.py) add_lane example:claims-dataset ;;
      witnesses.json | docs/adapters/* | docs/tutorials/fixtures/* | docs/schemas/* | .github/*.py | .github/releases.json | .github/workflows/tag-release.yml | .github/scripts/python_extras_tests.sh) add_lane python:3.12 ;;
      scripts/store-interlock.sh) add_lane store_interlock ;;
      examples/otel-collector/*) add_lane otel_collector ;;
      # The quickstarts moved here from capsule-examples (examples.sh's two
      # otel entries run every option of examples/otel/run.sh).
      examples/otel/* | examples/claims-dataset/*)
        add_lane python:3.12 example:otel-quickstarts example:otel-collector-quickstart
        if [[ "$path" == examples/claims-dataset/* ]]; then add_lane example:claims-dataset; fi
        ;;
      # Each adapter folder has its own documented check (and CI workflow).
      adapters/dapr/*) add_lane adapter_dapr ;;
      adapters/buzz/*) add_lane adapter_buzz ;;
      examples/*)
        add_lane python:3.12
        entry=${path#examples/}
        entry=${entry%%/*}
        entry=${entry%-listener}
        entry=${entry%-capsule}
        if [[ "$entries" == *" $entry "* ]]; then add_lane "example:$entry"; fi
        if [[ "$path" == examples/a2a-ap2/boundary-seal/* ]]; then a2a_live=1; fi
        ;;
    esac
    if [[ "$path" == test-vectors/otel/* ]]; then add_lane otel_collector; fi
  done
  if ((go_all)); then go_pkgs=./...; fi
  if [[ -n "$go_pkgs" ]]; then add_lane go_light; fi
}

lanes=()
if ((full)); then
  lanes=(lints go otel_collector capsulectl python:3.9 python:3.12 store:3.10 store:3.12 store_interlock inspect_ai rust_full interop clean_room interlock ts:22 ts:24 extras adapter_dapr adapter_buzz)
  entries=$(bash "$repo/.github/scripts/examples.sh" --list)
  for entry in $entries; do lanes+=("example:$entry"); done
else
  changed=$(changed_files)
  select_lanes <<< "$changed"
fi
echo "==> lanes: ${lanes[*]}${go_pkgs:+ (go packages: $go_pkgs)}"

# ---- shared setup ---------------------------------------------------------
#
# The helpers below are called through $(...), where errexit does not apply,
# so each one returns non-zero itself on any failure; the caller's assignment
# then fails the step.

# checkout NAME URL SHA: a cached checkout of one commit. HEAD is checked on
# every call, a cached one too, so the directory returned is at SHA; the .done
# marker is written only after a new checkout passed that check. The cache is
# shared by every run on the machine, so one run at a time does this for a
# SHA; the lock file sits beside the directory, which a new checkout removes.
checkout() { exclusive "$cache/$1-$3.lock" checkout_locked "$@"; }
checkout_locked() {
  local dir="$cache/$1-$3"
  if [[ ! -e "$dir/.done" ]]; then
    rm -rf "$dir" || return 1
    git init -q "$dir" >&2 || return 1
    git -C "$dir" fetch -q --depth 1 "$2" "$3" >&2 || { echo "check.sh: cannot fetch $3 from $2" >&2; return 1; }
    git -C "$dir" checkout -q FETCH_HEAD >&2 || return 1
  fi
  [[ "$(git -C "$dir" rev-parse HEAD)" == "$3" ]] || { echo "check.sh: $dir is not at $3" >&2; return 1; }
  [[ -e "$dir/.done" ]] || touch "$dir/.done" || return 1
  echo "$dir"
}

# checkout_head NAME URL: the default branch head right now, as producer-interop.yml
# checks the siblings out (no pin), cached by SHA like a pinned one.
checkout_head() {
  local sha
  sha=$(resolve_ref "$2" HEAD) || return 1
  checkout "$1" "$2" "$sha"
}

# checkout_main NAME: action-state-group/NAME at its main right now, cached by SHA.
checkout_main() {
  local sha
  sha=$(resolve_main "$1") || return 1
  checkout "$1" "$git_base/$1.git" "$sha"
}

# export_checkout DIR DEST: the files of DIR's HEAD in a new directory DEST,
# for a step that installs or builds there: runs share the cached checkout, so
# none may write in it.
export_checkout() {
  mkdir "$2" || return 1
  git -C "$1" archive HEAD | tar -xf - -C "$2"
}

# aac_export: agent-action-capsule's Python package, in an export of $aac_main
# of its own for one pip install -e: lanes install at the same time, and an
# editable install writes build metadata and bytecode into its source.
aac_export() {
  local dir
  dir=$(mktemp -d "$tmp/aac.XXXXXX") || return 1
  export_checkout "$aac_main" "$dir/src" || return
  echo "$dir/src/python"
}

# node_home MAJOR: the latest Node MAJOR.x, as actions/setup-node resolves it,
# checked against nodejs.org's SHASUMS256.txt. There is no fallback to the
# Node on PATH: if the pinned major cannot be installed, the step fails.
node_home() {
  local major=$1 base=${CHECK_NODE_DIST:-https://nodejs.org/dist} os arch sums file line dir
  case "$(uname -s)" in Darwin) os=darwin ;; Linux) os=linux ;; *) echo "check.sh: unsupported OS" >&2; return 1 ;; esac
  case "$(uname -m)" in arm64 | aarch64) arch=arm64 ;; x86_64) arch=x64 ;; *) echo "check.sh: unsupported CPU" >&2; return 1 ;; esac
  sums=$(curl -fsSL "$base/latest-v$major.x/SHASUMS256.txt") || { echo "check.sh: cannot fetch the Node $major checksum list" >&2; return 1; }
  file=$(awk -v f="node-v$major." -v s="-$os-$arch.tar.gz" 'index($2, f) == 1 && substr($2, length($2) - length(s) + 1) == s {print $2}' <<< "$sums")
  if [[ -z "$file" || "$file" == *$'\n'* ]]; then
    echo "check.sh: the Node $major checksum list has no single $os-$arch tarball" >&2
    return 1
  fi
  line=$(grep -E "^[0-9a-f]{64}  $file\$" <<< "$sums") || { echo "check.sh: no valid checksum for $file" >&2; return 1; }
  dir="$cache/${file%.tar.gz}"
  if [[ ! -x "$dir/bin/node" ]]; then
    curl -fsSL -o "$tmp/$file" "$base/latest-v$major.x/$file" || { echo "check.sh: cannot download $file" >&2; return 1; }
    (cd "$tmp" && shasum -a 256 -c - <<< "$line" > /dev/null) || { echo "check.sh: checksum mismatch for $file" >&2; return 1; }
    rm -rf "$dir" || return 1
    tar -xzf "$tmp/$file" -C "$cache" || { rm -rf "$dir"; return 1; }
  fi
  [[ "$("$dir/bin/node" --version)" == "v$major."* ]] || { echo "check.sh: $dir is not Node $major" >&2; return 1; }
  echo "$dir"
}

# venv NAME VERSION: a fresh virtual environment, as each CI job starts with.
# --managed-python makes uv use (or download) its own CPython build, like CI's
# setup-python, never a system one: Apple's Command Line Tools Python 3.9 ships
# an SQLite that keeps -wal and -shm files after the last connection closes,
# which fails the ledger store tests on a tree CI passes (#508).
venv() {
  local dir="$tmp/venv-$1"
  uv venv -q --seed --managed-python --python "$2" "$dir" >&2 || return 1
  "$dir/bin/python" -m pip install -q --upgrade pip >&2 || return 1
  echo "$dir"
}

# Every container is named capsule-emit-check-<pid>-<name> and carries the run's
# labels; the EXIT trap removes them all, including those a lane started.
db() { echo "capsule-emit-check-$$-$1"; }
# start_db NAME IMAGE DOCKER_ARGS... [-- SERVER_ARGS...]: starts a disposable
# container; the arguments after "--" go to the image's server, after the image.
start_db() {
  local name image=$2 opts=()
  name=$(db "$1")
  shift 2
  while (($#)) && [[ "$1" != -- ]]; do opts+=("$1"); shift; done
  if (($#)); then shift; fi
  dk run -d --rm --name "$name" "${run_labels[@]}" ${opts[@]+"${opts[@]}"} "$image" ${@+"$@"} > /dev/null
}
db_port() {
  local port
  port=$(dk port "$(db "$1")" "$2" | head -n 1 | sed 's/.*://') || return 1
  [[ "$port" =~ ^[0-9]+$ ]] || { echo "check.sh: no host port for $1" >&2; return 1; }
  echo "$port"
}
wait_db() {
  local name port=$2
  name=$(db "$1")
  shift 2
  for _ in $(seq 1 120); do
    if dk exec "$name" "$@" > /dev/null 2>&1 && (exec 3<> "/dev/tcp/127.0.0.1/$port") 2> /dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "check.sh: $name did not become ready" >&2
  dk logs "$name" >&2 || true
  return 1
}
# The database servers are tuned to a few MB of buffers and capped in memory.
# The tests hard-code the database name capsule_storage_test, so lanes cannot
# each get a database on one server, and a server per lane (six at once) is
# OOM-killed on a 2 GiB Docker VM. The Go lane has a MySQL and a Postgres of its
# own: it holds the database for most of the run (the coverage and race suites),
# and its database steps run one after the other. The Python and Rust lanes share
# one MySQL and run their reset and database tests under db_exclusive, so two
# lanes never use its capsule_storage_test at once.
# They share one Postgres the same way; the artifact store interlock uses
# databases of its own on it.
MYSQL_SMALL=(--performance-schema=OFF --innodb-buffer-pool-size=32M
  --innodb-log-buffer-size=4M --max-connections=50)
# start_mysql NAME: "mysql" (shared) or "go-mysql". The shared server's cap is
# higher: it was OOM-killed at 400m while the Python artifact store tests ran
# their 16 MiB record.
# Both also get glibc allocator settings that lower mysqld's anonymous memory:
# at most two arenas, and large freed blocks go back to the kernel.
start_mysql() {
  local memory=400m
  if [[ "$1" == mysql ]]; then memory=600m; fi
  start_db "$1" mysql:8.4 -p 127.0.0.1::3306 --memory="$memory" \
    -e MYSQL_ALLOW_EMPTY_PASSWORD=yes -e MYSQL_DATABASE=capsule_storage_test \
    -e MALLOC_ARENA_MAX=2 -e MALLOC_MMAP_THRESHOLD_=131072 -e MALLOC_TRIM_THRESHOLD_=131072 \
    -- "${MYSQL_SMALL[@]}"
}
# The interlock's server is not on UTC, as in artifact-interlock.yml; it is
# started when the interlock lane starts, not at setup.
start_interlock_mysql() {
  start_db interlock mysql:8.4 -p 127.0.0.1::3306 --memory=400m \
    -e MYSQL_ALLOW_EMPTY_PASSWORD=yes -e TZ=Etc/GMT-5 -- "${MYSQL_SMALL[@]}"
}
start_postgres() {
  start_db go-postgres postgres:17 -p 127.0.0.1::5432 --memory=200m \
    -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=capsule_storage_test \
    -- -c shared_buffers=16MB -c max_connections=50
}
start_shared_postgres() {
  start_db shared-postgres postgres:17 -p 127.0.0.1::5432 --memory=300m \
    -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=capsule_storage_test \
    -- -c shared_buffers=16MB -c max_connections=50
}
# reset_mysql NAME, reset_dbs (the shared server) and reset_go_dbs (the Go
# lane's pair): an empty capsule_storage_test.
reset_mysql() {
  dk exec "$(db "$1")" mysql -h127.0.0.1 -uroot \
    -e "DROP DATABASE IF EXISTS capsule_storage_test; CREATE DATABASE capsule_storage_test"
}
reset_dbs() {
  reset_mysql mysql
  reset_postgres shared-postgres
}
reset_postgres() {
  dk exec "$(db "$1")" psql -q -U postgres \
    -c "DROP DATABASE IF EXISTS capsule_storage_test WITH (FORCE)" -c "CREATE DATABASE capsule_storage_test"
}
reset_go_dbs() {
  reset_mysql go-mysql
  dk exec "$(db go-postgres)" psql -q -U postgres \
    -c "DROP DATABASE IF EXISTS capsule_storage_test" -c "CREATE DATABASE capsule_storage_test"
}
# exclusive FILE COMMAND...: runs the command while holding an exclusive lock
# on FILE; perl takes the lock on a descriptor of the subshell, so it is
# released when the subshell exits, however it exits.
exclusive() {
  local file=$1
  shift
  (
    # Called through $(...) too, where errexit is off: never run unlocked.
    exec 9>> "$file" || exit 1
    perl -MFcntl=:flock -e 'open(my $f, ">&=", 9) or die "lock: $!"; flock($f, LOCK_EX) or die "lock: $!"' || exit 1
    "$@"
  )
}
db_exclusive() { exclusive "$tmp/db.lock" "$@"; }

# snapshot: a copy of the working tree (tracked and untracked files git does
# not ignore, uncommitted edits included), taken before any lane starts, so no
# lane copies a file another lane is changing (go_quality rewrites go.mod).
# lane_tree NAME: a fresh copy of the snapshot for a lane that installs
# packages, runs npm ci or regenerates committed files, so that no two lanes
# write the same paths. Neither has a .git.
# The reading tar can stop at the end-of-archive marker while the writing tar
# still has the rest of its last record to write; the cat takes it, or the
# writer fails with "tar: Write error" (#748).
snapshot() {
  local f
  mkdir -p "$tmp/snapshot" || return 1
  (cd "$repo" && git ls-files -z -co --exclude-standard) |
    while IFS= read -r -d '' f; do
      if [[ -e "$repo/$f" || -L "$repo/$f" ]]; then printf '%s\0' "$f"; fi
    done |
    (cd "$repo" && tar --null -T - -cf -) | { tar -xf - -C "$tmp/snapshot" && cat > /dev/null; }
}
lane_tree() {
  cp -Rp "$tmp/snapshot" "$tmp/tree-$1" || return 1
  echo "$tmp/tree-$1"
}

echo "==> setup: databases, checkouts and toolchains the lanes need"
shared_mysql=0 go_dbs=0
if has 'python:*' || has 'rust*'; then shared_mysql=1; start_mysql mysql; fi
if has 'go*' || has capsulectl; then go_dbs=1; start_mysql go-mysql; start_postgres; fi
shared_pg=0
if ((shared_mysql)) || has interlock; then shared_pg=1; start_shared_postgres; fi
if has 'ts:*'; then aac_ts=$(checkout agent-action-capsule https://github.com/action-state-group/agent-action-capsule.git "$aac_ts_pin"); fi
if has 'go*'; then
  aac_go_sha=$(resolve_tag https://github.com/action-state-group/agent-action-capsule.git "$(go_corpus_tag)")
  aac_go=$(checkout agent-action-capsule https://github.com/action-state-group/agent-action-capsule.git "$aac_go_sha")
fi
if has 'python:*' || has 'store:*' || has inspect_ai || has extras || has interop; then
  aac_main=$(checkout_head agent-action-capsule https://github.com/action-state-group/agent-action-capsule.git)
fi
if has interop; then cll=$(checkout_main checkpointed-local-log); fi
# capsulectl's Go/Python agreement tests run against cll's python at its main
# (capsulectl/scripts/python-verifiers.sh), and so do the store core's tests.
if has capsulectl || has 'store:*'; then cll_main=$(checkout_main checkpointed-local-log); fi
if has 'ts:22'; then node_home 22 > /dev/null; fi
if has 'ts:24' || has interop || has interlock; then node_home 24 > /dev/null; fi
if ((shared_mysql)); then
  mysql_port=$(db_port mysql 3306)
  wait_db mysql "$mysql_port" mysql -h127.0.0.1 -uroot -e "SELECT 1"
fi
if ((go_dbs)); then
  go_mysql_port=$(db_port go-mysql 3306)
  wait_db go-mysql "$go_mysql_port" mysql -h127.0.0.1 -uroot -e "SELECT 1"
  pg_port=$(db_port go-postgres 5432)
  wait_db go-postgres "$pg_port" pg_isready -h 127.0.0.1 -U postgres
fi
if ((shared_pg)); then
  shared_pg_port=$(db_port shared-postgres 5432)
  wait_db shared-postgres "$shared_pg_port" pg_isready -h 127.0.0.1 -U postgres
fi

export GOTOOLCHAIN=${GOTOOLCHAIN:-auto}
# Only the lanes whose tests use it.
if has 'go*' || has 'python:*' || has 'store:*'; then ramdisk_start; fi
export RUSTUP_TOOLCHAIN=$rust_toolchain
if has 'rust*' || has interlock || has store_interlock; then
  rustup toolchain install --profile minimal -c clippy,rustfmt "$rust_toolchain" > /dev/null 2>&1 ||
    rustup component add --toolchain "$rust_toolchain" clippy rustfmt
fi

# ---- steps (each mirrors one CI job, same commands and flags) --------------

go_env() {
  cd "$repo/go"
  export CAPSULE_STORAGE_TEST_DSN="root@tcp(127.0.0.1:$go_mysql_port)/capsule_storage_test?parseTime=true"
  export CAPSULE_STORAGE_TEST_POSTGRES_DSN="postgres://postgres@127.0.0.1:$pg_port/capsule_storage_test?sslmode=disable"
  export AAC_REPO=$aac_go
  # t.TempDir follows GOTMPDIR before TMPDIR.
  if [[ -n "${ramdisk:-}" ]]; then export TMPDIR=$ramdisk GOTMPDIR=$ramdisk; fi
}

# go.yml quality. CI diffs go.mod and go.sum against the commit after
# `go mod tidy`; here against the files as they were (then put back), so
# uncommitted edits still count.
go_quality() {
  cd "$repo/go"
  test -z "$(gofmt -l .)"
  cp go.mod "$tmp/go.mod" && cp go.sum "$tmp/go.sum"
  go mod tidy
  local tidy=0
  cmp go.mod "$tmp/go.mod" && cmp go.sum "$tmp/go.sum" || tidy=1
  cp "$tmp/go.mod" go.mod && cp "$tmp/go.sum" go.sum
  if ((tidy)); then echo "go.mod or go.sum is not tidy: run go mod tidy" >&2; exit 1; fi
  go vet ./...
  (cd ../test-vectors/artifact-store && shasum -a 256 -c SHA256SUMS)
}
go_test() {
  go_env
  reset_go_dbs
  scripts/check-coverage.sh 90.0
  # go.yml: these read files outside the module, which the test cache does not recheck.
  go test -count=1 -run 'TestPortParity|TestRustCrateVendorsTheSameEpistemicTypes|TestRustFoldTableIsGos' ./store
}
# go_race_run FLAGS PKG...: `go test -race FLAGS` on the packages. go/store's
# tests all run serially and take several times the next package's, so they run
# beside the others as GO_STORE_SHARES `go test -run` processes (#1716).
go_race_run() {
  local flags=$1 all pkg rest=() store="" rest_pid rc=0
  shift
  all=$(go list "$@") || return 1
  while read -r pkg; do
    if [[ "$pkg" == */capsule-evidence/go/store ]]; then store=$pkg; else rest+=("$pkg"); fi
  done <<< "$all"
  # shellcheck disable=SC2086 # no flag, or one per word
  if [[ -z "$store" ]]; then
    go test $flags -race "${rest[@]}"
  elif ((${#rest[@]})); then
    go test $flags -race "${rest[@]}" &
    rest_pid=$!
    go_store_race $flags || rc=1
    wait "$rest_pid" || rc=1
    return "$rc"
  else
    go_store_race $flags
  fi
}
# go_store_race FLAGS: every test -list names is given to one share and must
# report one result.
GO_STORE_SHARES=4
go_store_race() {
  local dir="$tmp/store-shares" listed reported names i rc=0 pids=()
  listed=$(go test -race -list . ./store) || return 1
  listed=$(grep -E '^(Test|Example|Fuzz)' <<< "$listed" | LC_ALL=C sort) || return 1
  mkdir -p "$dir" || return 1
  for ((i = 0; i < GO_STORE_SHARES; i++)); do
    names=$(awk -v n="$GO_STORE_SHARES" -v i="$i" 'NR % n == i' <<< "$listed" | paste -sd'|' -)
    go test "$@" -race -v -run "^($names)\$" ./store > "$dir/$i.log" 2>&1 &
    pids+=($!)
  done
  for ((i = 0; i < GO_STORE_SHARES; i++)); do
    if ! wait "${pids[i]}"; then
      rc=1
      echo "go/store share $i failed:"
      cat "$dir/$i.log"
    fi
  done
  # A subtest's result line is indented, so these are the top-level tests.
  reported=$(cat "$dir"/*.log | { grep -aoE -e '^--- (PASS|FAIL|SKIP): [^ /]+' || true; } | awk '{print $3}' | LC_ALL=C sort)
  if [[ "$reported" != "$listed" ]]; then
    echo "go/store: the shares' results are not the list of tests (< listed, > reported):"
    diff <(echo "$listed") <(echo "$reported") || true
    rc=1
  fi
  if ((rc)); then
    grep -ahE '^--- FAIL: |^panic: ' "$dir"/*.log || true
  else
    echo "ok  	go/store: $(grep -c . <<< "$listed") tests in $GO_STORE_SHARES shares"
  fi
  return "$rc"
}

# go_race db|nodb: go.yml's `go test -race ./...` in two parts, the packages
# whose tests read a CAPSULE_STORAGE_TEST DSN and all the others, so the others
# (go/store among them, the slowest) can run beside the coverage suite.
go_race() {
  go_env
  local pkg dir all db=() nodb=()
  all=$(go list -f '{{.ImportPath}} {{.Dir}}' ./...)
  while read -r pkg dir; do
    if grep -qs CAPSULE_STORAGE_TEST "$dir"/*_test.go; then db+=("$pkg"); else nodb+=("$pkg"); fi
  done <<< "$all"
  ((${#db[@]} && ${#nodb[@]})) || { echo "check.sh: could not split the Go packages" >&2; return 1; }
  if [[ "$1" == db ]]; then
    reset_go_dbs
    go test -race "${db[@]}"
  else
    unset CAPSULE_STORAGE_TEST_DSN CAPSULE_STORAGE_TEST_POSTGRES_DSN
    go_race_run "" "${nodb[@]}"
  fi
}

# The light run's Go tests: the touched packages, plain and under the race
# detector, uncached because some tests read files outside the module.
go_light() {
  go_env
  reset_go_dbs
  # shellcheck disable=SC2086 # one package per word
  go test -count=1 $go_pkgs
  # shellcheck disable=SC2086
  go_race_run -count=1 $go_pkgs
}

# ruff alone, for a Python file no selected lane lints: the usual paths and the
# changed files themselves.
ruff_only() {
  local py
  py=$(venv ruff 3.12)
  cd "$repo"
  "$py/bin/pip" install -q -e "./python[dev]"
  "$py/bin/python" -m ruff check --config python/pyproject.toml python .github examples commitment-conformance-vectors test-vectors docs rust ${py_files[@]+"${py_files[@]}"}
}

# python.yml test, for one Python version.
python_test() {
  local v=$1 py aac
  py=$(venv "py$v" "$v")
  export PATH="$py/bin:$PATH" # the tests run the package's console scripts
  cd "$repo/python"
  if [[ "$v" == 3.12 ]]; then
    "$py/bin/pip" install -q "git+https://github.com/action-state-group/capsule-anchor.git"
  fi
  "$py/bin/pip" install -q -e ".[dev,agentgateway,langchain,agno,otel]"
  aac=$(aac_export)
  "$py/bin/pip" install -q --upgrade -e "$aac[anchor,envelope]"
  echo "used  python: action-state-group/agent-action-capsule main $(git -C "$aac_main" rev-parse HEAD)" >> "$tmp/results/$lane"
  "$py/bin/python" -c "import agent_action_capsule as a;
assert a.DEFAULT_SPEC_VERSION == 'draft-mih-scitt-agent-action-capsule-05', a.DEFAULT_SPEC_VERSION;
print(a.__file__, a.DEFAULT_SPEC_VERSION)"
  (cd "$repo" && "$py/bin/python" -m ruff check --config python/pyproject.toml python .github examples commitment-conformance-vectors test-vectors docs rust)
  # Only the files that use MySQL or Postgres take the database lock; the rest of the suite
  # runs beside the other lanes, without the servers' addresses.
  local f db_files=() ignore=()
  for f in $(grep -lE 'CAPSULE_STORAGE_TEST_|(from|import) test_(artifact_store|sql_ledger)' tests/*.py); do
    db_files+=("$f")
    ignore+=("--ignore=$f")
  done
  ((${#db_files[@]})) || { echo "check.sh: found no database test files" >&2; return 1; }
  # Both parts run, whichever fails (not with ||, which would turn errexit off
  # inside them).
  local rest db
  set +e
  env -u CAPSULE_STORAGE_TEST_MYSQL -u CAPSULE_STORAGE_TEST_POSTGRES ${ramdisk:+"TMPDIR=$ramdisk"} "$py/bin/python" -m pytest -q -n auto "${ignore[@]}"
  rest=$?
  (set -e; db_exclusive python_mysql_pytest "$py" "${db_files[@]}")
  db=$?
  set -e
  ((rest == 0 && db == 0)) || exit 1
  "$py/bin/python" -m pytest -q ../.github/test_leak_lint.py
  "$py/bin/python" -m pytest -q ../.github/test_hostname_lint.py
  "$py/bin/python" -m pytest -q ../.github/test_release.py
}

# The database part as three processes, each with its own server or none
# (#1716): the tests named for MySQL, those named for Postgres, and the rest.
# The three -k expressions cover every test once. A test that needs a server its
# share was not given skips, and that skip fails the step, as does a count that
# differs from the collected one.
python_mysql_pytest() {
  local py=$1 dir="$tmp/py-db-shares" collected ran=0 n i rc=0 pids=()
  local mysql="CAPSULE_STORAGE_TEST_MYSQL=127.0.0.1:$mysql_port" pg="CAPSULE_STORAGE_TEST_POSTGRES=127.0.0.1:$shared_pg_port"
  shift
  reset_dbs
  mkdir -p "$dir" || return 1
  collected=$("$py/bin/python" -m pytest -q --collect-only "$@" | grep -aoE '^[0-9]+ tests? collected') || return 1
  collected=${collected%% *}
  py_db_share 0 "$py" mysql "$mysql" "$@" > "$dir/0.log" 2>&1 &
  pids+=($!)
  py_db_share 1 "$py" "postgres and not mysql" "$pg" "$@" > "$dir/1.log" 2>&1 &
  pids+=($!)
  py_db_share 2 "$py" "not mysql and not postgres" "" "$@" > "$dir/2.log" 2>&1 &
  pids+=($!)
  for ((i = 0; i < 3; i++)); do
    wait "${pids[i]}" || rc=1
    cat "$dir/$i.log"
    n=$(grep -aoE 'tests="[0-9]+"' "$dir/$i.xml" | head -1 | tr -dc 0-9) || n=
    ran=$((ran + ${n:-0}))
  done
  if ((ran != collected)); then
    echo "python database tests: $collected collected, $ran reported by the shares" >&2
    rc=1
  fi
  if grep -aq 'set CAPSULE_STORAGE_TEST_' "$dir"/[012].xml; then
    echo "python database tests: a test skipped for a server its share does not have:" >&2
    grep -aoE '<testcase [^>]*>[[:space:]]*<skipped [^>]*set CAPSULE_STORAGE_TEST_' "$dir"/[012].xml >&2 || true
    rc=1
  fi
  return "$rc"
}
# py_db_share N PY EXPRESSION ADDRESS FILE...: one share, its report in N.xml.
py_db_share() {
  local n=$1 py=$2 expr=$3 address=$4
  shift 4
  env -u CAPSULE_STORAGE_TEST_MYSQL -u CAPSULE_STORAGE_TEST_POSTGRES ${address:+"$address"} ${ramdisk:+"TMPDIR=$ramdisk"} \
    "$py/bin/python" -m pytest -q -k "$expr" --junitxml="$tmp/py-db-shares/$n.xml" "$@"
}

# python.yml inspect-ai.
python_inspect_ai() {
  local py aac
  py=$(venv inspect 3.12)
  export PATH="$py/bin:$PATH"
  cd "$repo/python"
  "$py/bin/pip" install -q -e ".[dev,inspect-ai]"
  aac=$(aac_export)
  "$py/bin/pip" install -q --upgrade -e "$aac[anchor,envelope]"
  echo "used  python: action-state-group/agent-action-capsule main $(git -C "$aac_main" rev-parse HEAD)" >> "$tmp/results/$lane"
  "$py/bin/python" -c "import agent_action_capsule as a;
assert a.DEFAULT_SPEC_VERSION == 'draft-mih-scitt-agent-action-capsule-05', a.DEFAULT_SPEC_VERSION;
print(a.__file__, a.DEFAULT_SPEC_VERSION)"
  "$py/bin/python" -c "import inspect_ai; print(inspect_ai.__version__)"
  "$py/bin/python" -m pytest -v -rs tests/test_inspect_ai_core.py tests/test_inspect_ai_eval_log.py tests/test_reconciliation.py
}

# python.yml extras, one entry (--full only).
python_extras() {
  local py aac
  py=$(venv "extras-$1" 3.12)
  export PATH="$py/bin:$PATH"
  cd "$repo/python"
  aac=$(aac_export)
  "$py/bin/pip" install -q --upgrade -e "$aac[anchor,envelope]"
  echo "used  python: action-state-group/agent-action-capsule main $(git -C "$aac_main" rev-parse HEAD)" >> "$tmp/results/$lane"
  bash ../.github/scripts/python_extras_tests.sh "$1" "$py/bin/python"
}

# ts.yml, for one Node version.
ts_test() {
  local node
  node=$(node_home "$1")
  export PATH="$node/bin:$PATH" AAC_ROOT=$aac_ts CAPSULE_EMIT_GO_ROOT=../go ARTIFACT_MYSQL_TEST=1 ARTIFACT_POSTGRES_TEST=1
  cd "$repo/ts"
  node --version
  npm ci
  npm run format:check
  npm run lint
  npm run typecheck
  # Local only: the MySQL conformance case runs against MySQL in Docker's Linux
  # VM on a Mac and takes about 14 s there, over vitest's 5 s default (it
  # passes under it on CI's Linux runners). Same tests and assertions;
  # https://github.com/action-state-group/capsule-evidence/issues/485
  # Its MySQL tests start a default-sized MySQL container of their own, so the
  # two Node versions take turns.
  # A MySQL container that fails there is recorded in this file (#708).
  export ARTIFACT_MYSQL_DIAGNOSTICS="$cache/failures/$run_token/mysql-node$1.log"
  exclusive "$tmp/ts-mysql.lock" npm test -- --testTimeout=60000
  npm run build
  node scripts/check-packed-consumer.mjs
}

# python.yml store, for one Python version.
python_store() {
  local py aac cll_dir
  py=$(venv "store$1" "$1")
  cd "$repo"
  "$py/bin/pip" install -q -e ./python -e "./python-store[test]" ruff
  aac=$(aac_export)
  "$py/bin/pip" install -q --upgrade -e "$aac[anchor,envelope]"
  echo "used  python: action-state-group/agent-action-capsule main $(git -C "$aac_main" rev-parse HEAD)" >> "$tmp/results/$lane"
  cll_dir=$(mktemp -d "$tmp/cll.XXXXXX")
  export_checkout "$cll_main" "$cll_dir/src"
  "$py/bin/pip" install -q --upgrade "$cll_dir/src/python"
  echo "used  python: action-state-group/checkpointed-local-log main $(git -C "$cll_main" rev-parse HEAD)" >> "$tmp/results/$lane"
  "$py/bin/python" -m ruff check --config python-store/pyproject.toml python-store
  (cd python-store && env ${ramdisk:+"TMPDIR=$ramdisk"} "$py/bin/python" -m pytest -q)
}

# store-interlock.yml: the shelf written by one language and continued by
# another, in every pair of Go, Python and Rust (needs Python 3.10+ on PATH).
store_interlock() {
  local py
  py=$(venv storeinterlock 3.12)
  cd "$repo"
  PATH="$py/bin:$PATH" bash scripts/store-interlock.sh
}

# rust.yml test.
rust_test() {
  cd "$repo/rust"
  (cd capsule-emit/tests/vectors && shasum -a 256 -c SHA256SUMS)
  cargo fmt --all --check
  cargo clippy --locked --all-targets -- -D warnings
  cargo test --locked
  cargo test --locked -p capsule-evidence
  cargo clippy --locked -p capsule-evidence-store --all-targets --all-features -- -D warnings
  cargo test --locked -p capsule-evidence-store --all-features
}

# rust.yml artifact-store.
rust_artifact_store() {
  export CAPSULE_STORAGE_TEST_MYSQL="127.0.0.1:$mysql_port"
  export CAPSULE_STORAGE_TEST_POSTGRES="127.0.0.1:$shared_pg_port"
  cd "$repo/rust"
  cargo clippy --locked -p capsule-evidence-artifact --all-targets --all-features -- -D warnings
  # Build before taking the lock, so it is held only while the tests run.
  cargo test --locked -p capsule-evidence-artifact --all-features --no-run
  db_exclusive rust_artifact_tests
}
rust_artifact_tests() {
  reset_dbs
  cargo test --locked -p capsule-evidence-artifact --all-features
}

# rust.yml conformance, against scitt-cose and capsule-anchor at their main,
# each resolved once here, as rust.yml's resolve step does. The commits used
# go into the step's results, which the summary prints.
rust_conformance() {
  local ref scitt anchor scitt_sha anchor_sha
  scitt=$(checkout_main scitt-cose)
  anchor=$(checkout_main capsule-anchor)
  scitt_sha=$(git -C "$scitt" rev-parse HEAD)
  anchor_sha=$(git -C "$anchor" rev-parse HEAD)
  echo "used  rust conformance: action-state-group/scitt-cose main $scitt_sha, action-state-group/capsule-anchor main $anchor_sha" >> "$tmp/results/$lane"
  ref=$(venv rust-ref 3.12)
  # The install builds in its source, and the conformance server runs in it.
  export_checkout "$anchor" "$tmp/anchor"
  (cd "$repo/python" && "$ref/bin/pip" install -q . "$tmp/anchor")
  "$ref/bin/python" -c "import scitt_cose, agent_action_capsule, capsule_evidence, capsule_anchor.app, uvicorn"
  export AAC_PYTHON="$ref/bin/python"
  cd "$repo/rust"
  local scripts="$PWD/capsule-emit/tests/scripts" log="$tmp/conformance.log"
  : > "$log"
  run() { cargo test --locked -p capsule-evidence --test "$1" -- --ignored --nocapture 2>&1 | tee -a "$log"; }
  AAC_VERIFY_LEDGER_SCRIPT="$scripts/verify_rust_ledger.py" run chain_ledger_conformance
  AAC_CHECKPOINT_VERIFY_SCRIPT="$scripts/checkpoint_invariance_check.py" run checkpoint_invariance
  AAC_SETTLEMENT_VERIFY_SCRIPT="$scripts/verify_rust_settlement.py" run settlement_conformance
  AAC_VERIFY_SCRIPT="$scripts/verify_rust_capsule.py" AAC_GO_VERIFY_DIR="$scitt/scitt-cose-go-verify" run cross_language_conformance
  AAC_VERIFY_ANCHOR_RECEIPT_SCRIPT="$scripts/verify_anchor_receipt.py" CAPSULE_ANCHOR_DIR="$tmp/anchor/packages" run anchor_conformance
  if grep -i "skipping" "$log"; then
    echo "a conformance test skipped itself" >&2
    exit 1
  fi
}

# rust.yml package.
rust_package() {
  local py
  py=$(venv cratemeta 3.12) # tomllib: the system python3 may predate it
  cd "$repo/rust"
  "$py/bin/python" ../.github/scripts/check_crate_metadata.py capsule-emit/Cargo.toml capsule-emit-artifact/Cargo.toml capsule-emit-store/Cargo.toml
  cargo package --list -p capsule-evidence
  cargo package --list -p capsule-evidence-artifact
  cargo package --list -p capsule-evidence-store
  cargo publish --locked --dry-run -p capsule-evidence-artifact
  # As in rust.yml: only when every workspace dependency is on crates.io.
  if grep -q '^  DEPS_ON_CRATES_IO: "true"' ../.github/workflows/rust.yml; then
    cargo publish --locked --dry-run -p capsule-evidence
    cargo publish --locked --dry-run -p capsule-evidence-store
  fi
}

# producer-interop.yml (main and nightly in CI). The vector generator rewrites
# committed vectors under go/testdata, so it runs in its lane's own tree.
producer_interop() {
  local py aac node24_home cll_run="$tmp/cll"
  export_checkout "$cll" "$cll_run"
  # npm ci --prefix fails through a symlink, and macOS's mktemp path has one.
  cll_run=$(cd "$cll_run" && pwd -P)
  py=$(venv interop 3.12)
  node24_home=$(node_home 24)
  cd "$repo"
  export PATH="$py/bin:$node24_home/bin:$PATH"
  export AAC_REPO=$aac_main CAPSULE_EMIT_TS_ROOT="$repo/ts" CAPSULE_EMIT_GO_ROOT="$repo/go"
  export CLL_GO_ROOT="$cll_run/go" CLL_TS_ROOT="$cll_run/ts"
  aac=$(aac_export)
  python -m pip install -q -e "$aac"
  python -m pip install -q -e ./python
  python -m pip install -q -e "$cll_run/python"
  python go/testdata/capsule-emit/format4-interop/scripts/generate_vectors.py
  (cd go && scripts/check-format4-interop.sh)
  (cd ts && npm ci && npm run test:interop)
  npm --prefix ts run build
  npm --prefix "$cll_run/ts" ci
  npm --prefix "$cll_run/ts" run build
  (cd go && scripts/check-producer-cll-interop.sh)
}

# clean-room-install.yml (main and nightly in CI). Built into a fresh
# directory instead of python/dist, which may hold older wheels locally.
clean_room() {
  local py room="$tmp/cleanroom"
  py=$(venv cleanroom-build 3.12)
  cd "$repo/python"
  "$py/bin/pip" install -q build && "$py/bin/python" -m build --outdir "$tmp/dist"
  "$py/bin/python" ../.github/scripts/check_python_package.py
  uv venv -q --seed --managed-python --python 3.12 "$room" > /dev/null
  "$room/bin/pip" install -q --upgrade pip
  "$room/bin/pip" install -q "$tmp"/dist/*.whl
  "$py/bin/python" - << 'PY' > "$tmp/extras.txt"
import tomllib
d = tomllib.load(open("pyproject.toml", "rb"))
print("\n".join(d["project"].get("optional-dependencies", {})))
PY
  local whl fail=0 e
  whl=$(ls "$tmp"/dist/*.whl)
  while read -r e; do
    [ -z "$e" ] && continue
    if "$room/bin/pip" install --dry-run -q "${whl}[${e}]" > /dev/null 2>&1; then
      echo "  ok    [$e]"
    else
      echo "  FAILS [$e] — declared in pyproject but not installable from PyPI"
      fail=1
    fi
  done < "$tmp/extras.txt"
  ((fail == 0))
  CAPSULE_WITNESS=off LED_PATH="$tmp/led_path" "$room/bin/python" - << 'PY'
import os, tempfile
from capsule_evidence import seal
led = os.environ["LEDGER"] = os.path.join(tempfile.mkdtemp(), "ledger")
seal({"vendor": "Frobozz", "total": "1240.19"}, action="write_order", operator="acme", developer="a@1", ledger=led)
seal({"status": "ok"}, action="confirm", operator="acme", developer="a@1", ledger=led)
print("seal() OK ->", led)
open(os.environ["LED_PATH"], "w").write(led)
PY
  local led out
  led=$(cat "$tmp/led_path")
  local rc=0
  out=$("$room/bin/agent-action-capsule" verify --store "$led" 2>&1) || rc=$?
  echo "$out"
  # As in clean-room-install.yml, a non-zero exit from the verifier fails the step.
  if ((rc != 0)); then echo "verify --store exited $rc on a fresh install" >&2; exit "$rc"; fi
  if echo "$out" | grep -q "capsule_id_mismatch"; then echo "capsule_id_mismatch on a fresh install" >&2; exit 1; fi
  if echo "$out" | grep -qE "ok: False"; then echo "a capsule failed verification on a fresh install" >&2; exit 1; fi
  echo "clean-room OK: fresh PyPI install can seal() and verify --store"
  "$room/bin/pip" install -q "${whl}[otel]"
  CAPSULE_WITNESS=off "$room/bin/python" - << 'PY'
import os
import pathlib
import tempfile

from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor

from capsule_evidence import read_ledger
from capsule_evidence.otel import CapsuleOTelSpanExporter

ledger = os.path.join(tempfile.mkdtemp(), "ledger")
exporter = CapsuleOTelSpanExporter(operator="acme", developer="dogfood@v1", ledger=ledger)
provider = TracerProvider()
provider.add_span_processor(SimpleSpanProcessor(exporter))
tracer = provider.get_tracer("capsule-emit-otel-dogfood")

with tracer.start_as_current_span("write_order") as span:
    span.set_attribute("http.request.method", "POST")
    span.set_attribute("gen_ai.provider.name", "local")
    span.set_attribute("gen_ai.input.messages", "must never reach the ledger")
provider.shutdown()

entries = list(read_ledger(ledger))
assert len(entries) == 1, f"expected exactly one sealed capsule, got {entries!r}"
raw = b"".join(p.read_bytes() for p in pathlib.Path(ledger).rglob("*") if p.is_file())
assert b"must never reach the ledger" not in raw, "never-enters content leaked into the ledger"
print("OTel dogfood OK -> sealed", entries[0]["capsule_id"])
PY
}

# artifact-interlock.yml (main and nightly in CI), every format.
artifact_interlock() {
  local py node24_home format inject
  py=$(venv interlock 3.12)
  node24_home=$(node_home 24)
  export PATH="$py/bin:$node24_home/bin:$PATH"
  export LANGUAGES="go ts python rust" CAPSULE_STORAGE_TEST_MYSQL="127.0.0.1:$interlock_port"
  export CAPSULE_STORAGE_TEST_POSTGRES="127.0.0.1:$shared_pg_port"
  cd "$repo"
  # cargo keeps a binary that is newer than its sources, and this tree is a
  # copy that keeps their old times: without this, a build another checkout left
  # in the shared target would run in place of this one's. Touched here, under
  # the target's lock. find does not follow the rust/target link.
  find rust -type f -exec touch {} +
  pip install -q "PyMySQL==1.2.3" "psycopg[binary]==3.3.9" -e "./python"
  (cd ts && npm ci && npm run build)
  for format in jsonl sqlite mysql postgres; do
    echo "--- interlock ($format)"
    .github/scripts/artifact-store-interlock.sh "$format"
    for inject in report storage read classes; do
      if INTERLOCK_INJECT=$inject .github/scripts/artifact-store-interlock.sh "$format" > /dev/null 2>&1; then
        echo "interlock ($format) passed with INTERLOCK_INJECT=$inject" >&2
        exit 1
      fi
    done
  done
}

hostname_lint() {
  local py
  py=$(venv lint 3.12)
  cd "$repo"
  "$py/bin/python" .github/hostname_lint.py .
}

# neutrality.yml's scanner self-test, then the dependency allowlist check on
# this head: permission by the head's own list, and no used name's mapping
# dropped or re-pointed against origin/main's list (the pull request's CI run
# also needs the base list's permission). CHECKOUT, the git repository, gives
# origin/main's list; the scan reads this lane's copy of the snapshot, which
# go_quality's `go mod tidy` in the repository does not touch.
neutrality_deps() {
  local checkout=$1 py base=.github/neutrality-dependencies.json
  py=$(venv neutrality 3.12)
  git -C "$checkout" rev-parse -q --verify 'origin/main^{commit}' > /dev/null || {
    echo "check.sh: no origin/main to read the base dependency allowlist from; run git fetch origin" >&2
    return 1
  }
  if git -C "$checkout" cat-file -e "origin/main:$base" 2> /dev/null; then
    git -C "$checkout" show "origin/main:$base" > "$tmp/neutrality-dependencies.base.json"
    base="$tmp/neutrality-dependencies.base.json"
  else
    echo "origin/main has no $base yet: checking the head allowlist against itself"
  fi
  cd "$repo"
  "$py/bin/python" .github/neutrality_scan.py --self-test
  "$py/bin/python" .github/neutrality_scan.py --deps . --base-allowlist "$base" --permission head
}

messaging_guard() {
  local py
  py=$(venv guard 3.12)
  cd "$repo"
  # One process per test module: two of them are most of this step's time, and
  # they share nothing. Only the plain layout is split: every discovered test
  # comes from a test*.py file here, and none chooses its own tests (load_tests).
  # Anything else, a load error included, runs as CI's one discovery.
  "$py/bin/python" - <<'PY'
import concurrent.futures, pathlib, subprocess, sys, unittest

def modules(suite):
    for test in suite:
        yield from modules(test) if isinstance(test, unittest.TestSuite) else [type(test).__module__]

names = sorted(set(modules(unittest.defaultTestLoader.discover(".github/tests"))))
files = {path.stem for path in pathlib.Path(".github/tests").glob("test*.py")}
if not names or not set(names) <= files or any(hasattr(sys.modules.get(file), "load_tests") for file in files):
    sys.exit(subprocess.call([sys.executable, "-m", "unittest", "discover", "-s", ".github/tests", "-v"]))
one = "import sys, unittest; sys.path.insert(0, '.github/tests'); unittest.main(module=None, argv=['unittest', '-v', sys.argv[1]])"
# Leaving the pool waits for every process, also when starting one failed.
with concurrent.futures.ThreadPoolExecutor(len(names)) as pool:
    runs = list(pool.map(lambda name: subprocess.run([sys.executable, "-c", one, name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT), names))
for run in runs:
    sys.stdout.buffer.write(run.stdout)
sys.exit(any(run.returncode for run in runs))
PY
  "$py/bin/python" .github/messaging_guard.py --self-test
  "$py/bin/python" .github/messaging_guard.py .
}

# otel-docs.yml: the OpenTelemetry options page quotes its pinned sources exactly,
# and the agent guide equals what its pinned skill generates.
otel_docs() {
  local py
  py=$(venv otel-docs 3.12)
  cd "$repo"
  "$py/bin/python" -m pip install -q "markdown-it-py==3.0.0"
  "$py/bin/python" -m unittest discover -s scripts -p "test_check_otel_docs.py" -v
  "$py/bin/python" scripts/check_otel_docs.py
}

# changelog-fold.yml: every changelog.d fragment a release tag contains is folded into
# CHANGELOG.md. It reads git tags, so it runs in the real checkout (needs full history
# and tags; CI fetches both).
changelog_fold() {
  local py
  py=$(venv changelog-fold 3.12)
  cd "$repo"
  "$py/bin/python" -m unittest discover -s scripts -p "test_check_changelog_fold.py" -v
  "$py/bin/python" scripts/check_changelog_fold.py .
}

# dco.yml: every commit this branch adds over origin/main is signed off.
dco() {
  cd "$repo"
  local base sha missing=0
  base=$(git merge-base HEAD origin/main)
  local list=.github/dco-imported-history.txt exempt
  if git cat-file -e "origin/main:$list" 2>/dev/null; then
    exempt=$(git show "origin/main:$list")
  else
    exempt=$(cat "$list" 2>/dev/null || true)
  fi
  while IFS= read -r sha; do
    # Imported history without a sign-off is skipped by exact SHA, from the list as it
    # is on origin/main (the head's own copy only while main has none), as dco.yml does.
    if grep -qx "$sha" <<<"$exempt"; then continue; fi
    if ! git log --format=%B -n 1 "$sha" | grep -qiE "^Signed-off-by: .+ <.+@.+>"; then
      echo "missing DCO sign-off: $(git log --format='%h %s' -n 1 "$sha")" >&2
      missing=1
    fi
  done < <(git rev-list "$base..HEAD")
  ((missing == 0))
}

# a2a-controls.yml: the offline tests always; the GETs against the live anchor
# (nightly in CI) with --full only.
a2a_controls() {
  local py
  py=$(venv a2a 3.12)
  cd "$repo"
  "$py/bin/python" -m unittest discover -s examples/a2a-ap2/boundary-seal -p "test_*.py" -v
  if ((full || a2a_live)); then
    "$py/bin/python" examples/a2a-ap2/boundary-seal/check_controls.py
    a2a_image
  fi
}

# a2a-controls.yml's "the server image builds and starts": the image installs a
# released package from PyPI, so a change that only works against the checkout
# fails here and nowhere else (#873). The container is named and labelled like a
# database, so the EXIT trap removes it.
a2a_image() {
  local name image rc=0
  name=$(db boundary-seal)
  # The image tag carries the run's unique token, not only a pid, so two hosts
  # on one daemon never share it.
  image=$(printf 'capsule-emit-check-%s-boundary-seal' "${run_token:-$$}" | tr '[:upper:]' '[:lower:]')
  a2a_built=0 a2a_started=0
  a2a_image_run "$name" "$image" || rc=$?
  # The name carries this run's pid, as every container of this script does;
  # only what this step created is removed, whatever failed.
  if ((a2a_started)); then dk rm -f "$name" > /dev/null 2>&1 || true; fi
  if ((a2a_built)); then dk rmi -f "$image" > /dev/null 2>&1 || true; fi
  return "$rc"
}
a2a_image_run() {
  local name=$1 image=$2 probe out=
  dk build -q -t "$image" examples/a2a-ap2/boundary-seal/server > /dev/null || return 1
  a2a_built=1
  dk run -d --rm --name "$name" "${run_labels[@]}" --network none "$image" > /dev/null || return 1
  a2a_started=1
  probe="import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2).read().decode())"
  for _ in $(seq 30); do
    out=$(dk exec "$name" python -c "$probe" 2> /dev/null) && break
    sleep 1
  done
  dk logs "$name"
  [[ "$out" == '{"status":"ok"}' ]]
}

# examples.yml, for one entry of .github/scripts/examples.sh.
example() {
  local py
  py=$(venv "example-$1" 3.12)
  bash "$repo/.github/scripts/examples.sh" "$1" "$py/bin/python"
}

# ---- run --------------------------------------------------------------------
#
# Lanes run at the same time; the steps in a lane run in order, except in the Go
# lane, where the race tests that need no database run beside coverage. Lanes that only
# read the working tree run in it (go: go_quality restores go.mod and go.sum
# before the tests start; rust: cargo locks its target directory). Every other
# lane works in its own copy (lane_tree). Each lane's output goes to its own log,
# printed in full when one of its steps fails.

mkdir -p "$tmp/logs" "$tmp/results"
step() {
  local name=$1 start=$SECONDS rc errexit=0
  shift
  echo
  echo "==> $name"
  # Lanes run with errexit off, so a failed step never ends the lane; keep
  # the caller's setting rather than turning errexit on.
  if [[ $- == *e* ]]; then errexit=1; fi
  set +e
  (
    set -euo pipefail
    "$@"
  )
  rc=$?
  if ((errexit)); then set -e; fi
  if ((rc == 0)); then
    echo "ok    $name ($((SECONDS - start))s)" >> "$tmp/results/$lane"
  else
    echo "FAIL  $name ($((SECONDS - start))s, exit $rc)" >> "$tmp/results/$lane"
  fi
}

# antislop.yml: no new anti-slop-go finding, compared with the merge base as CI
# compares with the base branch. It runs in the real checkout (it reads git).
# The linter is "installed" once ANTISLOP_BIN names one or scripts/antislop.py
# has built its own; asking it with its build step refused tells which. Exit 3
# means not installed; any other failure of the question fails the check.
antislop_built() {
  python3 -B -c 'import sys
sys.path.insert(0, sys.argv[1])
import antislop
def refuse(*a, **k): raise SystemExit(3)
antislop.run = refuse
antislop.binary()' "$repo/scripts"
}
antislop_floor() {
  cd "$repo"
  python3 -B scripts/antislop.py check --base "$(git merge-base HEAD origin/main)"
}

lane_lints() {
  # dco and the hostname lint read git; the messaging guard scans every *.md
  # file, so it runs on a copy that has no build output, as CI's checkout.
  local checkout=$repo
  step "dco" dco
  step "hostname lint" hostname_lint
  step "changelog fold" changelog_fold
  local built=0
  antislop_built || built=$?
  case $built in
    0) step "antislop" antislop_floor ;;
    3) echo "skip  antislop: the linter is not installed (run scripts/antislop.py check once to build it, or set ANTISLOP_BIN)" >> "$tmp/results/$lane" ;;
    *) echo "FAIL  antislop (cannot tell whether the linter is installed, exit $built)" >> "$tmp/results/$lane" ;;
  esac
  repo=$(lane_tree lints) || return 1
  step "neutrality dependencies" neutrality_deps "$checkout"
  step "messaging guard" messaging_guard
  step "otel docs" otel_docs
  step "a2a controls" a2a_controls
}
lane_go() {
  local race_pid
  step "go quality" go_quality
  # Some tests rewrite committed fixtures when asked to; the two suites must
  # then take turns.
  # Not `env | grep -q`: under pipefail its early exit fails the pipeline.
  local v rewrite=0
  for v in $(compgen -e); do
    case $v in EB_WRITE_* | EVIDENCEBOOK_* | UPDATE_* | CAPSULE_EMIT_UPDATE_*) rewrite=1 ;; esac
  done
  if [[ "${GOFLAGS:-}" == *-update* ]]; then rewrite=1; fi
  if ((rewrite)); then
    step "go test (coverage)" go_test
    step "go race" go_race nodb
  else
    step "go race" go_race nodb > "$tmp/go-race.log" 2>&1 &
    race_pid=$!
    step "go test (coverage)" go_test
    wait "$race_pid" || return 1
    cat "$tmp/go-race.log"
  fi
  step "go race (database packages)" go_race db
}
lane_go_light() {
  step "go quality" go_quality
  step "go test and race ($go_pkgs)" go_light
}
lane_ruff() {
  repo=$(lane_tree ruff) || return 1
  step "ruff" ruff_only
}
lane_python() {
  repo=$(lane_tree "py$1") || return 1
  step "python $1" python_test "$1"
}
lane_extras() {
  local e
  repo=$(lane_tree extras) || return 1
  for e in $(bash "$repo/.github/scripts/python_extras_tests.sh" --list); do
    step "python extras ($e)" python_extras "$e"
  done
}
lane_inspect_ai() {
  repo=$(lane_tree inspect) || return 1
  step "python inspect-ai" python_inspect_ai
}
lane_rust() {
  step "rust test" rust_test
  step "rust artifact store" rust_artifact_store
}
lane_rust_full() {
  lane_rust
  step "rust conformance" rust_conformance
  step "rust package" rust_package
}
lane_interop() {
  repo=$(lane_tree interop) || return 1
  step "producer interoperability" producer_interop
}
lane_store() {
  repo=$(lane_tree "store$1") || return 1
  step "python store $1" python_store "$1"
}
lane_store_interlock() {
  repo=$(lane_tree storeinterlock) || return 1
  step "store interlock" store_interlock
}
lane_clean_room() {
  repo=$(lane_tree cleanroom) || return 1
  step "clean-room install" clean_room
}
lane_interlock() {
  repo=$(lane_tree interlock) || return 1
  start_interlock_mysql || return 1
  interlock_port=$(db_port interlock 3306) || return 1
  wait_db interlock "$interlock_port" mysql -h127.0.0.1 -uroot -e "SELECT 1" || return 1
  # A fresh tree would rebuild every Rust dependency: its rust/target is a
  # cached directory, where cargo rebuilds only what changed. The interlock
  # runs the example binary from there after building it, so a second
  # check.sh (from another checkout) waits for the lock instead of replacing the
  # binary mid-run; the lock is released when the command exits.
  mkdir -p "$cache/interlock-rust-target" && ln -s "$cache/interlock-rust-target" "$repo/rust/target" || return 1
  step "artifact store interlock" exclusive "$cache/interlock-rust-target.lock" artifact_interlock
}
lane_example() {
  # Each installs the package editable, which writes build metadata into its tree.
  repo=$(lane_tree "example-$1") || return 1
  step "example $1" example "$1"
}
# otel-collector.yml: the Collector component's one entry, against the
# Python port installed from this tree.
otel_collector() {
  local py
  py=$(venv otelcol 3.12)
  "$py/bin/python" -m pip install -q -e "$repo/python[otel]"
  PYTHON="$py/bin/python" bash "$repo/examples/otel-collector/run.sh"
}
lane_otel_collector() {
  repo=$(lane_tree otelcol) || return 1
  step "otel collector" otel_collector
}
# The capsulectl module (its own go.mod, as go/otelcollector has): formatting,
# module files, vet and tests, run from a clean tree of HEAD.
capsulectl_check() {
  need jq sha256sum python3 || return 1
  # The ledger tests that need MySQL and PostgreSQL, and the Go/Python agreement
  # tests, skip without these (capsule-cli's CI sets the same).
  dk exec "$(db go-mysql)" mysql -uroot -e "CREATE DATABASE IF NOT EXISTS capsule_cli_test" || return 1
  dk exec "$(db go-postgres)" psql -q -U postgres -c "DROP DATABASE IF EXISTS capsule_cli_test" -c "CREATE DATABASE capsule_cli_test" || return 1
  export CAPSULE_CLI_TEST_MYSQL_PORT=$go_mysql_port CAPSULE_CLI_TEST_POSTGRES_PORT=$pg_port
  cd "$repo/capsulectl"
  echo "used  capsulectl: action-state-group/checkpointed-local-log main $(git -C "$cll_main" rev-parse HEAD)" >> "$tmp/results/$lane"
  CAPSULECTL_TEST_PYTHON=$(CAPSULECTL_CLL_CHECKOUT=$cll_main bash scripts/python-verifiers.sh) || return 1
  export CAPSULECTL_TEST_PYTHON
  test -z "$(gofmt -l .)"
  # The lane tree is not a git checkout: compare the module files before and after.
  cp go.mod "$tmp/capsulectl.go.mod" && cp go.sum "$tmp/capsulectl.go.sum"
  go mod tidy
  cmp go.mod "$tmp/capsulectl.go.mod" && cmp go.sum "$tmp/capsulectl.go.sum"
  go vet ./...
  # capsulectl.yml's neutral-modules step.
  bash scripts/check-neutral-deps.sh || return 1
  go test -count=1 ./...
}
lane_capsulectl() {
  repo=$(lane_tree capsulectl) || return 1
  step "capsulectl" capsulectl_check
}
# adapters/dapr and adapters/buzz: each folder's own documented check, the one
# its adapter-*.yml workflow runs. The dapr module is separate from go/, so
# this is the only lane that tests its packages. Its check compares go.mod and
# go.sum with the index (git diff --exit-code), and a lane tree has no .git:
# index the files first. No commit, so no git identity is needed.
adapter_dapr_check() {
  need go git || return 1
  cd "$repo/adapters/dapr" || return 1
  git init -q && git add go.mod go.sum || return 1
  bash scripts/check.sh
}
lane_adapter_dapr() {
  repo=$(lane_tree adapter-dapr) || return 1
  step "adapters/dapr" adapter_dapr_check
}
adapter_buzz_check() {
  need go uv || return 1
  cd "$repo/adapters/buzz" || return 1
  bash scripts/check.sh
}
lane_adapter_buzz() {
  repo=$(lane_tree adapter-buzz) || return 1
  step "adapters/buzz" adapter_buzz_check
}
lane_ts() {
  repo=$(lane_tree "ts$1") || return 1
  step "typescript (node $1)" ts_test "$1"
}

snapshot

lanes_running=1
for spec in "${lanes[@]}"; do
  lane=${spec/:/-}
  args=()
  if [[ "$spec" == *:* ]]; then args=("${spec#*:}"); fi
  (
    # Not called in a condition: bash ignores errexit inside a function
    # called from one, including each step's own set -e. A lane whose setup
    # (its tree copy or databases) fails records that.
    set +e
    "lane_${spec%%:*}" ${args[@]+"${args[@]}"}
    rc=$?
    if ((rc != 0)); then echo "FAIL  $lane setup (exit $rc)" >> "$tmp/results/$lane"; fi
  ) > "$tmp/logs/$lane.log" 2>&1 < /dev/null &
  pids+=("$!")
  echo "started lane $lane"
done
# A lane that exits non-zero fails the check even if every step it recorded
# passed (it may have stopped before recording the rest).
for i in "${!lanes[@]}"; do
  lane=${lanes[$i]/:/-}
  wait "${pids[$i]}" || echo "FAIL  lane $lane exited $?" >> "$tmp/results/$lane"
done
lanes_running=0

failed=0
for spec in "${lanes[@]}"; do
  lane=${spec/:/-}
  if [[ ! -s "$tmp/results/$lane" ]] || grep -q '^FAIL' "$tmp/results/$lane"; then
    failed=$((failed + 1))
    echo
    echo "==> lane $lane failed; its output:"
    cat "$tmp/logs/$lane.log"
  fi
done

# failure_records: names the containers this run recorded when they failed.
# Unlike last-run, the next run keeps them.
failure_records() {
  local f
  for f in "$cache/failures/$run_token"/*.log; do
    if [[ -f "$f" ]]; then echo "failed container record: $f"; fi
  done
}

# Keep every lane's log, passing ones included, until the next run.
rm -rf "$cache/last-run" && cp -R "$tmp/logs" "$cache/last-run" || true

echo
echo "==> summary ($SECONDS s; lane logs in $cache/last-run)"
for spec in "${lanes[@]}"; do
  lane=${spec/:/-}
  cat "$tmp/results/$lane" 2> /dev/null || echo "FAIL  lane $lane recorded no step"
done
failure_records
if ((failed)); then
  echo "check.sh: $failed lane(s) failed" >&2
  exit 1
fi
echo "check.sh: all steps passed"
