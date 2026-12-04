#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run one OpenTelemetry quickstart in a fresh virtual environment.
#
#   sh otel/run.sh N    # native seal() with trace correlation
#   sh otel/run.sh 1    # CapsuleOTelSpanExporter
#   sh otel/run.sh 2    # seal_otlp_file over a Collector file export
#   sh otel/run.sh 3    # seal the export file's digest
#   sh otel/run.sh 4    # the Collector's capsule exporter (capsule-emit main)
#   sh otel/run.sh 5    # agentgateway records joined to model calls (capsule-emit main)
#   sh otel/run.sh agent  # check the claims agent against every claim
#
# N, 1, 2, 3 and agent install the latest published capsule-emit release at
# run time. The repository's CI also sets CAPSULE_EMIT_SPEC to run them
# against capsule-emit main; leave it unset to use the release.
#
# 4 and 5 use parts of capsule-emit that no release has yet, so they fetch
# capsule-emit's source at one commit of main and install from it: the commit
# in CAPSULE_EMIT_MAIN_SHA when set (CI and the full check pass the one they
# resolved), else main as it is now. Option 4 also needs Go, to build the
# Collector.
set -eu

case "${1:-}" in
  N | n) script=N-native/quickstart.py ;;
  1) script=1-span-exporter/quickstart.py ;;
  2) script=2-otlp-backfill/quickstart.py ;;
  3) script=3-export-digest/quickstart.py ;;
  4) script=4-collector/quickstart.py ;;
  5) script=5-agentgateway-join/quickstart.py ;;
  agent) script=agent.py ;;
  *) echo "usage: sh otel/run.sh N|1|2|3|4|5|agent" >&2; exit 2 ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
# The examples keep every checkpoint local: no witness is contacted, even when
# CAPSULE_WITNESS_URL is set in your shell.
CAPSULE_WITNESS=off
export CAPSULE_WITNESS
# Settings from your shell that would change what the examples show: an
# OpenTelemetry SDK switched off, your own service names in the records, or
# Python's -O mode.
unset OTEL_SDK_DISABLED OTEL_RESOURCE_ATTRIBUTES OTEL_SERVICE_NAME PYTHONOPTIMIZE
python=${PYTHON:-python3}
if ! "$python" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
  echo "run.sh: needs Python 3.10 or later; $python is $("$python" -V 2>&1). Set PYTHON to a newer one." >&2
  exit 1
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/capsule-examples.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

case "$1" in
  4 | 5)
    if [ -n "${CAPSULE_EMIT_SPEC:-}" ]; then
      echo "run.sh $1: options 4 and 5 run from capsule-emit main's source only; unset CAPSULE_EMIT_SPEC" >&2
      exit 2
    fi
    if [ "$1" = 4 ] && ! command -v go >/dev/null 2>&1; then
      echo "run.sh 4: Go is needed to build the Collector: https://go.dev/doc/install" >&2
      exit 1
    fi
    repo=https://github.com/action-state-group/capsule-emit
    sha=${CAPSULE_EMIT_MAIN_SHA:-}
    if [ -z "$sha" ]; then
      sha=$(sh "$here/../.github/scripts/resolve-capsule-emit-main.sh" | sed -n 's/^sha=//p')
      [ -n "$sha" ] || { echo "run.sh $1: could not resolve capsule-emit main" >&2; exit 1; }
    fi
    source="$work/capsule-emit"
    git init --quiet "$source"
    git -C "$source" fetch --quiet --depth 1 "$repo" "$sha"
    git -C "$source" -c advice.detachedHead=false checkout --quiet FETCH_HEAD
    got=$(git -C "$source" rev-parse HEAD)
    if [ "$got" != "$sha" ]; then
      echo "run.sh $1: fetched $got, not $sha" >&2
      exit 1
    fi
    echo "capsule-emit source: $repo @ $sha"
    if [ "$1" = 4 ]; then
      spec="$source/python[otel]"
      extra=opentelemetry-exporter-otlp-proto-http
    else
      spec="$source/python[otel,agentgateway]"
      extra=
    fi
    CAPSULE_EMIT_SOURCE=$source
    export CAPSULE_EMIT_SOURCE
    ;;
  *)
    spec=${CAPSULE_EMIT_SPEC:-capsule-emit[otel]}
    extra=
    ;;
esac

"$python" -m venv "$work/venv"
# $extra is one package name or empty, so it is left unquoted on purpose.
# PYTHONWARNINGS=ignore keeps setuptools' packaging deprecation warnings,
# printed while pip builds capsule-emit from source, out of the output.
# shellcheck disable=SC2086
PYTHONWARNINGS=ignore "$work/venv/bin/python" -m pip install --quiet --disable-pip-version-check --no-warn-script-location --upgrade \
  "$spec" "pydantic>=2" opentelemetry-sdk $extra
"$work/venv/bin/python" - <<'EOF'
import importlib.metadata as m
import json

dist = m.distribution("capsule-emit")
source = json.loads(dist.read_text("direct_url.json") or "{}")
commit = source.get("vcs_info", {}).get("commit_id")
if commit:
    origin = f"from {source['url']} @ {commit}"
elif "url" in source:
    origin = f"from the source above ({source['url']})"
else:
    origin = "from PyPI"
print("capsule-emit", dist.version, origin)
EOF
"$work/venv/bin/python" "$here/$script"
