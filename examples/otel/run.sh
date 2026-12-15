#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run one OpenTelemetry quickstart in a fresh virtual environment.
#
#   sh examples/otel/run.sh N    # native seal() with trace correlation
#   sh examples/otel/run.sh 1    # CapsuleOTelSpanExporter
#   sh examples/otel/run.sh 2    # seal_otlp_file over a Collector file export
#   sh examples/otel/run.sh 3    # seal the export file's digest
#   sh examples/otel/run.sh 4    # the Collector's capsule exporter (built from this checkout)
#   sh examples/otel/run.sh 5    # agentgateway records joined to model calls
#   sh examples/otel/run.sh agent  # check the claims agent against every claim
#
# N, 1, 2, 3, 5 and agent install the latest published capsule-evidence release
# at run time. Set CAPSULE_EVIDENCE_SPEC to a pip requirement to run them
# against something else, such as this checkout:
#   CAPSULE_EVIDENCE_SPEC="$PWD/python[otel,agentgateway]" sh examples/otel/run.sh 5
# (5 needs the agentgateway extra). 4 builds the Collector from this checkout
# (Go is needed) and always installs the checkout's Python package with it, so
# the two match; CAPSULE_EVIDENCE_SPEC does not apply to it.
set -eu

case "${1:-}" in
  N | n) script=N-native/quickstart.py ;;
  1) script=1-span-exporter/quickstart.py ;;
  2) script=2-otlp-backfill/quickstart.py ;;
  3) script=3-export-digest/quickstart.py ;;
  4) script=4-collector/quickstart.py ;;
  5) script=5-agentgateway-join/quickstart.py ;;
  agent) script=agent.py ;;
  *) echo "usage: sh examples/otel/run.sh N|1|2|3|4|5|agent" >&2; exit 2 ;;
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
work=$(mktemp -d "${TMPDIR:-/tmp}/capsule-evidence-examples.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

root=$(cd "$here/../.." && pwd)
case "$1" in
  4)
    if [ -n "${CAPSULE_EVIDENCE_SPEC:-}" ]; then
      echo "run.sh 4: it installs this checkout's Python package; unset CAPSULE_EVIDENCE_SPEC" >&2
      exit 2
    fi
    if ! command -v go >/dev/null 2>&1; then
      echo "run.sh 4: Go is needed to build the Collector: https://go.dev/doc/install" >&2
      exit 1
    fi
    spec="$root/python[otel]"
    extra=opentelemetry-exporter-otlp-proto-http
    CAPSULE_EVIDENCE_SOURCE=$root
    export CAPSULE_EVIDENCE_SOURCE
    ;;
  5)
    spec=${CAPSULE_EVIDENCE_SPEC:-capsule-evidence[otel,agentgateway]}
    extra=
    ;;
  *)
    spec=${CAPSULE_EVIDENCE_SPEC:-capsule-evidence[otel]}
    extra=
    ;;
esac

"$python" -m venv "$work/venv"
# $extra is one package name or empty, so it is left unquoted on purpose.
# PYTHONWARNINGS=ignore keeps setuptools' packaging deprecation warnings,
# printed while pip builds capsule-evidence from source, out of the output.
# shellcheck disable=SC2086
PYTHONWARNINGS=ignore "$work/venv/bin/python" -m pip install --quiet --disable-pip-version-check --no-warn-script-location --upgrade \
  "$spec" "pydantic>=2" opentelemetry-sdk $extra
"$work/venv/bin/python" - <<'EOF'
import importlib.metadata as m
import json

dist = m.distribution("capsule-evidence")
source = json.loads(dist.read_text("direct_url.json") or "{}")
commit = source.get("vcs_info", {}).get("commit_id")
if commit:
    origin = f"from {source['url']} @ {commit}"
elif "url" in source:
    origin = f"from the source above ({source['url']})"
else:
    origin = "from PyPI"
print("capsule-evidence", dist.version, origin)
EOF
"$work/venv/bin/python" "$here/$script"
