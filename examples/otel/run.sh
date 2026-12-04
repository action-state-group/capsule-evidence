#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Run one OpenTelemetry quickstart in a fresh virtual environment.
#
#   sh otel/run.sh N    # native seal() with trace correlation
#   sh otel/run.sh 1    # CapsuleOTelSpanExporter
#   sh otel/run.sh 2    # seal_otlp_file over a Collector file export
#   sh otel/run.sh 3    # seal the export file's digest
#   sh otel/run.sh agent  # check the claims agent against every claim
#
# Installs the latest published capsule-emit release at run time. The
# repository's CI also sets CAPSULE_EMIT_SPEC to run against capsule-emit main;
# leave it unset to use the release.
set -eu

case "${1:-}" in
  N | n) script=N-native/quickstart.py ;;
  1) script=1-span-exporter/quickstart.py ;;
  2) script=2-otlp-backfill/quickstart.py ;;
  3) script=3-export-digest/quickstart.py ;;
  agent) script=agent.py ;;
  *) echo "usage: sh otel/run.sh N|1|2|3|agent" >&2; exit 2 ;;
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
venv=$(mktemp -d "${TMPDIR:-/tmp}/capsule-examples-venv.XXXXXX")
trap 'rm -rf "$venv"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

"$python" -m venv "$venv"
"$venv/bin/python" -m pip install --quiet --disable-pip-version-check --no-warn-script-location --upgrade \
  "${CAPSULE_EMIT_SPEC:-capsule-emit[otel]}" "pydantic>=2" opentelemetry-sdk
"$venv/bin/python" - <<'EOF'
import importlib.metadata as m
import json

dist = m.distribution("capsule-emit")
source = json.loads(dist.read_text("direct_url.json") or "{}")
commit = source.get("vcs_info", {}).get("commit_id")
print("capsule-emit", dist.version, f"from {source['url']} @ {commit}" if commit else "from PyPI")
EOF
"$venv/bin/python" "$here/$script"
