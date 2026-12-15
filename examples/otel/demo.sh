#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# The OpenTelemetry demo: Jaeger, one claims-agent run, and the commands that
# walk from a span to its capsule and back. examples/otel/DEMO.md is the runbook.
#
#   sh examples/otel/demo.sh          # start Jaeger, run the agent once, print what to do next
#   sh examples/otel/demo.sh check    # check both lookups and verify the demo ledger (what CI runs)
#   sh examples/otel/demo.sh reset    # remove the demo's Jaeger container and its files
#
# Needs Docker and Python 3.10 or later. It installs the latest published
# capsule-evidence release into examples/otel/.demo/venv. CI sets CAPSULE_EVIDENCE_SPEC to run it
# against this checkout, and DEMO_JAEGER_URL (with DEMO_OTLP_ENDPOINT)
# to use a Jaeger it already started, in which case Docker is not used.
set -eu

# Jaeger all-in-one, by the digest of its multi-arch image index (1.76.0).
JAEGER_IMAGE=jaegertracing/all-in-one:1.76.0@sha256:ab6f1a1f0fb49ea08bcd19f6b84f6081d0d44b364b6de148e1798eb5816bacac
LABEL=org.capsule-evidence.examples.demo=jaeger

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd -P)
# One container name per checkout, so another clone's reset never removes this one's Jaeger.
NAME=capsule-demo-jaeger-$(printf '%s' "$root" | cksum | cut -d' ' -f1)
state=$here/.demo
ledger=$state/ledger
mode=${1:-run}

case "$mode" in
  run | check | reset) ;;
  *) echo "usage: sh examples/otel/demo.sh [run|check|reset]" >&2; exit 2 ;;
esac

external=${DEMO_JAEGER_URL:+yes}
DEMO_JAEGER_URL=${DEMO_JAEGER_URL:-http://127.0.0.1:16686}
DEMO_OTLP_ENDPOINT=${DEMO_OTLP_ENDPOINT:-http://127.0.0.1:4318/v1/traces}

# Only a container this demo created is ever touched.
owned() {
  [ "$(docker inspect --format '{{index .Config.Labels "org.capsule-evidence.examples.demo"}}' "$NAME" 2>/dev/null)" = jaeger ]
}
remove_jaeger() {
  if docker inspect "$NAME" >/dev/null 2>&1; then
    if owned; then
      docker rm -f "$NAME" >/dev/null
    else
      echo "demo: a container named $NAME exists and this demo did not create it; leaving it alone" >&2
      exit 1
    fi
  fi
}

if [ "$mode" = reset ]; then
  if [ -z "$external" ] && ! command -v docker >/dev/null 2>&1; then
    echo "demo: docker is not installed, so there is no demo Jaeger container to remove"
  elif [ -z "$external" ]; then
    if ! docker info >/dev/null 2>&1; then
      echo "demo: Docker is not running, so the Jaeger container cannot be checked or removed; start Docker and run reset again" >&2
      exit 1
    fi
    remove_jaeger
  fi
  rm -rf "$state"
  echo "reset: Jaeger container and $state removed"
  exit 0
fi

# Python 3.10 or later: $PYTHON when set, else the newest python3.x on the PATH
# (a Mac's built-in python3 is 3.9).
python=
for candidate in ${PYTHON:-python3.14 python3.13 python3.12 python3.11 python3.10 python3}; do
  if "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
    python=$candidate
    break
  fi
done
if [ -z "$python" ]; then
  echo "demo: needs Python 3.10 or later (${PYTHON:-python3} is $("${PYTHON:-python3}" -V 2>&1)). Install one, or set PYTHON to it." >&2
  exit 1
fi
if [ -z "$external" ] && ! docker info >/dev/null 2>&1; then
  echo "demo: Docker is not running (or not installed): https://docs.docker.com/get-docker/" >&2
  exit 1
fi

# Settings from your shell that would send spans or capsules somewhere else, or
# change what the demo shows.
for var in $(env | sed -n 's/^\(OTEL_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$var"; done
unset PYTHONOPTIMIZE
# Spans and queries go to Jaeger on this machine, never through a proxy from your shell.
NO_PROXY=127.0.0.1,localhost
no_proxy=$NO_PROXY
export NO_PROXY no_proxy
CAPSULE_WITNESS=off
export CAPSULE_WITNESS

mkdir -p "$state"
# .ready marks a finished install, so a run stopped with Ctrl-C halfway starts the venv over.
if [ ! -f "$state/venv/.ready" ]; then
  rm -rf "$state/venv"
  "$python" -m venv "$state/venv"
fi
spec=${CAPSULE_EVIDENCE_SPEC:-capsule-evidence[otel]}
PYTHONWARNINGS=ignore "$state/venv/bin/python" -m pip install --quiet --disable-pip-version-check --no-warn-script-location --upgrade \
  "$spec" "pydantic>=2" opentelemetry-sdk opentelemetry-exporter-otlp-proto-http
touch "$state/venv/.ready"
ce="$state/venv/bin/capsule-evidence"
"$state/venv/bin/python" -c 'import importlib.metadata as m; print("capsule-evidence", m.version("capsule-evidence"))'

DEMO_LEDGER=$ledger
export DEMO_LEDGER DEMO_OTLP_ENDPOINT DEMO_JAEGER_URL

if [ "$mode" = check ]; then
  [ -d "$ledger" ] || { echo "demo: no demo ledger yet; run: sh examples/otel/demo.sh" >&2; exit 1; }
  exec "$state/venv/bin/python" "$here/demo_check.py" "$ledger" "$DEMO_JAEGER_URL" "$ce"
fi

# mode = run: a fresh Jaeger and a fresh ledger, so Jaeger shows one trace and
# the ledger holds that run's capsules only.
rm -rf "$ledger"
if [ -z "$external" ]; then
  remove_jaeger
  docker run -d --name "$NAME" --label "$LABEL" \
    -p 127.0.0.1:16686:16686 -p 127.0.0.1:4318:4318 \
    "$JAEGER_IMAGE" >/dev/null
  tries=0
  until "$state/venv/bin/python" -c "import urllib.request,sys; urllib.request.urlopen('$DEMO_JAEGER_URL/api/services', timeout=2)" 2>/dev/null; do
    tries=$((tries + 1))
    if [ "$tries" -gt 60 ]; then
      echo "demo: Jaeger did not become ready in 60 s; see: docker logs $NAME" >&2
      exit 1
    fi
    sleep 1
  done
fi

"$state/venv/bin/python" "$here/demo.py"

rel=${state#"$root"/}
cat <<EOF

Next (from the repository root):

  Jaeger:  $DEMO_JAEGER_URL/search?service=claims-agent
           open the trace, click payments.pay, read the receipt.digest tag

  Span to capsule:
    $rel/venv/bin/capsule-evidence ledger show $rel/ledger <receipt.digest>
    $rel/venv/bin/capsule-evidence verify --store $rel/ledger --require-signature

  Capsule to trace:
    $rel/venv/bin/capsule-evidence ledger view $rel/ledger
    $rel/venv/bin/capsule-evidence ledger show $rel/ledger <a capsule id from the list>
    then paste its trace_id into the "Lookup by Trace ID" box in Jaeger's top bar

  Both lookups, checked by a script:  sh examples/otel/demo.sh check
  Start over:                         sh examples/otel/demo.sh reset
EOF
