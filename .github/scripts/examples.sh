#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The examples that render evidence or carry a test suite, each with what it
# installs and what it runs.
#
#   examples.sh --list            print the entry names
#   examples.sh <entry> <python>  install the entry into <python>'s environment
#                                 and run it; give each entry a fresh environment
#
# examples.yml runs one entry per matrix row; scripts/check.sh runs every entry,
# one lane each. Add an entry here and to that matrix together
# (.github/tests/test_examples_matrix.py checks that).
#
# Each demo and suite runs from a fresh temporary copy of its directory, so
# nothing it writes (ledgers, keys, traces) lands in the working tree. Each runs
# as a user would run it: no model key (the models are scripted), and the
# witness setting the example chooses itself (most demos set
# CAPSULE_WITNESS=off; the A2A suite witnesses against its own loopback server).
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)

entries=(
  agno strands llamaindex litellm openai-agents adk langchain
  msft-agent-framework nemo-guardrails goose
  aauth-capsule-interop nanda-tax-audit a2a-task-evidence a2a-ap2 five-minute
  claims-dataset otel-quickstarts otel-collector-quickstart two-organizations
  share-one-action mcp-tool-call-go
)


install() { "$py" -m pip install -q "$@"; }

# demo SCRIPT...: runs each script from a fresh copy of its directory (some
# demos write next to themselves, not to the working directory).
demo() {
  local s work
  for s in "$@"; do
    work=$(mktemp -d)
    cp -R "$repo/$(dirname "$s")/." "$work"
    echo "==> $s"
    (cd "$work" && "$py" "$(basename "$s")")
    rm -rf "$work"
  done
}

# suite DIR ARGS...: runs pytest over a fresh copy of the example DIR, which
# keeps the example's own pytest settings (its pyproject.toml).
suite() {
  local dir=$1 work
  shift
  work=$(mktemp -d)
  cp -R "$repo/$dir/." "$work"
  echo "==> pytest $dir $*"
  (cd "$work" && "$py" -m pytest -q -p no:cacheprovider "$@")
  rm -rf "$work"
}

run() {
  case "$1" in
    agno | strands | llamaindex | litellm | openai-agents | msft-agent-framework | nemo-guardrails)
      local dir pins=()
      case "$1" in
        msft-agent-framework | nemo-guardrails) dir=$1 ;;
        *) dir=$1-listener ;;
      esac
      # agent_framework/observability.py passes get_logger a second positional
      # argument, which opentelemetry-api 1.46.0 rejects at import
      # (capsule-evidence#559); 1.46.1 accepts it again. The exclusion keeps an
      # environment that already holds 1.46.0 from staying on it;
      # python_extras_tests.sh carries the same pin.
      if [[ $1 == msft-agent-framework ]]; then pins=("opentelemetry-api!=1.46.0"); fi
      # ${pins[@]+...}: bash before 4.4 calls an empty array unbound under set -u.
      install -e "$repo/python[$1]" ${pins[@]+"${pins[@]}"}
      if [[ $1 == msft-agent-framework ]]; then
        "$py" -c 'import importlib.metadata as m; print("opentelemetry-api", m.version("opentelemetry-api"))'
      fi
      demo "examples/$dir/demo.py"
      ;;
    adk)
      install -e "$repo/python[adk]"
      demo examples/adk-capsule/demo.py
      ;;
    langchain)
      # langgraph is in no extra; the LangGraph demo needs it.
      install -e "$repo/python[langchain]" langgraph
      demo examples/langchain-listener/demo.py examples/langchain-listener/langgraph_demo.py
      ;;
    goose)
      install -e "$repo/python[mcp]"
      demo examples/goose-capsule/contribution_demo.py
      ;;
    aauth-capsule-interop)
      install -e "$repo/python" pytest
      suite examples/aauth-capsule-interop test_bilateral.py
      ;;
    nanda-tax-audit)
      install -e "$repo/python" -e "$repo/examples/nanda-tax-audit" pytest pytest-asyncio
      suite examples/nanda-tax-audit tests
      demo examples/nanda-tax-audit/demo.py
      ;;
    a2a-task-evidence)
      install -e "$repo/python" -r "$repo/examples/a2a-task-evidence/requirements.txt" pytest
      suite examples/a2a-task-evidence
      ;;
    a2a-ap2)
      install -e "$repo/python"
      # Sandbox payments, whatever the caller's shell has set.
      DRY_RUN=1 demo examples/a2a-ap2/run_example.py
      ;;
    five-minute)
      install -e "$repo/python" pytest
      suite examples/five_minute test_run.py
      ;;
    claims-dataset)
      # Standard library only: no install.
      "$py" "$repo/.github/scripts/check_dataset.py" --self-test
      ;;
    otel-quickstarts)
      # run.sh makes its own virtual environment from $py and installs this
      # checkout into it; the entry installs nothing here. The README of each
      # quickstart says what it runs. Quickstart 4 is its own entry (it needs Go).
      for option in agent N 1 2 3 5; do
        echo "==> examples/otel/run.sh $option"
        CAPSULE_EVIDENCE_SPEC="$repo/python[otel,agentgateway]" PYTHON=$py sh "$repo/examples/otel/run.sh" "$option"
      done
      ;;
    otel-collector-quickstart)
      echo "==> examples/otel/run.sh 4"
      PYTHON=$py sh "$repo/examples/otel/run.sh" 4
      ;;
    two-organizations)
      # The README's commands against the capsulectl of this checkout (needs Go).
      install pytest
      local bin
      bin=$(mktemp -d)
      (cd "$repo/capsulectl" && go build -o "$bin/capsulectl" ./cmd/capsulectl)
      PATH="$bin:$PATH" suite examples/two-organizations .
      rm -rf "$bin"
      ;;
    mcp-tool-call-go)
      # Go only: run.sh builds capsulectl and the example with GOPROXY=off and
      # -mod=readonly, so the modules are fetched first. A requirement raised
      # in go/go.mod above the example's go.mod must fail here, but go mod
      # download would raise the example's go.mod to match, so a download
      # that changes go.mod or go.sum fails (and they are put back).
      local ex saved status=0
      ex="$repo/examples/mcp-tool-call-go"
      saved=$(mktemp -d)
      cp "$ex/go.mod" "$ex/go.sum" "$saved/"
      (cd "$repo/capsulectl" && go mod download)
      (cd "$ex" && go mod download)
      if ! cmp -s "$saved/go.mod" "$ex/go.mod" || ! cmp -s "$saved/go.sum" "$ex/go.sum"; then
        echo "examples.sh: go mod download changed examples/mcp-tool-call-go/go.mod or go.sum; run go mod tidy there" >&2
        cp "$saved/go.mod" "$saved/go.sum" "$ex/"
        status=1
      fi
      rm -rf "$saved"
      ((status == 0)) || return 1
      echo "==> examples/mcp-tool-call-go/run.sh"
      bash "$ex/run.sh"
      ;;
    share-one-action)
      install -e "$repo/python" pytest
      echo "==> pytest tests/test_share_one_action.py"
      (cd "$repo" && "$py" -m pytest -q -p no:cacheprovider tests/test_share_one_action.py)
      ;;
    *)
      echo "examples.sh: no entry $1 (examples.sh --list)" >&2
      return 2
      ;;
  esac
}

if [[ "${1:-}" == --list ]]; then
  printf '%s\n' "${entries[@]}"
  exit 0
fi
if [[ $# -ne 2 ]]; then
  echo "usage: $0 --list | <entry> <python>" >&2
  exit 2
fi
# The demos and suites run from a temporary directory, so a relative
# interpreter path is made absolute first (a bare name is found on PATH).
py=$2
if [[ "$py" == */* && "$py" != /* ]]; then py=$PWD/$py; fi
run "$1"
