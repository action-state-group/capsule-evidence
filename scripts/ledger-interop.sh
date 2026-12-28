#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The SQL ledger across languages and tools (capsule-emit#633 item 10): one
# ledger written by Python and one imported from an older store, each read by
# agent-action-capsule `verify --store`, `capsulectl verify`, and the Rust
# ledger, which continues the Python-written one and has Python read it back.
# The caller has Python with `pip install -e python` and agent-action-capsule,
# `capsulectl` on PATH, and cargo. A step that CI covers elsewhere is skipped only
# when LEDGER_INTEROP_SKIP names it (capsulectl, rust); nothing skips by default.
set -euo pipefail
export CAPSULECTL_JSON=1 # capsulectl prints JSON at a terminal too
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export XDG_CONFIG_HOME="$work/config"
mkdir -p "$XDG_CONFIG_HOME"
py=${PYTHON:-python}

echo "==> Python writes a SQL ledger, and imports an older store into another"
"$py" - "$work" <<'PY'
import sys, warnings
warnings.simplefilter("ignore")
import capsule_evidence as c
from capsule_evidence import ledger_store
work = sys.argv[1]
for i in range(3):
    c.seal(None, action=f"a{i}", operator="acme", anchor=False, witness_url="https://w.invalid", ledger=f"{work}/sql")
# An older ledger store, written the way the earlier release did (the suite's hook allows it).
from capsule_evidence import ledger_layout
ledger_layout._refuse_old_writes = False
ledger_layout._allow_new_flat = True
ledger_store.create_store(__import__("pathlib").Path(f"{work}/old"), lines=[])
for i in range(3):
    c.seal(None, action=f"b{i}", operator="acme", anchor=False, witness_url="https://w.invalid", ledger=f"{work}/old")
PY
"$py" -m capsule_evidence.cli ledger import --sql "$work/old" "$work/imported"

for ledger in sql imported; do
  echo "==> agent-action-capsule verify --store, $ledger"
  agent-action-capsule verify --store "$work/$ledger" | tee "$work/aac-$ledger.out"
  grep -q "findings: none" "$work/aac-$ledger.out"
  if [[ ",${LEDGER_INTEROP_SKIP:-}," == *",capsulectl,"* ]]; then
    echo "==> capsulectl verify, $ledger: skipped by LEDGER_INTEROP_SKIP"
    continue
  fi
  echo "==> capsulectl verify, $ledger"
  capsulectl profile create --name "interop-$ledger" --type ledger --ledger "$work/$ledger" --read-only > /dev/null
  capsulectl --profile "interop-$ledger" verify | tee "$work/ctl-$ledger.out"
  grep -q '"store_checks":"passed"' "$work/ctl-$ledger.out"
  grep -q '"records_passed":3' "$work/ctl-$ledger.out"
done

if [[ ",${LEDGER_INTEROP_SKIP:-}," == *",rust,"* ]]; then
  echo "==> Rust continues the Python-written ledger: skipped by LEDGER_INTEROP_SKIP"
else
  echo "==> Rust continues the Python-written ledger and Python reads it back"
  CAPSULE_INTEROP_PYTHON="$(command -v "$py")" \
    cargo test --locked --manifest-path rust/Cargo.toml -p capsule-evidence --features sqlite --test sql_ledger_interop
fi
echo "ledger interop OK"
