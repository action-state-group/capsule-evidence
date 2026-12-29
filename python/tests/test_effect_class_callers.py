# SPDX-License-Identifier: Apache-2.0
"""A caller can say whether its action can be undone, and the record states
exactly that: the gate, the MCP server, the handshake capsules and the
seal-server example. Unstated, the record has no ``irreversibility_class``."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from capsule_evidence import bilateral
from capsule_evidence.adapters._base import CapsuleEmitterBase
from capsule_evidence.gate import gate_and_emit
from capsule_evidence.ledger import read_ledger

CLASS = "one_way_consequential"
DIGEST = "ab" * 32
PARTY = ("org", "agent@v1", "pay", DIGEST)

stated = pytest.mark.parametrize("given", [{}, {"irreversibility_class": CLASS}], ids=["unstated", "stated"])


class _Check:
    name = "check"

    def __init__(self, passes):
        self.passes = passes

    def check(self, inputs, output):
        return self.passes, None if self.passes else "reason"


def _assert_states(record, given):
    assert {k: v for k, v in record["effect"].items() if k == "irreversibility_class"} == given


@stated
@pytest.mark.parametrize("ran", [True, False])
@pytest.mark.parametrize("passes", [True, False])
def test_gate(tmp_path, given, ran, passes):
    ledger = tmp_path / "ledger"
    emitter = CapsuleEmitterBase(operator="org", developer="agent@v1", ledger=ledger, anchor=False)
    gate_and_emit("pay", [_Check(passes)], {"n": 1}, {"ok": 1}, emitter, ran=ran, on_block=lambda *_: None, **given)
    (record,) = read_ledger(ledger)
    _assert_states(record, given)


@stated
def test_mcp_server(tmp_path, given):
    pytest.importorskip("mcp", reason="mcp not installed")
    from capsule_evidence import server

    ledger = tmp_path / "ledger"
    said = server.capsule_record("pay", "{}", "{}", ledger=str(ledger), **given)
    assert said.startswith("sealed ")
    (record,) = read_ledger(ledger)
    _assert_states(record, given)


@stated
def test_handshake_capsules(tmp_path, given):
    ledger = str(tmp_path / "ledger")
    request = bilateral.seal_request(*PARTY, ledger=ledger, **given)
    for seal in (bilateral.seal_action, bilateral.seal_bilateral, bilateral.seal_ghost):
        _assert_states(seal(*PARTY, request.capsule_id, ledger=ledger, **given).capsule, given)
    _assert_states(request.capsule, given)


@stated
def test_seal_server_example(tmp_path, monkeypatch, given):
    pytest.importorskip("fastapi")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CAPSULE_LEDGER", raising=False)
    path = Path(__file__).resolve().parents[2] / "examples" / "seal-server" / "seal_server.py"
    spec = importlib.util.spec_from_file_location("seal_server_effect_class", path)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    module.seal(module.SealRequest(action="pay", operator="org", ledger="ledger", **given))
    (record,) = read_ledger("ledger")
    _assert_states(record, given)
