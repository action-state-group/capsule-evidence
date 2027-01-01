# SPDX-License-Identifier: Apache-2.0
"""``ledger view`` ties a refusal to a later record of the same call for Dapr Agents and Inspect."""
from __future__ import annotations

from capsule_evidence.adapters._base import CapsuleEmitterBase
from capsule_evidence.adapters.dapr_agents import DaprAgentsCapsuleEmitter
from capsule_evidence.adapters.inspect_ai import InspectAIListenerCore
from capsule_evidence.cli import main

_SAID = "the application states that it refused the call. A later record with the same call id"


def _view(ledger, capsys) -> str:
    capsys.readouterr()
    main(["ledger", "view", str(ledger)])
    return capsys.readouterr().out


def _inspect(ledger) -> InspectAIListenerCore:
    return InspectAIListenerCore(operator="o", developer="d", ledger=ledger, anchor=False)


def _ran(core, tool, call_id) -> None:
    core.seal_tool_call(sample_id="s", epoch=1, call_index=0, tool_name=tool, tool_call_id=call_id,
                        arguments={}, result="done")


def test_inspect_ties_a_refusal_to_a_later_run_of_the_same_call(tmp_path, capsys):
    ledger = tmp_path / "ledger.jsonl"
    core = _inspect(ledger)
    core.emit_refused("pay", call_id="c1", approver="policy")
    _ran(core, "ship", "c1")  # another tool
    _ran(core, "admin.pay", "c1")  # another tool whose name ends alike
    _ran(core, "pay", "c2")  # another call
    # Another framework's record with the same id is another call.
    other = CapsuleEmitterBase(operator="o", developer="d", ledger=ledger, anchor=False)
    other.emit_capsule("pay", effect={"type": "pay", "status": "dispatched"},
                       extra_compute={"openai_tool_call_id": "c1"})
    assert _SAID not in _view(ledger, capsys)
    _ran(core, "pay", "c1")
    assert _view(ledger, capsys).count(_SAID) == 1


def test_dapr_ties_a_refusal_to_a_later_record_of_the_same_call(tmp_path, capsys):
    ledger = tmp_path / "ledger.jsonl"
    e = DaprAgentsCapsuleEmitter(operator="o", developer="d", ledger=ledger, anchor=False)

    def approved(action, call_id):
        e.record_approval_response(action, instance_id="w", approval_request_id="r", approved=True,
                                   approver_id="a", tool_call_id=call_id)

    refusal = e.emit_refused("pay", call_id="c1", approver="policy").capsule
    assert refusal["model_attestation"]["compute_attestation"]["dapr_agents"] == {"tool_name": "pay", "tool_call_id": "c1"}
    approved("ship", "c1")  # another tool
    approved("admin.pay", "c1")
    e.emit_refused("admin/pay", call_id="c3", approver="policy")
    approved("admin/ship", "c3")  # alike up to the slash
    approved("pay", "c2")  # another call
    _ran(_inspect(ledger), "pay", "c1")  # another framework
    assert _SAID not in _view(ledger, capsys)
    approved("pay", "c1")
    assert _view(ledger, capsys).count(_SAID) == 1
