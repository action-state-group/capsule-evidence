# SPDX-License-Identifier: Apache-2.0
"""``irreversibility_classes`` at an adapter's setup reaches the effect of its
records; a tool it does not name states no class."""
from __future__ import annotations

import asyncio
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from capsule_evidence.adapters import _base
from capsule_evidence.adapters._base import CapsuleEmitterBase
from capsule_evidence.ledger import read_ledger

CLASSES = {"pay": "one_way_consequential", "search": "two_way"}
MODULES = (
    "adk", "agno_listener", "crewai", "dapr_agents", "hermes", "inspect_ai", "langchain_listener",
    "litellm_listener", "llamaindex_listener", "mcp",
    "msft_agent_framework", "nemo_guardrails", "openai_agents_listener", "strands_listener",
)


def _emitters():
    for name in MODULES:
        module = importlib.import_module(f"capsule_evidence.adapters.{name}")
        for cls in vars(module).values():
            if isinstance(cls, type) and issubclass(cls, CapsuleEmitterBase) and cls.__module__ == module.__name__:
                yield cls


EMITTERS = [CapsuleEmitterBase, *_emitters()]


def _make(cls, tmp_path, **kw):
    kw.setdefault("irreversibility_classes", CLASSES)
    return cls(operator="org", developer="agent@v1", ledger=tmp_path / "ledger", anchor=False, **kw)


def _class(record):
    return record["effect"].get("irreversibility_class", "unstated")


def test_every_adapter_module_is_covered():
    folder = Path(_base.__file__).parent
    found = {p.stem for p in folder.glob("*.py") if "(CapsuleEmitterBase" in p.read_text(encoding="utf-8")}
    assert found == {*MODULES, "langchain"}  # langchain.py needs its framework: tested below


@pytest.mark.parametrize("cls", EMITTERS, ids=lambda c: c.__name__)
def test_each_adapter_states_the_class_of_a_named_tool_only(tmp_path, cls):
    emitter = _make(cls, tmp_path)
    assert _class(emitter.emit_refused("pay", {"n": 1}, approver="policy").capsule) == "one_way_consequential"
    assert _class(emitter.emit_refused("other", {"n": 1}, approver="policy").capsule) == "unstated"
    without = _make(cls, tmp_path, irreversibility_classes=None)
    assert _class(without.emit_refused("pay", {"n": 1}, approver="policy").capsule) == "unstated"


def _assert_only_pay_has_an_effect(tmp_path):
    """The records of a finished ``pay`` and a finished ``other`` call, where the
    adapter writes no effect for a call it was told nothing about."""
    pay, other = read_ledger(tmp_path / "ledger")
    effect = {k: pay["effect"].get(k) for k in ("type", "status", "irreversibility_class")}
    assert effect == {"type": "pay", "status": "dispatched", "irreversibility_class": "one_way_consequential"}
    assert "effect" not in other


def test_crewai_wrap(tmp_path):
    from capsule_evidence.adapters.crewai import CrewAICapsuleEmitter

    emitter = _make(CrewAICapsuleEmitter, tmp_path)
    for name in ("pay", "other"):
        emitter.wrap(lambda n: {"n": n}, name)(1)
    _assert_only_pay_has_an_effect(tmp_path)


def test_crewai_wrap_async(tmp_path):
    from capsule_evidence.adapters.crewai import CrewAICapsuleEmitter

    async def tool(n):
        return {"n": n}

    emitter = _make(CrewAICapsuleEmitter, tmp_path)
    for name in ("pay", "other"):
        asyncio.run(emitter.wrap(tool, name)(1))
    _assert_only_pay_has_an_effect(tmp_path)


def test_mcp_capture(tmp_path):
    from capsule_evidence.adapters.mcp import MCPCapsuleEmitter
    from capsule_evidence.connector import ConnectorEvent

    emitter = _make(MCPCapsuleEmitter, tmp_path)
    for name in ("pay", "other"):
        emitter.capture(ConnectorEvent(name=name, tool_input={"n": 1}, tool_output={"ok": 1}))
    _assert_only_pay_has_an_effect(tmp_path)


def test_adk_tool_missing_from_effects(tmp_path):
    from capsule_evidence.adapters.adk import ADKCapsuleEmitter

    emitter = _make(ADKCapsuleEmitter, tmp_path)
    for name in ("pay", "other"):
        emitter.after_tool_callback(SimpleNamespace(name=name), {"n": 1}, None, {"ok": 1})
    _assert_only_pay_has_an_effect(tmp_path)


@pytest.mark.parametrize("name", ["pay", "other"])
def test_adk_long_running_tool_missing_from_effects(tmp_path, name):
    # The pending record, an update and the final one: the call went out in all three.
    from capsule_evidence.adapters.adk import ADKCapsuleEmitter

    emitter = _make(ADKCapsuleEmitter, tmp_path, long_running_final=lambda r: r["status"] == "done")
    tool = SimpleNamespace(name=name, is_long_running=True)
    context = SimpleNamespace(function_call_id="call-1")
    emitter.after_tool_callback(tool, {"n": 1}, context, {"status": "pending"})
    for status in ("half", "done"):  # ADK sends the later responses as events
        response = SimpleNamespace(name=name, id="call-1", response={"status": status})
        emitter.tap_event(SimpleNamespace(
            get_function_calls=lambda: [], get_function_responses=lambda r=response: [r],
        ))
    records = read_ledger(tmp_path / "ledger")
    outcomes = [r["model_attestation"]["compute_attestation"]["adk_outcome"] for r in records]
    assert outcomes == ["pending", "update", "final"]
    for record in records:
        if name == "other":
            assert "effect" not in record
        else:
            assert (record["effect"]["status"], _class(record)) == ("dispatched", "one_way_consequential")


def test_langchain_handler(tmp_path):
    pytest.importorskip("langchain_core")
    from capsule_evidence.adapters.langchain import LangChainCapsuleEmitter

    emitter = _make(LangChainCapsuleEmitter, tmp_path)
    for name in ("pay", "other"):
        emitter.on_tool_start({"name": name}, "1", run_id=name)
        emitter.on_tool_end("ok", run_id=name)
    _assert_only_pay_has_an_effect(tmp_path)


def test_nemo_log_adapter_takes_it_from_the_config(tmp_path):
    pytest.importorskip("nemoguardrails")
    from capsule_evidence.adapters.nemo_guardrails import get_capsule_log_adapter_class

    adapter = _make(get_capsule_log_adapter_class(), tmp_path)
    assert _class(adapter.recorder.emit_refused("pay", approver="policy").capsule) == "one_way_consequential"


def test_the_effect_type_decides_and_a_stated_class_is_kept(tmp_path):
    emitter = _make(CapsuleEmitterBase, tmp_path)

    def sealed(action, effect):
        given = None if effect is None else dict(effect)
        capsule = emitter.emit_capsule(action, effect=effect).capsule
        assert effect == given  # the caller's dict is not changed
        return capsule

    assert _class(sealed("step", {"type": "pay", "status": "dispatched"})) == "one_way_consequential"
    assert _class(sealed("pay", {"type": "note", "status": "dispatched"})) == "unstated"
    assert _class(sealed("pay", {"status": "dispatched"})) == "one_way_consequential"
    stated = {"type": "pay", "status": "dispatched", "irreversibility_class": "one_way_terminal"}
    assert _class(sealed("pay", stated)) == "one_way_terminal"
    assert "effect" not in sealed("pay", None)


def test_the_setting_is_copied(tmp_path):
    classes = dict(CLASSES)
    emitter = _make(CapsuleEmitterBase, tmp_path, irreversibility_classes=classes)
    classes["pay"] = "two_way"
    assert _class(emitter.emit_refused("pay", approver="policy").capsule) == "one_way_consequential"


@pytest.mark.parametrize("bad", ["", None, 1])
def test_a_class_that_is_not_a_string_is_refused_at_setup(tmp_path, bad):
    with pytest.raises(ValueError, match=r"irreversibility_classes\['pay'\]"):
        _make(CapsuleEmitterBase, tmp_path, irreversibility_classes={"pay": bad})


def test_mcp_tool_and_its_effect_type(tmp_path):
    from capsule_evidence.adapters.mcp import MCPCapsuleEmitter

    emitter = _make(MCPCapsuleEmitter, tmp_path)

    @emitter.tool()
    def search(q):
        return {"q": q}

    @emitter.tool(effect_type="pay")
    def settle(n):
        return {"n": n}

    search("a")
    settle(1)
    assert [_class(r) for r in read_ledger(tmp_path / "ledger")] == ["two_way", "one_way_consequential"]


def test_agentgateway_plan_and_outcome(tmp_path):
    pytest.importorskip("grpc")
    from capsule_evidence.adapters import ext_mcp_pb2
    from capsule_evidence.adapters.agentgateway import CapsuleEmitServicer

    servicer = _make(CapsuleEmitServicer, tmp_path)
    context = SimpleNamespace(invocation_metadata=lambda: ())
    for tool in ("pay", "other"):
        body = b'{"name":"%s","arguments":{}}' % tool.encode()
        servicer.CheckRequest(ext_mcp_pb2.McpRequest(method="tools/call", mcp_request=body), context)
        servicer.CheckResponse(ext_mcp_pb2.McpResponse(method="tools/call", mcp_response=b'{"content":[]}'), context)
    records = read_ledger(tmp_path / "ledger")
    assert [_class(r) for r in records] == ["one_way_consequential"] * 2 + ["unstated"] * 2
