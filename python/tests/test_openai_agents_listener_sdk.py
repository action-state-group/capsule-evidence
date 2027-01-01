# SPDX-License-Identifier: Apache-2.0
"""OpenAI Agents SDK listener tests against the real SDK: hermetic
``Runner.run`` with a scripted model (no API key, no network). The
framework-free core is tested in ``test_openai_agents_listener.py``.
"""
from __future__ import annotations

import asyncio
import io
import warnings
from types import SimpleNamespace

import pytest
from test_openai_agents_listener import (  # helpers shared with the framework-free tests
    _compute,
    _hooks,
    _ledger,
    _no_egress,  # noqa: F401 -- the autouse fence: no checkpoint leaves the process
    _processor,
)

from capsule_evidence.verification import verify_capsule as verify

# ---------------------------------------------------------------------------
# Real SDK — hermetic Runner.run with a scripted model (no API key, no network)
# ---------------------------------------------------------------------------

agents = pytest.importorskip("agents")
_testing = pytest.importorskip("agents.testing")


@pytest.fixture
def _clean_processors():
    from agents.tracing import set_trace_processors

    set_trace_processors([])
    yield
    set_trace_processors([])


def _build_agent(tools):
    from agents import Agent
    from agents.testing import ScriptedModel, assistant_message, function_call

    def make(script):
        return Agent(name="probe", model=ScriptedModel(script), tools=tools)

    return make, function_call, assistant_message


@agents.function_tool
def get_price(symbol: str, qty: float) -> str:
    return f"{symbol}:{qty * 10.5}"


@agents.function_tool
def boom(x: str) -> str:
    raise ValueError("tool exploded")


def _script(*calls):
    from agents.testing import assistant_message, function_call

    def call(name, arguments, call_id, namespace=None):
        item = function_call(name, arguments, call_id=call_id)
        if namespace is not None:
            item.namespace = namespace
        return item

    return [[call(*c) for c in calls], [assistant_message("done")]]


def _real_run(agent, *, hooks=None, sensitive=True):
    from agents import RunConfig, Runner

    return asyncio.run(
        Runner.run(agent, "go", hooks=hooks,
                   run_config=RunConfig(trace_include_sensitive_data=sensitive))
    )


def _agent(tools=None):
    from agents import Agent
    from agents.testing import ScriptedModel

    def build(script):
        return Agent(name="probe", model=ScriptedModel(script),
                     tools=tools if tools is not None else [get_price, boom])

    return build


def test_real_run_processor_seals_the_chain(tmp_path, _clean_processors):
    from agents.tracing import set_trace_processors

    p = _processor(tmp_path)
    set_trace_processors([p])
    agent = _agent()(_script(("get_price", {"symbol": "ACME", "qty": 2.0}, "c1")))
    _real_run(agent)
    caps = _ledger(tmp_path)
    assert len(caps) == 2
    assert caps[0]["effect"]["status"] == "planned"
    assert caps[1]["effect"]["status"] == "confirmed"
    assert caps[1]["chain"]["parent_capsule_id"] == caps[0]["capsule_id"]


def test_real_run_processor_planned_has_no_arguments(tmp_path, _clean_processors):
    """The measured SDK ordering, asserted against the real runtime."""
    from agents.tracing import set_trace_processors

    p = _processor(tmp_path)
    set_trace_processors([p])
    agent = _agent()(_script(("get_price", {"symbol": "ACME", "qty": 2.0}, "c1")))
    _real_run(agent)
    comp = _compute(_ledger(tmp_path)[0])
    assert comp["args_observable"] is False
    assert "agent_input_digest" not in comp


def test_real_run_processor_detects_a_failing_tool(tmp_path, _clean_processors):
    """The verdict the hooks cannot see: failure_error_function absorbs the raise."""
    from agents.tracing import set_trace_processors

    p = _processor(tmp_path)
    set_trace_processors([p])
    agent = _agent()(_script(("boom", {"x": "a"}, "e1")))
    _real_run(agent)
    cap = _ledger(tmp_path)[1]
    assert cap["effect"]["status"] == "dispatched"
    assert cap["disposition"]["verdict_class"] == "errored"


def test_real_run_hooks_seal_the_arguments_before_the_tool_runs(tmp_path, _clean_processors):
    h = _hooks(tmp_path)
    agent = _agent()(_script(("get_price", {"symbol": "ACME", "qty": 2.0}, "c1")))
    _real_run(agent, hooks=h)
    caps = _ledger(tmp_path)
    assert caps[0]["effect"]["status"] == "planned"
    assert _compute(caps[0])["agent_input_digest"]


def test_real_run_float_arguments_chain(tmp_path, _clean_processors):
    """post-#135: a raw float from the model's JSON args seals and chains."""
    h = _hooks(tmp_path)
    agent = _agent()(_script(("get_price", {"symbol": "ACME", "qty": 2.5}, "c1")))
    _real_run(agent, hooks=h)
    caps = _ledger(tmp_path)
    assert len(caps) == 2
    assert caps[1]["chain"]["parent_capsule_id"] == caps[0]["capsule_id"]


def test_real_run_concurrent_tool_calls_chain_pairwise(tmp_path, _clean_processors):
    from agents.tracing import set_trace_processors

    p = _processor(tmp_path)
    set_trace_processors([p])
    agent = _agent()(_script(
        ("get_price", {"symbol": "A", "qty": 1.0}, "c1"),
        ("get_price", {"symbol": "B", "qty": 2.0}, "c2"),
        ("get_price", {"symbol": "C", "qty": 3.0}, "c3"),
    ))
    _real_run(agent)
    caps = _ledger(tmp_path)
    assert len(caps) == 6
    planned = {c["capsule_id"] for c in caps if c["effect"]["status"] == "planned"}
    outcomes = [c for c in caps if c["effect"]["status"] == "confirmed"]
    assert len(planned) == 3 and len(outcomes) == 3
    parents = {c["chain"]["parent_capsule_id"] for c in outcomes}
    assert parents == planned  # each outcome chained to a distinct planned capsule


def test_real_run_hooks_concurrent_tool_calls_chain_pairwise(tmp_path, _clean_processors):
    h = _hooks(tmp_path)
    agent = _agent()(_script(
        ("get_price", {"symbol": "A", "qty": 1.0}, "c1"),
        ("get_price", {"symbol": "B", "qty": 2.0}, "c2"),
        ("get_price", {"symbol": "C", "qty": 3.0}, "c3"),
    ))
    _real_run(agent, hooks=h)
    caps = _ledger(tmp_path)
    planned = {c["capsule_id"] for c in caps if c["effect"]["status"] == "planned"}
    parents = {c["chain"]["parent_capsule_id"] for c in caps
               if c["effect"]["status"] == "confirmed"}
    assert len(planned) == 3
    assert parents == planned


def test_real_run_sensitive_data_off_records_the_absence(tmp_path, _clean_processors):
    from agents.tracing import set_trace_processors

    p = _processor(tmp_path)
    set_trace_processors([p])
    agent = _agent()(_script(("get_price", {"symbol": "ACME", "qty": 2.0}, "c1")))
    _real_run(agent, sensitive=False)
    comp = _compute(_ledger(tmp_path)[1])
    assert comp["payload_withheld"] is True
    assert "agent_output_digest" not in comp


def test_real_run_hooks_unaffected_by_sensitive_data_off(tmp_path, _clean_processors):
    h = _hooks(tmp_path)
    agent = _agent()(_script(("get_price", {"symbol": "ACME", "qty": 2.0}, "c1")))
    _real_run(agent, hooks=h, sensitive=False)
    caps = _ledger(tmp_path)
    assert _compute(caps[0])["agent_input_digest"]
    assert _compute(caps[1])["agent_output_digest"]


def test_real_run_broken_listener_does_not_break_the_run(tmp_path, _clean_processors):
    """The never-raises guarantee, against the real runtime."""
    from agents.tracing import set_trace_processors

    p = _processor(tmp_path)

    def bad(**_kw):
        raise RuntimeError("ledger on fire")

    p.core.emit_capsule = bad  # type: ignore[method-assign]
    set_trace_processors([p])
    agent = _agent()(_script(("get_price", {"symbol": "ACME", "qty": 2.0}, "c1")))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        result = _real_run(agent)
    assert result.final_output == "done"


def test_real_run_broken_hooks_do_not_break_the_run(tmp_path, _clean_processors):
    h = _hooks(tmp_path)

    def bad(**_kw):
        raise RuntimeError("ledger on fire")

    h.core.emit_capsule = bad  # type: ignore[method-assign]
    agent = _agent()(_script(("get_price", {"symbol": "ACME", "qty": 2.0}, "c1")))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        result = _real_run(agent, hooks=h)
    assert result.final_output == "done"


def test_real_run_tool_exception_is_still_absorbed_by_the_sdk(tmp_path, _clean_processors):
    """The listener adds no exception of its own; the SDK's own policy still holds."""
    h = _hooks(tmp_path)
    agent = _agent()(_script(("boom", {"x": "a"}, "e1")))
    result = _real_run(agent, hooks=h)
    assert result.final_output == "done"


def test_real_run_raw_payloads_never_reach_the_ledger(tmp_path, _clean_processors):
    h = _hooks(tmp_path)
    agent = _agent()(_script(("get_price", {"symbol": "SECRETSYM", "qty": 2.0}, "c1")))
    _real_run(agent, hooks=h)
    assert "SECRETSYM" not in (tmp_path / "ledger.jsonl").read_text()


def test_real_run_add_trace_processor_accepts_the_processor(tmp_path, _clean_processors):
    """The shelf's acceptance test: registration through the documented API."""
    from agents.tracing import add_trace_processor

    p = _processor(tmp_path)
    add_trace_processor(p)  # must not raise
    agent = _agent()(_script(("get_price", {"symbol": "ACME", "qty": 2.0}, "c1")))
    _real_run(agent)
    assert len(_ledger(tmp_path)) == 2


def test_real_run_every_capsule_verifies(tmp_path, _clean_processors):
    h = _hooks(tmp_path)
    agent = _agent()(_script(("get_price", {"symbol": "ACME", "qty": 2.5}, "c1")))
    _real_run(agent, hooks=h)
    caps = _ledger(tmp_path)
    assert caps
    for cap in caps:
        assert verify(cap).ok, verify(cap).errors


# ---------------------------------------------------------------------------
# Calls that did not run, and calls that returned nothing
# ---------------------------------------------------------------------------

_ran: list = []


@agents.function_tool(needs_approval=True)
def pay(x: str) -> str:
    _ran.append(x)
    return "paid"


@agents.function_tool
def nothing(x: str) -> None:
    _ran.append(x)


@agents.tool_input_guardrail
def too_much(data):
    return agents.ToolGuardrailFunctionOutput.reject_content("too much")


@agents.tool_input_guardrail
def stop_run(data):
    return agents.ToolGuardrailFunctionOutput.raise_exception()


@agents.function_tool(tool_input_guardrails=[too_much])
def ruled(x: str) -> str:
    _ran.append(x)
    return "ran"


@agents.function_tool(tool_input_guardrails=[stop_run])
def tripped(x: str) -> str:
    _ran.append(x)
    return "ran"


def _since(callback):
    """Skip where the installed SDK does not have this processor callback."""
    from agents.tracing import TracingProcessor

    return pytest.mark.skipif(not hasattr(TracingProcessor, callback), reason=f"SDK without {callback}")


def _outcomes(tmp_path, tool, *, answer=None, sensitive=True):
    """Run one call of *tool*, answer its approval, return its outcome records."""
    from agents import RunConfig, Runner
    from agents.tracing import set_trace_processors

    _ran.clear()
    set_trace_processors([_processor(tmp_path)])
    agent = _agent([pay, nothing, ruled, tripped])(_script((tool, {"x": "1"}, "c1")))
    config = RunConfig(trace_include_sensitive_data=sensitive)
    try:
        result = asyncio.run(Runner.run(agent, "go", run_config=config))
        if answer:
            state = result.to_state()
            getattr(state, answer)(result.interruptions[0])
            asyncio.run(Runner.run(agent, state, run_config=config))
    except agents.ToolInputGuardrailTripwireTriggered:
        pass
    caps = [c for c in _ledger(tmp_path) if c.get("chain")]
    assert all(verify(c).ok for c in caps)
    return [(c["disposition"]["verdict_class"], c["effect"]["status"]) for c in caps], [_compute(c) for c in caps]


@pytest.mark.parametrize("sensitive", [True, False])
@pytest.mark.parametrize("answer", [None, "reject"])
def test_real_run_a_call_that_waits_for_approval_is_not_confirmed(tmp_path, _clean_processors, answer, sensitive):
    """A no given when the run resumes gets no span, so the first record stays the only one."""
    outcomes, notes = _outcomes(tmp_path, "pay", answer=answer, sensitive=sensitive)
    assert _ran == []
    assert outcomes == [("executed", "dispatched")]
    assert notes[0]["openai_span_no_output"] is True


@pytest.mark.parametrize("sensitive", [True, False])
def test_real_run_an_approved_call_has_one_record_that_confirms(tmp_path, _clean_processors, sensitive):
    from agents.tracing import TracingProcessor

    outcomes, notes = _outcomes(tmp_path, "pay", answer="approve", sensitive=sensitive)
    assert _ran == ["1"]
    signal = hasattr(TracingProcessor, "on_local_tool_start")
    assert outcomes == [("executed", "dispatched"),
                        ("executed", "confirmed" if sensitive or signal else "dispatched")]
    assert notes[0]["openai_span_no_output"] is True
    if hasattr(TracingProcessor, "on_function_tool_call_id"):
        assert [n["openai_tool_call_id"] for n in notes] == ["c1", "c1"]


@_since("on_local_tool_start")
@pytest.mark.parametrize("sensitive", [True, False])
def test_real_run_a_tool_that_returns_nothing_is_confirmed(tmp_path, _clean_processors, sensitive):
    outcomes, notes = _outcomes(tmp_path, "nothing", sensitive=sensitive)
    assert (_ran, outcomes) == (["1"], [("executed", "confirmed")])
    assert "openai_span_no_output" not in notes[0]


@pytest.mark.skipif(
    not hasattr(__import__("agents.run_internal.tool_execution", fromlist=["x"]), "guardrail_span"),
    reason="SDK without a span per tool guardrail",
)
@pytest.mark.parametrize("sensitive", [True, False])
@pytest.mark.parametrize("tool,guardrail", [("ruled", "too_much"), ("tripped", "stop_run")])
def test_real_run_a_call_an_input_guardrail_turned_down_is_blocked(
    tmp_path, _clean_processors, tool, guardrail, sensitive
):
    outcomes, notes = _outcomes(tmp_path, tool, sensitive=sensitive)
    assert (_ran, outcomes) == ([], [("blocked", "planned")])
    assert notes[0]["openai_input_guardrail"] == guardrail
    assert "openai_approval_rejected" not in notes[0]


def test_real_run_a_standing_rejection_blocks_the_next_call(tmp_path, _clean_processors):
    """``always_reject``: the next call of the tool is turned down in a span of its own."""
    from agents import Runner
    from agents.testing import assistant_message, function_call
    from agents.tracing import set_trace_processors

    _ran.clear()
    set_trace_processors([_processor(tmp_path)])
    agent = _agent([pay])([[function_call("pay", {"x": "1"}, call_id="c1")],
                           [function_call("pay", {"x": "2"}, call_id="c2")], [assistant_message("done")]])
    result = asyncio.run(Runner.run(agent, "go"))
    state = result.to_state()
    state.reject(result.interruptions[0], always_reject=True)
    asyncio.run(Runner.run(agent, state))
    first, second = [c for c in _ledger(tmp_path) if c.get("chain")]
    assert _ran == []
    assert first["effect"]["status"] == "dispatched"
    assert (second["disposition"]["verdict_class"], second["effect"]["status"]) == ("blocked", "planned")
    assert _compute(second)["openai_approval_rejected"] is True


# ---------------------------------------------------------------------------
# Raises and timeouts, which the SDK turns into a text
# ---------------------------------------------------------------------------

def _tool(body, **kw):
    async def probe(x: str) -> str:
        return await body()

    return agents.function_tool(**kw)(probe)


async def _fine():
    return "fine"


async def _raises():
    raise ValueError("no")


async def _slow():
    await asyncio.sleep(5)


_OK, _RAISED, _UNKNOWN = ("executed", "confirmed"), ("errored", "dispatched"), ("executed", "dispatched")
_OWN_TEXT = {"failure_error_function": lambda context, error: "sorry"}
_OWN_TIMEOUT = {"timeout": 0.05, "timeout_error_function": lambda context, error: "late"}


@pytest.mark.parametrize("tool,traced,untraced", [
    pytest.param(_tool(_fine), _OK, _OK, id="returns"),
    pytest.param(_tool(_raises), _RAISED, _RAISED, id="raises"),
    pytest.param(_tool(_fine, **_OWN_TEXT), _OK, _UNKNOWN, id="returns, own error text"),
    pytest.param(_tool(_raises, **_OWN_TEXT), _RAISED, _UNKNOWN, id="raises, own error text"),
    pytest.param(_tool(_fine, failure_error_function=None), _OK, _OK, id="returns, no error text"),
    pytest.param(_tool(_slow, timeout=0.05), _RAISED, _RAISED, id="times out"),
    pytest.param(_tool(_slow, **_OWN_TIMEOUT), _UNKNOWN, _UNKNOWN, id="times out, own text"),
    pytest.param(_tool(_fine, **{**_OWN_TIMEOUT, "timeout": 60}), _OK, _OK, id="returns in time, own text"),
])
@pytest.mark.parametrize("tracing", [True, False])
def test_real_run_hooks_tell_a_raise_from_a_return(tmp_path, _clean_processors, tool, traced, untraced, tracing):
    from agents import RunConfig, Runner

    agent = _agent([tool])(_script(("probe", {"x": "1"}, "c1")))
    config = RunConfig(tracing_disabled=not tracing)
    asyncio.run(Runner.run(agent, "go", hooks=_hooks(tmp_path), run_config=config))
    planned, outcome = _ledger(tmp_path)
    expected = traced if tracing else untraced
    assert (outcome["disposition"]["verdict_class"], outcome["effect"]["status"]) == expected
    assert _compute(outcome).get("openai_outcome_unknown", False) is (expected == _UNKNOWN)
    assert outcome["chain"]["parent_capsule_id"] == planned["capsule_id"]
    assert verify(outcome).ok


def test_real_run_processor_reads_the_sdks_timeout_text(tmp_path, _clean_processors):
    from agents.tracing import set_trace_processors

    set_trace_processors([_processor(tmp_path)])
    _real_run(_agent([_tool(_slow, timeout=0.05)])(_script(("probe", {"x": "1"}, "c1"))))
    outcome = _ledger(tmp_path)[1]
    assert (outcome["disposition"]["verdict_class"], outcome["effect"]["status"]) == _RAISED


def test_the_default_error_text_is_the_sdks_own(monkeypatch):
    from agents import tool as sdk

    from capsule_evidence.adapters.openai_agents_listener import _is_default_error_text

    assert _is_default_error_text(None, sdk.default_tool_error_function(None, ValueError("no")))
    assert not _is_default_error_text(None, "fine")
    for text in ("Went wrong.", "Went wrong: {} (sorry)"):  # a later SDK's words
        monkeypatch.setattr(sdk, "default_tool_error_function", lambda context, error, text=text: text.format(error))
        assert _is_default_error_text(None, text.format("no"))
        assert not _is_default_error_text(None, "An error occurred")


@pytest.mark.parametrize("sensitive", [True, False])
@pytest.mark.parametrize("tool,expected", [
    pytest.param(_tool(_slow, timeout=0.05), _RAISED, id="times out"),
    pytest.param(_tool(_slow, **_OWN_TIMEOUT), _UNKNOWN, id="times out, own text"),
    pytest.param(_tool(_raises, **_OWN_TEXT), _RAISED, id="raises, own error text"),
])
def test_real_run_both_surfaces_agree_on_one_call(tmp_path, _clean_processors, tool, expected, sensitive):
    from agents import RunConfig, Runner
    from agents.tracing import set_trace_processors

    (tmp_path / "h").mkdir()
    (tmp_path / "p").mkdir()
    set_trace_processors([_processor(tmp_path / "p")])
    agent = _agent([tool])(_script(("probe", {"x": "1"}, "c1")))
    config = RunConfig(trace_include_sensitive_data=sensitive)
    asyncio.run(Runner.run(agent, "go", hooks=_hooks(tmp_path / "h"), run_config=config))
    for surface in ("h", "p"):
        outcome = _ledger(tmp_path / surface)[1]
        assert (outcome["disposition"]["verdict_class"], outcome["effect"]["status"]) == expected
        assert _compute(outcome).get("openai_outcome_unknown", False) is (expected == _UNKNOWN)
        assert "openai_span_no_output" not in _compute(outcome)


class _Formatter:
    def __call__(self, args):
        return "sorry"

    def __bool__(self):  # the SDK asks only whether there is one
        return False


def _hidden():
    from agents.tool_guardrails import ToolGuardrailFunctionOutput, tool_output_guardrail

    @tool_output_guardrail
    def hide(data):
        return ToolGuardrailFunctionOutput.reject_content("hidden")

    return {"tool_output_guardrails": [hide]}


@pytest.mark.parametrize("body", [_fine, _raises])
@pytest.mark.parametrize("replaced_by", ["formatter", "guardrail"])
@pytest.mark.parametrize("tracing", [True, False])
def test_real_run_an_error_text_that_can_be_replaced(tmp_path, _clean_processors, body, replaced_by, tracing):
    from agents import RunConfig, Runner

    guarded = replaced_by == "guardrail"
    agent = _agent([_tool(body, **(_hidden() if guarded else {}))])(_script(("probe", {"x": "1"}, "c1")))
    config = RunConfig(tracing_disabled=not tracing, tool_error_formatter=None if guarded else _Formatter())
    asyncio.run(Runner.run(agent, "go", hooks=_hooks(tmp_path), run_config=config))
    outcome = _ledger(tmp_path)[1]
    got = (outcome["disposition"]["verdict_class"], outcome["effect"]["status"])
    if tracing:
        assert got == (_OK if body is _fine else _RAISED)
    else:  # an SDK that does not ask the formatter (0.22) leaves its own text, which is known
        assert got == _UNKNOWN or (got == _RAISED and body is _raises and not guarded)


@pytest.mark.parametrize("limits,verdict", [(_OWN_TIMEOUT, "executed"), ({"timeout": 0.05}, "errored")])
def test_real_run_every_processor_and_call_gets_the_hooks_word(tmp_path, _clean_processors, limits, verdict):
    from agents import Runner
    from agents.tracing import set_trace_processors

    for name in ("h", "p1", "p2"):
        (tmp_path / name).mkdir()
    set_trace_processors([_processor(tmp_path / "p1"), _processor(tmp_path / "p2", max_pending=1)])
    agent = _agent([_tool(_slow, **limits)])(_script(("probe", {"x": "1"}, "c1"), ("probe", {"x": "2"}, "c2")))
    asyncio.run(Runner.run(agent, "go", hooks=_hooks(tmp_path / "h", max_pending=1)))
    for name in ("h", "p1", "p2"):
        outcomes = [c for c in _ledger(tmp_path / name) if c["effect"]["status"] != "planned"]
        assert [c["effect"]["status"] for c in outcomes] == ["dispatched"] * 2
        assert [c["disposition"]["verdict_class"] for c in outcomes] == [verdict] * 2
        assert all(_compute(c).get("openai_outcome_unknown", False) is (verdict == "executed") for c in outcomes)
        assert not any("openai_call_state_lost" in _compute(c) for c in outcomes)


def test_processor_reads_the_timeout_of_a_namespaced_tool(tmp_path, _clean_processors):
    from agents.tracing import FunctionSpanData

    core = _processor(tmp_path)
    data = FunctionSpanData("billing.slow", None, "Tool 'slow' timed out after 0.01 seconds.")
    span = type("Span", (), {"span_id": "s1", "span_data": data, "error": None})()
    core.on_span_start(span)
    core.on_span_end(span)
    outcome = _ledger(tmp_path)[1]
    assert (outcome["disposition"]["verdict_class"], outcome["effect"]["status"]) == _RAISED


def test_real_run_a_timeout_that_raises(tmp_path, _clean_processors):
    from agents import Runner
    from agents.exceptions import ToolTimeoutError
    from agents.tracing import set_trace_processors

    (tmp_path / "h").mkdir()
    (tmp_path / "p").mkdir()
    set_trace_processors([_processor(tmp_path / "p")])
    tool = _tool(_slow, timeout=0.05, timeout_behavior="raise_exception")
    with pytest.raises(ToolTimeoutError):
        asyncio.run(Runner.run(_agent([tool])(_script(("probe", {"x": "1"}, "c1"))), "go", hooks=_hooks(tmp_path / "h")))
    assert [c["effect"]["status"] for c in _ledger(tmp_path / "h")] == ["planned"]
    outcome = _ledger(tmp_path / "p")[1]
    assert (outcome["disposition"]["verdict_class"], outcome["effect"]["status"]) == _RAISED


# ---------------------------------------------------------------------------
# One call, both surfaces: one action in ``ledger view``
# ---------------------------------------------------------------------------

@pytest.fixture()
def _both(tmp_path, _clean_processors):
    """A runner with the hooks and the processor on one ledger."""
    from agents import RunConfig, Runner
    from agents.tracing import set_trace_processors

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)  # both on one ledger, on purpose here
        processor, hooks = _processor(tmp_path), _hooks(tmp_path)
    set_trace_processors([processor])

    def run(tool, *calls, state=None, **config):
        agent = _agent([tool])(_script(*calls)) if state is None else state[0]
        return agent, asyncio.run(Runner.run(
            agent, "go" if state is None else state[1], hooks=hooks, run_config=RunConfig(**config)))

    run.processor = processor
    return run


def _shown(tmp_path) -> tuple[list[str], str]:
    """The ids that ``ledger view`` marks as a second view, and its whole text."""
    from capsule_evidence.viewer import render_table

    out = io.StringIO()
    records = _ledger(tmp_path)
    results = [SimpleNamespace(capsule_id=r["capsule_id"], ok=True) for r in records]
    render_table(records, verify_results=results, out=out)
    return [x.split()[0] for x in out.getvalue().splitlines() if "  same call as " in x], out.getvalue()


def _by_surface(tmp_path, surface):
    return [c for c in _ledger(tmp_path) if _compute(c)["openai_surface"] == surface]


def test_one_call_seen_by_both_surfaces_reads_as_one_action(tmp_path, _both):
    _both(_tool(_fine), ("probe", {"x": "1"}, "c1"))
    hooks, processor = _by_surface(tmp_path, "hooks"), _by_surface(tmp_path, "processor")
    assert len({_compute(c)["openai_span_id"] for c in hooks + processor}) == 1
    marked, out = _shown(tmp_path)
    assert marked == [c["capsule_id"][:14] for c in processor]
    assert out.count(f"same call as {hooks[0]['capsule_id'][:14]}") == 2
    assert '2 records marked "same call as" are a second view of a call that is listed already' in out
    assert "say different things" not in out


def test_two_calls_at_once_with_the_same_arguments_read_as_two(tmp_path, _both):
    _both(_tool(_fine), ("probe", {"x": "1"}, "c1"), ("probe", {"x": "1"}, "c2"))
    first = [c for c in _by_surface(tmp_path, "hooks") if c["effect"]["status"] == "planned"]
    marked, out = _shown(tmp_path)
    assert len(first) == 2 and len(marked) == 4
    assert all(out.count(f"same call as {c['capsule_id'][:14]}") == 2 for c in first)


def test_records_that_disagree_keep_their_own_state_in_the_view(tmp_path, _both, monkeypatch):
    from capsule_evidence.adapters import openai_agents_listener

    class Lost(dict):  # as when the hooks' word does not reach the processor
        def get(self, key, default=None):
            return None

    monkeypatch.setattr(openai_agents_listener, "_HOOK_OUTCOMES", Lost())
    _both(_tool(_slow, **_OWN_TIMEOUT), ("probe", {"x": "1"}, "c1"))
    marked, out = _shown(tmp_path)
    rows = [x for x in out.splitlines() if "probe:" in x and "pending" not in x]
    assert ["probe:applied" in x for x in rows] == ["same call as" in x for x in rows] == [False, True]
    assert "probe:dispatched_unconfirmed" in rows[0] and len(marked) == 2
    one, other = (x.split()[0] for x in rows)
    assert (f"{one} and {other} are the same call and say different things: "
            "executed dispatched_unconfirmed, executed applied.") in out


def test_without_tracing_no_span_id_is_sealed(tmp_path, _both):
    _both(_tool(_fine), ("probe", {"x": "1"}, "c1"), tracing_disabled=True)
    records = _ledger(tmp_path)
    assert [_compute(c)["openai_surface"] for c in records] == ["hooks"] * 2
    assert not any("openai_span_id" in _compute(c) for c in records)
    assert _shown(tmp_path)[0] == []


@pytest.mark.parametrize("calls,joined", [(1, 2), (2, 0)])
def test_span_ids_that_an_application_repeats_join_no_two_calls(tmp_path, _both, monkeypatch, calls, joined):
    from agents.tracing import get_trace_provider

    monkeypatch.setattr(type(get_trace_provider()), "gen_span_id", lambda self: "span_mine")
    _both(_tool(_fine), *[("probe", {"x": "1"}, f"c{n}") for n in range(calls)])
    assert {_compute(c).get("openai_span_id") for c in _ledger(tmp_path)} == {"span_mine"}
    assert len(_shown(tmp_path)[0]) == joined


def test_an_applications_own_processor_changes_nothing(tmp_path, _both):
    from agents.tracing import TracingProcessor, add_trace_processor

    seen = []
    own = type("Own", (TracingProcessor,), {
        name: (lambda self, *args, name=name: seen.append(name))
        for name in ("on_trace_start", "on_trace_end", "on_span_start", "on_span_end", "shutdown", "force_flush")})
    add_trace_processor(own())
    _both(_tool(_fine), ("probe", {"x": "1"}, "c1"))
    assert "on_span_end" in seen and len(_shown(tmp_path)[0]) == 2


# ---------------------------------------------------------------------------
# A rejection that the SDK reports to no listener
# ---------------------------------------------------------------------------

def test_real_run_a_rejected_call_is_chained_to_the_paused_one(tmp_path, _both):
    tool = _tool(_fine, needs_approval=True)
    agent, paused = _both(tool, ("probe", {"x": "1"}, "c1"))
    item, state = paused.interruptions[0], paused.to_state()
    before = _ledger(tmp_path)
    state.reject(item)
    refused = _both.processor.emit_refused(
        item.qualified_name, item.arguments, reason="too much", call_id=item.call_id, approver="policy").capsule
    assert _compute(refused)["agent_input_digest"] == _compute(before[-1])["agent_input_digest"]
    _both(tool, state=(agent, state))
    assert [c["capsule_id"] for c in _ledger(tmp_path)] == [c["capsule_id"] for c in [*before, refused]]
    assert (refused["disposition"]["verdict_class"], refused["effect"]["status"]) == ("blocked", "planned")
    assert _compute(refused)["openai_tool_call_id"] == "c1"
    if hasattr(agents.tracing.TracingProcessor, "on_function_tool_call_id"):
        assert refused["chain"]["parent_capsule_id"] == before[-1]["capsule_id"]
        assert "A later record chained to it" in _shown(tmp_path)[1]
    else:  # before 0.27 the SDK does not give the processor the id
        assert refused.get("chain") is None
    assert verify(refused).ok


def test_real_run_an_approved_call_is_no_longer_open_for_a_refusal(tmp_path, _both):
    tool = _tool(_fine, needs_approval=True)
    agent, paused = _both(tool, ("probe", {"x": "1"}, "c1"))
    state = paused.to_state()
    state.approve(paused.interruptions[0])
    _both(tool, state=(agent, state))
    assert _both.processor.emit_refused("probe", call_id="c1", approver="policy").capsule.get("chain") is None


def test_a_namespaced_tool_seen_by_both_surfaces_reads_as_one_action(tmp_path, _both):
    from agents import tool_namespace

    _both(tool_namespace(name="billing", description="b", tools=[_tool(_fine)])[0], ("probe", {"x": "1"}, "c1", "billing"))
    names = {_compute(c)["openai_surface"]: c["action_id"].split("/")[0] for c in _ledger(tmp_path)}
    assert names == {"hooks": "probe", "processor": "billing.probe"}
    assert len(_shown(tmp_path)[0]) == 2
