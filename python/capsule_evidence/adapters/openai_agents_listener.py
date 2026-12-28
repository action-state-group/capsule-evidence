# SPDX-License-Identifier: Apache-2.0
"""OpenAI Agents SDK listener — planned/confirmed/failed capsules per tool call.

Two registration surfaces, because **neither one alone is complete**. Both are
first-class, documented extension points of the SDK; neither needs a fork::

    from agents import Agent, Runner
    from agents.tracing import add_trace_processor
    from capsule_evidence.adapters.openai_agents_listener import (
        OpenAIAgentsCapsuleProcessor,   # a real TracingProcessor
        OpenAIAgentsCapsuleHooks,       # a real RunHooks
    )

    processor = OpenAIAgentsCapsuleProcessor(operator="acme-co", developer="my-agent@v1")
    add_trace_processor(processor)                       # global, no per-run wiring

    hooks = OpenAIAgentsCapsuleHooks(operator="acme-co", developer="my-agent@v1")
    await Runner.run(agent, "...", hooks=hooks)          # per-run, richer payload

Requires ``pip install "capsule-evidence[openai-agents]"``.

Fifth sibling in the listener family (``crewai_listener`` / ``langchain_listener``
/ ``agno_listener`` / the proposed ``strands_listener``), with the same core/shell
split and the same two-record chain:

- before the tool runs → **planned** capsule (the commitment record)
- after it returns     → **confirmed** capsule, ``confirms``-chained to the planned one
- tool raised / errored → ``verdict="errored"``, ``effect.status="dispatched"``, chained
- turned down before it ran (approval rejected, tool input guardrail) →
  ``verdict="blocked"``, ``effect.status="planned"``, chained (processor only)
- span closed with no output, no error and no sign that the tool started →
  ``effect.status="dispatched"``, marked ``openai_span_no_output`` (processor only)

Which surface carries the tool arguments? (measured, not assumed)
-----------------------------------------------------------------
Verified by running a real ``Runner.run`` against the released
``openai-agents==0.22.0`` wheel with a scripted model (``agents.testing``), a
probe ``TracingProcessor`` and a probe ``RunHooks`` registered together. The
observed event order for one tool call is::

    span_start(FunctionSpanData)  input=None          <-- args NOT here yet
    hook_start                    tool_arguments='{"symbol":"ACME","qty":2.5}'
    hook_end                      result='ACME:26.25'
    span_end(FunctionSpanData)    input='{"symbol":...}'  output='ACME:26.25'

Two facts fall out of that, and they pull in opposite directions:

**1. The hooks carry the arguments; the tracing processor does not carry them in
time.** ``span_data.input`` is assigned *inside* the ``with function_span(...)``
block, after the span has already started and therefore after ``on_span_start``
has already fired (``agents/run_internal/tool_execution.py:1805`` opens the span,
``:1819`` assigns the input). So a processor's planned capsule — the one that must
be sealed *before* the tool runs to be a commitment at all — cannot commit to the
arguments. ``RunHooks.on_tool_start`` receives a ``ToolContext`` exposing
``tool_arguments`` and ``tool_call_id`` (``agents/lifecycle.py:70-82``) *before*
execution, ungated.

Worse for the processor: both assignments are guarded by
``if self.config.trace_include_sensitive_data:`` (``tool_execution.py:1818`` and
``:1854``). That flag defaults to the env var
``OPENAI_AGENTS_TRACE_INCLUDE_SENSITIVE_DATA`` (default ``"true"``,
``agents/run_config.py:52-55``) and is a single ``RunConfig`` field away from
``False`` — at which point ``span_data.input`` and ``.output`` stay ``None`` for
the whole span and the processor sees **no payload at all**. The hooks are
unaffected by that flag. Measured both ways.

**2. The hooks have no error callback.** ``RunHooksBase`` has **no
``on_tool_error``** (``agents/lifecycle.py``). A ``@function_tool`` that raises is
caught by its ``failure_error_function`` (default ``default_tool_error_function``),
which turns the exception into an ordinary string for the model, and
``on_tool_end`` gets that string. The SDK also puts a ``SpanError`` on the function
span. The processor reads it when the span ends; the hook reads it from the current
span, which is the tool's own while ``on_tool_end`` runs. With tracing off there is
no such span, and the hook goes by the tool's settings: the SDK's own error texts
are known, a tool without a ``failure_error_function`` ends the run instead, and
where the application can put its own text in place of an error the outcome is not
known (:func:`_hook_outcome`).

**3. A timeout is an error that no span shows.** The SDK hands over a text and sets
no error. Its default text is read as one on both surfaces. A call that took as long as
the tool's timeout and returned another text has an unknown outcome for the hook; the
processor cannot see that a tool has a timeout. When both run in one process, the hook
passes on what it could not confirm (``_HOOK_OUTCOMES``), so the two do not disagree.

So: **hooks for the arguments, processor for calls that never started and for runs
without a hook.** Each is honest about what it could not see.

  ===================  ==========================  =========================
  what                 ``…CapsuleHooks``           ``…CapsuleProcessor``
  ===================  ==========================  =========================
  args on *planned*    yes (pre-execution)         no — not yet assigned
  args at all          yes, ungated                only if sensitive data on
  outcome payload      yes                         only if sensitive data on
  error vs. success    yes; see 2. for tracing off yes — ``span.error``
  pairing key          ``tool_call_id`` (exact)    ``span_id`` (exact)
  registration         ``Runner.run(hooks=…)``     ``add_trace_processor(…)``
  ===================  ==========================  =========================

Run both and you get two independent chains for the same call — deliberately not
auto-merged, because correlating them would mean matching on
``(tool_name, arguments)``, which is ambiguous for two concurrent identical calls
with different outcomes. A guessed correlation is not evidence either. The
constructor warns once when a second listener binds the same ledger path, so the
duplication is a decision rather than a surprise.

Concurrency
-----------
A model turn can emit several tool calls and the SDK runs them concurrently: the
probe above with three calls in one turn produced three ``span_start`` events
before any ``hook_start``, and all three ``hook_start`` events before any
``hook_end``. No FIFO pairing is safe. Both shells pair on an exact identity —
``span.span_id`` for the processor, ``ToolContext.tool_call_id`` for the hooks —
so interleaved calls chain to the right parent.

Observation only, deliberately
------------------------------
The SDK has in-path denial surfaces (``agents/tool_guardrails.py``, and the tool
approval flow reachable from ``ToolContext``). **This listener touches none of
them.** It reads events and writes nothing back. Deny belongs to the gate layer,
not to the evidence layer; see the ``observation_mode`` proposal in capsule-evidence
#48. Every capsule sealed here is stamped ``observation_mode="event_stream"``
so no reader attributes an enforcement decision to it.

Never-raises
------------
``TracingProcessor``'s own contract asks for it ("Handle errors gracefully to
prevent disrupting agent execution", ``processor_interface.py``), and the hooks
are awaited on the tool path where an exception would abort the turn. Every
sealing path here is individually guarded: a broken ledger or anchor endpoint
warns and is skipped, and can never turn a working tool call into a failed one.
The tool's *own* exception, where one escapes, propagates unchanged.

Privacy: inputs and outputs are digested, never stored — the ledger carries
``agent_input_digest`` / ``agent_output_digest`` only. Floats in tool payloads are
canonicalized to RFC 8785 decimal strings by the ``_base`` funnel (capsule-evidence
#135), so a ``{"qty": 2.5}`` argument seals and chains rather than failing closed.

All sealing logic lives in the framework-free :class:`OpenAIAgentsListenerCore`
(fully testable without the SDK installed); the two shells bind it to the SDK's
two extension points.
"""
from __future__ import annotations

import json
import re
import threading
import time
import warnings
import weakref
from collections import OrderedDict
from typing import Any

from ..gate import warn_not_sealed
from ..ledger_layout import resolve_ledger
from ._base import CapsuleEmitterBase, error_text

__all__ = [
    "OpenAIAgentsCapsuleHooks",
    "OpenAIAgentsCapsuleProcessor",
    "OpenAIAgentsListenerCore",
]

#: Stamped on an outcome capsule whose planned capsule could not be sealed, so
#: the missing chain link is self-describing in the ledger rather than silent.
UNCHAINED_REASON = (
    "planned capsule could not be sealed for this tool call; this outcome "
    "record has no parent and is not evidence of a committed plan"
)

#: Stamped on a processor planned capsule. The arguments are genuinely not
#: readable at on_span_start (tool_execution.py:1805 vs :1819) — this says so
#: rather than letting an empty agent_input pass for "the tool took no arguments".
ARGS_NOT_OBSERVABLE_NOTE = (
    "the OpenAI Agents SDK assigns FunctionSpanData.input after the span has "
    "started, so the tool arguments are not readable at on_span_start; this "
    "planned capsule commits to the tool identity, not to its arguments. Use "
    "OpenAIAgentsCapsuleHooks for a planned record that commits to the arguments."
)

#: Stamped when trace_include_sensitive_data is off and the span therefore
#: carried no payload. Absent is recorded as absent, never as empty.
PAYLOAD_WITHHELD_NOTE = (
    "FunctionSpanData.input/.output were None at on_span_end: this run set "
    "RunConfig.trace_include_sensitive_data=False (or "
    "OPENAI_AGENTS_TRACE_INCLUDE_SENSITIVE_DATA=false), so the SDK never "
    "recorded the payload on the span. The payload is absent, not empty."
)

#: Stamped with ``openai_outcome_unknown`` on a hooks-sealed outcome when nothing
#: tells the tool's own answer from a text that the SDK gave in place of it.
OUTCOME_UNKNOWN_NOTE = (
    "the SDK can hand this hook a text of the tool's own error or timeout function in place "
    "of a result; nothing said which this one is, so the call went out and whether it took "
    "effect is not known"
)

#: Stamped when an outcome could not be sealed as "confirmed" because there was
#: neither an observed response nor a parent to chain to. §5.2 requires a
#: response_digest for a confirmed effect and the core derives it from the output
#: or, failing that, from the confirms target; with neither, "confirmed" would be
#: an unsupportable claim. "dispatched" is the reserved status for exactly that
#: state -- it went out, the outcome is unconfirmed -- and it keeps the record in
#: the ledger instead of dropping the only evidence the call ever happened.
UNCONFIRMABLE_NOTE = (
    "the tool returned no payload and this record has no parent capsule, so no "
    "response_digest could be derived; effect.status is 'dispatched' (outcome "
    "unconfirmed) rather than 'confirmed', which would claim more than was observed"
)

#: Stamped with ``openai_span_no_output`` on the outcome of a span that closed
#: with no output and no error. The SDK closes a span that way for a tool that
#: returned nothing and for a call that waits for approval, so without its signal
#: that the tool started, "confirmed" would claim more than was observed.
SPAN_NO_OUTPUT_NOTE = (
    "the SDK closed this span without an output or an error, as it does for a tool that "
    "returned nothing and for a call that waits for approval; this listener cannot tell "
    "whether the call went out"
)

#: Stamped with ``openai_call_state_lost`` when more calls were open at once than
#: ``max_pending``, so what the SDK said about this one, such as a refusal, is gone.
STATE_LOST_NOTE = (
    "more calls were open at once than this listener keeps (max_pending), so it no longer "
    "knows whether this one was refused; it cannot tell whether the call went out"
)

_LEDGERS_SEEN: set[str] = set()


def _warn_on_duplicate_ledger(ledger: Any) -> None:
    """Warn once when a second listener in this process binds the same ledger.

    Running the processor and the hooks together is legitimate and documented,
    but it produces two independent chains for every tool call. That should be a
    decision, not a discovery made later while reading the ledger.
    """
    from .._locator import display

    try:
        key = str(ledger)
    except Exception:  # noqa: BLE001 — a warning is never worth an exception
        return
    if key in _LEDGERS_SEEN:
        warnings.warn(
            f"capsule-evidence: a second OpenAI Agents listener is bound to ledger {display(key)!r}. "
            "The TracingProcessor and RunHooks surfaces seal independently, so each "
            "tool call will produce two chains. This is supported (they observe "
            "different things — see the module docstring) but is rarely what you want; "
            "use one, or give them separate ledgers.",
            RuntimeWarning,
            stacklevel=3,
        )
        return
    _LEDGERS_SEEN.add(key)


def _decode_arguments(raw: Any) -> Any:
    """Best-effort decode of the SDK's JSON argument string into a mapping.

    ``ToolContext.tool_arguments`` and ``FunctionSpanData.input`` are both the
    raw JSON *string* the model produced. Decoding gives the digest a structured
    payload (and lets the ``_base`` funnel canonicalize floats inside it); a
    string that will not decode is committed verbatim, which is still exact
    evidence of what the model sent.
    """
    if not isinstance(raw, str):
        return raw
    try:
        return json.loads(raw)
    except Exception:  # noqa: BLE001 — malformed args are evidence too
        return raw


def _model_from_agent(agent: Any) -> dict[str, str] | None:
    """Pull ``{provider, model_id}`` off an Agents SDK ``Agent``, if it has one.

    Duck-typed on purpose: this module stays importable without the SDK.
    ``Agent.model`` is either a ``str`` model name or a ``Model`` instance
    (``agents/agent.py``); the provider is the model class's module leaf, and a
    plain string carries no provider at all. A model that answers neither is
    skipped rather than guessed at.
    """
    model = getattr(agent, "model", None)
    if model is None:
        return None
    if isinstance(model, str):
        return {"provider": "unknown", "model_id": model}
    model_id = getattr(model, "model", None) or getattr(model, "model_id", None)
    provider = type(model).__module__.rsplit(".", 1)[-1] or None
    if not model_id and not provider:
        return None
    return {
        "provider": str(provider or "unknown"),
        "model_id": str(model_id or provider),
    }


def _span_error_payload(error: Any) -> Any:
    """Project a ``SpanError`` TypedDict into something worth digesting."""
    if isinstance(error, dict):
        data = error.get("data")
        detail = data.get("error") if isinstance(data, dict) else None
        return {
            "message": error.get("message"),
            "error": detail if detail is not None else data,
        }
    return None if error is None else error_text(error)


def _rejected_by_user(error: Any) -> bool:
    """Whether a span error says that the call's approval was rejected, so it never ran.

    The SDK gives a tool's own failure one of two fixed messages; its text is never
    read as a rejection.
    """
    data = error.get("data") if isinstance(error, dict) else None
    detail = data.get("error") if isinstance(data, dict) else None
    return (
        isinstance(detail, str)
        and detail.endswith("was manually rejected by user.")
        and error.get("message") not in ("Error running tool", "Error running tool (non-fatal)")
    )


def _timed_out(tool_name: str, output: Any) -> bool:
    """Whether *output* is the SDK's own text for a tool that ran into its timeout.

    The SDK puts no error on the span for it. A span names a tool with its namespace
    (``billing.slow``), the text without it.
    """
    match = re.fullmatch(r"Tool '(.+)' timed out after [0-9.e+-]+ seconds\.", output) if isinstance(output, str) else None
    return match is not None and (tool_name == match[1] or tool_name.endswith(f".{match[1]}"))


#: What the hooks could not confirm, by the data object of the call's open span, so that no
#: processor in the same process writes ``confirmed`` for it. An entry lives as long as the span.
_HOOK_OUTCOMES: weakref.WeakKeyDictionary[Any, str] = weakref.WeakKeyDictionary()


def _call_span() -> Any:
    """The current span if it is a function call's real one, else ``None`` (tracing off)."""
    try:
        from agents.tracing import get_current_span

        span = get_current_span()
        if span.span_data.type == "function" and span.started_at is not None:
            return span
    except Exception:  # noqa: BLE001 - no span to read
        pass
    return None


def _is_default_error_text(context: Any, result: Any) -> bool:
    """Whether *result* is what the SDK's own ``default_tool_error_function`` returns.

    The function is asked, so a later SDK's wording is known too. openai-agents 0.22
    puts the exception's text at the end; and it has a second text for bad JSON.
    """
    from agents.tool import default_tool_error_function

    if not isinstance(result, str):
        return False
    before, varies, after = str(default_tool_error_function(context, Exception("\0"))).partition("\0")
    if varies:
        return (result.startswith(before) and result.endswith(after)) or result.startswith(
            "An error occurred while parsing tool arguments. Please try again with valid JSON. Error: "
        )
    return result == before


def _hook_outcome(
    context: Any, tool: Any, tool_name: str, result: Any, elapsed: float | None, span: Any
) -> str:
    """What ``on_tool_end`` can know of a call: ``returned``, ``raised`` or ``unknown``.

    The SDK turns an exception or a timeout into a text before the hook runs. With
    tracing on, the exception is on the call's *span*. A timeout never is, and with
    tracing off nothing is; then the tool's settings and the SDK's own texts decide.
    *elapsed* can only take a ``returned`` away, never give one.
    """
    if getattr(span, "error", None) is not None or _timed_out(tool_name, result):
        return "raised"
    limit = getattr(tool, "timeout_seconds", None)
    # An event loop may end a wait early by the resolution of its clock.
    if limit is not None and (
        elapsed is None or elapsed >= limit - time.get_clock_info("monotonic").resolution
    ):
        return "unknown"  # perhaps a text for a timeout, in words that are not the SDK's
    if span is not None:
        return "returned"
    try:
        from agents.tool import default_tool_error_function, resolve_function_tool_failure_error_function

        on_error = resolve_function_tool_failure_error_function(tool, context)
        if on_error is None:
            return "returned"  # an exception would have ended the run before this hook
        if on_error is not default_tool_error_function:
            return "unknown"
        if _is_default_error_text(context, result):
            return "raised"
        # Either can put another text in place of the SDK's default one.
        formatter = getattr(getattr(context, "run_config", None), "tool_error_formatter", None)
        replaced = formatter is not None or getattr(tool, "tool_output_guardrails", None)
        return "unknown" if replaced else "returned"
    except Exception:  # noqa: BLE001 - not a function tool, or an SDK without these
        return "unknown"


def _surface(name: str, span: Any) -> dict[str, Any]:
    """Which of the two surfaces writes a record, and the id of the call's span.

    Both see the same span for one call, and another call has another one, so the id
    joins the two views of a call. With tracing off there is none.
    """
    span_id = getattr(span, "span_id", None)
    found = {"openai_span_id": span_id} if isinstance(span_id, str) and span_id else {}
    return {"openai_surface": name, **found}


class OpenAIAgentsListenerCore(CapsuleEmitterBase):
    """Framework-free core of the OpenAI Agents listener.

    :meth:`open_call` and :meth:`close_call` take plain values keyed by an opaque
    call key, so the whole behavior is exercised in tests without the SDK
    installed. The two shells route real events here.

    Sealing map (all through ``emit_capsule()``; capsule envelope invariant):

    - before the tool runs      → ``effect.status="planned"``
    - clean return             → ``effect.status="confirmed"``, chained
    - span error / exception   → ``verdict="errored"``, ``effect.status="dispatched"``, chained

    Args:
        max_pending: Bound on remembered planned-capsule ids (default 256), so a
            long run that sees opens without matching closes cannot grow the
            table without bound.
        **base_kw: :class:`CapsuleEmitterBase` config (operator, developer,
            ledger, anchor, anchor_url, anchor_wait, model, max_results).
    """

    #: ``runtime`` stamped on every capsule from either shell.
    RUNTIME = "openai-agents"

    def __init__(self, *, max_pending: int = 256, **base_kw: Any) -> None:
        super().__init__(**base_kw)
        self._max_pending = max_pending
        # call key (span_id | tool_call_id) -> planned capsule id awaiting its outcome
        self._pending: OrderedDict[str, str] = OrderedDict()
        # slot of the SDK's call id -> (id, record, tool name) of a call whose span closed before it ran
        self._open: OrderedDict[int, tuple[str, str, str]] = OrderedDict()
        # How often a call id was seen, up to 2, by its hash: of fixed size, and never
        # forgotten. Two ids that share a slot only make a refusal stand alone.
        self._announced = bytearray(2**18)
        self._announced_lock = threading.Lock()

    CALL_ID_KEY = "openai_tool_call_id"

    # -- helpers -----------------------------------------------------------

    def _seal(self, **emit_kw: Any) -> Any | None:
        """emit_capsule that warns instead of raising (never break the agent run)."""
        try:
            return self.emit_capsule(**emit_kw)
        except Exception as exc:  # noqa: BLE001 — deliberate catch-all at the boundary
            warn_not_sealed(str(emit_kw.get("action")), exc)
            return None

    @staticmethod
    def _compute(*notes: dict[str, Any] | None) -> dict[str, Any]:
        """Merge marker dicts, always stamping the observation mode."""
        merged: dict[str, Any] = {"observation_mode": "event_stream"}
        for note in notes:
            if note:
                merged.update(note)
        return merged

    def _remember(self, key: str | None, planned_id: str | None) -> None:
        if key is None or planned_id is None:
            return
        while len(self._pending) >= self._max_pending:
            self._pending.popitem(last=False)  # evict oldest
        self._pending[key] = planned_id

    def announce(self, call_id: str) -> None:
        """Count a call id. An approved call has its id a second time; so may another run's call."""
        slot = self._slot(call_id)
        with self._announced_lock:
            self._announced[slot] = min(2, self._announced[slot] + 1)
        if self._announced[slot] != 1:
            self._open.pop(slot, None)

    def _slot(self, call_id: str) -> int:
        return hash(call_id) % len(self._announced)

    def leave_open(self, record_id: str, call_id: str, tool_name: str) -> None:
        """Keep the record of a call that may be waiting for approval, for its refusal."""
        slot = self._slot(call_id)
        if self._announced[slot] != 1:
            return
        while len(self._open) >= self._max_pending:
            self._open.popitem(last=False)
        self._open[slot] = (call_id, record_id, tool_name)

    def _open_record(self, action: str, call_id: str) -> str | None:
        """Only for an id seen once: nothing tells two calls with one id apart."""
        slot = self._slot(call_id)
        open_id, record_id, tool_name = self._open.get(slot, (None, None, ""))
        if self._announced[slot] != 1 or open_id != call_id:
            return None
        # A span names a tool with its namespace, the application may not.
        return record_id if tool_name == action or tool_name.endswith(f".{action}") else None

    def _close_open_record(self, call_id: str) -> None:
        self._open.pop(self._slot(call_id), None)

    # -- the records -------------------------------------------------------

    def open_call(
        self,
        tool_name: str,
        arguments: Any = None,
        *,
        key: str | None = None,
        args_observable: bool = True,
        model: dict[str, str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> str | None:
        """Commitment record, sealed before the tool runs. Returns its id.

        ``args_observable=False`` means the surface genuinely could not read the
        arguments at this point (the processor's case); the capsule then carries
        no ``agent_input`` and says so via :data:`ARGS_NOT_OBSERVABLE_NOTE`,
        rather than letting an empty payload pass for "no arguments".
        """
        note = None if args_observable else {"args_observable": False,
                                             "args_note": ARGS_NOT_OBSERVABLE_NOTE}
        result = self._seal(
            action=tool_name,
            tool_input=arguments if args_observable else None,
            effect={"type": tool_name, "status": "planned"},
            action_type="fyi",
            runtime=self.RUNTIME,
            model=model,
            extra_compute=self._compute(note, extra),
        )
        planned_id = None if result is None else result.capsule_id
        self._remember(key, planned_id)
        return planned_id

    def close_call(
        self,
        tool_name: str,
        output: Any = None,
        *,
        key: str | None = None,
        planned_id: str | None = None,
        errored: bool = False,
        refused: bool = False,
        unseen: bool = False,
        arguments: Any = None,
        model: dict[str, str] | None = None,
        extra: dict[str, Any] | None = None,
        planned_dropped: bool = False,
    ) -> str | None:
        """Outcome record, chained to the planned capsule. Returns its id.

        ``refused`` is for a call that was turned down before the tool ran,
        ``unseen`` for one of which nothing shows whether the tool ran; the caller
        says why in ``extra``.

        ``planned_dropped`` marks the record as a known orphan (the planned seal
        was attempted and failed) rather than letting ``chain: null`` pass for an
        ordinary record — see :data:`UNCHAINED_REASON`.
        """
        if planned_id is None and key is not None:
            planned_id = self._pending.pop(key, None)
        orphan = {"unchained_reason": UNCHAINED_REASON} if planned_dropped else None

        # §5.2: a "confirmed" effect REQUIRES a response_digest, which the core
        # derives from agent_output or, failing that, from the confirms target.
        # With neither there is nothing to derive it from, and asking for
        # "confirmed" anyway makes the seal raise -- which would drop the record
        # entirely and lose the only evidence the call happened. Degrade the
        # claim, not the evidence.
        unconfirmable = not (errored or refused) and output is None and planned_id is None
        if refused:
            status = "planned"  # nothing went out
        elif errored or unseen:
            status = "dispatched"
        elif unconfirmable:
            status = "dispatched"
        else:
            status = "confirmed"
        limit = {"outcome_unconfirmable": True, "outcome_note": UNCONFIRMABLE_NOTE} \
            if unconfirmable else None

        result = self._seal(
            action=tool_name,
            tool_input=arguments,
            tool_output=output,
            verdict="blocked" if refused else "errored" if errored else "executed",
            effect={"type": tool_name, "status": status},
            prior_capsule_id=planned_id,
            action_type="fyi",
            runtime=self.RUNTIME,
            model=model,
            extra_compute=self._compute(orphan, limit, extra),
        )
        return None if result is None else result.capsule_id

    def forget(self, key: str | None) -> str | None:
        """Drop and return a pending planned id (used when a span never closes)."""
        if key is None:
            return None
        return self._pending.pop(key, None)

    @property
    def pending(self) -> int:
        """How many opened calls are still awaiting an outcome."""
        return len(self._pending)


# The SDK's TracingProcessor is a real ABC and RunHooks a real (generic) class, so
# unlike the Strands HookProvider Protocol there is nothing structural to satisfy.
# Importing them at module scope would make this module unimportable without the
# SDK — and the whole sealing core is meant to be testable without it. Falling
# back to `object` keeps both classes defined either way; when the SDK *is*
# installed the shells are genuine subclasses, so `isinstance(x, TracingProcessor)`
# holds and `add_trace_processor()` gets exactly what its signature asks for.
try:  # pragma: no cover - both branches exercised, but only one per environment
    from agents.tracing import TracingProcessor as _TracingProcessorBase
except Exception:  # noqa: BLE001
    _TracingProcessorBase = object  # type: ignore[assignment, misc]

try:  # pragma: no cover
    from agents.lifecycle import RunHooksBase as _RunHooksBase
except Exception:  # noqa: BLE001
    _RunHooksBase = object  # type: ignore[assignment, misc]


class OpenAIAgentsCapsuleProcessor(_TracingProcessorBase):  # type: ignore[misc, valid-type]
    """A ``TracingProcessor`` that seals one capsule per tool-call span boundary.

    Register it globally — no per-run wiring, no fork::

        from agents.tracing import add_trace_processor
        processor = OpenAIAgentsCapsuleProcessor(operator="acme-co", developer="my-agent@v1")
        add_trace_processor(processor)

    ``add_trace_processor`` is additive (it keeps the SDK's own exporter);
    ``set_trace_processors([processor])`` replaces the list. Both are exported
    from ``agents.tracing`` and from the top-level ``agents`` package
    (``agents/__init__.py:234``, ``:248``).

    Only ``FunctionSpanData`` spans are consumed — agent, turn, task, generation
    and response spans are ignored. Filtering is on the public
    ``span.span_data.type == "function"`` property rather than ``isinstance``, so
    the core stays import-free.

    This is the surface that can tell a failed tool call from a successful one
    (``span.error``), and the surface that cannot commit to the arguments in the
    planned record. See the module docstring for the measured reason.

    Accepts the same configuration as :class:`OpenAIAgentsListenerCore` and
    exposes the core as :attr:`core` (``processor.core.last`` / ``.results``).
    """

    #: The span type this processor consumes (``FunctionSpanData.type``).
    SPAN_TYPE = "function"

    def __init__(self, **core_kw: Any) -> None:
        _warn_on_duplicate_ledger(core_kw.get("ledger") or resolve_ledger(None).path)
        self.core = OpenAIAgentsListenerCore(**core_kw)
        # span_id -> what the SDK said about that call before its span ended
        self._calls: OrderedDict[str, dict[str, Any]] = OrderedDict()

    # -- TracingProcessor interface ---------------------------------------

    def on_trace_start(self, trace: Any) -> None:
        """Traces are not sealed — a capsule is a tool call, not a workflow."""

    def on_trace_end(self, trace: Any) -> None:
        """Traces are not sealed — a capsule is a tool call, not a workflow."""

    def on_span_start(self, span: Any) -> None:
        """Function span opened → planned capsule (the commitment record).

        The arguments are not on the span yet (``tool_execution.py:1819`` runs
        after the span has started), so the planned record commits to the tool
        identity and says so. Reads ``span`` and writes nothing back.
        """
        data = self._function_span_data(span)
        if data is None:
            return
        key = self._key(span)
        if key is not None:
            while len(self._calls) >= self.core._max_pending:
                self._calls.popitem(last=False)
            self._calls[key] = {}
        self.core.open_call(
            self._tool_name(data),
            key=key,
            args_observable=False,
            extra=_surface("processor", span),
        )

    def on_function_tool_call_id(self, span: Any, call_id: str) -> None:
        """The model's id for the call (openai-agents 0.27 or newer).

        An approved call gets a second span with the same id, so the id joins the
        records of one call.
        """
        self.core.announce(str(call_id))
        call = self._calls.get(self._key(span) or "")
        if call is not None:
            call["openai_tool_call_id"] = str(call_id)

    def on_local_tool_start(self, span: Any) -> None:
        """The tool starts, past approval and guardrails (openai-agents 0.30 or newer).

        ``span`` is the agent's; the call's own span is the current one.
        """
        try:
            from agents.tracing import get_current_span

            call = self._calls.get(self._key(get_current_span()) or "")
        except Exception:  # noqa: BLE001 — without the signal the record says less, never more
            return
        if call is not None:
            call["started"] = True

    def on_span_end(self, span: Any) -> None:
        """Function span closed → confirmed / errored capsule, chained.

        ``span.error`` is authoritative for the verdict. ``span_data.input`` and
        ``.output`` are populated here *if* the run allowed sensitive data; when
        they are not, the capsule records the absence explicitly.
        """
        data = self._function_span_data(span)
        if data is None:
            self._note_guardrail(span)
            return
        key = self._key(span)
        lost = key not in self._calls  # more open calls than the cap: what the SDK said is gone
        call = self._calls.pop(key or "", {})
        started = call.pop("started", False)
        planned_id = self.core.forget(key)
        error = getattr(span, "error", None)
        raw_input = getattr(data, "input", None)
        raw_output = getattr(data, "output", None)
        if type(raw_output).__name__ == "FunctionToolResult":
            # openai-agents 0.22 puts its own pause for approval here, not a tool's output.
            raw_output = None
        withheld = raw_input is None and raw_output is None
        note: dict[str, Any] = {**call, **_surface("processor", span)}
        if withheld:
            note["payload_withheld"] = True
            note["payload_note"] = PAYLOAD_WITHHELD_NOTE
        mcp_data = getattr(data, "mcp_data", None)
        if mcp_data:
            note["mcp_data"] = mcp_data
        refused = "openai_input_guardrail" in call  # a rule's no
        if not refused and _rejected_by_user(error):
            # An answer to the SDK's approval request, not a rule's no.
            refused = note["openai_approval_rejected"] = True
        # The hooks see the tool's timeout, which no span shows.
        try:
            hook = _HOOK_OUTCOMES.get(data)
        except TypeError:  # as above: the hooks could not leave a word either
            hook = None
        raised = error is not None or hook == "raised" or _timed_out(self._tool_name(data), raw_output)
        unknown = hook == "unknown" and not (raised or refused)
        unseen = not (refused or started or raised or unknown) and (lost or raw_output is None)
        if unknown:  # the tool ran, or the hook would not have
            note.update(openai_outcome_unknown=True, outcome_note=OUTCOME_UNKNOWN_NOTE)
        elif lost and not refused and hook is None:
            note.update(openai_call_state_lost=True, outcome_note=STATE_LOST_NOTE)
        elif unseen:
            note.update(openai_span_no_output=True, outcome_note=SPAN_NO_OUTPUT_NOTE)
        record_id = self.core.close_call(
            self._tool_name(data),
            output=_span_error_payload(error) if error is not None else raw_output,
            planned_id=planned_id,
            errored=raised,
            refused=refused,
            unseen=unseen or unknown,
            arguments=_decode_arguments(raw_input),
            extra=note,
        )
        if unseen and not lost and record_id and "openai_tool_call_id" in call:
            self.core.leave_open(record_id, call["openai_tool_call_id"], self._tool_name(data))

    def emit_refused(self, action: str, tool_input: Any = None, **refusal: Any) -> Any:
        """Record a rejection that the SDK reports to no listener.

        See :meth:`CapsuleEmitterBase.emit_refused`. The SDK gives a call that is
        rejected when a paused run resumes no span. Pass the paused item's
        ``qualified_name``, ``arguments`` (a JSON text is decoded) and ``call_id``. The
        id chains the record to the paused one: with openai-agents 0.27 or newer, on
        the processor that recorded the pause, while it still keeps it (``max_pending``)
        and has seen the id for no other call.

        Unlike the callbacks, it raises when the record cannot be sealed.
        """
        return self.core.emit_refused(action, _decode_arguments(tool_input), **refusal)

    def shutdown(self) -> None:
        """Nothing to flush — every capsule is sealed synchronously on the event."""

    def force_flush(self) -> None:
        """Nothing to flush — every capsule is sealed synchronously on the event."""

    # -- helpers -----------------------------------------------------------

    def _note_guardrail(self, span: Any) -> None:
        """Keep that a tool input guardrail turned the call down.

        openai-agents 0.29 or newer gives each such check a span under the call's.
        """
        try:
            data = span.span_data
            if data.type != "guardrail" or data.triggered is not True:
                return
            name, call = data.name, self._calls.get(str(span.parent_id))
        except Exception:  # noqa: BLE001 — a foreign span is not worth an exception
            return
        if call is not None and isinstance(name, str) and name.startswith("Tool input ("):
            call["openai_input_guardrail"] = name[len("Tool input ("):-1]

    @classmethod
    def _function_span_data(cls, span: Any) -> Any | None:
        """The span's data if this is a function span, else None (never raises)."""
        try:
            data = span.span_data
            if getattr(data, "type", None) != cls.SPAN_TYPE:
                return None
            return data
        except Exception:  # noqa: BLE001 — a foreign span is not worth an exception
            return None

    @staticmethod
    def _tool_name(data: Any) -> str:
        return str(getattr(data, "name", None) or "tool")

    @staticmethod
    def _key(span: Any) -> str | None:
        raw = getattr(span, "span_id", None)
        return None if raw is None else str(raw)

    # convenience passthroughs, mirroring the sibling listeners
    @property
    def last(self) -> Any:
        """The most recent EmitResult, or None."""
        return self.core.last

    @property
    def results(self) -> list[Any]:
        """All EmitResults sealed this session."""
        return self.core.results


class OpenAIAgentsCapsuleHooks(_RunHooksBase):  # type: ignore[misc, valid-type]
    """``RunHooks`` that seal one capsule per tool call, with the arguments.

    Pass per run — a documented ``Runner.run`` kwarg, no fork::

        hooks = OpenAIAgentsCapsuleHooks(operator="acme-co", developer="my-agent@v1")
        result = await Runner.run(agent, "...", hooks=hooks)

    This is the surface that commits to the arguments *before* the tool runs
    (``ToolContext.tool_arguments`` at ``on_tool_start``). ``RunHooksBase`` has no
    ``on_tool_error``: the SDK turns a raising tool into an ordinary string result.
    With tracing on, the error is on the tool's span when ``on_tool_end`` runs, and
    this class reads it there. With tracing off it knows the SDK's own error texts;
    where the application can replace them (``failure_error_function``,
    ``tool_error_formatter``, a tool output guardrail) the outcome is ``dispatched``,
    marked ``openai_outcome_unknown``. See :func:`_hook_outcome`.

    Only the two tool callbacks are overridden; every other ``RunHooksBase``
    method keeps its inherited no-op body, so a future SDK release that adds
    hooks does not break this class.

    Accepts the same configuration as :class:`OpenAIAgentsListenerCore` and
    exposes the core as :attr:`core`.
    """

    def __init__(self, **core_kw: Any) -> None:
        _warn_on_duplicate_ledger(core_kw.get("ledger") or resolve_ledger(None).path)
        self.core = OpenAIAgentsListenerCore(**core_kw)
        # tool_call_id -> when the call's planned record was sealed, just before the tool runs
        self._started: OrderedDict[str, float] = OrderedDict()

    async def on_tool_start(self, context: Any, agent: Any, tool: Any) -> None:
        """``ToolContext`` → planned capsule carrying the arguments.

        ``context`` is only *typically* a ``ToolContext``; other local tool
        families hand over a plain ``RunContextWrapper``
        (``agents/lifecycle.py:76-82``). Everything is therefore read
        defensively, with the tool object as the fallback for the name.
        """
        name = self._tool_name(context, tool)
        key = self._key(context)
        self.core.open_call(
            name,
            _decode_arguments(getattr(context, "tool_arguments", None)),
            key=key,
            args_observable=True,
            model=_model_from_agent(agent),
            extra=_surface("hooks", _call_span()),
        )
        if key is not None:
            while len(self._started) >= self.core._max_pending:
                self._started.popitem(last=False)
            self._started[key] = time.monotonic()

    async def on_tool_end(self, context: Any, agent: Any, tool: Any, result: object) -> None:
        """The call ended → outcome capsule, chained to the planned one.

        ``confirmed`` for a return, ``errored`` with effect ``dispatched`` for a raise
        or a timeout, and ``dispatched`` with a mark where the two cannot be told apart.
        """
        name = self._tool_name(context, tool)
        key = self._key(context)
        started = self._started.pop(key or "", None)
        elapsed = None if started is None else time.monotonic() - started
        span = _call_span()
        outcome = _hook_outcome(context, tool, name, result, elapsed, span)
        if span is not None and outcome != "returned":
            try:
                _HOOK_OUTCOMES[span.span_data] = outcome
            except TypeError:  # an application's own span data that takes no weak reference
                pass
        self.core.close_call(
            name,
            output=result,
            key=key,
            errored=outcome == "raised",
            unseen=outcome == "unknown",
            model=_model_from_agent(agent),
            extra={
                **_surface("hooks", span),
                **({"openai_outcome_unknown": True, "outcome_note": OUTCOME_UNKNOWN_NOTE}
                   if outcome == "unknown" else {}),
            },
        )

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _tool_name(context: Any, tool: Any) -> str:
        return str(
            getattr(context, "tool_name", None) or getattr(tool, "name", None) or "tool"
        )

    @staticmethod
    def _key(context: Any) -> str | None:
        raw = getattr(context, "tool_call_id", None)
        return None if raw is None else str(raw)

    # convenience passthroughs, mirroring the sibling listeners
    @property
    def last(self) -> Any:
        """The most recent EmitResult, or None."""
        return self.core.last

    @property
    def results(self) -> list[Any]:
        """All EmitResults sealed this session."""
        return self.core.results
