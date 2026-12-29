# SPDX-License-Identifier: Apache-2.0
"""Shared base for all capsule-evidence framework adapters.

All framework adapters (MCP, LangChain, CrewAI, Hermes, Goose, ADK) extend this
base. It holds operator/developer/ledger config and exposes a single
``emit_capsule()`` helper that calls the internal ``capsule_evidence.core._emit_capsule``
primitive (the same one ``seal()``/``received()`` wrap).

This is also the adapters' canonicalization boundary. ``emit_capsule()`` runs
tool payloads through :func:`capsule_evidence.numbers.canonicalize_for_digest`
before they reach the digest layer, so a raw ``float`` arriving from a
framework's tool schema is committed as its RFC 8785 §3.2.2.3 decimal string
rather than failing the seal. §5.1 still forbids raw floats in digest-bearing
fields — nothing is loosened; the adapter now does the deterministic
serialization the rule requires, at the one place every adapter passes
through. The core ``seal()``/``received()`` surface is deliberately left
strict about floats: a direct caller owns its data and should hear about one (a
Pydantic v2 model is accepted there as its ``model_dump(mode="json")``, but a
float field in it still raises), while an
adapter is handed whatever a third-party framework decoded and cannot ask it
for decimal strings.
"""
from __future__ import annotations

import functools
import inspect
import os
from collections import deque
from collections.abc import Mapping
from typing import Any

from agent_action_capsule.contracts import ProvenanceMode

from capsule_evidence.core import _UNSET, EmitResult, _emit_capsule
from capsule_evidence.gate import warn_class_not_stated, warn_not_sealed
from capsule_evidence.numbers import canonicalize_for_digest
from capsule_evidence.pydantic_payload import _model_base, plain_json

__all__ = ["CapsuleEmitterBase"]



def copy_argument(value: Any) -> Any:
    """*value* as it is now: its dicts, lists, tuples and Pydantic models copied.

    An adapter takes this copy before the tool runs, because a tool may change
    an argument in place. Any other object (a method's ``self``, an open client)
    stays the same object, and so does a value that cannot be copied: the tool
    still runs, and sealing sees that value as the tool left it.
    """
    model = _model_base()

    def copied(v: Any) -> Any:
        # Not model_dump: that would use up an iterator the tool has yet to read.
        # A deep copy refuses one instead.
        if model is not None and isinstance(v, model):
            return v.model_copy(deep=True)
        # A subclass, such as an OrderedDict, becomes the plain type: it is sealed the same.
        if isinstance(v, dict):
            return {k: copied(x) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            plain = [copied(x) for x in v]
            return tuple(plain) if isinstance(v, tuple) else plain
        return v

    try:
        return copied(value)
    except Exception:  # noqa: BLE001 - copying for the record must not stop the tool
        return value


def copy_input(tool_input: Any) -> Any:
    """A tool's input, each named argument copied on its own (:func:`copy_argument`)."""
    try:  # around everything: this runs before the tool
        if isinstance(tool_input, dict):
            return {k: copy_argument(v) for k, v in tool_input.items()}
        return copy_argument(tool_input)
    except Exception:  # noqa: BLE001 - as in copy_argument
        return tool_input


def bind_inputs(tool: Any, args: tuple, kwargs: dict) -> Any:
    """The call's arguments by name; as passed when *tool* has no signature they fit."""
    try:
        return dict(inspect.signature(tool).bind(*args, **kwargs).arguments)
    except Exception:  # noqa: BLE001 - the call itself reports arguments that do not fit
        return {"args": list(args), "kwargs": kwargs}


def error_text(exc: BaseException) -> str:
    """The exception's text, or its type's name when it cannot be printed."""
    try:
        return str(exc)
    except Exception:  # noqa: BLE001 - its text is no reason to lose the exception itself
        return type(exc).__name__


def reached_tool(tool: Any, args: tuple, kwargs: dict, exc: BaseException) -> bool:
    """Whether the call that raised *exc* entered *tool*; ``True`` when that is not known.

    Call it in the ``except`` clause around the call. Arguments that do not fit raise a
    ``TypeError`` at the call itself, so the traceback has no frame below the caller's.
    A tool without Python frames, such as a builtin, looks the same; its signature decides.
    A builtin without one, such as ``max``, cannot be told apart and counts as reached.
    """
    trace = exc.__traceback__
    if not isinstance(exc, TypeError) or trace is None or trace.tb_next is not None:
        return True
    try:
        signature = inspect.signature(tool, follow_wrapped=False)
    except Exception:  # noqa: BLE001 - some builtins have none
        return True
    try:
        signature.bind(*args, **kwargs)
    except TypeError:
        return False
    return True


def langchain_refused_arguments(error: BaseException | None) -> bool:
    """Whether LangChain could not call the tool with these arguments, so it never ran.

    LangChain reports that through ``on_tool_error`` too. The traceback starts in the
    tool's ``run``. Either the next frame parses the arguments, or a ``TypeError`` comes
    from LangChain's own call of the function, with no frame of any other code. A
    builtin has no frame when it runs either, so one that LangChain wraps counts as run.
    """
    names = []
    code = None
    trace = getattr(error, "__traceback__", None)
    while trace is not None:
        code = trace.tb_frame
        names.append((str(code.f_globals.get("__name__")), code.f_code.co_name))
        trace = trace.tb_next
    if len(names) > 1 and names[1][1] == "_to_args_and_kwargs":
        return True
    return (
        isinstance(error, TypeError)
        and bool(names)
        and names[-1][0].startswith("langchain_core.tools.")
        and names[-1][1] in ("run", "arun", "_run", "_arun")
        and all(module.split(".")[0] in ("langchain_core", "asyncio", "concurrent") for module, _ in names)
        and _wraps_python(code)
    )


def _wraps_python(frame: Any) -> bool:
    """Whether the LangChain tool whose method *frame* runs calls a Python function."""
    tool = frame.f_locals.get("self")
    func = getattr(tool, "coroutine", None) if frame.f_code.co_name == "_arun" else None
    func = func or getattr(tool, "func", None)
    while isinstance(func, functools.partial):
        func = func.func
    if func is None:
        return True  # a subclass, whose own method is Python
    return inspect.isfunction(func) or inspect.ismethod(func) or inspect.isfunction(type(func).__call__)


#: Sealed as ``outcome_note`` on a record of :meth:`CapsuleEmitterBase.emit_refused`.
APPLICATION_REFUSAL_NOTE = (
    "the application states that it refused the call before it ran; the listener did not observe it"
)


def check_irreversibility_classes(classes: Mapping[str, str | None] | None) -> dict[str, str | None]:
    """A copy of an adapter's ``irreversibility_classes``. Raises on a class that
    is neither ``None`` nor a non-empty string: at sealing time an adapter only warns."""
    checked = dict(classes or {})
    for name, value in checked.items():
        if value is not None and (not isinstance(value, str) or not value):
            raise ValueError(f"irreversibility_classes[{name!r}] must be a non-empty string or None, got {value!r}")
    return checked


def with_irreversibility_class(
    effect: dict[str, Any] | None, action: str, classes: Mapping[str, str | None]
) -> dict[str, Any] | None:
    """*effect* with the class that *classes* gives its type, unless it states one.

    An effect with no type has the action's name, as in the record. No class for
    the type: the effect says so with ``None`` and the record states none. A type
    that neither *classes* nor the effect answers for is warned about once;
    ``None`` in either is an answer.
    """
    if effect is None or effect.get("irreversibility_class") is not None:
        return effect
    kind = effect.get("type", action)
    if kind not in classes and "irreversibility_class" not in effect:
        warn_class_not_stated(str(kind), "name it in irreversibility_classes, with None if you do not know")
    return {**effect, "irreversibility_class": classes.get(kind)}


class CapsuleEmitterBase:
    """Shared config carrier for capsule-evidence framework adapters.

    Args:
        operator: Tenant/org identifier stamped on every capsule.
        developer: Agent name + version.
        ledger: Ledger path (default: ``CAPSULE_LEDGER``, else ``./capsule-ledger/``).
        anchor: Legacy, non-default fire-and-forget anchor channel. ``None``
            (default) resolves via ``CAPSULE_ANCHOR`` (off unless it is the
            exact value ``"legacy-on"``) — see ``capsule_evidence.core._emit_capsule``'s
            ``anchor`` param. Pass an explicit ``True``/``False`` to override
            the env var for this instance.
        witness: ``False`` turns checkpoint witnessing off for this adapter's
            records, as ``seal(witness=False)`` does; ``None`` follows
            ``CAPSULE_WITNESS``.
        anchor_url: Override anchor endpoint (else ``AAC_ANCHOR_URL`` env var).
        anchor_wait: When set, block up to this many seconds per emit for the
            real anchor outcome, so ``EmitResult.anchored`` / ``.anchor_status``
            reflect a genuine confirmation instead of just "submitted".
            ``None`` (default) never blocks — see ``capsule_evidence.core._emit_capsule()``.
        model: Default ``{"provider": ..., "model_id": ...}`` applied to every capsule
            when the adapter cannot auto-capture the model from the framework. Can be
            overridden per-emit by passing ``model=`` to :meth:`emit_capsule`.
        max_results: Cap on how many recent :class:`EmitResult` objects :attr:`results`
            retains. ``None`` (default) keeps every result — fine for short-lived use,
            but a long-running streaming adapter (e.g. ADK's event tap) should set a cap
            so the in-memory history does not grow without bound. ``0`` retains nothing.
            ``last`` is tracked independently and is always the most recent emit
            regardless of this cap.
        irreversibility_classes: Whether each action can be undone, by effect type
            (for a tool, normally its name), e.g. ``{"update_draft": "two_way", "pay":
            "one_way_consequential"}``. Written to the effect of every record of
            that type that does not already state one. An adapter whose records of a
            finished call have no effect writes one, ``dispatched``, for a tool named
            here. A type left out is not guessed: its records do not state it, and
            a warning names it once. ``None`` says that you do not know, without a warning.
    """

    def __init__(
        self,
        *,
        operator: str,
        developer: str,
        ledger: str | os.PathLike | None = None,
        anchor: bool | None = None,
        anchor_url: str | None = None,
        anchor_wait: float | None = None,
        witness: bool | None = None,
        model: dict[str, str] | None = None,
        max_results: int | None = None,
        irreversibility_classes: Mapping[str, str | None] | None = None,
    ) -> None:
        self._irreversibility_classes = check_irreversibility_classes(irreversibility_classes)
        self._operator = operator
        self._developer = developer
        self._ledger = ledger
        # The environment variables a ledger=None call reads, in order; an
        # adapter with its own variable puts it first.
        self._ledger_env: tuple[str, ...] | None = None
        self._anchor = anchor
        self._anchor_url = anchor_url
        self._anchor_wait = anchor_wait
        self._witness = witness
        self._default_model = model
        self._last: EmitResult | None = None
        # A bounded deque when a cap is set (streaming adapters), else an unbounded
        # list (backward-compatible default). Both support append + list().
        # `is not None` so max_results=0 means "retain nothing", not "unbounded".
        self._results: deque[EmitResult] | list[EmitResult] = (
            deque(maxlen=max_results) if max_results is not None else []
        )

    @property
    def last(self) -> EmitResult | None:
        """The most recent EmitResult, or None."""
        return self._last

    @property
    def results(self) -> list[EmitResult]:
        """All EmitResults emitted this session."""
        return list(self._results)

    #: The name under which :meth:`emit_refused` seals the framework's call id.
    CALL_ID_KEY = "tool_call_id"

    def _effect_of_named_tool(self, action: str) -> dict[str, Any] | None:
        """For an adapter whose record of a finished call has no effect: a tool named
        in ``irreversibility_classes`` gets one, ``dispatched``, to carry its class;
        any other tool is recorded without, as before."""
        return {"type": action, "status": "dispatched"} if self._irreversibility_classes.get(action) else None

    def emit_refused(
        self, action: str, tool_input: Any = None, *, approver: str, reason: str | None = None,
        call_id: str | None = None,
    ) -> EmitResult:
        """Record that the application refused a tool call before it ran.

        For a refusal that the framework does not report to its listeners, such as
        a person's no to an approval request; the application is the only place that
        knows. The decision is ``reject``, the verdict ``blocked`` and the effect
        ``planned``. ``approver`` says who refused, and you have to state it: ``"policy"``
        for a rule, ``"human"`` for a person's no, which also sets ``human_disposed``. The record says that
        this is the application's statement (``refusal_stated_by``), which the listener
        did not observe.

        ``reason`` is sealed by digest, as an output is. ``call_id`` is the framework's
        id for the call. With it, the record is chained to the one that this listener
        left open for the same call, if it has one.

        Like :meth:`emit_capsule` it raises when the record cannot be sealed.
        """
        call_id = None if call_id is None else str(call_id)
        prior = None if call_id is None else self._open_record(action, call_id)
        result = self._emit_refusal(
            action, tool_input, reason,
            effect={"type": action, "status": "planned"},
            prior_capsule_id=prior,
            action_type="fyi",
            runtime=getattr(self, "RUNTIME", None),
            approver=approver,
            human_disposed=approver == "human",
            extra_compute={
                "refusal_stated_by": "application",
                "outcome_note": APPLICATION_REFUSAL_NOTE,
                **({} if call_id is None else {self.CALL_ID_KEY: call_id}),
            },
        )
        if prior is not None and call_id is not None:
            self._close_open_record(call_id)
        return result

    def _open_record(self, action: str, call_id: str) -> str | None:
        """The id of the record that this listener left open for the call, if it is certain."""
        return None

    def _close_open_record(self, call_id: str) -> None:
        """The record has its refusal, sealed and chained."""

    def _emit_refusal(
        self, action: str, tool_input: Any, reason: str | None, *, verdict: str = "blocked",
        extra_compute: dict[str, Any], **emit: Any,
    ) -> EmitResult:
        """The record of a refusal."""
        return self.emit_capsule(
            action,
            tool_input=tool_input,
            tool_output={"reason": reason} if reason else None,
            verdict=verdict,
            extra_compute=extra_compute,
            **emit,
        )

    def seal_raised(self, action: str, exc: BaseException, *, effect_type: str | None = None, **emit: Any) -> None:
        """Seal the record of a tool that ran and raised *exc*; the caller re-raises it.

        The call went out; whether it took effect is not known, so the effect's status
        is ``dispatched``. ``failed`` would say that the state is known, and an exception
        (or a cancelled call) does not tell.
        Only the exception's type is recorded: its message can hold input values.
        A record that cannot be sealed is a warning, never an error in place of *exc*.
        """
        emit.update(
            verdict="errored",
            effect={"type": effect_type or action, "status": "dispatched"},
            tool_output={"error": type(exc).__name__},
        )
        try:
            self.emit_capsule(action, **emit)
        except Exception as sealing_error:  # noqa: BLE001 - the tool's exception comes first
            warn_not_sealed(action, sealing_error)

    def emit_capsule(
        self,
        action: str,
        tool_input: Any = None,
        tool_output: Any = None,
        *,
        verdict: str = "executed",
        effect: dict[str, Any] | None = None,
        prior_capsule_id: str | None = None,
        model: dict[str, str] | None = None,
        human_disposed: bool = False,
        approver: str = "policy",
        decision: str = _UNSET,
        relation: str | None = "confirms",
        action_type: str | None = None,
        runtime: str | None = None,
        extra_compute: dict[str, Any] | None = None,
        provenance_mode: ProvenanceMode | None = None,
        provenance: str | None = None,
        action_id: str | None = None,
        disposition_authority: str | None = None,
    ) -> EmitResult:
        """Emit one capsule for a completed tool call.

        ``model`` falls back to the instance-level ``_default_model`` when not
        supplied, which itself is set by ``model=`` in the constructor or overridden
        per-call by framework adapters that auto-capture the model (e.g. LangChain).

        ``tool_input`` and ``tool_output`` — the two digest-bearing payload
        fields — are canonicalized first (floats → RFC 8785 decimal strings).
        Float-free payloads pass through byte-identical, so no existing digest
        moves. NaN/±Infinity have no JCS representation and raise
        ``FloatInDigestError`` from here; listeners catch it at their boundary
        and degrade loudly rather than breaking the host application.

        ``decision`` left out is ``"reject"`` for the verdicts ``"blocked"`` and
        ``"denied"``, and ``"accept"`` for any other.

        ``provenance_mode`` is passed to the capsule unchanged; only a
        backfill importer sets it, never a live adapter.

        ``provenance`` is the capsule's top-level dedup-rank member
        (``"gate"``, ``"runtime"`` or ``"collector"``); an adapter that seals
        from telemetry after the action ended passes ``"collector"``. ``None``
        omits it.

        ``action_id`` is for a capsule that records a disposition of an
        earlier action, such as a ``supersedes`` closure; never reuse an id
        across unrelated actions. The deferral binding rule (agent-action-capsule
        spec -06) requires a ``supersedes`` over a parent in an open-item
        verdict class or ``expired`` to carry the parent's full ``action_id`` (and, if it carries an
        Effect Record, the parent chain's effect type); the value is not checked here, and a wrong one makes a verifier mark
        the chain INVALID. Leave it ``None`` otherwise and a fresh one is minted.

        ``disposition_authority`` is a reference to the grant a policy acted
        under, such as a token's id. It is written into the record as
        given, in ``disposition.authority``, where every reader of the record
        sees it: never pass the token itself or a person's name. State
        ``decision`` and ``approver`` with it: left out, the record says
        "accept", "policy" and "executed" beside the grant. The draft defines
        the member for a decision no human made: with ``approver="human"``
        give none.
        """
        if decision is _UNSET:
            decision = "reject" if verdict in ("blocked", "denied") else "accept"
        result = _emit_capsule(
            action=action,
            operator=self._operator,
            developer=self._developer,
            agent_input=canonicalize_for_digest(plain_json(tool_input), field="agent_input"),
            agent_output=canonicalize_for_digest(plain_json(tool_output), field="agent_output"),
            verdict=verdict,
            effect=with_irreversibility_class(effect, action, self._irreversibility_classes),
            confirms=prior_capsule_id,
            relation=relation,
            anchor=self._anchor,
            ledger=self._ledger,
            _ledger_env=self._ledger_env,
            anchor_url=self._anchor_url,
            anchor_wait=self._anchor_wait,
            witness=self._witness,
            model=model if model is not None else self._default_model,
            human_disposed=human_disposed,
            approver=approver,
            decision=decision,
            action_type=action_type,
            runtime=runtime,
            extra_compute=extra_compute,
            provenance_mode=provenance_mode,
            provenance=provenance,
            action_id=action_id,
            disposition_authority=disposition_authority,
        )
        self._last = result
        self._results.append(result)
        return result
