# SPDX-License-Identifier: Apache-2.0
"""Google ADK (Agent Development Kit) shell over CapsuleEmitterBase.

Two integration paths, because ADK apps are built two ways:

1. **Tool callbacks** — pass the emitter's bound callbacks to an agent::

       from capsule_evidence.adapters.adk import ADKCapsuleEmitter

       emitter = ADKCapsuleEmitter(operator="acme-co", developer="po-agent@v1",
                                   model={"provider": "google", "model_id": "gemini-2.0-flash"})
       agent = LlmAgent(
           name="writer", model="gemini-2.0-flash", tools=[...],
           after_tool_callback=emitter.after_tool_callback,
           before_tool_callback=emitter.before_tool_callback,  # optional (pass-through)
       )

   ``after_tool_callback`` emits one ``executed`` capsule per completed tool call.

2. **Event-stream tap** — for apps that consume the ``Runner`` event stream and do
   not register tool callbacks at all (a common ADK pattern)::

       async for event in runner.run_async(...):
           emitter.tap_event(event)          # emits a capsule per completed tool call
           ...                                # your own handling continues

   or, to drain an entire stream::

       await emitter.tap_stream(runner.run_async(...))

A callback path that silently misses event-stream apps would under-report; this
adapter covers both shapes.

**Effects for consequential tools.** Auto-wiring seals every tool call, but by
default asserts no world-effect (read-only calls should not manufacture one). To
attach an effect to a consequential tool *without* dropping the callback wiring,
declare it once at construction — the callback and the event tap both look it up
by tool name::

    ADKCapsuleEmitter(..., effects={"write_order": {"type": "write_order",
                                                     "status": "dispatched"}})

**Refusals stay a policy act.** ``blocked`` / ``denied`` verdicts are NOT inferred
here — recording a refusal is a policy decision, and this library stays
enforcement-neutral. When *your* gate blocks a tool, call :meth:`emit_blocked` /
:meth:`emit_denied`, or wrap a predicate with :meth:`guard` to get a ready
``before_tool_callback`` that seals the block and short-circuits the tool.

**Errors are opt-in, not inferred.** ADK's ``after_tool_callback`` fires only after
a tool *returns*, so a tool that raises produces no capsule on Path 1; call
:meth:`emit_errored` from your own ``except`` block to seal the failed attempt. On
Path 2 an error-shaped ``function_response`` is sealed like any other output, as
``executed``: the event does not say whether the tool raised or returned that value.

**Observation mode is stamped on every capsule** (per the profile's
`observation_mode` compute-attestation member): the callback path and the
manual seals (`guard`/`emit_blocked`/`emit_denied`/`emit_errored`) stamp
``in_path`` — the emitter sits in the action's call path; the event tap
stamps ``event_stream`` — the emitter observes the runtime's narration,
where id-less pairing is best-effort. Provenance, not a quality score:
the capsule states how it observed; the consumer decides the weight.

**Emit-error policy (matches the MCP adapter).** On the auto-instrumented paths
(``after_tool_callback`` / ``tap_event``) a failed emit is warned (RuntimeWarning)
and logged, never propagated — the record layer must not crash the agent's tool
path. A failed id-bearing emit is left un-marked, so the other path may still seal
it. Direct calls (:meth:`emit_blocked` / :meth:`emit_denied` / :meth:`emit_errored`)
raise normally; inside :meth:`guard` the block short-circuit is returned even if
sealing the refusal fails (the gate outcome must not depend on the record layer).

``tool_context`` is NOT serialized wholesale: only a minimal producer-context
allow-list (``agent_name``, ``function_call_id``, ``invocation_id`` — correlation
handles, not end-user PII) is threaded into ``compute_attestation``. The ADK
``session`` (which can carry ``user_id`` / ``session_id``) is deliberately never
pulled into the content-addressed capsule. These correlation ids are committed in
clear (the tool payload is digest-only); treat this hygiene as adapter policy, not
a spec guarantee.

Caveats: wiring both ``after_tool_callback`` and the event tap is now safe — a call
carrying a ``function_call_id`` is sealed at most once (deduped by id), so a
belt-and-braces setup does not double-count. Dedup can only work when an id is
present; under true concurrency with no ``function_call_id``, input->output pairing
is best-effort (the capsule still verifies, but a verifying capsule is not
necessarily a correctly-paired one), and a both-paths setup could double-count such
id-less calls — prefer one path there. An id-bearing response whose call was never
seen (dropped stream, evicted pending entry) seals with unknown input rather than
borrowing an id-less call's args. Unpaired calls (a tool that never returns, a
dropped stream) are bounded: pending state and the dedup/results history are all
capped, evicting oldest with a ``logging`` warning rather than growing without end.
The dedup-id history is itself bounded (``max_pending``), so after that many newer
ids a *very* late duplicate could re-seal — raise the cap for extremely long-lived
runners if that matters to your ledger.
"""
from __future__ import annotations

import json
import logging
from collections import OrderedDict, deque
from typing import Any, Callable
from weakref import WeakKeyDictionary, WeakSet

from capsule_evidence.core import validate_effect_keys
from capsule_evidence.gate import _warn, warn_not_sealed
from capsule_evidence.numbers import canonicalize_for_digest

from ._base import CapsuleEmitterBase, copy_input, error_text

__all__ = ["ADKCapsuleEmitter"]

_log = logging.getLogger(__name__)

# Attributes safe to record from a ToolContext. Deliberately excludes `session`
# and anything that can carry end-user identifiers into a tamper-evident record.
_SAFE_CONTEXT_ATTRS = ("agent_name", "function_call_id", "invocation_id")

# Bounds for long-lived runners: pending calls awaiting a response, deduped-id
# history, and retained EmitResults. Oldest is evicted past these caps.
_MAX_PENDING = 4096
#: Cap on long-running calls awaiting their outcome (hours or days, so it is a
#: separate, smaller budget than the sub-second pairing map).
_MAX_LONG_RUNNING = 1024
_MAX_RESULTS = 4096


class _BoundedSet:
    """A set with FIFO eviction — membership without unbounded growth."""

    def __init__(self, maxlen: int) -> None:
        self._d: OrderedDict[str, None] = OrderedDict()
        self._max = maxlen

    def __contains__(self, key: str) -> bool:
        return key in self._d

    def add(self, key: str) -> None:
        self._d[key] = None
        self._d.move_to_end(key)
        while len(self._d) > self._max:
            self._d.popitem(last=False)

    def discard(self, key: str) -> None:
        self._d.pop(key, None)


def _tool_name(tool: Any) -> str:
    """Best-effort tool name across ADK versions (BaseTool.name; else repr).

    Falls back to the literal ``"tool"`` only when nothing name-like is present;
    such calls share one id-less FIFO queue, so supply named tools for clean pairing.
    """
    return getattr(tool, "name", None) or getattr(tool, "__name__", None) or "tool"


def _compute_from_context(tool_context: Any) -> dict[str, Any]:
    """Pull ONLY a minimal producer-context allow-list (correlation handles) from a ToolContext.

    Never serializes the whole context; never touches `session`/user identifiers.
    """
    if tool_context is None:
        return {}
    out: dict[str, Any] = {}
    for attr in _SAFE_CONTEXT_ATTRS:
        val = getattr(tool_context, attr, None)
        if val is not None:
            out[f"adk_{attr}"] = str(val)
    return out


class ADKCapsuleEmitter(CapsuleEmitterBase):
    """Google ADK adapter — one capsule per completed tool call.

    Works via tool callbacks (:meth:`after_tool_callback` / :meth:`before_tool_callback`)
    or via the event stream (:meth:`tap_event` / :meth:`tap_stream`). Model is taken
    from the ``model=`` passed at construction (ADK does not surface the model in the
    tool-callback signature); override per-call is still available on the base.

    Args (in addition to the base):
        effects: Optional ``{tool_name: effect_dict}`` map. When a sealed tool call's
            name is present, that effect rides the capsule — the declarative way to mark
            consequential tools without giving up the auto-wiring. Absent name -> no
            effect (read-only default), unless ``irreversibility_classes`` names it.
        max_pending: Cap on in-flight calls awaiting a response and on the deduped-id
            history; oldest is evicted (with a warning) past this. Also feeds the base
            ``max_results`` default so a long-lived tap does not retain results forever.
        max_long_running: Cap on long-running calls awaiting later responses
            (default 1024; they can stay open for hours, so this is a separate
            budget from ``max_pending``). Evicting one drops that call's dedup
            entry *and* its long-running flag, so a late response seals as a
            plain call rather than vanishing or re-opening the chain; the log
            says so. It does not bound the flags a model-call event sets: those
            are discarded as soon as the matching placeholder seals and are
            bounded by ``max_pending``.
        long_running_final: Optional predicate on a long-running call's later
            response that names the terminal one (e.g.
            ``lambda r: r.get("status") == "done"``). Without it every later
            response seals as ``adk_outcome: "update"`` — the adapter does not
            guess which one is the outcome.
    """

    def __init__(
        self,
        *,
        effects: dict[str, dict[str, Any]] | None = None,
        max_pending: int = _MAX_PENDING,
        max_long_running: int = _MAX_LONG_RUNNING,
        long_running_final: Callable[[Any], bool] | None = None,
        **kwargs: Any,
    ) -> None:
        kwargs.setdefault("max_results", _MAX_RESULTS)
        CapsuleEmitterBase.__init__(self, **kwargs)
        self._effects: dict[str, dict[str, Any]] = dict(effects or {})
        # A refused key would otherwise surface per call inside _safe_emit, which
        # warns and skips the record: fail here, once, instead.
        for effect in self._effects.values():
            validate_effect_keys(effect)
        self._max_pending = max_pending
        # function_call_id -> (tool_name, args): the correct, unambiguous pairing.
        # OrderedDict so an unpaired call (no response ever arrives) can be evicted
        # oldest-first once the cap is hit, instead of leaking for the runner's life.
        self._pending: OrderedDict[str, tuple[str, Any]] = OrderedDict()
        # tool_context -> the args as before_tool_callback or guard saw them, since the
        # tool may change them in place. ADK passes one context object to every callback
        # of a call, and the copy goes away with it.
        self._submitted: WeakKeyDictionary[Any, Any] = WeakKeyDictionary()
        # Refused calls, by id and by context: ADK hands the refusal to the after-callback
        # and the event stream as if the tool had answered it. Kept until an approval.
        self._refused = _BoundedSet(max_pending)
        self._refused_contexts: WeakSet[Any] = WeakSet()
        # tool_name -> FIFO queue of args, ONLY for calls that carry no id. Without
        # a per-name queue, two concurrent id-less calls to the same tool would
        # collide on a name key and mispair input->output in a tamper-evident record.
        self._pending_by_name: dict[str, deque] = {}
        # ids already sealed — makes wiring both paths idempotent (no double-count).
        self._seen = _BoundedSet(max_pending)
        # call id -> id of the record that says the call waits for a confirmation.
        self._waiting: OrderedDict[str, str] = OrderedDict()
        # Of those, the calls the callback saw approved, until their record is sealed.
        self._approved = _BoundedSet(max_pending)
        # Long-running tools (ADK ``LongRunningFunctionTool``): the first
        # response is a pending stub; progress updates and the outcome arrive
        # later under the same function_call_id. ``_lro_ids`` holds ids the
        # model-call event flagged via ``long_running_tool_ids`` and *only
        # until that id's placeholder arrives* — it is discarded the moment the
        # pending record seals, so the flag lives exactly as long as the
        # call->response window and is bounded by ``max_pending``, the same cap
        # that bounds ``_pending``. Sizing it by ``max_long_running`` instead
        # let a flag age out before its own placeholder arrived, which sealed
        # that placeholder as a completed call. ``_lro_pending`` then maps an id
        # whose pending record is sealed to (chain head capsule_id, args,
        # accepted stub keys) so every later response chains onto the previous
        # record instead of being dropped as a dup.
        self._lro_ids = _BoundedSet(max_pending)
        self._lro_pending: OrderedDict[str, tuple[str, Any, tuple[str, ...]]] = OrderedDict()
        self._max_long_running = max_long_running
        self._long_running_final = long_running_final

    def _effect_for(self, name: str) -> dict[str, Any] | None:
        """The declared effect for a tool name (a fresh copy), else the one for a tool
        named in ``irreversibility_classes``, else None."""
        eff = self._effects.get(name)
        return dict(eff) if eff else self._effect_of_named_tool(name)

    def _keep_submitted(self, args: Any, tool_context: Any) -> None:
        """Keep a copy of *args*, which the tool is about to get, for this call's record."""
        call_id = getattr(tool_context, "function_call_id", None)
        if call_id:
            self._refused.discard(call_id)  # refused before, approved now
        try:
            self._refused_contexts.discard(tool_context)
            self._submitted[tool_context] = copy_input(args)
        except TypeError:
            pass  # not a context that can be a weak key: the record is made from the args later

    def _take_submitted(self, args: Any, tool_context: Any) -> Any:
        """The args kept before the tool ran, else *args* as they are now."""
        try:
            return self._submitted.pop(tool_context, args)
        except TypeError:
            return args

    def _mark_refused(self, tool_context: Any) -> None:
        """No later record may say that this call ran, also when its refusal is not sealed."""
        call_id = getattr(tool_context, "function_call_id", None)
        if call_id:
            self._refused.add(call_id)
        try:
            self._refused_contexts.add(tool_context)
        except TypeError:
            pass  # not a context that can be a weak key: the id alone has to do

    def _was_refused(self, tool_context: Any) -> bool:
        call_id = getattr(tool_context, "function_call_id", None)
        try:
            return (call_id in self._refused) or (tool_context in self._refused_contexts)
        except TypeError:
            return False

    def _safe_emit(self, name: str, **emit_kwargs: Any) -> Any | None:
        """Emit a capsule; emit errors are warned and logged, never propagated.

        The record layer must never crash the agent's tool path (same policy as
        the MCP adapter). Returns the result when the capsule sealed — callers gate
        dedup marking on this, so a call whose emit failed on one path can
        still be sealed by the other.
        """
        try:
            return self.emit_capsule(name, **emit_kwargs)
        except Exception as exc:
            warn_not_sealed(name, exc)
            return None

    def _emit_later(self, name: str, *, call_id: str | None, **emit_kwargs: Any) -> Any | None:
        """:meth:`_safe_emit`, chained to the record that the call waited for a confirmation."""
        sealed = self._safe_emit(name, prior_capsule_id=self._waiting.get(call_id or ""), **emit_kwargs)
        if sealed:  # else the other path still has to know that the call waited
            self._waiting.pop(call_id or "", None)
            self._approved.discard(call_id or "")
        return sealed

    # ------------------------------------------------------------------
    # Long-running tools — pending stub now, real outcome later
    # ------------------------------------------------------------------

    @staticmethod
    def _response_key(response: Any) -> str:
        """Canonical form of a response, for recognising the pending stub when it echoes."""
        try:
            return json.dumps(
                canonicalize_for_digest(response, field="agent_output"), sort_keys=True, default=str
            )
        except Exception:  # noqa: BLE001 — a non-canonical stub just never matches
            return repr(response)

    @classmethod
    def _stub_keys(cls, response: Any) -> tuple[str, ...]:
        """Every canonical form the pending stub can echo back as.

        ADK hands the *callback* a tool's return value unchanged but normalizes
        a non-dict return to ``{"result": value}`` before putting it on the
        event stream (``_normalize_tool_result`` vs ``_as_callback_result``).
        A placeholder sealed from the callback path therefore echoes on the tap
        in a different shape than it was stored in, so both are accepted —
        otherwise the echo seals a spurious extra ``update``.
        """
        keys = [cls._response_key(response)]
        if not isinstance(response, dict):
            keys.append(cls._response_key({"result": response}))
        return tuple(keys)

    def _seal_pending(
        self, name: str, *, args: Any, response: Any, call_id: str | None, extra: dict[str, Any]
    ) -> bool:
        """Seal a long-running tool's *initial* response as a dispatch, not an outcome.

        ADK fires ``after_tool_callback`` (and emits a function-response event)
        on whatever the tool returned first — for a ``LongRunningFunctionTool``
        that is a pending placeholder; progress updates and the real result are
        injected later under the same ``function_call_id``. Sealing that
        placeholder as a completed call would make it indistinguishable from
        one. So the record carries digest-committed markers
        ``adk_long_running: "true"`` / ``adk_outcome: "pending"``; a declared
        effect keeps its type with status forced to ``dispatched``; an
        undeclared tool gets no effect block (same as the plain path — the
        adapter manufactures no world-effect it did not see declared). The
        verdict stays ``executed`` because the dispatch itself did run.
        """
        eff = self._effect_for(name)
        if eff is not None:
            eff["status"] = "dispatched"
        sealed = self._emit_later(
            name,
            call_id=call_id,
            tool_input=args,
            tool_output=response,
            effect=eff,
            runtime="adk",
            extra_compute={**extra, "adk_long_running": "true", "adk_outcome": "pending"},
        )
        if sealed and call_id:
            self._lro_pending[call_id] = (
                sealed.capsule_id, args, self._stub_keys(response)
            )
            # The flag has done its job: this id is tracked by _lro_pending now.
            # Leaving it in _lro_ids let an evicted id fall back into this method
            # and seal a second "pending" record with no args and no chain.
            self._lro_ids.discard(call_id)
            while len(self._lro_pending) > self._max_long_running:
                old_id, _ = self._lro_pending.popitem(last=False)
                self._seen.discard(old_id)
                self._lro_ids.discard(old_id)
                _log.warning(
                    "adk: evicting long-running call %s (cap %d reached); a later "
                    "response for it will seal as a plain call, not chained to its "
                    "pending record",
                    old_id,
                    self._max_long_running,
                )
        return sealed

    def _seal_update(
        self, name: str, *, call_id: str, response: Any, extra: dict[str, Any]
    ) -> bool:
        """Seal a later response of a long-running call, chained to the previous one.

        The adapter cannot tell a progress update from the outcome — ADK injects
        both as function responses under the same id — so every later response
        seals as ``adk_outcome: "update"`` unless the caller's
        ``long_running_final`` predicate says this one is terminal, which stamps
        ``adk_outcome: "final"`` and closes the chain. The declared effect, when
        one is configured, rides unchanged; nothing is promoted to ``confirmed``
        on the adapter's say-so.
        """
        head_id, args, _stub_keys = self._lro_pending[call_id]
        is_final = bool(self._long_running_final and self._long_running_final(response))
        sealed = self._safe_emit(
            name,
            tool_input=args,
            tool_output=response,
            effect=self._effect_for(name),
            prior_capsule_id=head_id,
            runtime="adk",
            extra_compute={
                **extra,
                "adk_long_running": "true",
                "adk_outcome": "final" if is_final else "update",
            },
        )
        if sealed:
            if is_final:
                del self._lro_pending[call_id]
                self._lro_ids.discard(call_id)
            else:
                self._lro_pending[call_id] = (sealed.capsule_id, args, _stub_keys)
                # An actively progressing chain must not evict before an idle
                # newer one; reassignment alone does not refresh FIFO order.
                self._lro_pending.move_to_end(call_id)
        return sealed

    # ------------------------------------------------------------------
    # Path 1 — tool callbacks
    # ------------------------------------------------------------------

    def before_tool_callback(
        self, tool: Any, args: dict[str, Any], tool_context: Any = None
    ) -> None:
        """ADK before_tool_callback. Returns None so the tool runs.

        Keeps a copy of the arguments for the record, since the tool may change one
        in place. Without it, :meth:`after_tool_callback` records the arguments as the
        tool left them. Put it after any callback of yours that changes the arguments.
        Recording a *block* is a policy act: use :meth:`guard` (or call
        :meth:`emit_blocked` from your own gate).
        """
        self._keep_submitted(args, tool_context)
        return None

    def after_tool_callback(
        self,
        tool: Any,
        args: dict[str, Any],
        tool_context: Any = None,
        tool_response: Any = None,
    ) -> None:
        """ADK after_tool_callback. Emits one ``executed`` capsule per tool call.

        A ``LongRunningFunctionTool`` (``tool.is_long_running``) is sealed as a
        *pending* dispatch (``adk_outcome: "pending"``; a declared effect's
        status forced to ``dispatched``) because what reaches this callback is
        its placeholder, not its result — later responses arrive on the event
        stream; see :meth:`tap_event`.

        Returns None (does not override the tool response). If the call's
        ``function_call_id`` was already sealed (e.g. by the event tap), this is a
        no-op — so wiring both paths does not double-count.
        """
        args = self._take_submitted(args, tool_context)
        call_id = getattr(tool_context, "function_call_id", None)
        if (call_id and call_id in self._seen) or self._was_refused(tool_context):
            return None
        name = _tool_name(tool)
        extra = {**_compute_from_context(tool_context), "observation_mode": "in_path"}
        answer = getattr(tool_context, "tool_confirmation", None)
        if _asks_confirmation(getattr(tool_context, "actions", None), call_id):
            self._seal_waiting(name, args=args, response=tool_response, call_id=call_id, extra=extra)
            return None
        if call_id and getattr(answer, "confirmed", None) is True:
            self._approved.add(call_id)
        if getattr(answer, "confirmed", None) is False and tool_response == _CONFIRMATION_REJECTED:
            sealed = self._seal_not_confirmed(
                name, args=args, response=tool_response, call_id=call_id, extra=extra
            )
        elif getattr(tool, "is_long_running", False):
            # The callback sees the pending placeholder, never the later
            # responses (ADK injects those as function-response events — tap
            # the event stream to seal them, chained to this record).
            sealed = self._seal_pending(
                name, args=args, response=tool_response, call_id=call_id, extra=extra
            )
        else:
            sealed = self._emit_later(
                name,
                call_id=call_id,
                tool_input=args,
                tool_output=tool_response,
                effect=self._effect_for(name),
                runtime="adk",
                extra_compute=extra,
            )
        if call_id and sealed:
            self._seen.add(call_id)
        return None

    def _seal_waiting(
        self, name: str, *, args: Any, response: Any, call_id: str | None, extra: dict[str, Any]
    ) -> None:
        """Seal a call that asked for a confirmation: it may not have gone out yet.

        ADK hands over the request as the tool's answer. The call comes back under
        the same id, so it is not marked sealed; its later record chains to this one.
        """
        sealed = self._safe_emit(
            name,
            tool_input=args,
            tool_output=response,
            effect={"type": name, **self._effects.get(name, {}), "status": "dispatched"},
            runtime="adk",
            extra_compute={**extra, "adk_outcome": "awaiting_confirmation"},
        )
        if sealed and call_id:
            while len(self._waiting) >= self._max_pending:
                self._waiting.popitem(last=False)
            self._waiting[call_id] = sealed.capsule_id

    def _seal_not_confirmed(
        self, name: str, *, args: Any, response: Any, call_id: str | None, extra: dict[str, Any]
    ) -> bool:
        """Seal a call whose confirmation was refused: ADK did not run the tool."""
        effect = self._not_run_effect(name)
        return self._emit_later(
            name,
            call_id=call_id,
            tool_input=args,
            tool_output=response,
            verdict="blocked",
            action_type="decide",  # as this tool's other outcomes
            effect=effect,
            runtime="adk",
            extra_compute={**extra, "adk_confirmation_rejected": True},
        )

    # ------------------------------------------------------------------
    # Path 2 — event-stream tap
    # ------------------------------------------------------------------

    def tap_event(self, event: Any) -> None:
        """Emit capsules for any completed tool call carried by one ADK ``Event``.

        Pairs function-call parts (args) with function-response parts (result) by
        ``id`` across events, so it works for concurrent ``ParallelAgent`` tool use
        where calls and responses interleave with no fixed order. A response whose
        ``id`` was already sealed is skipped (dedup); a call whose response never
        arrives is bounded and eventually evicted (see :attr:`_max_pending`); an
        id-bearing *orphan* response (call never seen) seals with unknown input —
        it never borrows from the id-less queue.

        When a function-call part carries no ``id`` (version/runtime dependent),
        pairing falls back to a per-tool-name FIFO queue rather than a single name
        key — so concurrent id-less calls to the same tool each keep their own input
        instead of one silently overwriting the other. FIFO is best-effort under
        true concurrency — an id-less concurrent capsule is integrity-valid but its
        input->output pairing is not guaranteed (it verifies, yet a verifying
        capsule is not necessarily correctly paired); supply stable
        ``function_call_id``s for exact pairing.
        """
        for flagged in getattr(event, "long_running_tool_ids", None) or ():
            self._lro_ids.add(str(flagged))
        for name, call_id, args in _function_calls(event):
            args = copy_input(args)  # the tool, which has not run yet, may change them in place
            if call_id:
                self._pending[call_id] = (name, args)
            else:
                queue = self._pending_by_name.setdefault(name, deque(maxlen=self._max_pending))
                if len(queue) == queue.maxlen:
                    _log.warning(
                        "adk: evicting oldest unpaired id-less call for tool %r "
                        "(pending cap %d reached; no capsule emitted for it)",
                        name,
                        self._max_pending,
                    )
                queue.append(args)
        self._evict_pending()
        for name, call_id, response in _function_responses(event):
            if call_id and call_id in self._lro_pending:
                self._pending.pop(call_id, None)
                if self._response_key(response) in self._lro_pending[call_id][2]:
                    continue  # the pending placeholder echoed on the stream; already sealed
                self._seal_update(
                    name,
                    call_id=call_id,
                    response=response,
                    extra={"observation_mode": "event_stream", "adk_function_call_id": call_id},
                )
                continue
            if call_id and call_id in self._seen:
                self._pending.pop(call_id, None)  # already sealed via another path
                continue
            if call_id and call_id in self._refused:
                self._pending.pop(call_id, None)  # the refusal itself, not a tool's answer
                continue
            if call_id and _asks_confirmation(getattr(event, "actions", None), call_id):
                if call_id not in self._waiting:  # else the callback sealed it
                    # Kept pending: the call's real answer comes later under this id.
                    pname, pargs = self._pending.get(call_id, (name, None))
                    self._seal_waiting(
                        pname, args=pargs, response=response, call_id=call_id,
                        extra={"observation_mode": "event_stream", "adk_function_call_id": call_id},
                    )
                continue
            if call_id:
                # id-bearing responses pair ONLY by id. An orphan (its call event
                # was dropped or evicted) seals with unknown input rather than
                # raiding the id-less FIFO — an unknown id must never claim an
                # id-less call's args, or both capsules seal mispaired.
                pname, pargs = self._pending.pop(call_id, (name, None))
            else:
                queue = self._pending_by_name.get(name)
                pargs = queue.popleft() if queue else None
                pname = name
                if queue is not None and not queue:
                    del self._pending_by_name[name]  # don't accumulate empty queues
            extra = {"observation_mode": "event_stream",
                     **({"adk_function_call_id": call_id} if call_id else {})}
            if (
                call_id in self._waiting and call_id not in self._approved
                and response == _CONFIRMATION_REJECTED
            ):
                sealed = self._seal_not_confirmed(
                    pname, args=pargs, response=response, call_id=call_id, extra=extra
                )
            elif call_id and call_id in self._lro_ids:
                sealed = self._seal_pending(
                    pname, args=pargs, response=response, call_id=call_id, extra=extra
                )
            else:
                sealed = self._emit_later(
                    pname,
                    call_id=call_id,
                    tool_input=pargs,
                    tool_output=response,
                    effect=self._effect_for(pname),
                    runtime="adk",
                    extra_compute=extra,
                )
            if call_id and sealed:
                self._seen.add(call_id)

    def _evict_pending(self) -> None:
        """Drop oldest unpaired id-bearing calls once the pending cap is exceeded."""
        while len(self._pending) > self._max_pending:
            old_id, _ = self._pending.popitem(last=False)
            _log.warning(
                "adk: evicting unpaired tool call %s (pending cap %d reached; "
                "no function_response arrived — no capsule emitted for it)",
                old_id,
                self._max_pending,
            )

    def tap_stream(self, events: Any) -> Any:
        """Drain a sync OR async ADK event iterable, tapping each event.

        Returns an awaitable when handed an async iterator, else runs inline.
        """
        if hasattr(events, "__aiter__"):
            async def _drain() -> None:
                async for ev in events:
                    self.tap_event(ev)
            return _drain()
        for ev in events:
            self.tap_event(ev)
        return None

    # ------------------------------------------------------------------
    # Refusals & errors — call these from your own policy gate / except block
    # ------------------------------------------------------------------

    def guard(
        self, predicate: Callable[[str, dict[str, Any]], bool], *, reason: str = "policy"
    ) -> Callable[..., Any]:
        """Build a ``before_tool_callback`` from your policy ``predicate(name, args)``.

        Returns None to let the tool run when the predicate is truthy; otherwise records
        a ``blocked`` capsule (auditor-grade evidence the gate declined) and returns ADK's
        short-circuit dict so the tool does not run. The policy is yours — this attests
        the outcome; the library evaluates no policy of its own::

            agent = LlmAgent(..., before_tool_callback=emitter.guard(policy.allows))

        The short-circuit is returned even if sealing the refusal fails (warned and
        logged, never propagated) — the gate outcome must not depend on the record
        layer's health.
        """
        def _before(tool: Any, args: dict[str, Any], tool_context: Any = None) -> Any:
            if predicate(_tool_name(tool), args):
                self._keep_submitted(args, tool_context)
                return None
            try:
                self.emit_blocked(tool, args, tool_context, reason=reason)
            except Exception as exc:
                _warn(f"capsule-evidence: failed to seal blocked capsule for '{_tool_name(tool)}': {error_text(exc)}")
            return {"error": f"blocked by {reason}"}

        return _before

    CALL_ID_KEY = "adk_function_call_id"
    RUNTIME = "adk"

    def emit_refused(
        self, action: str, tool_input: Any = None, *, approver: str, reason: str | None = None,
        call_id: str | None = None,
    ) -> Any:
        """As on the base. No later record may say that this call ran, also when this one is not sealed."""
        if call_id is not None:
            self._refused.add(str(call_id))
        return super().emit_refused(action, tool_input, reason=reason, call_id=call_id, approver=approver)

    def _not_run_effect(self, name: str) -> dict[str, Any]:
        """The effect of a call that did not run: planned, with nothing to attest."""
        effect = {"type": name, **self._effects.get(name, {}), "status": "planned"}
        effect.pop("effect_attestation", None)
        return effect

    def emit_blocked(
        self, tool: Any, args: dict[str, Any], tool_context: Any = None, *, reason: str | None = None
    ):
        """Record a ``blocked`` capsule: a gate stopped this tool before it ran."""
        self._mark_refused(tool_context)
        return self._emit_refusal(
            _tool_name(tool), args, reason, verdict="blocked", runtime="adk",
            effect=self._not_run_effect(_tool_name(tool)),
            extra_compute={**_compute_from_context(tool_context), "observation_mode": "in_path"},
        )

    def emit_denied(
        self, tool: Any, args: dict[str, Any], tool_context: Any = None, *, reason: str | None = None
    ):
        """Record a ``denied`` capsule: authorization refused this tool."""
        self._mark_refused(tool_context)
        return self._emit_refusal(
            _tool_name(tool), args, reason, verdict="denied", runtime="adk",
            effect=self._not_run_effect(_tool_name(tool)),
            extra_compute={**_compute_from_context(tool_context), "observation_mode": "in_path"},
        )

    def emit_errored(
        self, tool: Any, args: dict[str, Any], error: Any, tool_context: Any = None
    ):
        """Record a tool call that ran and raised — Path 1 can't see this otherwise.

        The verdict is ``errored`` (the tool ran and threw), with an effect of status
        ``dispatched``: the tool's declared effect, or else one typed by the tool's name.
        The call went out; whether it took effect is not known, since a tool that raised
        may already have done part of its work. This adapter never writes ``failed``. The exception is recorded as the output, by digest.

        Call it only for a tool that ran. ADK also calls ``on_tool_error_callback``
        for a tool name the model made up, for a confirmation check that raised and
        for a cancelled call; ``docs/adapters/adk.md`` shows how to leave the first out.

        On success the call's ``function_call_id`` (when present on *tool_context*)
        is marked sealed — so if ADK also surfaces the failure as an error-shaped
        ``function_response`` on the event stream, the tap does not double-seal it.
        """
        name = _tool_name(tool)
        call_id = getattr(tool_context, "function_call_id", None)
        result = self.emit_capsule(
            name,
            tool_input=self._take_submitted(args, tool_context),
            tool_output={"error": error_text(error)},
            verdict="errored",
            action_type="decide",  # as this tool's other outcomes
            effect={"type": name, **self._effects.get(name, {}), "status": "dispatched"},
            prior_capsule_id=self._waiting.get(call_id or ""),
            runtime="adk",
            extra_compute={**_compute_from_context(tool_context),
                           "observation_mode": "in_path"},
        )
        if call_id:
            self._waiting.pop(call_id, None)
            self._approved.discard(call_id)
            self._seen.add(call_id)
        return result


# ----------------------------------------------------------------------
# Event parsing — tolerant of ADK version differences
# ----------------------------------------------------------------------

#: What ADK's FunctionTool answers, without running the tool, after a refused confirmation.
_CONFIRMATION_REJECTED = {"error": "This tool call is rejected."}


def _asks_confirmation(actions: Any, call_id: Any) -> bool:
    """Whether the call asked for a confirmation in this step."""
    asked = getattr(actions, "requested_tool_confirmations", None)
    return isinstance(asked, dict) and call_id in asked


def _function_calls(event: Any):
    """Yield (name, id, args) for each function-call part on an event."""
    getter = getattr(event, "get_function_calls", None)
    if callable(getter):
        for fc in getter() or []:
            yield getattr(fc, "name", "tool"), getattr(fc, "id", None), getattr(fc, "args", None)
        return
    for part in _parts(event):
        fc = getattr(part, "function_call", None)
        if fc is not None:
            yield getattr(fc, "name", "tool"), getattr(fc, "id", None), getattr(fc, "args", None)


def _function_responses(event: Any):
    """Yield (name, id, response) for each function-response part on an event."""
    getter = getattr(event, "get_function_responses", None)
    if callable(getter):
        for fr in getter() or []:
            yield getattr(fr, "name", "tool"), getattr(fr, "id", None), getattr(fr, "response", None)
        return
    for part in _parts(event):
        fr = getattr(part, "function_response", None)
        if fr is not None:
            yield getattr(fr, "name", "tool"), getattr(fr, "id", None), getattr(fr, "response", None)


def _parts(event: Any):
    content = getattr(event, "content", None)
    return getattr(content, "parts", None) or []
