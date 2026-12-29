# SPDX-License-Identifier: Apache-2.0
"""MCP-first capsule adapter (capsule-evidence primary adapter).

Wraps an MCP tool function so every call emits a sealed, witnessed capsule.
No MCP SDK dependency required — the wrapper works with any callable.

    from capsule_evidence.adapters.mcp import MCPCapsuleEmitter

    emitter = MCPCapsuleEmitter(
        operator="acme-co",
        developer="po-agent@v1",
        anchor=True,            # off (default) → opt into the legacy, non-default digest anchor
        action_type="act",      # default for all tools (MCP tools do things)
    )

    # ── Decorator order ──────────────────────────────────────────────────
    # @framework.tool() on top, @emitter.tool() directly on the function.
    # functools.wraps preserves the signature so the framework's schema
    # generator still sees the real param names and types.
    #
    #   @server.tool()           # outermost — introspects the wrapped fn
    #   @emitter.tool()          # innermost — wraps the real fn
    #   async def write_po(vendor: str, total: float) -> dict:
    #       ...
    #
    # ── Name inference ───────────────────────────────────────────────────
    # @emitter.tool() with no arguments infers the action name from
    # fn.__name__.  Explicit name: @emitter.tool("my_action").
    #
    # ── runtime="mcp" ────────────────────────────────────────────────────
    # Every capsule from this adapter carries runtime="mcp" in
    # compute_attestation automatically.  No extra config needed.
    #
    # ── model= (dev-supplied, NOT auto-captured) ─────────────────────────
    # The MCP adapter sees the tool boundary, not the LLM.  Pass model=
    # at construction (default for all tools) or per-decorator.  There is
    # NO automatic model capture here — what you supply is what gets sealed.
    #
    #   emitter = MCPCapsuleEmitter(..., model={"provider": "anthropic",
    #                                           "model_id": "claude-sonnet-4-6"})
    #   # or per tool:
    #   @emitter.tool(model={"provider": "openai", "model_id": "gpt-4o"})
    #   def my_tool(...): ...
    #
    # ── action_type ──────────────────────────────────────────────────────
    # The spec allows two values (§5.1):
    #   "decide" — consequential; records a gate decision or tool execution.
    #   "fyi"    — passive observation; the adapter tier records what happened.
    # Default (None) auto-derives from verdict: "executed"/"confirmed"/etc →
    # "decide"; other → "fyi".  For MCP tools with verdict="executed" the
    # auto-derived value is "decide" — correct for consequential tool calls.
    # Pass action_type="fyi" at construction or per-tool for observation-only
    # or read-only tools that should not be marked as gate decisions.
    #
    # ── MCP Context provenance ───────────────────────────────────────────
    # If a tool parameter is typed as mcp.server.fastmcp.Context the
    # adapter automatically extracts request_id, client_id, and clientInfo
    # (name/version) and stores them in compute_attestation.  The Context
    # param is excluded from the input digest (it is infrastructure, not
    # tool input).  Degrades gracefully when mcp is not installed or when
    # called outside a real MCP request.
    #
    # ── Opt-in host provenance ───────────────────────────────────────────
    # OFF by default.  Enable with MCPCapsuleEmitter(..., host_provenance=True)
    # to capture hostname and OS platform in compute_attestation.
    #
    #   PRIVACY NOTE: host_provenance=True reveals the machine identity
    #   of the agent host in every capsule.  Only enable if that is
    #   acceptable for your deployment.
    #
    #   Strong hardware attestation (TEE/DCAP/TPM) is NOT provided here —
    #   that belongs in the CCF or gate layer, not the emit-tier.
    #
    # ── Toolset digest (ext.mcp) ──────────────────────────────────────────
    # A capsule proves what the agent DID, not which tool descriptions the
    # model was shown at decision time — a server that swaps a tool's
    # description after gaining trust is otherwise invisible in the record.
    #
    # Call emitter.capture_toolset(tools) once per session (right after the
    # server registers its tools — ``await app.list_tools()`` for FastMCP)
    # and again whenever the toolset changes.  Every capsule emitted after
    # that carries ``ext.mcp.toolset_digest`` — the same value while the
    # toolset is stable; a mid-session swap is a visible digest change
    # between adjacent capsules in the chain. See
    # docs/extensions/mcp-toolset-digest.md for the exact digest context.
    #
    #   tools = await app.list_tools()
    #   emitter.capture_toolset(tools)
    #
    # ── Tool-error policy ────────────────────────────────────────────────
    # If the wrapped function raises, the exception propagates immediately
    # and NO capsule is emitted.  A failed call leaves no partial ledger row.
    # To record failures, catch at the call site and call emit_capsule()
    # directly with effect={"type": ..., "status": "dispatched"}.
    #
    # ── Effect status ────────────────────────────────────────────────────
    # Capsules from @emitter.tool() carry effect.status = "dispatched"
    # (the tool ran; outcome not yet confirmed by a second party).
    # Call emit_capsule() directly with effect.status = "confirmed" once
    # you have confirmation.
    #
    # ── Anchor at construction ───────────────────────────────────────────
    # Pass anchor=True or anchor=False (the default) to the constructor.
    # Never poke emitter._anchor directly.
"""
from __future__ import annotations

import asyncio
import functools
import inspect
import os
import platform
import socket
import uuid
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Callable

from agent_action_capsule.canonical import FloatInDigestError, UnsafeIntegerError, jcs, json_digest

from ..connector import BoundaryClass, Classification, ConnectorEvent, classify_signal_1
from ..core import EmitResult
from ..gate import GateBlockedError, GateResult, run_gate, warn_not_sealed
from ..surface import received
from ._base import CapsuleEmitterBase, copy_input, reached_tool

__all__ = ["MCPCapsuleEmitter"]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _bind_inputs(sig: inspect.Signature, args: tuple, kwargs: dict) -> Any:
    """Return the complete named-argument dict for a call with *args/**kwargs.

    Uses ``sig.bind()`` so positional, mixed, and keyword-only calls all
    produce the same fully-named dict.  Falls back gracefully for variadic
    or exotic signatures.
    """
    try:
        bound = sig.bind(*args, **kwargs)
        bound.apply_defaults()
        return dict(bound.arguments)
    except TypeError:
        return kwargs if kwargs else (args[0] if len(args) == 1 else args or {})


def _check_inputs(sig: inspect.Signature, args: tuple, kwargs: dict, ctx_param: str | None) -> tuple[dict, dict]:
    """The call's arguments by name, defaults filled in, and what the checks see of them.

    The members of a ``**`` parameter are named arguments of the call too, so
    they appear by name beside it. Raises :class:`TypeError` for a call the
    tool's signature does not allow, or one that gives a name twice.
    """
    bound = sig.bind(*args, **kwargs)
    bound.apply_defaults()
    named = {k: v for k, v in bound.arguments.items() if k != ctx_param}
    inputs = dict(named)
    for param in sig.parameters.values():
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            for name, value in bound.arguments[param.name].items():
                if name in inputs:
                    raise TypeError(f"argument {name!r} is given twice, so it cannot be checked")
                inputs[name] = value
    return named, inputs


def _find_context_param(fn: Callable) -> str | None:
    """Return the name of the MCP Context parameter in *fn*'s signature, or None.

    Uses ``typing.get_type_hints()`` to resolve string annotations produced by
    ``from __future__ import annotations`` (PEP 563).  Falls back to an
    unresolved-string scan for forward-reference edge cases.  Avoids importing
    the mcp package at module level.
    """
    import typing

    # Primary: resolve annotations via the function's module globals
    try:
        hints = typing.get_type_hints(fn)
        for name, ann in hints.items():
            ann_name = getattr(ann, "__name__", "") or ""
            if ann_name == "Context":
                module = getattr(ann, "__module__", "") or ""
                if "mcp" in module or module == "":
                    return name
    except Exception:
        pass

    # Fallback: unresolved string annotations (forward refs, missing imports)
    try:
        for name, param in inspect.signature(fn).parameters.items():
            ann = param.annotation
            if isinstance(ann, str) and ann.split(".")[-1] == "Context":
                return name
    except Exception:
        pass

    return None


def _extract_mcp_context(ctx: Any) -> dict[str, Any]:
    """Safely extract provenance fields from a FastMCP Context instance.

    All attribute accesses are wrapped in try/except — the context raises
    ``ValueError`` when accessed outside a real MCP request (e.g. in tests
    that call the tool directly).  Returns an empty dict on any failure.
    """
    out: dict[str, Any] = {}
    try:
        request_id = ctx.request_id
        if request_id is not None:
            out["mcp_request_id"] = str(request_id)
    except Exception:
        pass
    try:
        client_id = ctx.client_id
        if client_id is not None:
            out["mcp_client_id"] = str(client_id)
    except Exception:
        pass
    try:
        session = ctx.session
        if session is not None:
            cp = getattr(session, "client_params", None)
            if cp is not None:
                # mcp 2.x names the field client_info; 1.x clientInfo.
                ci = getattr(cp, "client_info", None) or getattr(cp, "clientInfo", None)
                if ci is not None:
                    name = getattr(ci, "name", None)
                    version = getattr(ci, "version", None)
                    if name is not None:
                        out["mcp_client_name"] = str(name)
                    if version is not None:
                        out["mcp_client_version"] = str(version)
    except Exception:
        pass
    return out


def _host_block() -> dict[str, str]:
    """Return a minimal host provenance block: hostname + OS platform."""
    return {
        "host_name": socket.gethostname(),
        "host_platform": f"{platform.system()} {platform.release()}".strip(),
    }


# ---------------------------------------------------------------------------
# Toolset digest (ext.mcp) — the manifest AS PRESENTED TO THE MODEL.
#
# Digest context (see docs/extensions/mcp-toolset-digest.md for the full
# spec): each manifest entry projects to exactly {name, description,
# input_schema} — no titles, annotations, output schema, or metadata — then
# the projected list is sorted by name (order-independent: reordering the
# manifest does not move the digest, only content changes do) and digested
# with JSON-DIGEST (RFC 8785 JCS + SHA-256), the same canonicalization used
# for capsule_id and I/O digests elsewhere in this library.
# ---------------------------------------------------------------------------


def _tool_field(tool: Any, *names: str) -> Any:
    """Read the first present field from *tool* — a dict or an object (e.g.
    ``mcp.types.Tool``) — trying each name in *names* in order."""
    if isinstance(tool, dict):
        for name in names:
            if name in tool:
                return tool[name]
        return None
    for name in names:
        if hasattr(tool, name):
            return getattr(tool, name)
    return None


def _project_tool(tool: Any) -> dict[str, Any]:
    """Project one manifest entry to the digest context: name + description
    + input schema.  Nothing else enters the digest.
    """
    name = _tool_field(tool, "name")
    if not isinstance(name, str) or not name:
        raise ValueError("MCP tool manifest entry is missing a required 'name'")
    description = _tool_field(tool, "description") or ""
    schema = _tool_field(tool, "inputSchema", "input_schema") or {}
    return {"name": name, "description": description, "input_schema": schema}


def _project_toolset(tools: Iterable[Any]) -> list[dict[str, Any]]:
    """Canonical projection of a tool manifest — sorted by name."""
    return sorted((_project_tool(t) for t in tools), key=lambda t: t["name"])


# ---------------------------------------------------------------------------
# Adapter
# ---------------------------------------------------------------------------


class MCPCapsuleEmitter(CapsuleEmitterBase):
    """MCP-first adapter: wrap tool callables; emit a capsule per call.

    Designed for MCP tool endpoints but works with any Python callable.
    Supports both sync and ``async def`` tool functions.

    Every capsule carries ``runtime="mcp"`` in ``compute_attestation``
    automatically.

    Args:
        operator: Accountable tenant / org identifier.
        developer: Agent name + version string.
        ledger: Ledger path (default: ``CAPSULE_LEDGER``, else ``./capsule-ledger/``).
        anchor: Legacy, non-default fire-and-forget anchor channel. ``None``
            (default) resolves via ``CAPSULE_ANCHOR`` (off unless it is the
            exact value ``"legacy-on"``) — see
            ``capsule_evidence.core._emit_capsule``'s ``anchor`` param.
            Pass ``anchor=True`` to opt in.  Never poke
            ``emitter._anchor`` directly.
        anchor_url: Override the anchor endpoint.
        anchor_wait: When set, block up to this many seconds per tool call for
            the real anchor outcome, so ``.last.anchored`` / ``.anchor_status``
            reflect a genuine confirmed/failed result instead of the default
            non-blocking "submitted". ``None`` (default) never blocks.
        model: Default ``{"provider": ..., "model_id": ...}`` applied to
            every capsule.  The MCP adapter does NOT auto-capture the model
            — what you supply is what gets sealed.  Can be overridden
            per-tool with ``@emitter.tool(model=...)``.
        action_type: Default ``action_type`` for all tools.  The spec
            (§5.1) allows ``"decide"`` (consequential action/gate decision)
            and ``"fyi"`` (passive observation).  ``None`` (default)
            auto-derives from the verdict: ``"executed"``/``"confirmed"``
            etc → ``"decide"``; other → ``"fyi"``.  Pass ``"fyi"`` for
            read-only or observation-only servers.  Override per-tool with
            ``@emitter.tool(action_type="fyi")``.
        host_provenance: When ``True``, adds ``host_name`` and
            ``host_platform`` to every capsule's ``compute_attestation``.
            Default ``False`` (no host info in capsules).

            **Privacy note:** enabling this reveals the machine identity of
            the agent host in every capsule.  Strong TEE/DCAP hardware
            attestation is NOT provided here — that belongs in the gate layer.
        seal_reads: When ``False``, tools explicitly decorated with
            ``action_type="fyi"`` are not recorded — no capsule emitted,
            no anchor call.  Their ``constraints`` are still checked, and a
            call that a check refuses is recorded.  This matches the gateway pattern of passing
            queries un-sealed, for decorator-based stacks that want parity.
            Default ``True`` (backward-compatible: every wrapped call seals).

            The skip fires only on *explicit* ``"fyi"`` labels.  A tool with
            no ``action_type`` (unknown) is still sealed — unknown defaults to
            gated (fail-safe), never silently dropped.
        emit_manifest_artifact: When ``True`` (default), the first
            ``capture_toolset()`` call and every call that changes the
            digest write the canonical manifest bytes to disk as openable
            evidence (see ``manifest_artifact_dir``).  ``False`` keeps the
            digest + typed reference visible in every capsule while
            withholding the bytes ("digest visible, bytes withheld").
        manifest_artifact_dir: Directory for manifest artifact files.
            Defaults to a sibling of the ledger file
            (``<ledger-stem>.mcp-manifests/``).
        irreversibility_classes: Whether each tool can be undone, by effect type;
            see :class:`CapsuleEmitterBase`.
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
        action_type: str | None = None,
        host_provenance: bool = False,
        seal_reads: bool = True,
        emit_manifest_artifact: bool = True,
        manifest_artifact_dir: str | os.PathLike | None = None,
        irreversibility_classes: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(
            operator=operator,
            developer=developer,
            ledger=ledger,
            anchor=anchor,
            anchor_url=anchor_url,
            anchor_wait=anchor_wait,
            witness=witness,
            model=model,
            irreversibility_classes=irreversibility_classes,
        )
        self._default_action_type = action_type
        self._host_provenance = host_provenance
        self._seal_reads = seal_reads
        self._emit_manifest_artifact = emit_manifest_artifact
        self._manifest_artifact_dir = manifest_artifact_dir
        self._toolset_digest: str | None = None
        self._toolset_ref: dict[str, str] | None = None

    @property
    def toolset_digest(self) -> str | None:
        """The current tool-manifest digest, or ``None`` before the first
        ``capture_toolset()`` call."""
        return self._toolset_digest

    def capture_toolset(self, tools: Iterable[Any]) -> str:
        """Register the tool manifest as presented to the model.

        Computes a digest over the canonical projection of *tools* (name +
        description + input schema; see docs/extensions/mcp-toolset-digest.md
        for the exact digest context) and carries it as
        ``ext.mcp.toolset_digest`` in every capsule emitted from this point
        on — the same value while the toolset is stable.

        Call once per session, right after the server registers its tools
        (``tools = await app.list_tools()`` for FastMCP), and again whenever
        the toolset changes.  A mid-session change shows up as a digest
        change between adjacent capsules in the chain — no other capsule
        field moves.

        When ``emit_manifest_artifact=True`` (constructor default, see
        class docstring), a call that changes the digest (including the
        first call) also writes the canonical manifest bytes to disk as
        openable evidence.  ``emit_manifest_artifact=False`` keeps the
        digest + typed reference visible without ever writing bytes.

        Returns the toolset digest (hex).
        """
        projected = _project_toolset(tools)
        digest = json_digest(projected)
        # The file first: a write that failed is tried again on the next capture.
        if digest != self._toolset_digest and self._emit_manifest_artifact:
            self._write_manifest_artifact(digest, projected)
        self._toolset_digest = digest
        self._toolset_ref = {
            "type": "MCPToolManifest",
            "digest_alg": "SHA-256",
            "digest": digest,
        }
        return digest

    def _manifest_dir(self) -> Path:
        if self._manifest_artifact_dir is not None:
            return Path(self._manifest_artifact_dir)
        from .._locator import is_url

        # A URL names no directory: nothing of it goes into a path.
        ledger_path = Path("capsule-ledger" if is_url(self._ledger) else self._ledger)
        return ledger_path.parent / f"{ledger_path.stem}.mcp-manifests"

    def _write_manifest_artifact(self, digest: str, projected: list[dict[str, Any]]) -> Path:
        """Write the exact canonical (JCS) bytes that hash to *digest*.

        A verifier who obtains this file can recompute SHA-256 over its
        raw bytes and compare directly against ``ext.mcp.toolset_digest`` —
        no re-serialization step, no ambiguity about whitespace or key order.
        """
        directory = self._manifest_dir()
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{digest}.json"
        data = jcs(projected)
        # An earlier version wrote other bytes under the same name: replace them.
        if not path.exists() or path.read_bytes() != data:
            # A name of its own for each write: two emitters may capture at once.
            staged = path.with_name(f".{digest}.{uuid.uuid4().hex}.tmp")
            try:
                staged.write_bytes(data)
                os.replace(staged, path)
            finally:
                staged.unlink(missing_ok=True)
        return path

    def _ext_mcp_block(self) -> dict[str, Any] | None:
        if self._toolset_digest is None:
            return None
        return {
            "toolset_digest": self._toolset_digest,
            "digest_alg": "SHA-256",
            "manifest_ref": self._toolset_ref,
        }

    # ------------------------------------------------------------------
    # capsule_evidence.connector.ConnectorPort conformance
    # ------------------------------------------------------------------
    #: This adapter wraps the call at the actual agent/tool boundary — the
    #: decorator sees the real call args/return as the MCP call crosses it,
    #: not a framework's replayed event stream — the "boundary-capture"
    #: case named by ``capsule_evidence.connector.BoundaryClass``.
    boundary_class: str = BoundaryClass.DECORATOR.value

    def classify(self, event: ConnectorEvent) -> Classification:
        """Signal 1 only (:func:`capsule_evidence.connector.classify_signal_1`).

        This adapter sees the MCP tool boundary, not a resource
        classification tag, so it can never evaluate Signal 2 itself —
        ``docs/whats-consequential.md``'s layering table marks Signal 2
        engine-side only. A caller with engine-side knowledge decides
        whether to still capture a classified ``OBSERVATION`` by setting
        ``event.resource_sensitive`` before calling :meth:`capture`.
        """
        return classify_signal_1(event)

    def capture(self, event: ConnectorEvent) -> EmitResult:
        """:class:`~capsule_evidence.connector.ConnectorPort`'s explicit,
        non-decorator capture path: seal (or carry) one already-known event
        directly, for callers driving this adapter from something other
        than ``@emitter.tool()`` — a discovery scan, a replay, a scripted
        call.

        ``event.foreign`` dispatches to ``received()`` (never re-signs a
        foreign artifact), exactly as ``surface.py``'s dispatch rule
        requires; otherwise this seals ``event.tool_input``/``tool_output``
        through the same :meth:`emit_capsule` every ``@tool()``-decorated
        call uses, so canonicalization and chaining behave identically.
        """
        if event.foreign:
            return received(
                event.foreign_bytes,
                type=event.foreign_type,
                operator=self._operator,
                developer=self._developer,
                ledger=self._ledger,
                anchor=self._anchor,
                anchor_url=self._anchor_url,
                anchor_wait=self._anchor_wait,
                witness=self._witness,
            )
        return self.emit_capsule(
            event.name, event.tool_input, event.tool_output, effect=self._effect_of_named_tool(event.name)
        )

    def tool(
        self,
        action: str | None = None,
        *,
        effect_type: str | None = None,
        verdict: str = "executed",
        action_type: str | None = None,
        model: dict[str, str] | None = None,
        constraints: list | None = None,
        on_block: Any = None,
    ) -> Callable:
        """Decorator: wraps a tool function and emits a capsule on each call.

        The checks (*constraints*) run before the tool.  When one fails or
        raises, the tool is not called and :class:`~capsule_evidence.gate.GateBlockedError`
        is raised.

        Works with both sync and ``async def`` functions.  For async
        functions the wrapper is also ``async``; the capsule is emitted
        *after* the coroutine resolves so the output digest is correct.

        Every capsule automatically carries ``runtime="mcp"`` in
        ``compute_attestation``.  If the tool has a FastMCP ``Context``
        parameter, its request ID and client info are also captured.

        Args:
            action: Action name for the capsule.  Defaults to the function
                name (``fn.__name__``) — no explicit name is needed for
                most tools.
            effect_type: Effect type string (defaults to *action*).
            verdict: Disposition verdict_class (default ``"executed"``).
            action_type: Override per-tool action type.  Defaults to the
                constructor ``action_type`` (``"act"``).  Use
                ``action_type="decide"`` for approval / confirmation tools.
            model: Per-tool model override.  ``None`` (default) falls back
                to the constructor ``model=``.  The adapter does NOT
                auto-capture the model; supply it explicitly.
            constraints: Optional checks (:class:`~capsule_evidence.gate.Constraint`),
                run before the tool on its named arguments, defaults filled in
                and the members of a ``**`` parameter by name, with ``None`` as
                the output.
                All pass → the tool runs and the call is sealed as ``executed``,
                or as ``errored`` when the tool raised or was cancelled, with
                ``gate_checks`` in ``compute_attestation``.
                One fails or raises → the tool is not called.  The refusal is
                sealed (``verdict="blocked"``, ``decision="reject"``, effect
                ``planned``), *on_block* is called, and
                :class:`~capsule_evidence.gate.GateBlockedError` is raised.
                A check that needs the tool's result belongs in
                :func:`~capsule_evidence.gate.gate_and_emit` with ``ran=True``.
                The checks also run for a read that ``seal_reads=False`` leaves
                unrecorded; its refusal is recorded.
                ``None`` (default): no checks.
            on_block: Optional notice that a call was refused.  Signature:
                ``(action: str, gate_result: GateResult) -> None``.  It cannot
                let the call through.  Only consulted when ``constraints`` is
                provided.
        """
        # A one-shot iterable would check only the first call. A list is kept as it is.
        if constraints is not None and not isinstance(constraints, (list, tuple)):
            constraints = list(constraints)

        def decorator(fn: Callable) -> Callable:
            _action = action or fn.__name__
            _effect_type = effect_type or _action
            _atype = action_type if action_type is not None else self._default_action_type
            sig = inspect.signature(fn)
            ctx_param = _find_context_param(fn)

            def _tool_input(full_input: Any) -> Any:
                """The bound arguments without the MCP context, which is no input of the tool."""
                if ctx_param and isinstance(full_input, dict):
                    return {k: v for k, v in full_input.items() if k != ctx_param}
                return full_input  # not a dict when the call does not fit the tool's signature

            def _build_emit_args(args: tuple, kwargs: dict, output: Any, submitted: Any) -> dict:
                full_input = _bind_inputs(sig, args, kwargs)
                extra: dict[str, Any] = {}
                if ctx_param:
                    ctx_val = full_input.get(ctx_param)
                    if ctx_val is not None:
                        extra.update(_extract_mcp_context(ctx_val))
                if self._host_provenance:
                    extra.update(_host_block())
                ext_mcp = self._ext_mcp_block()
                if ext_mcp is not None:
                    extra["ext.mcp"] = ext_mcp
                return {
                    "tool_input": submitted,
                    "tool_output": output,
                    "verdict": verdict,
                    "effect": {"type": _effect_type, "status": "dispatched"},
                    "model": model,
                    "runtime": "mcp",
                    "action_type": _atype,
                    "extra_compute": extra or None,
                }

            _skip_reads = not self._seal_reads and _atype == "fyi"

            def _safe_emit(action_name: str, emit_kwargs: dict) -> None:
                """Emit a capsule; transient emit errors are warned, never propagated.

                The record layer must never crash the tool call for transient
                failures.  However, producer errors (FloatInDigestError,
                UnsafeIntegerError) are structural: the capsule cannot be sealed
                regardless of retries, and silently dropping it would produce a
                ledger that is empty for an undiagnosable reason.  These propagate
                immediately so the caller gets an emission-time error naming the
                rejected field rather than a downstream crash on an empty list.
                """
                try:
                    self.emit_capsule(action_name, **emit_kwargs)
                except (FloatInDigestError, UnsafeIntegerError):
                    raise  # producer error: propagate at emission time, don't suppress
                except Exception as exc:
                    warn_not_sealed(action_name, exc)

            def _seal_checked(
                args: tuple, kwargs: dict, output: Any, gate_result: GateResult, submitted: Any
            ) -> None:
                """Seal a call whose checks passed and that ran, or one they stopped."""
                emit = _build_emit_args(args, kwargs, output, submitted)
                emit["extra_compute"] = {
                    **(emit["extra_compute"] or {}),
                    "gate_checks": gate_result.to_gate_checks(),
                }
                if gate_result.passed:
                    emit.update(verdict="executed", decision="accept")
                else:
                    emit.update(
                        verdict="blocked",
                        decision="reject",
                        effect={"type": _effect_type, "status": "planned"},
                    )
                self.emit_capsule(_action, **emit)

            def _before(args: tuple, kwargs: dict) -> tuple[GateResult | None, Any]:
                """Run the checks before the tool; raise when they refuse the call.

                Returns their result (``None`` without checks) and the arguments
                as submitted, for the record: the tool may change one in place.
                """
                if constraints is None:
                    if _skip_reads:
                        return None, None
                    return None, copy_input(_tool_input(_bind_inputs(sig, args, kwargs)))
                named, inputs = _check_inputs(sig, args, kwargs, ctx_param)
                submitted = copy_input(named)
                gate_result = run_gate(constraints, inputs, None)
                if gate_result.passed:
                    return gate_result, submitted
                try:
                    _seal_checked(args, kwargs, None, gate_result, submitted)
                except Exception as exc:  # noqa: BLE001 - the refusal stands without its record
                    warn_not_sealed(_action, exc)
                if on_block is not None:
                    on_block(_action, gate_result)
                raise GateBlockedError(_action, gate_result)

            def _record(
                args: tuple, kwargs: dict, output: Any, gate_result: GateResult | None, submitted: Any
            ) -> None:
                if _skip_reads:
                    return
                if gate_result is None:
                    _safe_emit(_action, _build_emit_args(args, kwargs, output, submitted))
                else:
                    _seal_checked(args, kwargs, output, gate_result, submitted)

            def _record_raised(
                args: tuple, kwargs: dict, exc: BaseException, gate_result: GateResult | None, submitted: Any
            ) -> None:
                if _skip_reads or not reached_tool(fn, args, kwargs, exc):
                    return
                try:
                    emit = _build_emit_args(args, kwargs, None, submitted)
                except Exception as sealing_error:  # noqa: BLE001 - the tool's exception comes first
                    warn_not_sealed(_action, sealing_error)
                    return
                if gate_result is not None:
                    emit["decision"] = "accept"
                    emit["extra_compute"] = {
                        **(emit["extra_compute"] or {}),
                        "gate_checks": gate_result.to_gate_checks(),
                    }
                self.seal_raised(_action, exc, effect_type=_effect_type, **emit)

            if inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    gate_result, submitted = _before(args, kwargs)
                    try:
                        output = await fn(*args, **kwargs)
                    except (Exception, asyncio.CancelledError) as exc:
                        _record_raised(args, kwargs, exc, gate_result, submitted)
                        raise
                    _record(args, kwargs, output, gate_result, submitted)
                    return output

                return async_wrapper

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                gate_result, submitted = _before(args, kwargs)
                try:
                    output = fn(*args, **kwargs)
                except Exception as exc:
                    _record_raised(args, kwargs, exc, gate_result, submitted)
                    raise
                _record(args, kwargs, output, gate_result, submitted)
                return output

            return wrapper

        return decorator
