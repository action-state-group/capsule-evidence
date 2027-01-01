# SPDX-License-Identifier: Apache-2.0
"""capsule-evidence gate — stateless check-and-seal interface (the "wicket").

It checks and records; it does not run or stop the action.

A Constraint is a deterministic predicate over action inputs and outputs.
Constraints MUST NOT call a model or perform I/O — they are pure functions.

Usage::

    from capsule_evidence.gate import Constraint, GateResult, gate_and_emit, run_gate
    from capsule_evidence.constraints.apache import AmountUnderCap, VendorKnown

    constraints = [AmountUnderCap(5000), VendorKnown({"Acme", "Globex"})]
    result = gate_and_emit(
        action="write_po",
        constraints=constraints,
        inputs={"vendor": "Acme", "amount": 1200},
        output={"po_id": "PO-001"},
        emitter=emitter,
        ran=True,      # the action has run; False when you check before acting
        on_block=None,  # None -> raise GateBlockedError on failure
    )
"""
from __future__ import annotations

import logging
import warnings
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol, runtime_checkable

_log = logging.getLogger(__name__)

__all__ = [
    "Constraint",
    "CheckResult",
    "GateResult",
    "GateBlockedError",
    "EscalationCallback",
    "run_gate",
    "gate_and_emit",
]


@runtime_checkable
class Constraint(Protocol):
    """Protocol for a deterministic predicate over action inputs/outputs.

    Implementations MUST be deterministic and MUST NOT call a model,
    perform I/O, or have side effects.  A constraint is a pure function
    of its arguments.

    Attributes:
        name: A stable, human-readable identifier for this constraint.

    Methods:
        check: Return ``(passed: bool, reason: str | None)``.  When
            ``passed`` is ``True``, ``reason`` SHOULD be ``None``.
            When ``passed`` is ``False``, ``reason`` SHOULD explain why.

    The reason goes to the caller, and is sealed in the record in plain text. A
    constraint whose reason names an input value declares ``recorded_reason``, a
    fixed text that is sealed in its place.
    """

    name: str

    def check(self, inputs: dict, output: Any) -> tuple[bool, str | None]:
        """Evaluate this constraint.

        Args:
            inputs: The action's named input arguments.
            output: The action's return value (may be ``None``).

        Returns:
            ``(True, None)`` when the constraint passes.
            ``(False, reason_str)`` when it fails.
        """
        ...  # pragma: no cover


@dataclass
class CheckResult:
    """The outcome of running a single :class:`Constraint`.

    Attributes:
        name: The constraint's stable name.
        passed: Whether the constraint passed.
        reason: Failure explanation when ``passed`` is ``False``;
            ``None`` when the constraint passed.  For the caller.
        recorded_reason: What :meth:`to_dict` gives for the record in place of
            ``reason``, when the constraint declares one.
    """

    name: str
    passed: bool
    reason: str | None = None
    recorded_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a plain dict suitable for ``extra_compute``."""
        d: dict[str, Any] = {"name": self.name, "passed": self.passed}
        reason = self.reason if self.recorded_reason is None else self.recorded_reason
        if reason is not None:
            d["reason"] = reason
        return d


@dataclass
class GateResult:
    """The aggregate outcome of running a set of :class:`Constraint` objects.

    Attributes:
        results: One :class:`CheckResult` per constraint, in order.
    """

    results: list[CheckResult] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        """``True`` iff every constraint passed."""
        return all(r.passed for r in self.results)

    def to_gate_checks(self) -> list[dict[str, Any]]:
        """Return a list of dicts for embedding in ``extra_compute``."""
        return [r.to_dict() for r in self.results]


#: Callback type for blocked-gate escalation.
#: Receives ``(action_name, gate_result)`` and MUST NOT raise.
EscalationCallback = Callable[[str, GateResult], None]


class GateBlockedError(Exception):
    """Raised when a check failed.

    From the MCP decorator it says that the tool was not called. From
    :func:`gate_and_emit`, which raises it only without a callback, it does
    not say whether the action ran: the caller does, with *ran*.

    Attributes:
        action: The action name that was blocked.
        gate_result: The :class:`GateResult` that triggered the block.
    """

    def __init__(self, action: str, gate_result: GateResult) -> None:
        self.action = action
        self.gate_result = gate_result
        failures = [r for r in gate_result.results if not r.passed]
        reasons = "; ".join(
            f"{r.name}: {r.reason}" if r.reason else r.name for r in failures
        )
        super().__init__(f"Gate check failed for '{action}': {reasons}")


# ---------------------------------------------------------------------------
# Core functions
# ---------------------------------------------------------------------------


def run_gate(
    constraints: list[Constraint],
    inputs: dict,
    output: Any,
) -> GateResult:
    """Run every constraint and return the aggregate :class:`GateResult`.

    All constraints are always evaluated (no short-circuit) so the full
    set of failures is visible to callers.

    Args:
        constraints: Sequence of :class:`Constraint` objects to run.
        inputs: The action's named input arguments.
        output: The action's return value.

    Returns:
        :class:`GateResult` with one :class:`CheckResult` per constraint.
    """
    results: list[CheckResult] = []
    for c in constraints:
        try:
            passed, reason = c.check(inputs, output)
        except Exception as exc:  # noqa: BLE001
            passed = False
            reason = f"constraint raised: {exc}"
            # The message can hold an input value, so only its type is sealed.
            recorded = f"constraint raised: {type(exc).__name__}"
        else:
            recorded = None if reason is None else getattr(c, "recorded_reason", None)
        results.append(CheckResult(name=c.name, passed=passed, reason=reason, recorded_reason=recorded))
    return GateResult(results=results)


_warned_ran_unstated = False


def _warn(message: str) -> None:
    """Warn and log, and never raise: a warning turned into an error, or a log
    handler that fails, would take the place of the record, the callback or
    :class:`GateBlockedError`."""
    for tell in (
        lambda: _log.warning(message),
        lambda: warnings.warn(message, RuntimeWarning, stacklevel=5),
    ):
        try:
            tell()
        except Exception:  # noqa: BLE001, S110
            pass


def warn_not_sealed(action: str, exc: Exception) -> None:
    """Say that a call's record could not be sealed, without raising."""
    try:
        reason = str(exc)
    except Exception:  # noqa: BLE001 - its text is no reason to lose the tool's own exception
        reason = type(exc).__name__
    _warn(f"capsule-evidence: failed to seal capsule for '{action}': {reason}")


def _warn_ran_unstated() -> None:
    """Once per process: a caller that gates before acting must say so."""
    global _warned_ran_unstated
    if not _warned_ran_unstated:
        _warned_ran_unstated = True
        _warn(
            "capsule-evidence: this record says the action ran; "
            "pass ran=False to gate_and_emit if you check before acting"
        )


_warned_class_not_stated: set[str] = set()


def warn_class_not_stated(action: str, how: str) -> None:
    """Once per action and process: its records do not say whether it can be
    undone. *how* names the setting that says it."""
    if action not in _warned_class_not_stated:
        _warned_class_not_stated.add(action)
        _warn(f"capsule-evidence: the records of '{action}' do not state whether it can be undone; {how}")


def settle_failed_gate(
    action: str,
    gate_result: GateResult,
    seal: Callable[[], Any],
    on_block: EscalationCallback | None,
) -> None:
    """Seal the record of a failed gate, then escalate.

    The record is sealed first, so neither the callback nor the error can lose
    it. A sealing failure changes nothing for the caller: *on_block* still runs
    and the sealing error is raised after it; with no *on_block* it is a warning
    and :class:`GateBlockedError` is raised.
    """
    sealing_error: Exception | None = None
    try:
        seal()
    except Exception as exc:  # noqa: BLE001
        sealing_error = exc
    if on_block is not None:
        on_block(action, gate_result)
        if sealing_error is not None:
            raise sealing_error
        return
    if sealing_error is not None:
        warn_not_sealed(action, sealing_error)
    raise GateBlockedError(action, gate_result)


def gate_and_emit(
    action: str,
    constraints: list[Constraint],
    inputs: dict,
    output: Any,
    emitter: Any,
    *,
    on_block: EscalationCallback | None = None,
    ran: bool | None = None,
    irreversibility_class: str | None = None,
) -> Any:
    """Run constraints, then seal a capsule that says what happened.

    This function does not run or stop the action: it records which checks
    failed. Say with *ran* whether the action has already run.

    The capsule's ``compute_attestation`` block includes ``gate_checks``: a
    list of dicts (name, passed, reason), so an auditor can see which
    constraints were checked and whether they passed.

    ============  ============================  ================================
    ``ran``       every check passed            a check failed
    ============  ============================  ================================
    ``ran=True``  ``executed``, effect          decision ``reject``,
                  ``dispatched``                ``executed``, effect
                                                ``dispatched``
    ``ran=False`` no verdict, effect            decision ``reject``,
                  ``planned``                   ``blocked``, effect ``planned``
    ============  ============================  ================================

    When a check failed, the capsule is sealed first; then
    ``on_block(action, gate_result)`` is called and *output* is returned, or,
    with no callback, :class:`GateBlockedError` is raised.

    Args:
        action: Stable action name (e.g. ``"write_po"``).
        constraints: Constraints to evaluate.  Empty list always passes.
        inputs: Named inputs to the action (passed to each constraint's
            ``check()``).
        output: The action's output value (pass-through returned).
        emitter: A :class:`~capsule_evidence.adapters._base.CapsuleEmitterBase`,
            or any object whose ``emit_capsule(action, ...)`` takes
            ``tool_input``, ``tool_output``, ``verdict``, ``effect`` and
            ``extra_compute``; for a failed check also ``decision``, and for a
            passed check with ``ran=False`` also ``action_type``.
        on_block: Optional escalation callback for a failed check.  Signature:
            ``(action: str, gate_result: GateResult) -> None``.
        ran: Whether the action has run.  Left out, it is taken as ``True``,
            and the first failed check warns once per process.  Pass ``False``
            when you check before acting.
        irreversibility_class: Whether the action can be undone, e.g.
            ``"two_way"`` or ``"one_way_consequential"``, written to the
            effect. Left out, an adapter's ``irreversibility_classes`` decide.
            Pass it for an emitter of your own, also one that wraps an adapter:
            without it the effect says that the class is not known, with a warning.

    Returns:
        *output* (the action output, unmodified).

    Raises:
        :class:`GateBlockedError`: When a check failed and no ``on_block``
            callback is provided.
    """
    gate_result = run_gate(constraints, inputs, output)
    if ran is None:
        if not gate_result.passed:
            _warn_ran_unstated()
        ran = True

    more: dict[str, Any] = {}
    if not gate_result.passed:
        more["decision"] = "reject"
    elif not ran:
        # A plan has no verdict to take its type from; it is a decision too.
        more["action_type"] = "decide"

    effect = {"type": action, "status": "dispatched" if ran else "planned"}
    if irreversibility_class is not None:
        effect["irreversibility_class"] = irreversibility_class
    elif not hasattr(emitter, "_irreversibility_classes"):
        # An emitter of the caller's own has no such setting and may hand this to seal().
        effect["irreversibility_class"] = None
        warn_class_not_stated(action, "pass irreversibility_class to gate_and_emit")

    def seal() -> None:
        emitter.emit_capsule(
            action,
            tool_input=inputs,
            tool_output=output,
            verdict="executed" if ran else None if gate_result.passed else "blocked",
            effect=effect,
            extra_compute={"gate_checks": gate_result.to_gate_checks()},
            **more,
        )

    if gate_result.passed:
        seal()
    else:
        settle_failed_gate(action, gate_result, seal, on_block)
    return output
