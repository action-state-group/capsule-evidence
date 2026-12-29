# SPDX-License-Identifier: Apache-2.0
"""``HoldEngine``: atomic evaluate-and-reserve.

Single-writer semantics over one ledger, across the engines and processes that
use it. See ``holds/scope.py`` for the locks that close the double-spend race a
naive "read aggregate, then decide, then append" sequence leaves open.
"""
from __future__ import annotations

import os
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .. import signing
from ..ledger import append_to_ledger, read_ledger
from ..ledger_layout import check_new_flat_record, resolve_ledger
from ..sql_ledger_write import at_next_position
from ..verification import verify_capsule
from .action import Action
from .aggregate import _instant, active_exposure_minor
from .capsules import (
    ALLOW,
    CONFIRMS,
    DENY,
    SUPERSEDES,
    build_hold_decision_capsule,
    build_hold_expire_capsule,
    build_hold_reconcile_capsule,
    build_hold_release_capsule,
    build_hold_reserve_capsule,
    check_integer_amount,
)
from .errors import (
    CAP_EXCEEDED,
    HOLD_ALREADY_TERMINAL,
    HOLD_NOT_FOUND,
    HOLD_STATUS_AMBIGUOUS,
    NEGATIVE_HOLD_AMOUNT,
    OVER_TOLERANCE,
    SEQUENCER_UNAVAILABLE,
    HoldError,
)
from .scope import ScopeLocks, ledger_lock, require_held

__all__ = ["HoldStatus", "HoldDecision", "HoldEngine"]


def _verb(capsule: dict) -> str:
    action_id = capsule.get("action_id") or ""
    return action_id.split("/", 1)[0] if action_id else ""


class HoldStatus(str, Enum):
    ACTIVE = "active"
    RELEASED = "released"
    EXPIRED = "expired"
    RECONCILED = "reconciled"
    # A hold's status could not be determined (missing record, a chained
    # terminal record that fails independent verification). Every caller
    # treats AMBIGUOUS as terminal/deny for consequential classes — never
    # as "probably still active".
    AMBIGUOUS = "ambiguous"


# Verbs a chained `supersedes` record over a reserve capsule may carry, and
# the terminal status each one closes the hold into.
_TERMINAL_VERBS: dict[str, HoldStatus] = {
    "hold.release": HoldStatus.RELEASED,
    "hold.expire": HoldStatus.EXPIRED,
    "hold.reconcile": HoldStatus.RECONCILED,
}


def past_expiry(reserve_record: dict, now: datetime | None = None) -> bool:
    """Whether the hold's ``expires_at`` has come. A hold without one has no
    time limit; one that cannot be read as an RFC 3339 time counts as passed."""
    deadline = (reserve_record.get("asg_payload") or {}).get("expires_at")
    if deadline is None:
        return False
    at = _instant(deadline)
    return at is None or (now or datetime.now(timezone.utc)) >= at


def _ends(records: list[dict], reserve_capsule_id: str) -> set[str]:
    """The kinds of end recorded for a hold."""
    return {
        _verb(r)
        for r in records
        if (r.get("chain") or {}).get("parent_capsule_id") == reserve_capsule_id
        and (r.get("chain") or {}).get("relation") == SUPERSEDES
        and _verb(r) in _TERMINAL_VERBS
    }


def _is_hold(record: dict) -> bool:
    """A reserve that was accepted: a refused one holds nothing to close."""
    return (record.get("action_id") or "").startswith("hold.reserve/") and (
        record.get("disposition") or {}
    ).get("decision") == "accept"


def _lapsed_holds(records: list[dict], subject: str, action_class: str | None) -> str:
    """The holds past their time that still count, for a refusal to name: each
    takes its room until it is reconciled or released."""
    named = []
    for record in records:
        payload = record.get("asg_payload") or {}
        if (
            record.get("developer") == subject
            and _is_hold(record)
            and (payload.get("hold_scope") or {}).get("action_class") == action_class
            and payload.get("expires_at") is not None
            and past_expiry(record)
            and not _ends(records, record["capsule_id"])
        ):
            named.append(
                f"{record['capsule_id']} ({payload.get('reserved_amount_minor')} "
                f"{payload.get('currency') or ''} minor units, expired at {payload['expires_at']})"
            )
    if not named:
        return ""
    return (
        "; past their time and still counted until reconciled or released: " + ", ".join(named)
        + "; release one with HoldEngine.release(<capsule_id>, released_by=<who>)"
    )


def expired_reason(reserve_record: dict) -> str:
    """What a payment on a hold past its ``expires_at`` is told."""
    deadline = (reserve_record.get("asg_payload") or {}).get("expires_at")
    return f"the hold expired at {deadline}; make a new one"


@dataclass(frozen=True)
class HoldDecision:
    """A hold-lifecycle operation's result.

    ``reason_code`` is the machine-readable counterpart to ``reason`` —
    lives here, on the Python-side decision object, rather than on the
    sealed capsule: the capsule only carries the ``asg_payload.reason_code``
    field for a refused attempt, never free prose reasoning.
    """

    outcome: str  # "allow" | "deny"
    capsule: dict | None
    reason: str
    reason_code: str | None = None
    hold_status: HoldStatus | None = None
    aggregate_minor: int | None = None


class HoldEngine:
    def __init__(
        self,
        *,
        ledger_path: str | os.PathLike | None = None,
        cap_minor: dict[str, int] | None = None,
        tolerance_minor: dict[str, int] | None = None,
        engine_available: Callable[[], bool] = lambda: True,
        scope_locks: ScopeLocks | None = None,
        signer: Any = None,
        signing_key_path: str | os.PathLike | None = None,
    ) -> None:
        # Resolved once, as seal() resolves its ledger (None is the default
        # ledger); every read and write uses the resolved path. Hold capsules
        # are new records, so on a flat ledger each write is checked against
        # the deprecation window (by the ledger's own write path).
        self._resolution = resolve_ledger(ledger_path)
        self._ledger_path = self._resolution.path
        self._signer = signer
        self._signing_key_path = signing_key_path
        self._cap_minor = cap_minor or {}
        self._tolerance_minor = tolerance_minor or {}
        self._engine_available = engine_available
        self._scope_locks = scope_locks or ScopeLocks()
        self._deciding = threading.local()

    def _append(self, capsule: dict) -> None:
        # A signer that comes back into this engine would take over the outer
        # call's decided record, on whatever path it comes.
        if getattr(self._deciding, "appending", False):
            raise OSError("a signer that appends through the engine it signs for is refused")
        self._deciding.appending = True
        try:
            self._append_signed(capsule)
        finally:
            self._deciding.appending = False

    def _append_signed(self, capsule: dict) -> None:
        """Signs the hold capsule, as every producer capsule is, and appends it."""
        self._deciding.capsule_id = capsule["capsule_id"]  # the record the reading decided
        if self._resolution.layout == "flat":
            # Checked first: the warning names how this ledger was chosen, and a
            # refused write makes no key.
            check_new_flat_record(self._ledger_path, self._resolution.chosen)
        signer = signing.resolve_signer(
            os.fspath(self._ledger_path), signer=self._signer, key_path=self._signing_key_path
        )
        capsule["signature"], capsule["key_id"], keys = signing.sign_producer_envelope_with_key(
            signer, capsule["capsule_id"]
        )
        require_held(self._ledger_path)
        # Waits its turn: another process may be appending a record of its own.
        append_to_ledger(capsule, self._ledger_path, keys=keys, wait=True, timeout=60)

    # -- atomic evaluate-and-reserve --------------------------------------

    def evaluate_and_reserve(self, action: Action) -> HoldDecision:
        """Fail-closed preflight: "a gate that cannot reach the scope's
        serialization point must deny, never evaluate against an
        unserialized read." The reservation decision itself runs under this
        scope's lock and the ledger's (``scope.py``): the read (current aggregate), the
        decide (cap check), and the append (reservation) are one atomic
        critical section, so N concurrent calls for the same scope can
        never jointly over-reserve it."""
        if not self._engine_available():
            return self._deny(
                action, reason_code=SEQUENCER_UNAVAILABLE, aggregate_before_minor=None,
                reason="scope serialization point is unreachable; fail closed (no reserve -> no pass)",
            )

        scope = (action.action_class or "", action.developer)
        return self._serialized(scope, lambda: self._evaluate_and_reserve_locked(action))

    def _serialized(self, scope: tuple[str, str], work: Callable[[], HoldDecision]) -> HoldDecision:
        """The critical section: the ledger's lock (which refuses a reentrant
        call before any thread lock is waited for), the scope's, and an append
        that lands only on what was read."""
        with ledger_lock(self._ledger_path), self._scope_locks.get(scope):
            self._deciding.capsule_id = None
            return at_next_position(
                self._ledger_path, work, lambda line: line.get("capsule_id") == self._deciding.capsule_id,
            )

    def _exposure_records(self, subject: str) -> list[dict]:
        """The records :func:`active_exposure_minor` reads for ``subject``. For
        a SQL ledger that declares the index paths: the subject's records (the
        index narrows them) and the reserve each one names as its parent, which
        gives a scoped hold its action class. No other record counts, so the
        sum equals the full scan's; any other ledger is read in full."""
        from ..artifact.record import valid_id
        from ..ledger import capsule_records
        from ..sql_ledger_read import is_sql_ledger, open_narrowed

        if not is_sql_ledger(self._ledger_path) or not isinstance(subject, str):
            return read_ledger(self._ledger_path)
        with open_narrowed(self._ledger_path) as narrowed:
            # The ``entry`` records come too: the index does not cover them, and
            # a full scan would count one that reads as a hold.
            found = narrowed.read([{"developer": subject}])
            if found is None:
                return read_ledger(self._ledger_path)
            parents = sorted(
                {
                    v["chain"]["parent_capsule_id"]
                    for _, v in found
                    if isinstance(v.get("chain"), dict)
                    and isinstance(v["chain"].get("parent_capsule_id"), str)
                    and valid_id(v["chain"]["parent_capsule_id"])
                }
            )
            extra = narrowed.read([], parents, entries=False) if parents else []
        return capsule_records([v for _, v in sorted({**dict(found), **dict(extra or [])}.items())])

    def _evaluate_and_reserve_locked(self, action: Action) -> HoldDecision:
        records = self._exposure_records(action.developer)
        current = active_exposure_minor(records, action.developer, action_class=action.action_class)
        requested = action.amount_minor if action.amount_minor is not None else 0
        cap = self._cap_minor.get(action.action_class)

        if cap is not None and current + requested > cap:
            reason = f"aggregate {current} + requested {requested} exceeds cap {cap} for {action.action_class!r}"
            reason += _lapsed_holds(records, action.developer, action.action_class)
            return self._deny(action, reason_code=CAP_EXCEEDED, reason=reason, aggregate_before_minor=current)

        capsule = build_hold_reserve_capsule(
            action=action, reserved_amount_minor=requested, aggregate_before_minor=current, cap_minor=cap,
        )
        self._append(capsule)
        return HoldDecision(
            outcome=ALLOW, capsule=capsule, reason="reserved", hold_status=HoldStatus.ACTIVE,
            aggregate_minor=current + requested,
        )

    def _deny(self, action: Action, *, reason_code: str, reason: str, aggregate_before_minor: int | None) -> HoldDecision:
        """Recordable fail-closed case: a plain DENY decision capsule,
        never a hold record (nothing was ever reserved)."""
        capsule = build_hold_decision_capsule(
            action=action, outcome=DENY, reason_code=reason_code, reason=reason,
            aggregate_before_minor=aggregate_before_minor,
        )
        self._append(capsule)
        return HoldDecision(outcome=DENY, capsule=capsule, reason=reason, reason_code=reason_code)

    # -- hold status (earliest chained terminal record wins) -------------

    def hold_status(self, reserve_capsule_id: str) -> tuple[HoldStatus, dict | None]:
        """(status, terminal_capsule_or_None). AMBIGUOUS if the reserve
        record itself is missing/fails verification, or a chained terminal
        record fails independent verification (corruption) — never
        reported as ACTIVE in that case. The earliest chained ``supersedes``
        record in ledger order is authoritative, mirroring the spec's own
        concurrent-supersedes precedent.

        Always a fresh, uncached ledger read: this is also what makes a
        resume-time recheck (``approval.py``'s ``seal_approval``) meaningful
        — a hold that expired *after* it was reserved but *before* a slow
        approval arrives is reflected here the moment the expiry capsule
        lands, not on some stale cached view.
        """
        records = read_ledger(self._ledger_path)
        by_id = {r["capsule_id"]: r for r in records if r.get("capsule_id")}

        reserve_record = by_id.get(reserve_capsule_id)
        if reserve_record is None:
            return HoldStatus.AMBIGUOUS, None
        if not verify_capsule(reserve_record).ok:
            return HoldStatus.AMBIGUOUS, None

        for record in records:  # ledger order -> earliest wins
            chain = record.get("chain") or {}
            if chain.get("parent_capsule_id") != reserve_capsule_id or chain.get("relation") != SUPERSEDES:
                continue
            verb = _verb(record)
            if verb not in _TERMINAL_VERBS:
                continue
            if not verify_capsule(record).ok:
                return HoldStatus.AMBIGUOUS, record
            return _TERMINAL_VERBS[verb], record

        return HoldStatus.ACTIVE, None

    # -- release / expire --------------------------------------------------

    def release(
        self, reserve_capsule_id: str, *, reason: str | None = None, released_by: str | None = None,
    ) -> HoldDecision:
        return self._close(reserve_capsule_id, verb="release", reason=reason, released_by=released_by or "unstated")

    def expire(self, reserve_capsule_id: str, *, reason: str | None = None) -> HoldDecision:
        """TERMINAL for this hold — after this call succeeds, nothing may
        dispatch citing the original reservation. Enforced by
        ``hold_status``/``_deny_terminal`` on every later release/expire
        attempt against the same reserve capsule, and by the caller's own
        resume-time ``hold_status`` recheck before dispatch (``approval.py``)."""
        return self._close(reserve_capsule_id, verb="expire", reason=reason)

    def _close(
        self, reserve_capsule_id: str, *, verb: str, reason: str | None, released_by: str | None = None,
    ) -> HoldDecision:
        records = read_ledger(self._ledger_path)
        by_id = {r["capsule_id"]: r for r in records if r.get("capsule_id")}
        reserve_record = by_id.get(reserve_capsule_id)
        if reserve_record is None or not _is_hold(reserve_record):
            return HoldDecision(
                outcome=DENY, capsule=None, reason_code=HOLD_NOT_FOUND,
                reason=f"{HOLD_NOT_FOUND}: hold {reserve_capsule_id[:16]}… not found", hold_status=None,
            )

        payload = reserve_record.get("asg_payload") or {}
        subject = reserve_record.get("developer", "")
        action_class = (payload.get("hold_scope") or {}).get("action_class")
        scope = (action_class or "", subject)
        def work() -> HoldDecision:
            status, terminal_record = self.hold_status(reserve_capsule_id)
            if status != HoldStatus.ACTIVE:
                return self._deny_terminal(reserve_record, status, terminal_record, verb=verb)

            reserved_amount = payload.get("reserved_amount_minor", 0)
            attempt_action = _attempt_action(reserve_record, verb=verb, action_class=action_class)
            builder = build_hold_release_capsule if verb == "release" else build_hold_expire_capsule
            capsule = builder(
                action=attempt_action, reserve_capsule_id=reserve_capsule_id,
                reserved_amount_minor=reserved_amount, reason=reason,
                **({"released_by": released_by} if verb == "release" else {}),
            )
            self._append(capsule)
            new_status = HoldStatus.RELEASED if verb == "release" else HoldStatus.EXPIRED
            return HoldDecision(outcome=ALLOW, capsule=capsule, reason=f"hold {verb}d", hold_status=new_status)

        return self._serialized(scope, work)

    def _deny_terminal(
        self, reserve_record: dict, status: HoldStatus, terminal_record: dict | None, *, verb: str,
    ) -> HoldDecision:
        reserve_capsule_id = reserve_record["capsule_id"]
        if status == HoldStatus.AMBIGUOUS:
            reason_code = HOLD_STATUS_AMBIGUOUS
            reason_text = (
                f"hold {reserve_capsule_id[:16]}… status could not be determined "
                "(missing or unverifiable record); failing closed as terminal for this consequential class"
            )
        else:
            reason_code = HOLD_ALREADY_TERMINAL
            reason_text = f"hold {reserve_capsule_id[:16]}… is already {status.value}; cannot {verb} it again"

        attempt_action = _attempt_action(reserve_record, verb=verb)
        chain_parent = (terminal_record or {}).get("capsule_id") or reserve_capsule_id
        capsule = build_hold_decision_capsule(
            action=attempt_action, outcome=DENY, reason_code=reason_code, reason=reason_text,
            chain_parent=chain_parent, chain_relation=CONFIRMS,
        )
        self._append(capsule)
        return HoldDecision(outcome=DENY, capsule=capsule, reason=reason_text, reason_code=reason_code, hold_status=status)

    # -- reconcile ----------------------------------------------------------

    def reconcile(
        self,
        reserve_capsule_id: str,
        *,
        executed_amount_minor: int,
        execution_capsule_id: str | None = None,
    ) -> HoldDecision:
        """Planned vs. executed: reserve at planned, convert at executed.
        In-tolerance conversions append a ``hold.reconcile`` capsule — the
        aggregate (``holds/aggregate.py``) then reads
        ``executed_amount_minor`` for this hold once it lands, by delta
        algebra alone. Over-tolerance conversions NEVER build that record —
        they route through a plain DENY decision capsule instead, a limit
        event: fail-closed, never a silent top-up of the aggregate.

        ``action_class`` is derived from the reserve record's own
        ``hold_scope`` -- not caller-supplied -- so the tolerance lookup can
        never disagree with the scope lock about which class this hold
        belongs to (a mismatched caller-passed class used to be able to
        silently select a different tolerance row than the one the lock
        itself was keyed on)."""
        check_integer_amount(executed_amount_minor, "executed_amount_minor")
        if executed_amount_minor < 0:
            # It would take away from the count and give room nothing paid for.
            raise HoldError(NEGATIVE_HOLD_AMOUNT, f"executed_amount_minor is {executed_amount_minor}")
        records = read_ledger(self._ledger_path)
        by_id = {r["capsule_id"]: r for r in records if r.get("capsule_id")}
        reserve_record = by_id.get(reserve_capsule_id)
        if reserve_record is None or not _is_hold(reserve_record):
            return HoldDecision(
                outcome=DENY, capsule=None, reason_code=HOLD_NOT_FOUND,
                reason=f"{HOLD_NOT_FOUND}: hold {reserve_capsule_id[:16]}… not found", hold_status=None,
            )

        payload = reserve_record.get("asg_payload") or {}
        subject = reserve_record.get("developer", "")
        action_class = (payload.get("hold_scope") or {}).get("action_class")
        scope = (action_class or "", subject)
        def work() -> HoldDecision:
            status, terminal_record = self.hold_status(reserve_capsule_id)
            reserved_amount = payload.get("reserved_amount_minor", 0)
            # A result for a hold already recorded as expired says what was
            # paid: it is taken, once, and counted whatever the tolerance.
            late = status == HoldStatus.EXPIRED and "reconcile" not in "".join(
                str(v) for v in _ends(read_ledger(self._ledger_path), reserve_capsule_id)
            )
            if late:
                capsule = build_hold_reconcile_capsule(
                    action=_attempt_action(reserve_record, verb="reconcile", action_class=action_class),
                    reserve_capsule_id=reserve_capsule_id, execution_capsule_id=execution_capsule_id,
                    reserved_amount_minor=reserved_amount, executed_amount_minor=executed_amount_minor,
                    tolerance_minor=self._tolerance_minor.get(action_class, 0), after_expiry=True,
                )
                self._append(capsule)
                return HoldDecision(
                    outcome=ALLOW, capsule=capsule, reason="reconciled after the expiry", hold_status=status,
                )
            if status != HoldStatus.ACTIVE:
                return self._deny_terminal(reserve_record, status, terminal_record, verb="reconcile")

            delta = executed_amount_minor - reserved_amount
            tolerance = self._tolerance_minor.get(action_class, 0)
            attempt_action = _attempt_action(reserve_record, verb="reconcile", action_class=action_class)

            if delta <= tolerance:
                capsule = build_hold_reconcile_capsule(
                    action=attempt_action, reserve_capsule_id=reserve_capsule_id,
                    execution_capsule_id=execution_capsule_id, reserved_amount_minor=reserved_amount,
                    executed_amount_minor=executed_amount_minor, tolerance_minor=tolerance,
                )
                self._append(capsule)
                return HoldDecision(
                    outcome=ALLOW, capsule=capsule, reason="reconciled", hold_status=HoldStatus.RECONCILED,
                )

            reason = (
                f"executed {executed_amount_minor} exceeds reserved {reserved_amount} by {delta} "
                f"(minor units), beyond tolerance {tolerance}"
            )
            capsule = build_hold_decision_capsule(
                action=attempt_action, outcome=DENY, reason_code=OVER_TOLERANCE, reason=reason,
                chain_parent=reserve_capsule_id, chain_relation=CONFIRMS,
            )
            self._append(capsule)
            return HoldDecision(
                outcome=DENY, capsule=capsule,
                reason="over-tolerance conversion; routed as a limit event, aggregate not silently adjusted",
                reason_code=OVER_TOLERANCE, hold_status=HoldStatus.ACTIVE,
            )

        return self._serialized(scope, work)


def _attempt_action(reserve_capsule: dict, *, verb: str, action_class: str | None = None) -> Action:
    """A minimal ``Action`` representing an attempt (release/expire/a
    denied-terminal retry) against an existing hold — carries the reserve
    capsule's own operator/developer/currency/target context, not the
    original reservation's verb."""
    payload = reserve_capsule.get("asg_payload") or {}
    scope = payload.get("hold_scope") or {}
    return Action(
        verb=verb if verb.startswith("hold.") else f"hold.{verb}",
        operator=reserve_capsule.get("operator", ""),
        developer=reserve_capsule.get("developer", ""),
        action_class=action_class if action_class is not None else scope.get("action_class"),
        currency=payload.get("currency"),
        target=payload.get("target"),
    )
