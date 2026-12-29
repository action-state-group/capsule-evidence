# SPDX-License-Identifier: Apache-2.0
"""capsule-evidence's Capsule builder: from "an action just occurred" to a sealed
format-4 Capsule.

Producing Capsules is capsule-evidence's job (agent-action-capsule#281). This is
the builder agent-action-capsule shipped as ``agent_action_capsule.emit()``
up to 0.8.1, moved here unchanged in behaviour so every Capsule this package
seals stays byte-for-byte the same; agent-action-capsule 0.9.0 deprecates its
copy. One thing differs since: it writes no ``disposition`` nobody stated. It
builds the ``model_attestation``, ``assurance`` and ``chain`` blocks and seals with
``agent_action_capsule.Capsule.seal()``, AAC's public boundary.
:func:`capsule_evidence.core.seal` calls it.

**action_type convention**:
- ``"fyi"`` — passive observation (default).
- ``"decide"`` — consequential; a gate decision or a tool call with effects.
"""
from __future__ import annotations

import dataclasses
import logging
import uuid
import warnings
from datetime import datetime, timezone
from typing import Any

from agent_action_capsule.canonical import CANONICALIZATION_JCS, compute_capsule_id
from agent_action_capsule.contracts import (
    EFFECT_STATUSES,
    AssuranceBlock,
    Chain,
    ConstraintRecord,
    Disposition,
    EffectRecord,
    InvariantError,
    ModelAttestation,
    ProvenanceMode,
    ReferenceEntry,
    SelfReportedReasoning,
    derive_effect_mode,
)
from agent_action_capsule.parse import Capsule
from agent_action_capsule.verify import verify
from agent_action_capsule.versions import DEFAULT_FORMAT_VERSION, DEFAULT_SPEC_VERSION

__all__ = ["build_capsule"]


def _utc_now() -> str:
    now = datetime.now(timezone.utc)
    return now.isoformat().replace("+00:00", "Z")


def _warn(message: str) -> None:
    """Warn without ever costing the record: where warnings are errors, log it."""
    try:
        warnings.warn(message, UserWarning, stacklevel=3)
    except UserWarning:
        logging.getLogger(__name__).warning(message)


def refuse_failing(capsule: dict[str, Any]) -> None:
    """Raise ``InvariantError`` for a record that fails Class 1, so that it is
    not signed and written."""
    for finding in verify(capsule).findings:
        if finding.severity == "error":
            raise InvariantError(f"{finding.code}: {finding.detail}")


def _require_errored_effect(effect: EffectRecord | None, disposition: Disposition | None) -> None:
    """An errored action may have done something: the caller says what, and
    nothing is filled in."""
    if (effect is None or effect.status in ("planned", "confirmed")) and disposition is not None and disposition.verdict_class == "errored":
        raise InvariantError(
            "an 'errored' verdict needs an effect. For an action that threw and may have been sent, write "
            "effect=EffectRecord(type=<your action's type>, status=\"dispatched\", "
            "irreversibility_class=<your action's class>, effect_attestation=\"runtime_claimed\")"
        )


#: How to state an irreversibility class, for the errors of a caller who did not.
CLASS_CHOICES = "'two_way', 'one_way_recoverable', 'one_way_consequential' or 'one_way_terminal'"


def _require_stated(
    effect: EffectRecord | None, not_stated: bool, constraints: tuple[ConstraintRecord, ...] | None
) -> None:
    """What only the caller knows is stated by the caller; nothing is filled in."""
    if not isinstance(not_stated, bool):
        raise InvariantError(f"irreversibility_not_stated must be True or False, got {not_stated!r}")
    if effect is not None:
        value = effect.irreversibility_class
        if value is None and not not_stated:
            raise InvariantError(
                f"effect.irreversibility_class is required: say whether the action can be undone, {CLASS_CHOICES}; "
                "if you do not know, pass irreversibility_not_stated=True"
            )
        if value is not None and (not isinstance(value, str) or not value):
            raise InvariantError(f"effect.irreversibility_class must be a non-empty string, got {value!r}")
        if value is not None and not_stated:
            raise InvariantError("effect.irreversibility_class is stated; do not pass irreversibility_not_stated=True")
    for constraint in constraints or ():
        if not isinstance(constraint.blocking, bool):
            raise InvariantError(
                f"constraint {constraint.id!r} needs blocking=True or blocking=False: "
                "whether its failure stops the action"
            )


def build_capsule(
    action_id: str | None = None,
    action_type: str = "fyi",
    operator: str = "",
    developer: str = "",
    *,
    model_id: str | None = None,
    provider: str | None = None,
    timestamp: str | None = None,
    compute_attestation: dict[str, Any] | None = None,
    effect: EffectRecord | None = None,
    prior_capsule_id: str | None = None,
    chain_relation: str | None = None,
    disposition: Disposition | None = None,
    default_disposition: bool = False,
    constraints: tuple[ConstraintRecord, ...] = (),
    irreversibility_not_stated: bool = False,
    references: tuple[ReferenceEntry, ...] | None = None,
    domain: str | None = None,
    provenance: str | None = None,
    provenance_mode: ProvenanceMode | None = None,
    self_reported_reasoning_digest: str | None = None,
    spec_version: str = DEFAULT_SPEC_VERSION,
    format_version: str = DEFAULT_FORMAT_VERSION,
    # Adapter-tier convenience params: used to build action_id when not given.
    tool_name: str | None = None,
    tool_input: Any = None,  # noqa: ARG001 — carried for future traceability
    tool_output: Any = None,  # noqa: ARG001 — carried for future traceability
) -> dict:
    """Build and seal a Capsule with self-attestation (§5.3).

    Returns the sealed dict with ``capsule_id`` computed over the canonical
    capsule form (§5.1). When ``model_id`` and ``provider`` are supplied, the
    ``model_attestation`` block is included and committed to the ``capsule_id``;
    any post-seal tamper to those fields makes ``verify()`` fail.

    Args:
        action_id: Unique identifier for this action. Defaults to a UUID4
            incorporating ``tool_name`` when not supplied.
        action_type: Action category. ``"fyi"`` (default) for passive
            observation; ``"decide"`` for consequential gate decisions.
        operator: The tenant / scoping party identifier (spec §5.1).
        developer: The agent identifier + version (spec §5.1).
        model_id: Model name/version, e.g. ``"claude-sonnet-4-6"``. When
            supplied together with ``provider``, a ``model_attestation`` block
            is created and committed to the ``capsule_id``.
        provider: Inference provider, e.g. ``"anthropic"``.
        timestamp: ISO-8601 / RFC 3339 UTC string; defaults to now.
        compute_attestation: Best-effort compute context. Committed to
            ``capsule_id`` when ``model_id`` + ``provider`` are also present.
        effect: Optional effect record (rung 2 may/did binding). Its ``status``
            must be one of ``agent_action_capsule.contracts.EFFECT_STATUSES``
            unless the record verifies with it (which takes the caller's own
            ``effect_attestation``), and a ``planned`` one carries no
            attestation; otherwise ``InvariantError``. It states its
            ``irreversibility_class``, unless ``irreversibility_not_stated``.
        prior_capsule_id: 64-hex capsule_id of the capsule this one follows.
        chain_relation: Registry-governed chain.relation value (default
            ``"follows"``). Ignored when ``prior_capsule_id`` is None.
        disposition: Optional disposition block (§5.4). When omitted the record
            has none.
        default_disposition: ``True`` writes one for an ``"fyi"`` record given
            none: decision ``"accept"``, approver ``"policy"``, verdict
            ``"executed"``. Pass it only when that is what happened.
        constraints: Constraint records (§8.1), each with ``blocking`` stated;
            defaults to empty tuple.
        irreversibility_not_stated: ``True`` says that you do not know whether the
            action can be undone. The effect then has no ``irreversibility_class``,
            which a reader takes as "not stated".
        references: Cross-record citations to a record outside this Capsule's
            own ``chain`` scope (§5.5.5, {{xref}}). ``None`` (default) omits
            the ``references`` key; ``()`` emits ``"references": []`` — the two
            are semantically equivalent ("no such citation") but committed as
            distinct bytes, so pass ``()`` explicitly only when the distinction
            matters to a caller.
        domain: Capsule epistemic role — ``"action"`` (default when absent),
            ``"memory"``, or ``"reasoning"``. ``"reasoning"`` marks a STANDALONE
            reasoning/thinking step, not an action-with-reasoning (which stays
            ``"action"``). Registry-governed; unknown values are informational.
        provenance: Dedup rank signal — ``"gate"``(3), ``"runtime"``(2), or
            ``"collector"``(1). Absent implies ``"runtime"``. Higher rank wins
            on dedup. Registry-governed; unknown values are informational.
        provenance_mode: Backfill-vs-contemporaneous mode (§5.3(bis));
            distinct from ``provenance`` above. ``None`` (default) omits the
            block, implying ``mode: "contemporaneous"``. Pass a
            ``ProvenanceMode(mode="backfilled", ...)`` to mark an imported
            historical record; its constructor enforces the four companion
            fields the spec REQUIRES for that mode.
        self_reported_reasoning_digest: 64-hex SHA-256 digest of the CoT
            or reasoning content that produced this action. Self-reported and
            unattested — committed to capsule_id so tampering is detectable,
            but faithfulness is not verified (§-02).
        spec_version: Kept for compatibility. The record is always built with the
            ``-05`` value; another one is warned about and ignored.
        format_version: Serialization suite version (defaults to ``"4"``).
        tool_name: Name of the tool that was called. Used to build a readable
            ``action_id`` when one is not provided.
        tool_input: Tool input (currently ignored in the capsule body; reserved
            for future traceability fields).
        tool_output: Tool output (currently ignored in the capsule body; reserved
            for future traceability fields).

    Returns:
        Sealed capsule dict with ``capsule_id`` at the top level.
    """
    # Derive action_id from tool_name if not supplied.
    if action_id is None:
        base = tool_name or "tool-call"
        action_id = f"{base}/{uuid.uuid4()}"

    ts = timestamp or _utc_now()

    # A conforming producer emits the revision this library implements (draft -08).
    # Warned, not refused, so a caller passing another value loses no record.
    if spec_version != DEFAULT_SPEC_VERSION:
        _warn(f"spec_version {spec_version!r} is ignored: the record is built as {DEFAULT_SPEC_VERSION!r}")
        spec_version = DEFAULT_SPEC_VERSION

    if format_version != DEFAULT_FORMAT_VERSION:
        raise InvariantError(
            "build_capsule() creates only format_version '4'; format_version '2' (jcs-n) is withdrawn"
        )

    # Verification refuses a record whose attestation is not a string.
    if effect is not None and effect.effect_attestation is not None and not isinstance(effect.effect_attestation, str):
        raise InvariantError(
            f"effect.effect_attestation must be a string, not {type(effect.effect_attestation).__name__}"
        )

    # Read once: the record is serialized more than once below, and an iterator
    # given here would be empty the second time.
    constraints = None if constraints is None else tuple(constraints)
    # Verification refuses an attestation on an effect that has not run.
    _require_errored_effect(effect, disposition)
    _require_stated(effect, irreversibility_not_stated, constraints)
    if effect is not None and effect.status == "planned" and effect.effect_attestation is not None:
        raise InvariantError("effect.status 'planned' takes no effect_attestation: nothing has been done to attest")

    # ModelAttestation: with model identity when both are given; compute-only
    # when only compute_attestation is present (commits I/O digests without model).
    model_att: ModelAttestation | None = None
    if model_id is not None and provider is not None:
        model_att = ModelAttestation(
            model_id=model_id,
            provider=provider,
            compute_attestation=compute_attestation,
        )
    elif compute_attestation is not None:
        model_att = ModelAttestation(compute_attestation=compute_attestation)

    chain: Chain | None = None
    if prior_capsule_id is not None:
        # "follows" is the registered §6 bare next-link relation (draft -08).
        rel = "follows" if chain_relation is None else chain_relation
        chain = Chain(parent_capsule_id=prior_capsule_id, relation=rel)

    if effect is not None and effect.effect_attestation is None:
        status = effect.status
        if status in ("dispatched", "confirmed", "failed", "reverted"):
            effect = dataclasses.replace(effect, effect_attestation="runtime_claimed")

    effect_dict = dataclasses.asdict(effect) if effect is not None else None
    effect_mode = derive_effect_mode(effect_dict)
    ledger_mode = "chained" if chain is not None else "standalone"

    assurance = AssuranceBlock(
        attestation_mode="self_attested",
        effect_mode=effect_mode,
        ledger_mode=ledger_mode,
    )

    # Only when the caller asks for it: accept, policy-approved, executed.
    if disposition is None and action_type == "fyi" and default_disposition:
        disposition = Disposition(
            decision="accept",
            approver="policy",
            human_disposed=False,
            verdict_class="executed",
        )

    srr = SelfReportedReasoning(digest=self_reported_reasoning_digest) if self_reported_reasoning_digest is not None else None

    references = None if references is None else tuple(references)

    capsule = Capsule(
        spec_version=spec_version,
        format_version=format_version,
        action_id=action_id,
        action_type=action_type,
        operator=operator,
        developer=developer,
        timestamp=ts,
        canonicalization_id=CANONICALIZATION_JCS,
        domain=domain,
        provenance=provenance,
        provenance_mode=provenance_mode,
        model_attestation=model_att,
        self_reported_reasoning=srr,
        effect=effect,
        assurance=assurance,
        disposition=disposition,
        chain=chain,
        constraints=constraints,
        references=references,
    )
    # Draft -08: "witnessed" needs a references[] entry that corroborates the
    # source's time. Without one the record is built with the rung it can claim,
    # not refused, so it is not lost and it verifies. Asked before seal(), which
    # in a later agent-action-capsule refuses such a claim itself.
    if provenance_mode is not None and provenance_mode.time_rung == "witnessed":
        body = capsule.to_dict()
        body["capsule_id"] = compute_capsule_id(body)
        if any(f.code == "provenance_time_rung_overclaim" for f in verify(body).findings):
            _warn(
                "time_rung 'witnessed' needs a references[] entry with citation_purpose "
                "'corroborates_source_time'; the record is built as 'self_attested'"
            )
            provenance_mode = dataclasses.replace(provenance_mode, time_rung="self_attested")
            capsule = dataclasses.replace(capsule, provenance_mode=provenance_mode)
    sealed = capsule.seal()
    # The status set is extensible, so another status can make a record that
    # verifies (with the caller's own effect_attestation). Ask the verifier:
    # without that check such a record could be written and then fail it.
    if effect is not None and effect.status not in EFFECT_STATUSES and not verify(sealed).ok:
        raise InvariantError(
            f"effect.status {effect.status!r} is not an effect status; use one of "
            f"{', '.join(sorted(EFFECT_STATUSES))} (put your own business status in the sealed payload)"
        )
    refuse_failing(sealed)
    return sealed
