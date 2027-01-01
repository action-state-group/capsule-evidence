# SPDX-License-Identifier: Apache-2.0
"""``record_proof()``: one record's standalone proof, the hand-to-anyone artifact.

**Thin wrapper over ``cll.checkpoint.bundle`` (2026-09-01, the CLL
extraction).** The generic record/range-level disclosure-bundle mechanism
(MMR inclusion, checkpoint signature, consistency, witness stamps, COSE
wire — everything the LOG proves) now lives in ``cll.checkpoint.bundle``,
genericized (parameterized leaf-id/kind fields, takes pre-read entries
rather than reading a log file itself) so it carries no capsule vocabulary.
This module supplies the two things that ARE capsule-specific: reading
``capsule_evidence.ledger``'s JSONL file format, and the receipt's own
content-authenticity check (a capsule's self-attested producer signature)
— composed on top of ``cll``'s generic
:func:`~cll.checkpoint.bundle.verify_bundle_log_integrity` rather than
duplicating it. See that function's docstring for why content-authenticity
is deliberately split out of the generic log-integrity check.

The verification chain documented in ``capsule_evidence.checkpoint.emit`` is
four separate, caller-composed primitives: MMR inclusion, checkpoint
signature, TS receipt, and rollback/consistency. This module is what
assembles them into ONE standalone object for one record, per §2.5:

    {receipt, inclusion proof, covering checkpoint (+ its witness stamp),
     prior checkpoint, consistency proof between the two}

Once built, a ``RecordProof`` is offline-verifiable by a stranger — no account,
no further help from the producer, no network (see :func:`verify_record_proof`;
witness-stamp re-confirmation is a separate, explicitly optional step since
it may need a network fetch of the Transparency Service's public key). It
gives the two-sided append bracket the public API names: the
record provably entered the log no later than the covering checkpoint's
stamp and no earlier than the prior checkpoint (it wasn't in that one yet)
— except for a record covered by the very first checkpoint a log ever had,
where there is no prior checkpoint to bound the lower side (``prior_checkpoint``
and ``consistency_proof`` are both ``None``; ``checkpoint.prev_size == 0``
says so honestly rather than gap-filling one).

A record proof is buildable at any later time for any record the log still
retains — this module never caches or persists one; every call re-reads the
ledger and re-derives the MMR fresh from it, exactly the way
``capsule_evidence.witness`` built it at production time (each raw ledger line —
capsule or checkpoint-stamp alike — is one leaf, in append order; see
``capsule_evidence.ledger``'s module docstring).

Deliberately NOT imported from ``capsule_evidence/__init__.py`` — like
``capsule_evidence.checkpoint`` and ``capsule_evidence.status``, this stays
structurally opt-in (``from capsule_evidence.record_proof import record_proof``)
so a bare ``import capsule_evidence`` never pays for the MMR/checkpoint
subpackage (see ``tests/test_checkpoint_layer0_cost.py``).

A record proof is not an Evidence Bundle (``evidence-bundle/v2``): it proves
one record with CLL's own object. An Evidence Bundle of several records comes
from agent-action-capsule's producer (``capsule-evidence bundle``,
``capsule_evidence.evidence_bundle``). ``RecordProof`` and ``RecordProofError``
are CLL's ``cll.checkpoint.bundle.Bundle`` and ``BundleError`` under the
names this module gives them.
"""
from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from cll.checkpoint.bundle import Bundle as RecordProof
from cll.checkpoint.bundle import BundleError as RecordProofError

from ._locator import display as _shown
from .checkpoint_keys import checkpoint_trust

__all__ = [
    "RecordProof",
    "RecordProofError",
    "record_proof",
    "verify_record_proof",
    "verify_record_proof_detailed",
]


def record_proof(path, capsule_id: str) -> RecordProof:
    """Build a standalone-verifiable :class:`RecordProof` for one record in the
    JSONL ledger at ``path``.

    Re-reads the whole ledger and re-derives the MMR fresh each call — this
    never assumes an in-process ``MmrLedger`` is warm (a proof can be built by
    a completely different process than the one that sealed the record).

    Raises :class:`RecordProofError` if ``capsule_id`` doesn't resolve to exactly
    one record, or if that record is not yet covered by any checkpoint (a
    record only becomes provable once a checkpoint's ``mmr_size`` reaches
    it — see ``capsule_evidence.status`` for a read-only way to check that lag
    before calling this).
    """
    from cll.checkpoint.bundle import bundle as _cll_bundle

    from .ledger import NON_CAPSULE_KINDS, read_positioned_entries

    entries = read_positioned_entries(path)
    if not entries:
        raise RecordProofError(f"{_shown(path)}: empty or not found")
    from .sql_ledger_read import is_sql_ledger

    if is_sql_ledger(path):
        entries = _with_backfilled_receipts(path, entries)
    entries = _without_old_scrapi_records(entries)
    return _cll_bundle(entries, capsule_id, non_leaf_kinds=frozenset(NON_CAPSULE_KINDS))


def _without_old_scrapi_records(entries: list[dict]) -> list[dict]:
    """``entries`` with no checkpoint stamp copy carrying a SCRAPI record an
    earlier release stored: it gives no evidence of registration. The ledger is
    not changed."""
    from cll.checkpoint import CheckpointRecord, WitnessRecord

    from .ledger import CHECKPOINT_STAMP_KIND, WITNESS_BACKFILL_KIND
    from .witness import checkpoint_witness_states, verified_witnesses
    from .witness_bindings import BINDING_SCRAPI, _is_old_scrapi_record, binding_of

    backfills: dict = {}
    for entry in entries:
        if entry.get("kind") == WITNESS_BACKFILL_KIND and isinstance(entry.get("witness"), dict):
            backfills.setdefault(entry.get("checkpoint_entry_digest"), []).append(entry["witness"])

    states: dict = {}
    kept = []
    for entry in entries:
        stamp = entry.get("checkpoint") if entry.get("kind") == CHECKPOINT_STAMP_KIND else None
        records = stamp.get("witnesses") if isinstance(stamp, dict) else None
        later = backfills.get(entry.get("capsule_id"), []) if isinstance(stamp, dict) else []
        if isinstance(records, list) and any(
            isinstance(r, dict) and binding_of(str(r.get("ts_url"))) == BINDING_SCRAPI for r in [*records, *later]
        ):
            checkpoint = CheckpointRecord.from_dict(stamp)

            def old(r: dict, checkpoint: CheckpointRecord = checkpoint) -> bool:
                return _is_old_scrapi_record(checkpoint, WitnessRecord.from_dict(r))

            current = [r for r in records if not old(r)]
            # A file ledger's stamp is never rewritten, so a record that
            # replaces an old one is a backfill entry.
            replaced = {r.get("ts_url") for r in [*records, *later] if old(r)}
            if replaced and not states:
                states = {s.entry_digest: s for s in checkpoint_witness_states("", entries=entries)}
            # The record the other readers count, not just the last one written.
            # A stamp those readers skip has no state, and gets nothing added.
            state = states.get(entry.get("capsule_id"))
            counted = verified_witnesses(state) if replaced and state else {}
            new = {u: counted[u].to_dict() for u in replaced if u in counted}
            current = [r for r in current if r.get("ts_url") not in new] + list(new.values())
            entry = {**entry, "checkpoint": {**stamp, "witnesses": current}}
        kept.append(entry)
    return kept


def _with_backfilled_receipts(path, entries: list[dict]) -> list[dict]:
    """``entries`` with each checkpoint stamp's witnesses merged with the
    receipts later witness-backfill entries hold for it. A SQL ledger appends a
    receipt as a backfill entry, never inside the stamp, and the CLL bundle
    reads only the stamp."""
    from .ledger import CHECKPOINT_STAMP_KIND
    from .witness import checkpoint_witness_states

    effective = {
        state.entry_digest: [w.to_dict() for w in state.effective_witnesses.values()]
        for state in checkpoint_witness_states(str(path), entries=entries)
    }
    merged = []
    for entry in entries:
        witnesses = effective.get(entry.get("capsule_id")) if entry.get("kind") == CHECKPOINT_STAMP_KIND else None
        if witnesses and isinstance(entry.get("checkpoint"), dict):
            entry = {**entry, "checkpoint": {**entry["checkpoint"], "witnesses": witnesses}}
        merged.append(entry)
    return merged


def _checkpoint_trust_for(b: Any, keys: tuple) -> dict:
    """``checkpoint_keys=`` for a proof under an ML-DSA checkpoint. An Ed25519
    one carries its key, and passing keys would replace that check."""
    from cll.checkpoint import verify_checkpoint_signature_offline
    from cll.checkpoint.sigprofile import TrustedKey

    # The covering checkpoint and its predecessor are verified under one list,
    # and a list replaces each one's own key: an Ed25519 checkpoint next to an
    # ML-DSA one is listed under its own key.
    trusted: list = []
    ml_dsa = False
    for checkpoint in (getattr(b, "checkpoint", None), getattr(b, "prior_checkpoint", None)):
        if checkpoint is None:
            continue
        if verify_checkpoint_signature_offline(checkpoint):
            trusted.append(TrustedKey(checkpoint.log_id, -8, bytes.fromhex(checkpoint.key_id)))
            continue
        found = checkpoint_trust(checkpoint.log_id, keys)
        ml_dsa = ml_dsa or bool(found)
        trusted.extend(found)
    return {"checkpoint_keys": trusted} if ml_dsa else {}


def verify_record_proof(
    b: RecordProof, *, trust_anchor: dict[str, bytes | str] | None = None, keys: Iterable[bytes] = ()
) -> tuple[bool, list[str]]:
    """Pure, offline, total verification of a standalone :class:`RecordProof` —
    no reader, no network, never raises. ``trust_anchor``
    is an optional caller-supplied mapping
    of ``ts_url -> pubkey_pem`` — the Transparency Services the caller
    trusts, and the only keys a stamp is verified under: a stamp with no key
    here reads UNVERIFIED at best (no witness has a built-in key).
    Confirms every link the two-sided append bracket
    depends on:

      1. the receipt's own ``capsule_id`` matches the leaf the inclusion
         proof was built for, AND is recomputed from the receipt's own
         content (not just compared as an opaque label) — a proof whose
         receipt body was tampered but whose ``capsule_id`` was left alone
         is caught here; AND its self-attested producer-authorship claim is
         graded THREE-STATE
         (``capsule_evidence.signing.verify_capsule_signature_tristate``):
         claimed-and-verifies is
         fine; claimed-and-fails — a receipt body rewritten with a matching,
         recomputed ``capsule_id`` (a producer-signature
         forgery, replayed against a proof) — is FATAL here; absent (a
         :func:`capsule_evidence.surface.log` entry, no ``signature``/``key_id``
         at all) is a non-fatal notice, never treated as forgery. This step
         is capsule-specific and lives in THIS module (see :func:`cll.
         checkpoint.bundle.verify_bundle_log_integrity`'s docstring for why);
      2–6. everything the LOG proves — inclusion, checkpoint signature,
         consistency (labeled honestly: anti-REWRITE, never "no fork"),
         witness stamp tri-state, COSE wire cross-check — delegated to
         :func:`cll.checkpoint.bundle.verify_bundle_log_integrity`
         unchanged; see that function's docstring for the full description
         of each check.

    Returns ``(ok, errors)`` — ``ok`` is false iff a FATAL problem was
    found; ``errors`` also carries non-fatal notices, in the order: this
    module's step-1 findings, then ``cll``'s step 2–6 findings.
    :func:`verify_record_proof_detailed` returns the two apart.
    """
    ok, _, _, merged = _check_record_proof(b, trust_anchor=trust_anchor, keys=keys)
    return ok, merged


def verify_record_proof_detailed(
    b: RecordProof, *, trust_anchor: dict[str, bytes | str] | None = None, keys: Iterable[bytes] = ()
) -> tuple[bool, list[str], list[str]]:
    """:func:`verify_record_proof` as ``(ok, errors, notices)``: ``errors``
    holds only what made the check fail, so it is empty iff ``ok``;
    ``notices`` holds everything else."""
    ok, errors, notices, _ = _check_record_proof(b, trust_anchor=trust_anchor, keys=keys)
    return ok, errors, notices


def _check_record_proof(
    b: RecordProof, *, trust_anchor: dict[str, bytes | str] | None, keys: Iterable[bytes]
) -> tuple[bool, list[str], list[str], list[str]]:
    """``(ok, errors, notices, both in the order verify_record_proof lists them)``."""
    from cll.checkpoint.bundle import verify_bundle_log_integrity_detailed

    keys = tuple(keys)

    from .canonicalization import compute_capsule_id
    from .signing import AuthorshipVerdict, verify_capsule_signature_tristate

    step1_errors: list[str] = []
    step1_notices: list[str] = []
    try:
        if b.receipt.get("capsule_id") != b.capsule_id:
            step1_errors.append("receipt.capsule_id does not match bundle.capsule_id")

        try:
            recomputed_capsule_id = compute_capsule_id(b.receipt)
        except Exception as exc:
            step1_errors.append(f"receipt {b.capsule_id} content could not be hashed: {exc}")
        else:
            if recomputed_capsule_id != b.receipt.get("capsule_id"):
                step1_errors.append(
                    f"receipt {b.capsule_id} does not hash to its own capsule_id -- "
                    "receipt body was tampered"
                )

        # Three-state, not two:
        # UNCLAIMED (no signature/key_id at all -- a log() entry) is a
        # non-fatal notice, never treated the same as a claimed-and-failing
        # (INVALID) signature.
        verdict, verdict_messages = verify_capsule_signature_tristate(b.receipt, keys=keys)
        if verdict is AuthorshipVerdict.INVALID:
            step1_errors.extend(verdict_messages)
        elif verdict is AuthorshipVerdict.UNCLAIMED:
            step1_notices.append(f"receipt {b.capsule_id}: log-verified, authorship not claimed")
    except Exception as exc:  # noqa: BLE001 — pure verifier, never raises
        errors = step1_errors + [f"unexpected error: {exc}"]
        return False, errors, step1_notices, step1_notices + errors

    try:
        trust = _checkpoint_trust_for(b, keys)
    except Exception:  # noqa: BLE001 -- a malformed checkpoint is the verifier's finding
        trust = {}
    log_ok, log_errors, log_notices = verify_bundle_log_integrity_detailed(
        b, trust_anchor=trust_anchor, accept_earlier_form=True, **trust  # earlier releases signed -01; cll says so
    )
    errors = step1_errors + log_errors
    # The unclaimed-authorship notice is step 1's last line, as it always was.
    merged = step1_errors + step1_notices + log_errors + log_notices
    return not step1_errors and log_ok, errors, step1_notices + log_notices, merged
