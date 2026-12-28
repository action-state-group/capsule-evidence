# SPDX-License-Identifier: Apache-2.0
"""Check an evidence file: an AAC Evidence Bundle (``evidence-bundle/v2``,
draft-mih-zhang-agent-disclosure-bundle-00) saved by any producer.

Offline. Every check is agent-action-capsule's strict
``verify_bundle(bundle, strict=True, ...)``; this module reads the file,
calls it, and reports the result in plain sentences:

* every record's ``capsule_id`` recomputes, citation closure as declared,
  interval coverage under the checkpoint's range root, each record's
  inclusion proof, and each member of the ``disclosures`` overlay when the
  file carries one (a member that does not match the digest its record
  commits to fails the file, as ``disclosures``);
* the producer signature on every record.

The checkpoint is read only from its signed COSE form (``checkpoint.cose``):
its log, size, root, key and time are taken from the verified statement, and
a JSON copy that differs from it fails the file. A file with no checkpoint
signature proves nothing about the log: anyone can rebuild a log over any
subset of records, so its coverage and membership claims are reported as not
shown and the file is never a plain VALID.

It also states, without gating on it, whether every record names the signed
checkpoint's key: the log's own key vouching for records that the log's
owner signed. A key says who holds it, not who that is.

Witness receipts the checkpoint carries (``checkpoint.witnesses``) are
checked against the signed checkpoint under the keys of a witness directory
(a parsed ``witnesses.json``, see :mod:`capsule_evidence.witness_directory`) the
verifier supplies; no witness is
trusted by default, so without one no receipt is checked. The result is
reported as ``witnesses``: ``pass`` when a receipt verifies under a key in
the directory, ``withheld`` when the file carries none or the directory has
no row or no key for its witness, ``fail`` when one does not verify. The draft defines no witness member, so
only a failing receipt changes the verdict (to INVALID); a file without one
is judged as before.

A checkpoint whose signature holds but whose claims map is not in deterministic
CBOR order is refused by agent-action-capsule, which names it
:data:`CHECKPOINT_CLAIMS_ORDER` once the file's copies match the signed claims.
This module only picks the sentence a reader sees, from checkpointed-local-log's
account of which writer's order it is.

A checkpoint in the claims form of draft -01 whose signature holds is accepted:
agent-action-capsule leaves the checks that rest on it at ``pass`` and labels
them :data:`CHECKPOINT_EARLIER_FORM`. Those are not independently verified, so
their sentence says so (:attr:`Check.earlier_form`); status and verdict stay.

Public API
----------
check_evidence_file(bundle, *, require_signature=False, witness_directory=None, keys=()) -> EvidenceFileCheck
load_evidence_file(path) -> dict
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .checkpoint_keys import bundle_checkpoint_keys
from .keys import cose_keys

__all__ = [
    "CHECKPOINT_CLAIMS_ORDER",
    "CHECKPOINT_CLAIMS_ORDER_LINE",
    "CHECKPOINT_EARLIER_FORM",
    "Check",
    "EARLIER_FORM_NOTICE",
    "EvidenceFileCheck",
    "RecordCheck",
    "check_evidence_file",
    "load_evidence_file",
]

#: The finding on a ``checkpoint`` check refused only for the order of its signed claims.
CHECKPOINT_CLAIMS_ORDER = "checkpoint_claims_not_deterministic"
_ORDER_REASON = (
    "Not valid: the signature holds, but the checkpoint's claims are not in deterministic CBOR order, "
    "as the format requires."
)
_ORDER_REASSURANCE = " Nothing here shows the content was changed after signing."
#: The line for claims in the order checkpointed-local-log (Rust) 0.2.0 and
#: earlier wrote. Any other order gets it without naming a writer.
CHECKPOINT_CLAIMS_ORDER_LINE = (
    _ORDER_REASON + " checkpointed-local-log (Rust) 0.2.0 and earlier wrote this order." + _ORDER_REASSURANCE
)

# The signed checkpoint fields a Bundle's unsigned copy may repeat.
_SIGNED_COPIES = ("log_id", "mmr_size", "root", "key_id", "timestamp", "prev_size", "prev_root")

CHECKPOINT_NOT_CHECKED_LINE = (
    "The file carries a signed checkpoint that was not checked, so these records are not tied to a log. "
    "An ML-DSA checkpoint is checked only with the producer's public key."
)

#: The finding on every passing check that rests on a checkpoint in the draft -01 form.
CHECKPOINT_EARLIER_FORM = "checkpoint_earlier_form"
#: What a reader is told first when a check carries that finding.
EARLIER_FORM_NOTICE = (
    "The log's checkpoint is in an earlier form. Its signature checks, but coverage and place in the log "
    "are not independently verified."
)
_RESTS_ON_EARLIER = " This rests on a checkpoint in an earlier form, so it is not independently verified."
# The sentence of a passing check that carries the finding.
_PLAIN_EARLIER: dict[str, str] = {
    "checkpoint": (
        "The checkpoint is signed, and the file's copy of it matches what was signed. "
        "It is in the earlier form of draft -01."
    ),
    "interval_coverage": "Under that checkpoint the records are one unbroken stretch of the log." + _RESTS_ON_EARLIER,
    "per_record_membership": (
        "Under that checkpoint each record is in the log at the position it claims." + _RESTS_ON_EARLIER
    ),
    "witnesses": (
        "A witness's receipt shows that checkpoint was registered with it, under a key this verifier knows."
        + _RESTS_ON_EARLIER
    ),
}

# One plain sentence per claim status; `verify --bundle` and capsule-viewer's
# evidence report both read these.
_PLAIN: dict[str, dict[str, str]] = {
    "checkpoint": {
        "pass": "The log's checkpoint is signed, and the file's copy of it matches what was signed.",
        "withheld": "The file carries no signed checkpoint, so nothing ties these records to a log anyone committed to.",
        "fail": "The log's checkpoint signature does not check, or the file's copy differs from what was signed.",
    },
    "records": {
        "pass": "Every record is intact: its id recomputes from its content.",
        "fail": "At least one record does not match its own id.",
    },
    "signatures": {
        "pass": "Every record is signed, and every signature checks.",
        "withheld": "Some records carry no signature; the rest check.",
        "fail": "At least one record's signature does not check.",
    },
    "graph_closure": {
        "pass": "Every record the file's records cite, to the stated depth, is in the file.",
        "withheld": "Some cited records are not in the file; the file says so and lists them.",
        "fail": "The file's citations do not add up.",
    },
    "interval_coverage": {
        "pass": "The records are one unbroken stretch of the log under the signed checkpoint.",
        "withheld": "Not proven that these records are one unbroken stretch of a committed log.",
        "fail": "The proof that these records are one unbroken stretch of the log does not check.",
    },
    "witnesses": {
        "pass": "A witness's receipt shows the checkpoint was registered with it, under a key this verifier knows.",
        "withheld": "No witness receipt is checked: the file carries none, or no key is known for its witness.",
        "fail": "A witness receipt in the file does not verify against the signed checkpoint.",
    },
    "disclosures": {
        "pass": "Every disclosed request or response matches the digest its record commits to.",
        "fail": "At least one disclosed request or response does not match what its record commits to.",
    },
    "per_record_membership": {
        "pass": "Each record is proven to be in the log at the position it claims.",
        "withheld": "Not proven that each record is in a committed log.",
        "fail": "At least one record's proof of being in the log does not check.",
    },
}


@dataclass(frozen=True)
class Check:
    name: str
    status: str  # pass | withheld | fail
    findings: tuple[str, ...] = ()
    #: A sentence that replaces the usual one for this status.
    said: str = ""

    @property
    def earlier_form(self) -> bool:
        """It passes, but rests on a checkpoint in the draft -01 form."""
        return self.status == "pass" and CHECKPOINT_EARLIER_FORM in self.findings

    @property
    def plain(self) -> str:
        if self.said:
            return self.said
        if "selection_not_checkable" in self.findings:
            return (
                "Producer-selected file; this verifier cannot check its selection. Each record's own "
                "place in the log is checked below."
            )
        if "interval_not_claimed" in self.findings:
            return (
                "Not claimed: the producer selected these records, so nothing is said about the "
                "records between them. Each record's own place in the log is checked below."
            )
        if self.earlier_form and self.name in _PLAIN_EARLIER:
            return _PLAIN_EARLIER[self.name]
        if self.status == "withheld" and any(f.startswith("producer_signature_unchecked") for f in self.findings):
            return "Some signatures were not checked; the rest check."
        if self.name == "checkpoint" and self.status == "withheld" and "checkpoint_unverified" in self.findings:
            return CHECKPOINT_NOT_CHECKED_LINE
        return _PLAIN.get(self.name, {}).get(self.status, self.status)


@dataclass(frozen=True)
class RecordCheck:
    capsule_id: str
    identity_ok: bool
    signature: str  # authored | unclaimed | invalid
    key_id: str | None
    seq: int | None
    messages: tuple[str, ...] = ()
    #: ``"caller"`` or ``"bundle"`` for a record signed under an ML-DSA key.
    key_source: str | None = None


@dataclass
class EvidenceFileCheck:
    kind_ok: bool
    bundle_digest: str | None
    root: str | None
    checks: list[Check] = field(default_factory=list)
    records: list[RecordCheck] = field(default_factory=list)
    checkpoint: dict[str, Any] = field(default_factory=dict)
    """The signed checkpoint's own fields (log_id, mmr_size, root, key_id,
    timestamp, ...) when it verified; else empty. Never the unsigned JSON copy."""
    checkpoint_authenticated: bool = False
    signer_matches_checkpoint: bool | None = None
    missing: tuple[str, ...] = ()
    closure_depth: int | None = None
    countersignatures: int = 0
    extensions: tuple[str, ...] = ()
    witness: Check | None = None
    """The witness-receipt check. Outside ``checks``: only a failing receipt
    gates the verdict (see the module docstring)."""
    witness_receipts: list[dict[str, Any]] = field(default_factory=list)
    """One entry per receipt: ``ts_url``, ``binding``, ``status``, ``reason``,
    and AAC's checked ``registration_time`` (the ``iat`` the witness signed, in
    seconds since the epoch, or ``None``) with ``registration_time_reason``
    (why it is ``None``). Nothing here compares it with the checkpoint's
    ``timestamp`` or the current time."""
    #: Thumbprints of the supplied public keys that verified a record.
    supplied_key_ids: tuple[str, ...] = ()
    #: What the file's ``record-keys/v1`` block held that was not used; it fails
    #: nothing. ``None`` when nothing was ignored.
    record_keys: dict[str, Any] | None = None

    @property
    def ok(self) -> bool:
        """No check failed. ``withheld`` is not a failure: the file says what
        it does not prove, and the verifier's output says it too."""
        return (
            self.kind_ok
            and all(c.status != "fail" for c in self.checks)
            and (self.witness is None or self.witness.status != "fail")
        )

    @property
    def proven(self) -> bool:
        """None of :attr:`checks` failed or was withheld; :attr:`witness` is
        apart. A check that rests on a checkpoint in the draft -01 form counts,
        though it is not independently verified: see :attr:`Check.earlier_form`."""
        return self.ok and all(c.status == "pass" for c in self.checks)

    @property
    def verdict(self) -> str:
        """``VALID`` (:attr:`proven`), ``INCOMPLETE`` (nothing failed, but
        something the file claims is not shown) or ``INVALID``."""
        return "VALID" if self.proven else "INCOMPLETE" if self.ok else "INVALID"

    def to_dict(self) -> dict[str, Any]:
        #: The checks that pass but rest on a checkpoint in the earlier form.
        earlier = [c.name for c in (*self.checks, self.witness) if c is not None and c.earlier_form]
        return {
            # Present only when there is one, so no other file's result changes.
            **({"not_independently_verified": earlier} if earlier else {}),
            "verdict": self.verdict,
            "ok": self.ok,
            "proven": self.proven,
            "bundle_kind_ok": self.kind_ok,
            "bundle_digest": self.bundle_digest,
            "root": self.root,
            "checks": [
                {"name": c.name, "status": c.status, "findings": list(c.findings), "plain": c.plain}
                for c in self.checks
            ],
            "records": [
                {
                    "capsule_id": r.capsule_id,
                    "identity_ok": r.identity_ok,
                    "signature": r.signature,
                    "key_id": r.key_id,
                    "seq": r.seq,
                    "messages": list(r.messages),
                    **({"key_source": r.key_source} if r.key_source else {}),
                }
                for r in self.records
            ],
            "supplied_key_ids": list(self.supplied_key_ids),
            **({"record_keys": self.record_keys} if self.record_keys else {}),
            "checkpoint_authenticated": self.checkpoint_authenticated,
            "signer_matches_checkpoint": self.signer_matches_checkpoint,
            "missing": list(self.missing),
            "closure_depth": self.closure_depth,
            "countersignatures_unverified": self.countersignatures,
            "extensions_uninterpreted": list(self.extensions),
            "witnesses": None
            if self.witness is None
            else {
                "status": self.witness.status,
                "findings": list(self.witness.findings),
                "plain": self.witness.plain,
                "receipts": list(self.witness_receipts),
            },
        }


UNTRUSTED_SIGNER_LINE = (
    "The signatures match the key the bundle carries; that key is not one you trust yet, so who signed "
    "could not be checked. Get the producer's public key from the producer, not from this file, and pass "
    "it with --public-key-file."
)


def untrusted_signers(result: Any) -> tuple[str, ...]:
    """The records of a strict ``verify_bundle`` result whose signature
    verified only under a key the bundle carries (``record-keys/v1``). Such a
    key is never a trusted key."""
    return tuple(r.capsule_id for r in result.records if getattr(r, "key_source", None) == "bundle")


def trusted_verdict(result: Any) -> str:
    """A strict result's verdict, never ``VALID`` on a key the bundle carries."""
    return "INCOMPLETE" if result.verdict == "VALID" and untrusted_signers(result) else result.verdict


def _without_carried_trust(check: Check, untrusted: tuple[str, ...], require_signature: bool) -> Check:
    """The signatures check with each of ``untrusted`` counted as not checked."""
    failed = check.status == "fail"
    # record_signer_untrusted is the name python-store and Go give such a record.
    findings = check.findings + tuple(
        f"{name}:{cid}" for cid in untrusted for name in ("producer_signature_unchecked", "record_signer_untrusted")
    )
    status = "fail" if failed or require_signature else "withheld"
    # Beside another record's failure, the key's source is still said.
    line = f"{_PLAIN['signatures']['fail']} {UNTRUSTED_SIGNER_LINE}" if failed else UNTRUSTED_SIGNER_LINE
    return Check(check.name, status, findings, line)


def _ignored_record_keys(report: Any) -> dict[str, Any] | None:
    if report is None or not (report.malformed_block or report.ignored):
        return None
    return {
        "malformed_block": report.malformed_block,
        "ignored": [{"index": k.index, "reason": k.reason} for k in report.ignored],
    }


def _named_by_records(candidates: list, records: Any) -> tuple[str, ...]:
    """The thumbprints of ``candidates`` that verified a record, matched to its
    ``key_id`` by value: the hex may be in either case."""
    if not candidates:
        return ()
    from agent_action_capsule import cosekey

    named = {r.key_id.lower() for r in records if r.signature == "authored" and r.key_id}
    found = (cosekey.thumbprint(key, alg).hex() for key in candidates for alg in ("sha256", "sha384"))
    return tuple(sorted(named.intersection(found)))


def _order_line(bundle: Any, trusted: Any) -> str:
    """The sentence for a checkpoint refused only for its claims' order: the
    one naming the Rust 0.2.0 writer when checkpointed-local-log says the claims
    are in that writer's order, else the same without a writer."""
    try:
        from cll.checkpoint import checkpoint_outcome_detail

        encoded = bundle["checkpoint"]["cose"]
        statement = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        if checkpoint_outcome_detail(statement, trusted_keys=trusted).rust_0_2_0_order:
            return CHECKPOINT_CLAIMS_ORDER_LINE
    except Exception:  # noqa: BLE001 -- the generic sentence is still true
        pass
    return _ORDER_REASON + _ORDER_REASSURANCE


def load_evidence_file(path: str | Path) -> Any:
    """Parse ``path`` as JSON. Raises ``ValueError`` for a file that is not."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        raise ValueError(f"{path}: not a readable JSON file ({err})") from err


#: agent-action-capsule's finding for an ``errored`` record that states no
#: effect: whether the action took effect is not known (capsule-evidence#1497).
#: The strict Bundle check does not carry a record's information findings.
_EFFECT_UNKNOWN = "errored_effect_unknown"


def _effect_unknown(bundle: dict) -> set[str]:
    """The ids of the file's records that agent-action-capsule reports it for."""
    from agent_action_capsule import verify

    records = bundle.get("records")
    return {
        record["capsule_id"]
        for record in (records if isinstance(records, list) else [])
        if isinstance(record, dict)
        and isinstance(record.get("capsule_id"), str)
        and any(f.code == _EFFECT_UNKNOWN for f in verify(record).findings)
    }


def check_evidence_file(
    bundle: Any,
    *,
    require_signature: bool = False,
    witness_directory: Any = None,
    keys: tuple[bytes, ...] = (),
) -> EvidenceFileCheck:
    """Check ``bundle`` offline. Never raises; a malformed file is a failed
    check, not an exception. ``witness_directory`` is a parsed
    ``witnesses.json`` naming the witnesses and keys to accept; ``None``
    accepts none, so every receipt is ``withheld``. ``keys`` are the raw
    public keys of ML-DSA records; they resolve signatures only."""
    from agent_action_capsule.bundle import verify_bundle

    if not isinstance(bundle, dict):
        return EvidenceFileCheck(
            kind_ok=False,
            bundle_digest=None,
            root=None,
            checks=[Check("records", "fail", ("not_an_evidence_bundle_v2",))],
        )
    candidates = cose_keys(keys)
    trusted = bundle_checkpoint_keys(bundle, keys)
    result = verify_bundle(
        bundle,
        strict=True,
        require_signature=require_signature,
        witness_directory=witness_directory,
        **({"candidate_keys": candidates} if candidates else {}),
        **({"checkpoint_keys": trusted} if trusted else {}),
    )
    digest = result.bundle_digest
    checks = [Check(name, claim.status, tuple(claim.findings)) for name, claim in result.claims]
    checks = [
        Check(c.name, c.status, c.findings, _order_line(bundle, trusted))
        if c.name == "checkpoint" and CHECKPOINT_CLAIMS_ORDER in c.findings
        else c
        for c in checks
    ]
    untrusted = untrusted_signers(result)
    if untrusted:
        checks = [
            _without_carried_trust(c, untrusted, require_signature) if c.name == "signatures" else c
            for c in checks
        ]
    record_keys = getattr(result, "record_keys", None)
    if not result.kind_ok:
        return EvidenceFileCheck(kind_ok=False, bundle_digest=None, root=None, checks=checks)

    witness = Check("witnesses", result.witnesses.status, tuple(result.witnesses.findings))
    completeness = bundle.get("completeness") if isinstance(bundle.get("completeness"), dict) else {}
    missing = completeness.get("missing") if isinstance(completeness.get("missing"), list) else []
    depth = completeness.get("closure_depth", 2)
    extensions = bundle.get("extensions") if isinstance(bundle.get("extensions"), dict) else {}
    unknown = _effect_unknown(bundle)
    return EvidenceFileCheck(
        kind_ok=True,
        bundle_digest=digest,
        root=bundle.get("root") if isinstance(bundle.get("root"), str) else None,
        checks=checks,
        records=[
            RecordCheck(
                r.capsule_id,
                r.identity_ok,
                r.signature,
                r.key_id,
                r.seq,
                (*r.messages, _EFFECT_UNKNOWN) if r.capsule_id in unknown else r.messages,
                getattr(r, "key_source", None)
            )
            for r in result.records
        ],
        checkpoint=dict(result.signed_checkpoint),
        checkpoint_authenticated=bool(result.signed_checkpoint),
        signer_matches_checkpoint=result.signer_matches_checkpoint,
        missing=tuple(str(m) for m in missing),
        closure_depth=depth if isinstance(depth, int) and not isinstance(depth, bool) else None,
        countersignatures=len(result.countersignatures),
        # A record-keys/v1 block the verifier read is not uninterpreted.
        extensions=tuple(
            sorted(
                str(k)
                for k in extensions
                if not (k == "record-keys/v1" and record_keys is not None and not record_keys.malformed_block)
            )
        ),
        record_keys=_ignored_record_keys(record_keys),
        witness=witness,
        supplied_key_ids=_named_by_records(candidates, result.records),
        witness_receipts=[
            {
                "ts_url": w.ts_url,
                "binding": w.binding,
                "status": w.status,
                "reason": w.reason,
                "registration_time": w.registration_time,
                "registration_time_reason": w.registration_time_reason,
            }
            for w in result.witness_receipts
        ],
    )
