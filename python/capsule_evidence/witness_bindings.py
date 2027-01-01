# SPDX-License-Identifier: Apache-2.0
"""Witness bindings -- how one checkpoint reaches more than one kind of
transparency service -- and the plurality policy a verifier applies to the
receipts that come back.

"More than one witness" is a COUNT of receipts a checkpoint carries, checked
against a policy the verifier chooses. It is never a list of trusted services
this library ships, and no service is privileged here: the policy counts
receipts that verify offline, whoever issued them.

**Choosing a binding.** A witness endpoint's binding is named by its URL
scheme, so the existing ``witness_url=`` / ``CAPSULE_WITNESS_URL`` value
(one URL, a list, or a comma-separated string) carries it with no new
configuration surface:

- ``https://host`` (or ``http://``) -- ``cll``: the checkpointed-local-log
  witness route, ``POST /checkpoints`` (the existing default).
- ``rekor+https://rekor.sigstore.dev`` -- ``rekor``: a Sigstore Rekor log.
- ``scrapi+https://host`` -- ``scrapi``: a SCITT Transparency Service's SCRAPI
  ``POST /entries`` route (draft-ietf-scitt-scrapi).

The full scheme-prefixed URL is what is recorded on the ``WitnessRecord``
(``ts_url``), so the durable per-witness backlog and backfill machinery in
``capsule_evidence.witness`` keys each binding separately with no schema change.

**Rekor: ``dsse``, not ``hashedrekord``.** Rekor verifies an Ed25519
``hashedrekord`` signature as Ed25519ph over a SHA-512 digest
(``rekor/pkg/types/hashedrekord/v0.0.1/entry.go``: ``WithED25519ph()``;
``sigstore/pkg/signature/ed25519ph.go``: SHA-512 only). A checkpoint key signs
plain Ed25519, so a ``hashedrekord`` entry from it is rejected. The ``dsse``
type carries the envelope, so Rekor checks a plain Ed25519 signature over
the DSSE pre-authentication encoding. Rekor stores only the payload and
envelope hashes, not the payload. The payload is the checkpoint's COSE
statement: log shape only (size, root, time, key id), never capsule content.

**What each receipt proves (grade).** A Rekor entry proves the checkpoint
bytes existed, signed by the log's key, at Rekor's integrated time:
``observed-only``. Rekor never checks MMR consistency, so a Rekor
receipt is never ``mmr-verified``. A SCRAPI receipt is graded by its own
protected-header label when it has one; a receipt that verifies but carries
no label proves inclusion (existence and time) and is
``observed-only``. A ``cll`` receipt keeps its own label, read by
``capsule_evidence.witness._receipt_grade``. A receipt issued before the rename
that carries ``countersigned-observed`` is reported as ``observed-only``,
its same meaning.

Every verification here is offline and takes its keys from one place: the
witness directory (``witnesses.json``, see ``capsule_evidence.witness_directory``).
Every row is read the same way, and no service -- including the library's
own default witness, or public Rekor -- has a key built in here. A receipt
from a witness with no directory row is ``not checked``.

Each receipt is checked by ``agent_action_capsule.witness``. This module
registers checkpoints and counts the receipts that verifier passes.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from typing import Any

__all__ = [
    "BINDING_CLL",
    "BINDING_REKOR",
    "BINDING_SCRAPI",
    "BINDINGS",
    "PUBLIC_REKOR_URL",
    "WitnessBindingError",
    "binding_of",
    "endpoint_of",
    "operator_of",
    "dsse_pae",
    "build_rekor_dsse_entry",
    "register_rekor",
    "register_scrapi",
    "rewrite_scrapi_record",
    "verify_rekor_receipt",
    "verify_scrapi_receipt",
    "WitnessPolicy",
    "ReceiptVerdict",
    "PluralityResult",
    "verify_witnesses",
]

BINDING_CLL = "cll"
BINDING_REKOR = "rekor"
BINDING_SCRAPI = "scrapi"
BINDINGS = (BINDING_CLL, BINDING_REKOR, BINDING_SCRAPI)

#: The public-good Rekor instance, as a witness URL. A URL only: its key is
#: read from the witness directory like every other witness's.
PUBLIC_REKOR_URL = "rekor+https://rekor.sigstore.dev"

_REKOR_ENTRIES_PATH = "/api/v1/log/entries"
_SCRAPI_ENTRIES_PATH = "/entries"


class WitnessBindingError(RuntimeError):
    """A binding could not register a checkpoint (unreachable, refused, or
    an unusable response). Callers on the checkpoint path catch it per
    witness: one binding failing never blocks another."""


# -- binding selection --------------------------------------------------------


def binding_of(url: str) -> str:
    """The binding a witness URL names: ``rekor+...`` -> ``rekor``,
    ``scrapi+...`` -> ``scrapi``, anything else -> ``cll``."""
    from agent_action_capsule.witness import binding_of as _binding_of

    return _binding_of(url)


def endpoint_of(url: str) -> str:
    """The HTTP(S) base URL to dial, with any binding prefix removed and no
    trailing slash."""
    from agent_action_capsule.witness import endpoint_of as _endpoint_of

    return _endpoint_of(url)


def operator_of(url: str, directory: Any = None) -> str:
    """Who operates the witness at ``url``, for the distinct-operators rule:
    the ``name`` of its row in ``directory`` (a parsed ``witnesses.json``,
    or its ``witnesses`` list). Without a row, the endpoint's host name --
    two endpoints on the same host count as one operator, the conservative
    reading."""
    from .witness_directory import row_for

    row = row_for(directory, url)
    if row is not None:
        return row["name"]
    return (urllib.parse.urlsplit(endpoint_of(url)).hostname or url).lower()


# -- Rekor (dsse) -------------------------------------------------------------


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding -- the exact bytes a DSSE
    signature covers."""
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def _ed25519_spki_pem(raw_pubkey: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = Ed25519PublicKey.from_public_bytes(raw_pubkey)
    return key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def build_rekor_dsse_entry(
    checkpoint_cose: bytes, payload_type: str, signature: bytes, raw_pubkey: bytes
) -> dict:
    """The body Rekor expects on ``POST /api/v1/log/entries`` for a ``dsse``
    v0.0.1 entry: the envelope (as a JSON string) plus the verifier key."""
    envelope = {
        "payloadType": payload_type,
        "payload": base64.b64encode(checkpoint_cose).decode("ascii"),
        "signatures": [{"keyid": "", "sig": base64.b64encode(signature).decode("ascii")}],
    }
    return {
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "proposedContent": {
                "envelope": json.dumps(envelope, separators=(",", ":")),
                "verifiers": [base64.b64encode(_ed25519_spki_pem(raw_pubkey)).decode("ascii")],
            }
        },
    }


def _http(req: urllib.request.Request, timeout: float) -> tuple[int, dict, bytes]:
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


def register_rekor(
    checkpoint_cose: bytes,
    url: str,
    *,
    entry_hash: str,
    sign: Any,
    timeout: float = 30.0,
    deadline: float | None = None,
) -> Any:
    """Log ``checkpoint_cose`` in the Rekor instance at ``url`` as a ``dsse``
    entry signed by the checkpoint's own key, and return a ``WitnessRecord``.

    ``sign`` is ``capsule_evidence.signing.Signer.sign`` (or anything with its
    shape): ``sign(bytes) -> (signature_hex, key_id_hex)``, a plain Ed25519
    signature and the raw public key it verifies under.

    ``entry_hash`` is recorded unchanged -- the same
    ``sha256(checkpoint digest)`` a ``cll`` receipt carries -- so every
    binding's record for one checkpoint names that checkpoint the same way.
    The receipt (``receipt_b64``) is the Rekor response entry itself, as
    JSON: ``{uuid, body, integratedTime, logID, logIndex, verification}``.
    """
    from cll.checkpoint import WitnessRecord
    from cll.checkpoint.cose_wire import CLL_CHECKPOINT_CONTENT_TYPE

    signature_hex, key_id = sign(dsse_pae(CLL_CHECKPOINT_CONTENT_TYPE, checkpoint_cose))
    body = build_rekor_dsse_entry(
        checkpoint_cose,
        CLL_CHECKPOINT_CONTENT_TYPE,
        bytes.fromhex(signature_hex),
        bytes.fromhex(key_id),
    )
    def left() -> float:
        remaining = timeout if deadline is None else min(timeout, deadline - time.monotonic())
        if remaining <= 0:
            raise WitnessBindingError("Rekor registration did not complete within the deadline")
        return remaining

    req = urllib.request.Request(
        endpoint_of(url) + _REKOR_ENTRIES_PATH,
        data=json.dumps(body).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    status, headers, raw = _http(req, left())
    location = headers.get("Location") or headers.get("location")
    if status == 409 and location:
        # Already logged (an earlier answer was lost): read that entry back.
        existing = endpoint_of(url) + _REKOR_ENTRIES_PATH + "/" + location.rstrip("/").rsplit("/", 1)[-1]
        status, _headers, raw = _http(
            urllib.request.Request(existing, headers={"Accept": "application/json"}), left()
        )
    if status not in (200, 201):
        raise WitnessBindingError(f"Rekor returned HTTP {status}: {raw[:300].decode(errors='replace')}")
    try:
        parsed = json.loads(raw)
        uuid, entry = next(iter(parsed.items()))
        receipt = {"uuid": uuid, **entry}
        log_index = int(entry["logIndex"])
        proof = (entry.get("verification") or {}).get("inclusionProof") or {}
        tree_size = int(proof.get("treeSize", 0))
    except (ValueError, StopIteration, KeyError, AttributeError, TypeError) as exc:
        raise WitnessBindingError(f"unusable Rekor response: {exc}") from exc
    return WitnessRecord(
        ts_url=url,
        entry_hash=entry_hash,
        receipt_b64=base64.b64encode(json.dumps(receipt, sort_keys=True).encode()).decode("ascii"),
        leaf_index=log_index,
        tree_size=tree_size,
    )


def verify_rekor_receipt(
    receipt: dict,
    *,
    checkpoint_cose: bytes,
    checkpoint_key_id: str,
    rekor_public_key_pem: bytes,
) -> tuple[bool, str]:
    """Offline check of one Rekor entry against the checkpoint it claims:
    agent-action-capsule's ``witness.verify_rekor_receipt``. Returns ``(ok,
    reason)``; never raises."""
    from agent_action_capsule.witness import verify_rekor_receipt as _verify

    return _verify(
        receipt,
        checkpoint_cose=checkpoint_cose,
        checkpoint_key_id=checkpoint_key_id,
        rekor_public_key_pem=rekor_public_key_pem,
    )


# -- SCRAPI -------------------------------------------------------------------


def register_scrapi(
    checkpoint_cose: bytes,
    url: str,
    *,
    timeout: float = 30.0,
    poll_interval: float = 1.0,
    max_polls: int = 10,
    deadline: float | None = None,
) -> Any:
    """Register ``checkpoint_cose`` -- already a COSE_Sign1 signed statement --
    with the SCRAPI service at ``url`` and return a ``WitnessRecord`` whose
    ``receipt_b64`` is the service's COSE receipt.

    Follows draft-ietf-scitt-scrapi registration: ``POST /entries``
    (``application/cose``). ``201`` returns the receipt in the body. ``202``
    or ``303`` names a ``Location`` to poll; polling stops when it answers
    ``200`` with ``application/cose`` (the receipt), or redirects to the entry
    whose ``GET`` is the receipt."""
    from cll.checkpoint import WitnessRecord

    base = endpoint_of(url)
    req = urllib.request.Request(
        base + _SCRAPI_ENTRIES_PATH,
        data=checkpoint_cose,
        method="POST",
        headers={"Content-Type": "application/cose", "Accept": "application/cose"},
    )
    def left() -> float:
        if deadline is None:
            return timeout
        remaining = min(timeout, deadline - time.monotonic())
        if remaining <= 0:
            raise WitnessBindingError(f"SCRAPI registration at {base} did not complete within the deadline")
        return remaining

    status, headers, raw = _http(req, left())
    polls = 0
    while status in (202, 302, 303):
        location = headers.get("Location") or headers.get("location")
        if not location or polls >= max_polls:
            raise WitnessBindingError(f"SCRAPI registration at {base} did not complete (HTTP {status})")
        polls += 1
        if status == 202:
            time.sleep(min(poll_interval, left()))
        get = urllib.request.Request(
            urllib.parse.urljoin(base + "/", location), headers={"Accept": "application/cose"}
        )
        status, headers, raw = _http(get, left())
    if status not in (200, 201):
        raise WitnessBindingError(f"SCRAPI returned HTTP {status}: {raw[:300].decode(errors='replace')}")
    leaf_index, tree_size = _scrapi_position(raw)  # an empty answer too
    return WitnessRecord(
        ts_url=url,
        entry_hash=_scrapi_entry_hash(checkpoint_cose),
        receipt_b64=base64.b64encode(raw).decode("ascii"),
        leaf_index=leaf_index,
        tree_size=tree_size,
    )


def _scrapi_entry_hash(checkpoint_cose: bytes) -> str:
    """What a SCRAPI service logs for a registration: SHA-256 of the signed statement."""
    return hashlib.sha256(checkpoint_cose).hexdigest()


#: Why a SCRAPI record an earlier release stored is not counted.
_OLD_SCRAPI_ENTRY_HASH_REASON = (
    "stored with an older entry_hash (of the checkpoint digest, not of the signed statement the "
    "service logged); not counted. The checkpoint and the log are not invalid because of it, and "
    "rewrite_scrapi_record(ledger_path) stores a new record made from the receipt and the statement"
)


def _is_old_scrapi_record(checkpoint: Any, record: Any) -> bool:
    """Whether ``record`` is a SCRAPI record in the form earlier releases stored."""
    if binding_of(record.ts_url) != BINDING_SCRAPI or getattr(record, "is_stub", False):
        return False
    return record.entry_hash == hashlib.sha256(bytes.fromhex(checkpoint.digest())).hexdigest()


def rewrite_scrapi_record(ledger_path: str, *, keys: Iterable[bytes] = ()) -> int:
    """For each SCRAPI record in ``ledger_path`` (a file or SQL ledger) that an
    earlier release stored, writes a new record from its receipt and the signed
    statement and stores it in the ledger. Nothing is sent and no stored line is
    changed. A new record that the witness directory's key rejects is not stored.
    ``keys`` are as for ``witness.checkpoint_witness_states``. Returns how many
    records were stored."""
    from . import witness
    from .sql_ledger_read import is_sql_ledger

    keys = tuple(keys)
    if is_sql_ledger(ledger_path):
        from . import sql_ledger_witness
        from .sql_ledger_read import open_for_read
        from .sql_ledger_write import record_for

        with open_for_read(ledger_path, keys=keys) as ledger:
            states = sql_ledger_witness._states(ledger_path, ledger)
            return sum(ledger.append(record_for(e)).inserted for e in _rewritten_entries(states))
    from .ledger import append_to_ledger

    entries = list(_rewritten_entries(witness.checkpoint_witness_states(ledger_path, keys=keys)))
    for entry in entries:
        append_to_ledger(entry, ledger_path)
    return len(entries)


def _rewritten_entries(states: Iterable[Any]) -> Iterator[dict]:
    """The backfill entries that replace the old SCRAPI records of ``states``."""
    from . import witness

    for state in states:
        if state.checkpoint_cose_hex is None:
            continue
        records = [r for r in state.receipts if isinstance(r.ts_url, str)]
        # A current record stands in the way only if the readers would count it.
        done = {
            r.ts_url
            for r in records
            if not getattr(r, "is_stub", False)
            and not _is_old_scrapi_record(state.checkpoint, r)
            and r.ts_url
            in witness._under_directory(state.checkpoint, {r.ts_url: r}, (r,), state.checkpoint_cose_hex)
        }
        for record in records:
            url = record.ts_url
            if url in done or not _is_old_scrapi_record(state.checkpoint, record):
                continue
            try:
                new = _rewrite_scrapi_record(record, bytes.fromhex(state.checkpoint_cose_hex))
            except (WitnessBindingError, ValueError) as exc:
                why = str(exc)
            else:
                if url in witness._under_directory(state.checkpoint, {url: new}, (new,), state.checkpoint_cose_hex):
                    done.add(url)
                    yield witness._backfill_entry(state.checkpoint, new)
                    continue
                why = "the receipt does not verify under the witness directory's key"
            warnings.warn(
                f"capsule-evidence: no new record for witness {url} at checkpoint "
                f"mmr_size={state.checkpoint.mmr_size}: {why}",
                RuntimeWarning,
                stacklevel=1,
            )


def _rewrite_scrapi_record(record: Any, checkpoint_cose: bytes) -> Any:
    """A new record for ``record``'s receipt and the signed statement it was
    made for, leaving ``record`` as it is. Nothing is verified here: the new
    record counts only where its receipt verifies."""
    leaf_index, tree_size = _scrapi_position(base64.b64decode(record.receipt_b64))
    return replace(
        record, entry_hash=_scrapi_entry_hash(checkpoint_cose), leaf_index=leaf_index, tree_size=tree_size
    )


#: How many unreadable answers in a row end one drain of a witness.
_MAX_UNREADABLE_IN_A_ROW = 3
_UNREADABLE_RULE = (
    f"later checkpoints are still sent; this pass stops after {_MAX_UNREADABLE_IN_A_ROW} unreadable answers in a row"
)


class _UnreadableScrapiProof(WitnessBindingError):
    """The service answered, but its answer carries no readable inclusion proof."""


def _path_length(size: int, index: int) -> int:
    """The RFC 9162 inclusion path length of leaf ``index`` in ``size`` leaves."""
    length = 0
    while size > 1:
        split = 1 << ((size - 1).bit_length() - 1)
        if index < split:
            size = split
        else:
            index -= split
            size -= split
        length += 1
    return length


def _scrapi_position(receipt: bytes) -> tuple[int, int]:
    """``(leaf_index, tree_size)`` of a COSE Receipt's first RFC 9162 inclusion
    proof. The signature is not checked here: ``verify_scrapi_receipt`` does."""
    import cbor2

    try:
        proof = cbor2.loads(cbor2.loads(receipt).value[1][396][-1][0])
        tree_size, leaf_index, path = proof
        if not isinstance(path, (list, tuple)) or not all(isinstance(h, bytes) and len(h) == 32 for h in path):
            raise ValueError("inclusion path is not a list of hashes")
        if type(tree_size) is not int or type(leaf_index) is not int or not 0 <= leaf_index < tree_size <= 1 << 62:
            raise ValueError("position out of range")
        if len(path) != _path_length(tree_size, leaf_index):
            raise ValueError("inclusion path does not fit its tree")
    except Exception as exc:  # any malformed shape: cbor2's errors share no narrower base
        raise _UnreadableScrapiProof(f"SCRAPI receipt carries no readable inclusion proof: {exc}") from exc
    return leaf_index, tree_size


def verify_scrapi_receipt(
    receipt_bytes: bytes,
    *,
    checkpoint_cose: bytes,
    service_public_key_pem: bytes | str | None,
) -> tuple[bool, str, str | None]:
    """Offline check of a SCRAPI receipt (RFC 9162 inclusion over the leaf
    ``sha256(checkpoint_cose)``) under the pinned key: agent-action-capsule's
    ``witness.verify_scrapi_receipt``. Returns ``(ok, reason, grade)``."""
    from agent_action_capsule.witness import verify_scrapi_receipt as _verify

    return _verify(receipt_bytes, checkpoint_cose=checkpoint_cose, service_public_key_pem=service_public_key_pem)


# -- plurality policy ---------------------------------------------------------


@dataclass(frozen=True)
class WitnessPolicy:
    """What a verifier requires of one checkpoint's receipts.

    ``min_receipts`` -- how many receipts must verify offline (k of however
    many the checkpoint carries). ``distinct_operators`` -- when true, those
    k must come from k different operators (see :func:`operator_of`)."""

    min_receipts: int = 1
    distinct_operators: bool = True


@dataclass(frozen=True)
class ReceiptVerdict:
    ts_url: str
    binding: str
    operator: str
    verified: bool
    grade: str | None
    reason: str


@dataclass(frozen=True)
class PluralityResult:
    """Per-receipt verdicts plus the policy outcome. ``counted`` is how many
    receipts verified; ``operators`` is how many distinct operators issued
    them. ``policy_met`` is the only yes/no -- it says the policy was
    satisfied, never that any service is trusted."""

    policy: WitnessPolicy
    receipts: list[ReceiptVerdict] = field(default_factory=list)
    counted: int = 0
    operators: int = 0
    policy_met: bool = False

    def summary(self) -> str:
        """e.g. ``"2 witnesses · 2 operators"`` -- counts, never names."""
        w = "witness" if self.counted == 1 else "witnesses"
        o = "operator" if self.operators == 1 else "operators"
        return f"{self.counted} {w} · {self.operators} {o}"


def _verify_one(checkpoint: Any, w: Any, pem: bytes, cose: bytes | None) -> tuple[bool, str, str | None]:
    """One receipt under one key: agent-action-capsule's
    ``witness.verify_receipt``, the same check ``verify_bundle(strict=True)``
    applies to an evidence file's receipts."""
    from agent_action_capsule.witness import verify_receipt

    signed = {
        name: getattr(checkpoint, name)
        for name in ("log_id", "mmr_size", "root", "prev_size", "prev_root", "key_id", "timestamp")
    }
    return verify_receipt(signed, w.to_dict(), pem, cose)


def verify_witnesses(
    checkpoint: Any,
    witnesses: Any,
    *,
    directory: Any,
    checkpoint_cose_hex: str | None = None,
    policy: WitnessPolicy | None = None,
) -> PluralityResult:
    """Verify every receipt ``checkpoint`` carries and apply ``policy``.

    ``witnesses`` is an iterable of ``WitnessRecord`` (or a
    ``{ts_url: WitnessRecord}`` mapping, e.g.
    ``CheckpointWitnessState.effective_witnesses``). ``directory`` is a
    parsed ``witnesses.json`` (or its ``witnesses`` list) -- the verifier's
    choice of which witnesses and keys it accepts, and the ONLY source of
    keys and operator names here. Every receipt is resolved the same way:
    its row (``witness_directory.row_for``), then each of that row's keys in
    turn (``witness_directory.row_public_keys_pem``, so a rotated key still
    verifies). No witness has a built-in key. A receipt with no row is
    ``not checked``.

    ``checkpoint_cose_hex`` is the checkpoint's persisted COSE statement,
    which ``rekor`` and ``scrapi`` receipts bind to; without it those
    receipts are ``not checked``.

    A receipt that does not verify is reported with its reason and does not
    count. Stub receipts never count. Offline; never raises."""
    from .witness_directory import row_for, row_public_keys_pem

    policy = policy or WitnessPolicy()
    records = list(witnesses.values()) if isinstance(witnesses, dict) else list(witnesses)
    cose = bytes.fromhex(checkpoint_cose_hex) if checkpoint_cose_hex else None

    verdicts: list[ReceiptVerdict] = []
    for w in records:
        binding = binding_of(w.ts_url)
        operator = operator_of(w.ts_url, directory)
        row = row_for(directory, w.ts_url)
        ok, reason, grade = False, "", None
        if getattr(w, "is_stub", False):
            reason = "stub receipt (never reached a witness)"
        elif row is None:
            reason = "not checked: no directory row for this witness"
        else:
            try:
                pems = row_public_keys_pem(row)
            except ValueError as exc:
                pems, reason = [], f"not checked: unusable key in directory row ({exc})"
            for pem in pems:
                ok, reason, grade = _verify_one(checkpoint, w, pem, cose)
                if ok:
                    break
            # Only after the receipt verified: the reason also says the record was genuinely sent.
            if ok and binding == BINDING_SCRAPI and w.entry_hash != _scrapi_entry_hash(cose):
                ok, grade = False, None
                reason = (
                    _OLD_SCRAPI_ENTRY_HASH_REASON
                    if _is_old_scrapi_record(checkpoint, w)
                    else "entry_hash is not the hash of the signed statement; not counted"
                )
        verdicts.append(ReceiptVerdict(w.ts_url, binding, operator, ok, grade if ok else None, reason))

    good = [v for v in verdicts if v.verified]
    operators = len({v.operator for v in good})
    enough = operators if policy.distinct_operators else len(good)
    return PluralityResult(
        policy=policy,
        receipts=verdicts,
        counted=len(good),
        operators=operators,
        policy_met=enough >= policy.min_receipts,
    )
