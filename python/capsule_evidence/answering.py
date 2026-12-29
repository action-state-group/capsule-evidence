"""Answer an Evidence Request from the ledger ``seal()`` writes.

``answer(request_bytes, ledger=..., allow=...)`` is what an app calls from the
route it already has. It serves one record, by digest, and only when ``allow``
says this asker may see it. Parsing, resolution, the envelope and the signed
refusal are :mod:`agent_action_capsule.evidence_request`'s.

The reply is signed by an Ed25519 answering key kept beside the ledger (made on
first use; the profile signs in Ed25519 only). The record inside keeps the
signature the app's own key put on it. An asker needs both public keys.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import logging
import os
import warnings
from pathlib import Path
from typing import Any, Callable

from agent_action_capsule import evidence_request as er
from agent_action_capsule.bundle import BundleBuildError, build_evidence_bundle, proof_source_from_cll
from agent_action_capsule.canonical import jcs
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ._locator import is_url
from .artifact.record import ArtifactError, NotFoundError
from .checkpoint_keys import statement_checkpoint_keys, verify_statement
from .evidence_bundle import PaddingSource, checkpoint_witnesses
from .keys import cose_keys, ledger_public_keys, signer_public_keys
from .ledger_store import store_root
from .signing import resolve_signer
from .sql_ledger_read import ProofLog, has_entry, is_sql_ledger, open_for_read

__all__ = ["answer", "answering_public_key"]

_log = logging.getLogger(__name__)


def _key_path(ledger: str, given: str | os.PathLike | None = None) -> Path:
    if given is not None:
        return Path(given)
    # Before any file is touched, and with no part of the address in the message.
    if is_url(ledger):
        raise ValueError(
            "answer() on a database ledger needs answering_key_path=: the answering key is a file, "
            "and no path is made from a URL"
        )
    # One key for every spelling of one ledger, as the signing key has.
    return Path(f"{store_root(ledger)}.answering_key.pem")


def _load_key(path: Path) -> Ed25519PrivateKey:
    if not path.exists():
        pem = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        # Written whole, then linked into place: of two first requests, one key wins.
        draft = path.with_name(f"{path.name}.{os.getpid()}.{os.urandom(8).hex()}")
        fd = os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(pem)
        try:
            os.link(draft, path)
        except FileExistsError:
            pass
        finally:
            os.unlink(draft)
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path}: the answering key must be Ed25519")
    return key


class _Signer:
    def __init__(self, key: Ed25519PrivateKey) -> None:
        self._key = key
        self.key_id = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def sign(self, body: bytes) -> tuple[str, str]:
        return self._key.sign(body).hex(), self.key_id


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def answering_public_key(ledger: str | os.PathLike, *, answering_key_path: str | os.PathLike | None = None) -> str:
    """The hex public key that signs this ledger's replies; give it to an asker.
    ``answering_key_path`` is as for :func:`answer`."""
    return _Signer(_load_key(_key_path(os.fspath(ledger), answering_key_path))).key_id


class _Store:
    """``agent_action_capsule``'s ``EvidenceStore`` over one SQL ledger, for one request."""

    def __init__(self, ledger: str, allow: Callable[[str], bool], coverage: er.Coverage | None) -> None:
        self._ledger = ledger
        self._allow = allow
        self._coverage = coverage
        self._state: Any = None  # the checkpoint the reply is resolved against and built from

    def holds_record(self, digest: str) -> bool:
        # A record that is not held and one ``allow`` turns down take the same
        # steps: ``allow``, one index lookup, nothing written to the ledger. The
        # record is read, and a checkpoint cut, only after both say yes.
        try:
            allowed = self._allow(digest) is True
        except Exception:
            # An error the asker could see would tell this id from another.
            _log.warning("capsule-evidence: allow raised; the request is refused", exc_info=True)
            allowed = False
        try:
            with open_for_read(self._ledger) as ledger:
                held = has_entry(ledger, digest)
            if not (allowed and held):
                return False
            log = ProofLog(self._ledger)
            try:
                log.get(digest)
            finally:
                log.close()
        except NotFoundError:
            return False
        except (ArtifactError, ValueError) as exc:
            if allowed:
                warnings.warn(f"capsule-evidence: record {digest} is not served: {exc}", RuntimeWarning, stacklevel=2)
            return False
        self._cover(digest)
        return True

    def _cover(self, digest: str) -> None:
        """Cut a local checkpoint when the record is past the newest one and a
        new one would answer the request. No witness is contacted; concurrent
        callers end with one checkpoint."""
        with open_for_read(self._ledger) as ledger:
            state = ledger.checkpoint_state()
            covered = state.indexed_seq if state.checkpoint is not None else 0
            count = ledger.count()
            if not self._reachable(count) or all(p.seq <= covered for p in ledger.positions_of([digest], count)):
                return
        # Only now: loading a signing key that is not there yet writes one.
        signer = resolve_signer(self._ledger)
        with open_for_read(self._ledger, keys=signer_public_keys(signer)) as ledger:
            ledger.publish_checkpoint(signer, force=True)

    def _reachable(self, count: int) -> bool:
        """Whether a checkpoint cut now over ``count`` entries meets the
        request's coverage: a refused request must not leave one behind."""
        wanted = self._coverage
        if wanted is None or wanted.expected_pin is not None:
            return False
        floor = wanted.min_freshness
        if isinstance(floor, str):
            at = er.parse_utc(floor)
            return at is not None and at <= er.parse_utc(_now())
        return floor is None or floor <= count

    def holds_correlation(self, correlation_id: str) -> bool:
        return False

    def cites_exchange(self, half_digest: str) -> bool:
        return False

    def positional_ordering(self) -> bool:
        return False

    def anchors(self) -> list[er.Anchor]:
        keys = tuple(ledger_public_keys(self._ledger))
        log = ProofLog(self._ledger, keys=keys)
        try:
            state = log.load_cll()
        finally:
            log.close()
        self._state = state
        if state.checkpoint is None:
            return []
        statement = state.checkpoint.bytes
        checked = verify_statement(statement, keys)
        if not checked.ok:
            return []
        return [er.Anchor(hashlib.sha256(statement).hexdigest(), state.indexed_seq, checked.decoded.timestamp)]

    def derivation_forms(self, derivation: str) -> None:
        return None

    def artifact(self, subject: er.Subject, derivation: str | None, resolution: er.Resolution) -> bytes:
        """The one record, with its producer signature, its proof of inclusion
        and the signed checkpoint: what ``bundle --record`` writes."""
        if subject.form != "record":
            raise er.Decline(er.REASON_POLICY_DECLINED)
        keys = tuple(ledger_public_keys(self._ledger))
        log = ProofLog(self._ledger, keys=keys)
        # The checkpoint ``anchors`` named, not a newer one cut since.
        state = self._state
        log.load_cll = lambda: state  # type: ignore[method-assign]
        try:
            options: dict[str, Any] = {}
            if cose_keys(keys):
                options["candidate_keys"] = cose_keys(keys)
            trusted = statement_checkpoint_keys(state.checkpoint.bytes, keys)
            if trusted:
                options["checkpoint_keys"] = trusted
            bundle = build_evidence_bundle(
                PaddingSource(proof_source_from_cll(log, log), log),
                root=subject.content,
                include=[],
                interval_from=None,
                carry_non_record_leaves=True,
                closure_depth=0,
                **options,
            )
            witnesses = checkpoint_witnesses(self._ledger, log, bundle["checkpoint"], keys)
            if witnesses:
                bundle["checkpoint"]["witnesses"] = witnesses
        except BundleBuildError as exc:
            # A pinned checkpoint from before the record was appended.
            raise er.Decline(er.REASON_COVERAGE_UNSATISFIABLE) from exc
        finally:
            log.close()
        return jcs(bundle)

    def force_checkpoint(self, signer: er.Signer) -> None:  # pragma: no cover
        raise AssertionError("answer() does not allow forced checkpoints")


def answer(
    request_bytes: bytes,
    *,
    ledger: str | os.PathLike,
    allow: Callable[[str], bool],
    answering_key_path: str | os.PathLike | None = None,
) -> bytes:
    """The reply octets (JSON) for one Evidence Request: the record it names,
    or a signed refusal.

    ``allow(record_digest)`` is only ever asked about a record: a later kind of
    subject will not be passed to it. It is asked about the record the request
    names and returns ``True`` when the asker, as the app's own sign-in identified them,
    may see it. It gets the id, not the record's content, and is called for
    every requested id, including ids your app never issued: return ``False``
    for those. If it raises, the request is refused the same way and the error is
    logged. It has no default. A record that is not allowed and one that is not
    held get the same refusal, after the same steps.

    Answering can write a checkpoint to the ledger: when ``allow`` said yes and
    the record is newer than the last one. No witness is contacted. A refused
    request writes nothing to the ledger.

    Replies are signed with a second Ed25519 key, not the key the records are
    signed with, kept beside the ledger as ``<ledger>.answering_key.pem`` and
    made by the first :func:`answering_public_key` call or the first record
    served. An asker can tie a refusal to the app only by getting that public
    key from the app; a refusal given before the key exists is signed with a key
    used once, which ties it to nobody.

    ``answering_key_path`` names that key's file instead. A database ledger (a
    ``mysql://`` or ``postgres://`` address with ``#name``) needs it, and cutting
    a checkpoint on one also needs ``CAPSULE_SIGNING_KEY_PATH``.

    A request it cannot read is refused, not raised on. Raises ``ValueError``
    when ``ledger`` is not a ledger ``seal()`` wrote, or is a database address
    given without ``answering_key_path``.
    """
    text = os.fspath(ledger)
    path = _key_path(text, answering_key_path)
    if not is_sql_ledger(text):
        raise ValueError(f"{text}: not a ledger seal() wrote")
    # A refused request writes nothing. Until the answering key exists nobody has
    # its public half, so a refusal is signed with a key used once and not kept.
    signer = _Signer(_load_key(path) if path.exists() else Ed25519PrivateKey.generate())
    try:
        coverage = er.parse_request(request_bytes).coverage
    except er.RequestError:
        coverage = None  # ``er.answer`` refuses it
    result = er.answer(request_bytes, store=_Store(text, allow, coverage), signer=signer)
    if isinstance(result, er.Refusal):
        return jcs(result.to_dict())
    signer = _Signer(_load_key(path))  # ``allow`` said yes: make it now if need be
    return er.sign_envelope(
        request_bytes, result.subject, result.anchor, result.body, signer=signer, issued_at=_now()
    ).encode("json")
