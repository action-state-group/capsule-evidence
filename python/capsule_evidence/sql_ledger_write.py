# SPDX-License-Identifier: Apache-2.0
"""Writing a ledger line to a SQL ledger: the line becomes one record in the
class its content supports (``docs/ledger.md``), so that a reader rebuilds the
same line."""
from __future__ import annotations

import contextvars
import json
import os
import warnings
from collections.abc import Callable, Iterable
from typing import TypeVar

from ._locator import is_url
from .artifact.record import (
    CAPSULE,
    ENTRY,
    OPT_IN_CLASSES,
    PRESENT,
    PRODUCER_KEY,
    UNSIGNED_CAPSULE,
    Artifact,
    ArtifactError,
    Record,
    producer_keys,
    valid_id,
    verify,
)
from .keys import checked_keys, failure_detail, verify_producer
from .sql_ledger import Appended, Moved

T = TypeVar("T")

__all__ = ["at_next_position", "record_for", "write"]


def record_for(line: dict, *, keys: Iterable[bytes] = ()) -> Record:
    """``capsule`` for a signed capsule the store authenticates and
    ``unsigned_capsule`` for one that claims no signature; ``entry``, the line
    as it is, for bookkeeping and for anything else, with a warning when the
    line is not bookkeeping. A line whose producer signature is a COSE_Sign1
    that does not verify is refused (design section 3, rule 3). ``keys`` are
    public keys that resolve an ML-DSA signature; its record carries the key."""
    from .ledger import NON_CAPSULE_KINDS
    from .legacy_ledger import _line_form
    from .sql_ledger_read import line_of

    capsule_id = line.get("capsule_id")
    if not valid_id(capsule_id):
        raise ArtifactError("a ledger line needs a 64-hex capsule_id")
    keys = checked_keys(keys)
    whole = Record(capsule_id, _line_form(line).encode("ascii"), b"", record_class=ENTRY)
    signed = "signature" in line or "key_id" in line
    envelope, producer = _envelope(line, keys) if signed else (None, ())
    if line.get("kind") in NON_CAPSULE_KINDS:
        return whole
    if signed and envelope is None:
        return _held_as_entry(whole, "its signature members do not decode as a COSE_Sign1")
    body = {k: v for k, v in line.items() if k not in ("signature", "key_id")}
    try:
        if signed:
            record = Record(capsule_id, _line_form(body).encode("ascii"), envelope, record_class=CAPSULE)
            record.artifacts = [Artifact(name=PRODUCER_KEY, state=PRESENT, content=key) for key in producer]
        else:
            record = Record(capsule_id, whole.capsule, b"", record_class=UNSIGNED_CAPSULE)
        resolution = [*keys, *producer]
        verify(record, [], admit=OPT_IN_CLASSES, any_signer=True, keys=resolution)
        rebuilt = line_of(record.record_class, record.capsule, record.producer_envelope, resolution)
        if json.loads(rebuilt) != line:
            return _held_as_entry(whole, "a reader would not rebuild it as written")
    except (ArtifactError, ValueError, TypeError, KeyError) as exc:
        return _held_as_entry(whole, f"it fails the Capsule checks ({exc})")
    return record


def _is_sign1(data: bytes) -> bool:
    """Whether ``data`` is a COSE_Sign1 by its outer structure (tag 18 over four
    elements, byte-string protected header and signature). The structure alone
    decides this: a header or value the producer-envelope profile rejects is a
    failed verification of a COSE_Sign1, not evidence that it is not one."""
    import cbor2

    try:
        outer = cbor2.loads(data)
        value = outer.value
        if outer.tag != 18 or not isinstance(value, (list, tuple)) or len(value) != 4:
            return False
        return isinstance(value[0], bytes) and isinstance(value[3], bytes)
    except Exception:  # parser boundary: anything else is not a COSE_Sign1
        return False


def _envelope(line: dict, keys: tuple[bytes, ...]) -> tuple[bytes | None, tuple[bytes, ...]]:
    """The producer envelope when the signature members decode as a COSE_Sign1,
    else ``None`` (a custom ``Signer``'s output, accepted today), with the
    ML-DSA public key that verified it, if any. A COSE_Sign1 that does not
    verify is refused, one whose ML-DSA key was not supplied included."""
    try:
        envelope = bytes.fromhex(line["signature"])
    except (KeyError, ValueError, TypeError):
        return None, ()
    if not _is_sign1(envelope):
        return None, ()
    result = verify_producer(line["capsule_id"], envelope, keys)
    if not result.ok:
        detail = failure_detail(result)
        if "envelope_key_unresolved" in detail:
            detail += (
                " (pass the producer's public key in keys=; `ledger import` reads it from the "
                ".signing_key.pub.pem file beside the old ledger, next to its .signing_key.pem)"
            )
        raise ArtifactError("the producer signature does not verify: " + detail)
    if getattr(result, "alg", -8) == -8:  # Ed25519: the envelope carries its key
        return envelope, ()
    return envelope, (bytes(result.public_key),)


def _held_as_entry(whole: Record, why: str) -> Record:
    warnings.warn(
        f"ledger line {whole.capsule_id} is held as an entry, as written: {why}",
        stacklevel=3,
    )
    return whole


def write(locator: str | os.PathLike, line: dict, *, keys: Iterable[bytes] = ()) -> Appended:
    """Appends ``line`` to the SQL ledger at ``locator``, which already exists.
    The identical line again is not written; another line under the id is
    ``ConflictError``. ``keys`` as :func:`record_for` takes them."""
    from .sql_ledger_read import open_for_read

    keys = tuple(keys)
    record = _readable(record_for(line, keys=keys), keys)
    expected = _only_at.get()
    at = None
    if expected is not None and expected[0] == _spelled(locator):
        if not expected[2](line):
            # A signer that writes here would take the position the reading
            # decided on, every time it signs.
            raise OSError("nothing else is written to a ledger between a hold's reading and its record")
        at = expected[1]
    with open_for_read(locator, keys=keys) as ledger:  # provisions nothing
        appended = ledger.append(record, at=at)
    if at is not None:
        _only_at.set(None)  # the deciding record is in: what follows is free
    return appended


def _spelled(locator: str | os.PathLike) -> str:
    """One spelling per ledger: ``./ledger/`` is ``ledger``."""
    return os.fspath(locator) if is_url(locator) else os.path.realpath(locator)


#: The ledger and position the next append of this context must take.
_only_at: contextvars.ContextVar[tuple[str, int, Callable[[dict], bool]] | None] = contextvars.ContextVar("only_at", default=None)


def at_next_position(
    locator: str | os.PathLike, work: Callable[[], T], decides: Callable[[dict], bool],
) -> T:
    """Runs ``work``, which reads the ledger, decides and appends one record
    (the line ``decides`` picks out),
    so that the record lands only right after what was read: when another
    record lands first the append writes nothing and ``work`` runs again.
    A ledger that is not a SQL ledger runs ``work`` once, under its lock."""
    from .sql_ledger_read import is_sql_ledger, open_for_read

    if not (is_url(locator) or is_sql_ledger(locator)):
        return work()
    for _ in range(_TRIES):
        with open_for_read(locator) as ledger:
            position = ledger.count() + 1
        token = _only_at.set((_spelled(locator), position, decides))
        try:
            return work()
        except Moved:
            continue
        finally:
            _only_at.reset(token)
    raise OSError(f"the ledger moved under each of {_TRIES} attempts; nothing is written")


_TRIES = 50

def _readable(record: Record, keys: tuple = ()) -> Record:
    """``record``, unless a reader would report its position as unreadable
    (a malformed checkpoint stamp or witness backfill, a ``NaN``)."""
    from .sql_ledger_read import Row, decode_row, line_of

    raw = line_of(record.record_class, record.capsule, record.producer_envelope, producer_keys(record))
    if decode_row(Row(1, record.capsule_id, record, raw, keys)) is None:
        raise ArtifactError("this line would not read back from a SQL ledger")
    return record
