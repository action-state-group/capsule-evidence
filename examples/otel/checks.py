# SPDX-License-Identifier: Apache-2.0
"""The checks every quickstart ends with.

``check_record`` runs the two checks a reader can repeat on any record:

- ``verify_capsule``: the record is well formed and its ``capsule_id`` is the
  digest of its content, so no field changed after sealing;
- ``verify_capsule_signature``: the holder of the signing key named by
  ``key_id`` signed that ``capsule_id``. Who holds the key is not part of
  the record.

``require`` stops the run with a message when a check fails. It is used
instead of ``assert``, which ``python -O`` removes.
"""
from __future__ import annotations

import hashlib
from typing import Any

from capsule_emit.signing import verify_capsule_signature
from capsule_emit.verification import verify_capsule


class CheckFailed(SystemExit):
    """A quickstart check failed; the run exits non-zero with the reason."""


def require(ok: Any, what: str) -> None:
    if not ok:
        raise CheckFailed(f"check failed: {what}")


def check_record(record: dict[str, Any], label: str) -> None:
    result = verify_capsule(record)
    require(result.ok, f"{label}: verify_capsule: {[f.detail for f in result.findings]}")
    require(verify_capsule_signature(record), f"{label}: the signature does not verify")


def sha256_hex(text: str) -> str:
    """SHA-256 of *text* as UTF-8, the digest the otel block uses for ids."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
