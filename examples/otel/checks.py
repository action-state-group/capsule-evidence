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


def expected_effect_spans() -> tuple[list[str], str]:
    """The agent's spans that the installed capsule-emit seals as effects,
    with the reason, for options 1 and 2.

    ``claims.decide`` is a model call (``gen_ai.operation.name = chat``).
    capsule-emit main classifies a model call that names no tool as an
    observation and seals nothing for it (capsule-emit#516); the latest
    release, 0.18.0, has no such rule, so its fail-safe default seals it as an
    effect. The installed version says which rule it has by whether it
    defines ``GENAI_INFERENCE_OPERATIONS``. ``payments.pay`` is a write in
    both; ``policy.lookup`` is a read in both.
    """
    from capsule_emit.otel import signal

    if hasattr(signal, "GENAI_INFERENCE_OPERATIONS"):
        return ["payments.pay"], "claims.decide is a model call, an observation: not sealed"
    return ["claims.decide", "payments.pay"], (
        "claims.decide carries no read or write signal this capsule-emit knows, "
        "so the fail-safe default seals it as an effect"
    )


def sha256_hex(text: str) -> str:
    """SHA-256 of *text* as UTF-8, the digest the otel block uses for ids."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
