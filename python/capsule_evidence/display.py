# SPDX-License-Identifier: Apache-2.0
"""The one-word outcome label the ledger views show for a capsule.

``disposition.verdict_class`` when the capsule carries one. Adjudications and
log entries carry none (the registry has no value for either). An adjudication,
and a log entry of an earlier release, has the ``disposition.decision``
``"accept"``, which would misstate it; a log entry has no ``disposition``. Both
are labelled by record type instead:

- an adjudication shows the verdict it records
  (``compute_attestation.adjudication.verdict``: ``corroborated``,
  ``inconclusive`` or ``contradicted:<owner_id>``), or ``"adjudication"``
  if that is missing;
- a log entry (``compute_attestation.log_digest``, see ``capsule_emit.log``)
  shows ``"logged"``. That is a display label only; it is never written to a
  capsule.

Any other capsule without a verdict_class falls back to its decision.

An action that ran although the decision was ``"reject"`` shows both facts, as
``"executed, policy refused"``.
"""
from __future__ import annotations

from typing import Any

from .adjudication import is_adjudication

__all__ = ["verdict_label"]

ADJUDICATION_LABEL = "adjudication"
LOG_ENTRY_LABEL = "logged"

#: The verdict classes of an action that ran.
_RAN = ("executed", "errored")


_SCALARS = {
    "effect": ("status", "type"),
    "disposition": ("decision", "verdict_class"),
    "chain": ("relation", "parent_capsule_id"),
}
_BLOCKS = ("effect", "disposition", "chain", "model_attestation", "assurance")


def typed_view(capsule: dict[str, Any]) -> dict[str, Any]:
    """The capsule with each block a reader opens as an object read as one: a
    ledger line may hold anything there (a changed record), and a reader that
    prints it with its failure line must not stop on the field's type."""
    view = dict(capsule)
    for key in _BLOCKS:
        if not isinstance(view.get(key), dict):
            view[key] = {}
    # The scalars a reader looks up, compares or cuts are text or absent.
    for key, names in _SCALARS.items():
        block = dict(view[key])
        for name in names:
            value = block.get(name)
            if value is not None and not isinstance(value, str):
                block[name] = repr(value)
        view[key] = block
    attestation = dict(view["model_attestation"])
    if not isinstance(attestation.get("compute_attestation"), dict):
        attestation["compute_attestation"] = {}
    view["model_attestation"] = attestation
    return view


def _compute(capsule: dict[str, Any]) -> dict[str, Any]:
    compute = (capsule.get("model_attestation") or {}).get("compute_attestation")
    return compute if isinstance(compute, dict) else {}


def _one_line(text: str) -> str:
    """The label as one line: an adjudication's verdict carries a caller's owner
    id, and a newline or control character would break a row or summary line."""
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def verdict_label(capsule: dict[str, Any], default: str = "") -> str:
    disposition = capsule.get("disposition") or {}
    if disposition.get("verdict_class"):
        verdict = disposition["verdict_class"]
        if verdict in _RAN and disposition.get("decision") == "reject":
            approver = disposition.get("approver")
            who = f"{approver} " if approver in ("policy", "human", "counterparty") else ""
            return f"{verdict}, {who}refused"
        return verdict
    compute = _compute(capsule)
    if is_adjudication(capsule):
        block = compute.get("adjudication")
        verdict = block.get("verdict") if isinstance(block, dict) else None
        label = _one_line(verdict) if isinstance(verdict, str) else ""
        return label or ADJUDICATION_LABEL
    if "log_digest" in compute:
        return LOG_ENTRY_LABEL
    return disposition.get("decision") or default
