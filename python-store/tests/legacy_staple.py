"""The ``history_card/1`` and ``standard_history/1`` staples a book no longer
builds, built as the releases that issued them did, so reading them stays
tested."""

from __future__ import annotations

import os

import capsule_evidence_store as eb


def legacy_staple(b: eb.Book, derivation: str) -> eb.Staple:
    standard = derivation == eb.DERIVATION_STANDARD_HISTORY
    request = eb.Message(eb.encode_request(eb.EvidenceRequest(
        eb.Subject("full_history" if standard else "checkpoints"),
        eb.Coverage(expected_pin=b.checkpoint().anchor_digest), derivation=derivation,
        nonce=os.urandom(16).hex(), profile=eb.PROFILE)), eb.MEDIA_TYPE_JSON)
    # The holder answers itself: standard_history/1 is answered only to an
    # authenticated requester. ``own`` skips the limiter, which is for askers.
    options = eb.RespondOptions(authenticated_requester=b.key_id) if standard else eb.RespondOptions()
    reply, _ = b._respond(request, options, own=True)
    if reply.envelope is None:
        raise eb.InvalidError(f"the book refused its own {derivation} request")
    return eb.Staple(request, reply)
