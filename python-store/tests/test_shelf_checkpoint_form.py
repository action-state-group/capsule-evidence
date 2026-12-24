# SPDX-License-Identifier: Apache-2.0
"""The runner of a shelf log in the older format writes -01 checkpoints and no other runner is changed by it (#977)."""
from __future__ import annotations

import hashlib

import cbor2
from cll.checkpoint import runner as cll_runner
from cll.checkpoint.emit import CheckpointRecord

from capsule_evidence_store import shelf
from capsule_evidence_store.signer import Ed25519Signer

PEAK = hashlib.sha256(b"one leaf").digest()


class _Recorder:
    """A runner signer of another kind: keeps the claims it is asked to sign."""

    key_id = "k"

    def sign_cose_statement(self, payload: bytes, *, content_type: str, issuer: str, subject: str) -> bytes:
        self.claims = cbor2.loads(payload)
        return b"statement"


def _record(key_id: str) -> CheckpointRecord:
    return CheckpointRecord(v=1, kind="mmr_checkpoint", log_id="log", mmr_size=1, root=PEAK.hex(), prev_size=0,
                            prev_root="", key_id=key_id, timestamp="2026-12-18T00:00:00Z", signature="")


def test_only_a_log_in_the_older_format_gets_the_01_commitment():
    seen = {}

    class Capture(shelf._RunnerSigner):
        def sign_cose_statement(self, payload, **kwargs):
            seen["shelf"] = cbor2.loads(payload)
            return b"statement"

    key = Ed25519Signer(hashlib.sha256(b"key").digest())
    new = Capture(key, older_format=False)
    cll_runner.checkpoint_to_cose(_record(new.key_id), new, [PEAK])
    assert seen["shelf"]["commitment"] == PEAK
    mine = Capture(key, older_format=True)
    cll_runner.checkpoint_to_cose(_record(mine.key_id), mine, [PEAK])
    other = _Recorder()
    cll_runner.checkpoint_to_cose(_record("k"), other, [PEAK])
    assert seen["shelf"]["commitment"] == cbor2.dumps([PEAK])  # -01: a CBOR array of the peaks
    assert other.claims["commitment"] == PEAK  # -04: the peaks concatenated
