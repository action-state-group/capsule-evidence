# SPDX-License-Identifier: Apache-2.0
"""A Receipt with COSE alg -19 (Ed25519, RFC 9864) from the public witness.

The witness runs capsule-anchor v0.3.0 since 2026-12-17, which signs Receipts
under alg -19 instead of -8 (capsule-evidence#980). The fixture is a REAL
Receipt captured from ``https://witness.agentactioncapsule.org`` for one
checkpoint of a throwaway log, with that checkpoint's fields. It must verify
under the key the repository's ``witnesses.json`` lists for the witness, and
an alg -8 Receipt must keep verifying. The check lives in
agent-action-capsule's ``witness.verify_receipt``, which accepts -19 from
0.24.0 on (agent-action-capsule#995).
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import cbor2
from _stub_receipt import TEST_TS_PUBLIC_KEY_PEM, build_stub_receipt_b64
from cll.checkpoint import WitnessRecord
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

from capsule_evidence import witness_bindings as wb

_FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "witness_receipt_alg19.json").read_text("utf-8"))
_ROOT_DIRECTORY = json.loads((Path(__file__).resolve().parents[2] / "witnesses.json").read_text("utf-8"))
_URL = "https://witness.agentactioncapsule.org"


def _checkpoint():
    return SimpleNamespace(**_FIXTURE["checkpoint"])


def _record(receipt_b64=None):
    rec = dict(_FIXTURE["record"])
    if receipt_b64 is not None:
        rec["receipt_b64"] = receipt_b64
    return WitnessRecord.from_dict(rec)


def _directory_with(public_key_pem: bytes) -> dict:
    der = load_pem_public_key(public_key_pem).public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return {
        "directory_version": "1",
        "witnesses": [
            {
                "name": "witness.agentactioncapsule.org",
                "endpoint": _URL,
                "binding": "cll",
                "key_ids": [hashlib.sha256(der).hexdigest()],
                "public_keys": [base64.b64encode(der).decode()],
            }
        ],
    }


def _alg(receipt_b64: str) -> int:
    receipt = cbor2.loads(base64.b64decode(receipt_b64))
    return cbor2.loads(receipt.value[0])[1]


def test_the_fixture_is_an_alg_19_receipt():
    assert _alg(_FIXTURE["record"]["receipt_b64"]) == -19


def test_a_real_alg_19_receipt_verifies_under_the_directory_key():
    result = wb.verify_witnesses(_checkpoint(), [_record()], directory=_ROOT_DIRECTORY)
    assert result.counted, result.summary()
    assert [v.verified for v in result.receipts] == [True]


def test_an_alg_19_receipt_does_not_verify_under_another_key():
    result = wb.verify_witnesses(
        _checkpoint(), [_record()], directory=_directory_with(TEST_TS_PUBLIC_KEY_PEM)
    )
    assert not result.counted


def test_an_alg_8_receipt_still_verifies():
    receipt_b64 = build_stub_receipt_b64(_FIXTURE["record"]["entry_hash"])
    assert _alg(receipt_b64) == -8
    result = wb.verify_witnesses(
        _checkpoint(), [_record(receipt_b64)], directory=_directory_with(TEST_TS_PUBLIC_KEY_PEM)
    )
    assert result.counted, result.summary()
