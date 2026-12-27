# SPDX-License-Identifier: Apache-2.0
"""`permalink` over ML-DSA records: the file carries the key the record names
when the caller gives it (capsule-evidence#1388)."""
from __future__ import annotations

import json

import pytest
from agent_action_capsule.bundle import decode_fragment, verify_bundle

from capsule_evidence import seal, signing
from capsule_evidence.cli import main as cli_main

DEFAULT_BASE_URL = "https://verify.example"


@pytest.mark.parametrize("algorithm", ["ML-DSA-65", "ML-DSA-87"])
def test_an_ml_dsa_records_bundle_carries_the_key_it_names(tmp_path, capsys, algorithm):
    """capsule-evidence#1388: with --public-key-file the file is enough to check the signature."""
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    pytest.importorskip("agent_action_capsule.record_keys")
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    signer = signing.LocalKeypairSigner(str(tmp_path / "key"), algorithm=algorithm)
    capsule = seal(
        {"n": 1}, action="a", operator="acme", anchor=False, ledger=tmp_path / "l.jsonl", signer=signer
    ).capsule
    record = tmp_path / "record.json"
    record.write_text(json.dumps(capsule))
    kind = {"ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}[algorithm]
    public = tmp_path / "public.pem"
    public.write_bytes(
        kind.from_public_bytes(signer.public_key).public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )

    out = tmp_path / "bundle.json"
    args = ["permalink", str(record), "--base-url", DEFAULT_BASE_URL, "--bundle-out", str(out)]
    assert cli_main([*args, "--public-key-file", str(public)]) == 0
    captured = capsys.readouterr()
    assert "no public key" not in captured.err
    bundle = json.loads(out.read_text())
    assert decode_fragment(captured.out.strip().splitlines()[-1].split("#", 1)[1]) == bundle
    signatures = _signatures(bundle)  # no key given
    assert signatures.status == "pass", signatures

    assert cli_main(args) == 0
    err = capsys.readouterr().err
    assert "no public key" in err and "--public-key-file" in err
    assert _signatures(json.loads(out.read_text())).status != "pass"


def test_an_ed25519_record_needs_no_key_and_is_not_told_it_does(tmp_path, capsys):
    record = tmp_path / "record.json"
    record.write_text(json.dumps(seal({"n": 1}, action="a", operator="acme", anchor=False, ledger=tmp_path / "l.jsonl").capsule))
    assert cli_main(["permalink", str(record), "--base-url", DEFAULT_BASE_URL]) == 0
    assert "no public key" not in capsys.readouterr().err


def _signatures(bundle):
    return verify_bundle(bundle, strict=True).signatures
