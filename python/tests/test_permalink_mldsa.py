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


@pytest.mark.parametrize("content", [None, "not a key"])
def test_a_key_file_that_cannot_be_read_stops_the_link(tmp_path, capsys, content):
    record = tmp_path / "record.json"
    record.write_text(json.dumps(seal({"n": 1}, action="a", operator="acme", anchor=False, ledger=tmp_path / "l.jsonl").capsule))
    public = tmp_path / "public.pem"
    if content is not None:
        public.write_text(content)
    out = tmp_path / "bundle.json"
    args = ["permalink", str(record), "--base-url", DEFAULT_BASE_URL, "--bundle-out", str(out)]
    assert cli_main([*args, "--public-key-file", str(public)]) == 1
    captured = capsys.readouterr()
    assert "--public-key-file" in captured.err and "#" not in captured.out and not out.exists()


def test_a_given_key_that_could_not_be_used_is_not_reported_missing(monkeypatch, capsys):
    """An ML-DSA signature this runtime cannot check is unchecked with the key present."""
    from types import SimpleNamespace

    from capsule_evidence.cli import _say_unkeyed_records
    from capsule_evidence.keys import thumbprints

    key = bytes(1952)
    signatures = SimpleNamespace(findings=("producer_signature_unchecked:c1",))
    monkeypatch.setattr("agent_action_capsule.bundle.verify_bundle", lambda *a, **k: SimpleNamespace(signatures=signatures))
    bundle = {"records": [{"capsule_id": "c1", "key_id": thumbprints(key)[0]}]}
    _say_unkeyed_records(bundle, [key])
    assert capsys.readouterr().err == ""
    _say_unkeyed_records(bundle, [])
    assert "no public key" in capsys.readouterr().err
