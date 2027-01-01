# SPDX-License-Identifier: Apache-2.0
"""``MeshLedgerLog`` (a mesh ledger directory as a proof source for
agent-action-capsule's Evidence Bundle producer) and ``capsule-evidence bundle``
over it and over ``ledger.jsonl``.

The mesh directories are laid out as the Mesh-LLM capsule-emit-mesh plugin
writes them: sealed capsules (with their inline ``signature``/``key_id``) and
padding leaves in ``capsules.jsonl``, signed ``mmr_checkpoint`` lines in
``checkpoints.jsonl``, with or without the ``checkpoint_cose`` statement.
"""
from __future__ import annotations

import base64
import dataclasses
import json
import secrets
import sys
from types import SimpleNamespace

import pytest
from agent_action_capsule.bundle import (
    BundleBuildError,
    build_evidence_bundle,
    proof_source_from_cll,
    verify_bundle,
)
from test_record_proof import _clean_witness_state, _stamp_count, _start_stub_ts, _wait_for  # noqa: F401

from capsule_evidence import cli, seal
from capsule_evidence.evidence_bundle import MeshLedgerError, MeshLedgerLog
from capsule_evidence.ledger import read_ledger
from capsule_evidence.signing import LocalKeypairSigner

_NO_WITNESS = "http://127.0.0.1:1"


class _MemoryLog:
    def __init__(self) -> None:
        self.n = 0

    def append(self, capsule: dict, *, consequential: bool = True):  # noqa: ARG002
        self.n += 1
        return SimpleNamespace(seq=self.n, capsule_id=capsule["capsule_id"])

    def scan(self, *a, **k):  # noqa: ARG002
        return []


class _CheckpointSigner:
    """The checkpoint layer's signer (a hex digest in, a hex signature out),
    over the node's own key, as a node signs its checkpoints."""

    def __init__(self, inner: LocalKeypairSigner) -> None:
        self._inner = inner
        self.key_id = inner.key_id

    def sign(self, digest_hex: str) -> str:
        signature_hex, _ = self._inner.sign(digest_hex.encode("ascii"))
        return signature_hex


def _padding() -> dict:
    """A canonical padding record: its four members, its id the JSON-DIGEST of the other three."""
    from capsule_evidence.store_backed_ledger import padding_record_with_nonce

    return padding_record_with_nonce(secrets.token_hex(32))


def _mesh_ledger(tmp_path, *, padding=True, cose=True, extra_after_checkpoint=False, mesh=None, repeat_first=False):
    """A mesh ledger directory: three sealed capsules (a padding leaf after
    the first unless ``padding=False``), a first checkpoint over the first two
    leaves and a second over all of them, the second extending the first.
    ``cose`` writes each checkpoint's COSE statement beside it. Returns
    (dir, key_path, capsules)."""
    from cll.checkpoint import MmrLedger, checkpoint_to_cose, emit_checkpoint

    flat = tmp_path / "flat.jsonl"
    for n, action in enumerate(("first", "second", "third")):
        extra = (mesh or {}).get(n, {})
        seal(None, action=action, operator="acme", anchor=False, ledger=flat, witness_url=_NO_WITNESS, **extra)
    capsules = read_ledger(flat)
    lines = [capsules[0], _padding(), capsules[1], capsules[2]] if padding else list(capsules)
    if repeat_first:  # a historical line written twice: one leaf each time
        lines.append(capsules[0])

    key = tmp_path / "node-key.pem"
    signer = LocalKeypairSigner(key)
    mmr = MmrLedger(_MemoryLog(), leaf_format="cll-02")
    checkpoints = []
    for n, line in enumerate(lines, 1):
        mmr.append({"capsule_id": line["capsule_id"]})
        if n in (2, len(lines)):
            prev = checkpoints[-1][0] if checkpoints else None
            cp = emit_checkpoint(mmr, _CheckpointSigner(signer), log_id="test/mesh-node", prev=prev)
            statement = checkpoint_to_cose(
                cp,
                signer,
                mmr.peak_hashes_at(cp.mmr_size),
                prev_peak_hashes=mmr.peak_hashes_at(prev.mmr_size) if prev else None,
                consistency_proof=mmr.consistency_proof(prev.mmr_size, cp.mmr_size) if prev else None,
            )
            checkpoints.append((cp, statement))
    if extra_after_checkpoint:
        seal(None, action="late", operator="acme", anchor=False, ledger=flat, witness_url=_NO_WITNESS)
        late = read_ledger(flat)[-1]
        lines.append(late)
        capsules.append(late)

    d = tmp_path / "ledger"
    d.mkdir()
    (d / "capsules.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    rows = []
    for cp, statement in checkpoints:
        row = dataclasses.asdict(cp)
        if cose:
            row["checkpoint_cose"] = statement.hex()
        rows.append(json.dumps(row, sort_keys=True) + "\n")
    (d / "checkpoints.jsonl").write_text("".join(rows))
    return d, key, capsules


def _build(log, **kwargs):
    return build_evidence_bundle(proof_source_from_cll(log, log), **kwargs)


# -- MeshLedgerLog ------------------------------------------------------------


def test_every_line_is_a_leaf_and_padding_is_never_a_record(tmp_path):
    d, _, capsules = _mesh_ledger(tmp_path)
    log = MeshLedgerLog(d)
    entries = log.scan_entries(0, 10)
    assert [e.seq for e in entries] == [1, 2, 3, 4]
    padding = entries[1].value.hex()
    with pytest.raises(Exception) as caught:
        log.get(padding)
    assert caught.value.code == "not_found"
    with pytest.raises(Exception) as caught:
        log.get(secrets.token_hex(32))
    assert caught.value.code == "not_found"

    record = log.get(capsules[1]["capsule_id"])
    stored = json.loads(record.capsule)
    assert "signature" not in stored and "key_id" not in stored
    assert record.producer_envelope == bytes.fromhex(capsules[1]["signature"])
    assert len(read_ledger(d / "capsules.jsonl")) == len(capsules), "read_ledger skips padding too"


def test_the_checkpoint_line_cose_is_used_as_is(tmp_path):
    d, _, _ = _mesh_ledger(tmp_path)
    rows = [json.loads(line) for line in (d / "checkpoints.jsonl").read_text().splitlines()]
    state = MeshLedgerLog(d).load_cll()
    assert state.checkpoint.bytes == bytes.fromhex(rows[-1]["checkpoint_cose"])
    assert state.checkpoint.indexed_seq == state.indexed_seq == 4


def test_without_cose_the_node_key_signs_the_newest_checkpoint(tmp_path):
    from capsule_evidence.checkpoint_keys import verify_statement

    d, key, capsules = _mesh_ledger(tmp_path, cose=False)
    state = MeshLedgerLog(d, signing_key=key).load_cll()
    signed = verify_statement(state.checkpoint.bytes)
    assert signed.ok and signed.decoded.mmr_size == state.checkpoint.size
    assert signed.decoded.prev_size > 0, "the newest checkpoint extends the first, and says so with a proof"

    bundle = _build(MeshLedgerLog(d, signing_key=key), root=capsules[2]["capsule_id"], interval_from=3)
    assert verify_bundle(bundle, strict=True).verdict == "VALID"


def test_without_cose_or_key_the_log_is_refused_by_name(tmp_path):
    d, _, capsules = _mesh_ledger(tmp_path, cose=False)
    with pytest.raises(MeshLedgerError, match="carries no checkpoint_cose: pass the node's signing key"):
        MeshLedgerLog(d).load_cll()


def test_the_key_must_be_the_checkpoint_key_and_is_never_created(tmp_path):
    d, _, _ = _mesh_ledger(tmp_path, cose=False)
    other = tmp_path / "other.pem"
    LocalKeypairSigner(other)
    with pytest.raises(MeshLedgerError, match="not the key that signed"):
        MeshLedgerLog(d, signing_key=other).load_cll()
    missing = tmp_path / "missing.pem"
    with pytest.raises(MeshLedgerError, match="never created"):
        MeshLedgerLog(d, signing_key=missing).load_cll()
    assert not missing.exists()


def test_no_checkpoints_means_no_checkpoint_state(tmp_path):
    d, _, capsules = _mesh_ledger(tmp_path)
    (d / "checkpoints.jsonl").unlink()
    log = MeshLedgerLog(d)
    assert log.load_cll().checkpoint is None
    with pytest.raises(BundleBuildError, match="no checkpoint"):
        _build(log, root=capsules[0]["capsule_id"], interval_from=None)


def test_a_checkpoint_whose_signature_fails_is_never_used(tmp_path):
    d, _, _ = _mesh_ledger(tmp_path)
    rows = [json.loads(line) for line in (d / "checkpoints.jsonl").read_text().splitlines()]
    for row in rows:
        row["signature"] = ("0" if row["signature"][0] != "0" else "1") + row["signature"][1:]
    (d / "checkpoints.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    with pytest.raises(MeshLedgerError, match="no checkpoint whose signature verifies"):
        MeshLedgerLog(d)


def test_a_cose_statement_that_does_not_verify_is_refused(tmp_path):
    d, _, _ = _mesh_ledger(tmp_path)
    rows = [json.loads(line) for line in (d / "checkpoints.jsonl").read_text().splitlines()]
    cose = rows[-1]["checkpoint_cose"]
    rows[-1]["checkpoint_cose"] = cose[:-2] + ("00" if cose[-2:] != "00" else "01")
    (d / "checkpoints.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    with pytest.raises(MeshLedgerError, match="checkpoint_cose does not verify"):
        MeshLedgerLog(d).load_cll()


def test_a_ledger_that_does_not_rebuild_the_root_is_corrupt(tmp_path):
    from cll.log import CorruptError

    d, _, _ = _mesh_ledger(tmp_path)
    lines = (d / "capsules.jsonl").read_text().splitlines()
    (d / "capsules.jsonl").write_text("\n".join([lines[0], lines[2], lines[1], lines[3]]) + "\n")
    with pytest.raises(CorruptError, match="do not rebuild the root"):
        MeshLedgerLog(d).load_cll()


def test_one_record_is_proven_alone_without_a_range(tmp_path):
    from cll.checkpoint import InclusionProof, verify_inclusion

    from capsule_evidence.checkpoint_keys import verify_statement

    d, _, capsules = _mesh_ledger(tmp_path)
    target = capsules[1]
    bundle = _build(MeshLedgerLog(d), root=target["capsule_id"], interval_from=None, closure_depth=0)

    assert [r["capsule_id"] for r in bundle["records"]] == [target["capsule_id"]]
    assert bundle["completeness"]["selection"] == "producer-selected"
    assert "range_proof" not in bundle["completeness_certificate"]
    assert verify_bundle(bundle, strict=True).verdict == "INCOMPLETE"

    cp = bundle["checkpoint"]
    cose = base64.urlsafe_b64decode(cp["cose"] + "=" * (-len(cp["cose"]) % 4))
    decoded = verify_statement(cose)
    assert decoded.ok and decoded.decoded.root == cp["root"] and decoded.decoded.mmr_size == cp["mmr_size"]

    member = bundle["completeness_certificate"]["memberships"][target["capsule_id"]]
    assert member["log_coordinates"]["seq"] == 3, "the padding leaf counts as a leaf"
    proof = InclusionProof(**{k: tuple(v) if isinstance(v, list) else v for k, v in member["inclusion_proof"].items()})
    assert verify_inclusion(bytes.fromhex(cp["root"]), cp["mmr_size"], 2, bytes.fromhex(target["capsule_id"]), proof, leaf_format="cll-02")


def test_a_range_over_padding_is_refused_and_one_after_it_is_valid(tmp_path):
    d, _, capsules = _mesh_ledger(tmp_path)
    log = MeshLedgerLog(d)
    with pytest.raises(BundleBuildError, match="seq 2 in the interval is not a record"):
        _build(log, root=capsules[2]["capsule_id"], interval_from=1)
    bundle = _build(log, root=capsules[2]["capsule_id"], interval_from=3)
    assert verify_bundle(bundle, strict=True).verdict == "VALID"


def test_a_record_the_checkpoint_does_not_cover_is_refused(tmp_path):
    d, _, capsules = _mesh_ledger(tmp_path, extra_after_checkpoint=True)
    with pytest.raises(BundleBuildError, match="not a leaf at or below the checkpoint"):
        _build(MeshLedgerLog(d), root=capsules[-1]["capsule_id"], interval_from=None)


def test_a_changed_proof_or_root_in_a_bundle_is_invalid(tmp_path):
    from capsule_evidence.evidence_file import check_evidence_file

    d, _, capsules = _mesh_ledger(tmp_path)
    target = capsules[1]["capsule_id"]
    bundle = _build(MeshLedgerLog(d), root=target, interval_from=None, closure_depth=0)
    assert check_evidence_file(bundle).verdict == "INCOMPLETE"

    changed = json.loads(json.dumps(bundle))
    witness = changed["completeness_certificate"]["memberships"][target]["inclusion_proof"]["witness"]
    witness[0] = ("0" if witness[0][0] != "0" else "1") + witness[0][1:]
    check = check_evidence_file(changed)
    assert check.verdict == "INVALID"
    assert next(c for c in check.checks if c.name == "per_record_membership").status == "fail"

    changed = json.loads(json.dumps(bundle))
    root = changed["completeness_certificate"]["range_root"]
    changed["completeness_certificate"]["range_root"] = ("0" if root[0] != "0" else "1") + root[1:]
    assert check_evidence_file(changed).verdict == "INVALID"


# -- capsule-evidence bundle --------------------------------------------------------


def _mesh_fields(exchange: str, server: str, requester: str) -> dict:
    """``seal()`` keywords that put Mesh-LLM's serving provenance in the
    capsule, where the plugin puts it."""
    provenance = {"exchange_id": exchange, "served_by_node_id": server, "requesting_party": requester}
    return {"extra_compute": {"x-mesh-poc-v1": {"serving_provenance": provenance}}}


def _cli(capsys, *argv):
    code = cli.main(["bundle", *map(str, argv)])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_a_scope_is_required(tmp_path, capsys):
    d, _, capsules = _mesh_ledger(tmp_path)
    out = tmp_path / "b.json"
    code, _, err = _cli(capsys, d, "-o", out)
    assert code == 1 and "exactly one scope" in err
    code, _, err = _cli(capsys, d, "--record", capsules[0]["capsule_id"], "--all", "-o", out)
    assert code == 1 and "exactly one scope" in err
    code, _, err = _cli(capsys, d, "--all", "--interval-from", "3", "-o", out)
    assert code == 1 and "apply to a scoped bundle" in err
    assert not out.exists()


def test_cli_mesh_all_is_valid_and_a_one_byte_tamper_is_invalid(tmp_path, capsys):
    from agent_action_capsule.canonical import jcs

    d, _, capsules = _mesh_ledger(tmp_path, padding=False)
    out = tmp_path / "all.json"
    code, stdout, err = _cli(capsys, d, "--all", "-o", out)
    assert code == 0, err
    assert "VALID" in stdout and "no range" not in stdout
    raw = out.read_bytes()
    bundle = json.loads(raw)
    assert jcs(bundle) == raw
    assert [r["capsule_id"] for r in bundle["records"]] == [c["capsule_id"] for c in capsules]
    assert bundle["completeness_certificate"]["first_seq"] == 1
    assert verify_bundle(bundle, strict=True).verdict == "VALID"

    target = capsules[1]["capsule_id"]
    index = raw.index(target.encode()) + 10
    tampered = raw[:index] + (b"0" if raw[index : index + 1] != b"0" else b"1") + raw[index + 1 :]
    assert verify_bundle(json.loads(tampered), strict=True).verdict == "INVALID"


def test_cli_mesh_all_over_padding_carries_the_padding_in_a_range(tmp_path, capsys):
    d, _, capsules = _mesh_ledger(tmp_path)
    out = tmp_path / "b.json"
    code, stdout, err = _cli(capsys, d, "--all", "-o", out)
    assert code == 0, err
    assert "no range" not in stdout and "VALID" in stdout and "INCOMPLETE" not in stdout
    bundle = json.loads(out.read_text())
    assert [r["capsule_id"] for r in bundle["records"]] == [c["capsule_id"] for c in capsules]
    certificate = bundle["completeness_certificate"]
    assert "range_proof" in certificate and certificate["first_seq"] == 1
    carried = certificate["non_record_leaves"]
    assert [leaf["seq"] for leaf in carried] == [2] and carried[0]["content"]["record_type"] == "padding"
    assert verify_bundle(bundle, strict=True).verdict == "VALID"


def test_cli_mesh_all_over_a_padding_leaf_that_is_not_canonical_is_refused(tmp_path, capsys, monkeypatch):
    # An arbitrary digest and a short nonce: the leaf is not what its id says, so no range may carry it.
    monkeypatch.setattr(
        sys.modules[__name__], "_padding",
        lambda: {"capsule_id": secrets.token_hex(32), "record_type": "padding", "store_nonce": secrets.token_hex(16)},
    )
    d, _, _ = _mesh_ledger(tmp_path)
    code, _, err = _cli(capsys, d, "--all", "-o", tmp_path / "b.json")
    assert code == 1 and "padding" in err


def test_cli_interval_from_after_a_padding_leaf_needs_no_padding(tmp_path, capsys):
    d, _, capsules = _mesh_ledger(tmp_path)
    out = tmp_path / "b.json"
    code, _, err = _cli(capsys, d, "--record", capsules[2]["capsule_id"], "--interval-from", "3", "-o", out)
    assert code == 0, err
    assert "non_record_leaves" not in json.loads(out.read_text())["completeness_certificate"]
    assert verify_bundle(json.loads(out.read_text()), strict=True).verdict == "VALID"


def test_cli_interval_over_padding_carries_it(tmp_path, capsys):
    d, _, capsules = _mesh_ledger(tmp_path)
    out = tmp_path / "b.json"
    code, _, err = _cli(capsys, d, "--record", capsules[2]["capsule_id"], "--interval-from", "1", "-o", out)
    assert code == 0, err
    assert verify_bundle(json.loads(out.read_text()), strict=True).verdict == "VALID"


def test_cli_sql_ledger_all_over_a_signed_padding_record_is_valid(tmp_path, capsys, monkeypatch):
    from capsule_evidence.ledger import append_to_ledger
    from capsule_evidence.signing import LocalKeypairSigner, sign_producer_envelope
    from capsule_evidence.sql_ledger import SqlLedger

    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "led"
    signer = LocalKeypairSigner(tmp_path / "led.signing_key.pem", algorithm="EdDSA")
    seal(None, action="a0", operator="acme", anchor=False, ledger=path, signer=signer)
    padding = _padding()
    padding["signature"], padding["key_id"] = sign_producer_envelope(signer, padding["capsule_id"])
    append_to_ledger(padding, path)  # the SQL ledger stores a signed padding record as a record
    seal(None, action="a1", operator="acme", anchor=False, ledger=path, signer=signer)
    with SqlLedger.open(str(path)) as ledger:
        assert ledger.publish_checkpoint(signer, force=True) is not None
    out = tmp_path / "b.json"
    code, stdout, err = _cli(capsys, path, "--all", "-o", out)
    assert code == 0, err
    bundle = json.loads(out.read_text())
    assert len(bundle["records"]) == 2  # the padding is a carried leaf, never a selected record
    assert [leaf["seq"] for leaf in bundle["completeness_certificate"]["non_record_leaves"]] == [2]
    assert "VALID" in stdout and "no range" not in stdout
    assert verify_bundle(bundle, strict=True).verdict == "VALID"


def test_cli_scopes_read_the_mesh_fields(tmp_path, capsys):
    mesh = {
        0: _mesh_fields("ex-1", "node-a", "node-b"),
        1: _mesh_fields("ex-2", "node-a", "node-c"),
        2: _mesh_fields("ex-1", "node-a", "node-b"),
    }
    d, _, capsules = _mesh_ledger(tmp_path, mesh=mesh)
    out = tmp_path / "b.json"

    code, _, err = _cli(capsys, d, "--exchange", "ex-1", "-o", out)
    assert code == 0, err
    bundle = json.loads(out.read_bytes())
    assert [r["capsule_id"] for r in bundle["records"]] == [capsules[0]["capsule_id"], capsules[2]["capsule_id"]]
    assert bundle["root"] == capsules[2]["capsule_id"]
    assert bundle["completeness"]["closure_depth"] == 0
    assert bundle["completeness"]["selection"] == "producer-selected"
    assert verify_bundle(bundle, strict=True).verdict == "INCOMPLETE"

    code, _, err = _cli(capsys, d, "--peer", "node-c", "-o", out)
    assert code == 0, err
    assert [r["capsule_id"] for r in json.loads(out.read_bytes())["records"]] == [capsules[1]["capsule_id"]]

    code, _, err = _cli(capsys, d, "--exchange", "ex-1", "--interval-from", "3", "-o", out)
    assert code == 1 and "below interval_from 3" in err

    code, _, err = _cli(capsys, d, "--peer", "node-c", "--interval-from", "3", "-o", out)
    assert code == 0, err
    bundle = json.loads(out.read_bytes())
    assert [r["capsule_id"] for r in bundle["records"]] == [capsules[1]["capsule_id"], capsules[2]["capsule_id"]]
    assert verify_bundle(bundle, strict=True).verdict == "VALID"

    code, _, err = _cli(capsys, d, "--exchange", "ex-9", "-o", out)
    assert code == 1 and "no record in scope" in err


def test_cli_time_window_and_record_scopes(tmp_path, capsys):
    d, _, capsules = _mesh_ledger(tmp_path)
    out = tmp_path / "b.json"
    code, _, err = _cli(capsys, d, "--since", capsules[1]["timestamp"], "-o", out)
    assert code == 0, err
    ids = [r["capsule_id"] for r in json.loads(out.read_bytes())["records"]]
    assert ids == [c["capsule_id"] for c in capsules if c["timestamp"] >= capsules[1]["timestamp"]]

    code, _, err = _cli(capsys, d, "--until", "2000-01-01T00:00:00Z", "-o", out)
    assert code == 1 and "no record in scope" in err

    code, _, err = _cli(capsys, d, "--record", capsules[0]["capsule_id"], "-o", out)
    assert code == 0, err
    assert [r["capsule_id"] for r in json.loads(out.read_bytes())["records"]] == [capsules[0]["capsule_id"]]


def test_cli_refuses_a_ledger_jsonl_without_a_checkpoint(tmp_path, capsys):
    flat = tmp_path / "ledger.jsonl"
    capsule = seal(None, action="only", operator="acme", anchor=False, ledger=flat, witness_url=_NO_WITNESS).capsule
    code, _, err = _cli(capsys, flat, "--record", capsule["capsule_id"], "-o", tmp_path / "b.json")
    assert code == 1 and "no checkpoint" in err


def test_cli_mesh_without_cose_needs_the_signing_key(tmp_path, capsys):
    d, key, capsules = _mesh_ledger(tmp_path, cose=False)
    out = tmp_path / "b.json"
    code, _, err = _cli(capsys, d, "--record", capsules[0]["capsule_id"], "-o", out)
    assert code == 1 and "pass the node's signing key" in err
    code, _, err = _cli(capsys, d, "--record", capsules[0]["capsule_id"], "--signing-key", key, "-o", out)
    assert code == 0, err


def test_cli_refuses_a_store_whose_manifest_is_invalid(tmp_path, capsys):
    store = tmp_path / "store"
    store.mkdir()
    (store / "manifest.json").write_text("{}")
    code, _, err = _cli(capsys, store, "--all", "-o", tmp_path / "b.json")
    assert code == 1
    assert "is not a ledger store manifest" in err


def test_cli_refuses_a_directory_that_is_not_a_mesh_ledger(tmp_path, capsys):
    code, _, err = _cli(capsys, tmp_path, "--all", "-o", tmp_path / "b.json")
    assert code == 1 and "no checkpoints.jsonl" in err


@pytest.fixture
def witnessed_ledger(tmp_path, monkeypatch):
    """A ``ledger.jsonl``: c0, c1 (confirms c0), stamp 1, c2, c3 (confirms
    c2), stamp 2 over the first five leaves."""
    url, _, stop = _start_stub_ts()
    monkeypatch.setenv("CAPSULE_WITNESS_URL", url)
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    path = tmp_path / "ledger.jsonl"

    def _seal(action, **kwargs):
        return seal(None, action=action, operator="acme", anchor=False, ledger=path, witness_url=url, **kwargs).capsule

    c0 = _seal("c0")
    c1 = _seal("c1", confirms=c0["capsule_id"])
    assert _wait_for(lambda: _stamp_count(path) >= 1)
    c2 = _seal("c2")
    c3 = _seal("c3", confirms=c2["capsule_id"])
    assert _wait_for(lambda: _stamp_count(path) >= 2)
    yield path, [c0, c1, c2, c3]
    stop()


def test_cli_flat_ledger_scopes(witnessed_ledger, tmp_path, capsys):
    path, caps = witnessed_ledger
    out = tmp_path / "b.json"

    code, stdout, err = _cli(capsys, path, "--all", "-o", out)
    assert code == 0, err
    assert "no range: seq 3 is a checkpoint-stamp leaf, not a record" in stdout
    bundle = json.loads(out.read_bytes())
    assert [r["capsule_id"] for r in bundle["records"]] == [c["capsule_id"] for c in caps]
    assert "range_proof" not in bundle["completeness_certificate"]
    assert verify_bundle(bundle, strict=True).verdict == "INCOMPLETE"

    code, stdout, err = _cli(capsys, path, "--since", caps[2]["timestamp"], "--interval-from", "4", "-o", out)
    assert code == 0, err
    assert "VALID" in stdout and "INCOMPLETE" not in stdout
    bundle = json.loads(out.read_bytes())
    assert [r["capsule_id"] for r in bundle["records"]] == [caps[2]["capsule_id"], caps[3]["capsule_id"]]

    code, _, err = _cli(capsys, path, "--record", caps[1]["capsule_id"], "--closure-depth", "1", "-o", out)
    assert code == 0, err
    bundle = json.loads(out.read_bytes())
    assert [r["capsule_id"] for r in bundle["records"]] == [caps[0]["capsule_id"], caps[1]["capsule_id"]]
    assert verify_bundle(bundle, strict=True).verdict == "INCOMPLETE"

    code, _, err = _cli(capsys, path, "--record", caps[1]["capsule_id"], "--signing-key", tmp_path / "k.pem", "-o", out)
    assert code == 1 and "--signing-key applies to a mesh ledger directory" in err


def _directory_for(url: str) -> dict:
    from _stub_receipt import TEST_TS_PUBLIC_KEY_PEM
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

    raw = load_pem_public_key(TEST_TS_PUBLIC_KEY_PEM).public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return {
        "directory_version": "1",
        "witnesses": [{"name": "stub witness", "endpoint": url, "since": "2026-01-01", "key_ids": [raw]}],
    }


def test_cli_flat_ledger_bundle_carries_the_checkpoint_witness_receipts(witnessed_ledger, tmp_path, capsys, monkeypatch):
    """`capsule-evidence bundle` keeps the witness receipts of the checkpoint it
    proves against, so the bundle verifies offline with them."""
    from capsule_evidence.witness import checkpoint_witness_states

    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    out = tmp_path / "b.json"
    code, _, err = _cli(capsys, path, "--all", "-o", out)
    assert code == 0, err
    bundle = json.loads(out.read_bytes())

    newest = checkpoint_witness_states(str(path))[-1]
    expected = [w.to_dict() for w in newest.effective_witnesses.values()]
    assert expected, "the fixture's newest checkpoint is witnessed"
    assert bundle["checkpoint"]["witnesses"] == expected

    result = verify_bundle(bundle, strict=True, witness_directory=_directory_for(url))
    assert result.witnesses.status == "pass", result.witnesses
    assert [(r.ts_url, r.status) for r in result.witness_receipts] == [(url, "pass")]


def test_bundle_witnesses_are_the_newest_checkpoints_with_its_backfills_only(witnessed_ledger, tmp_path, capsys):
    """A later backfill for another witness joins the newest checkpoint's
    receipts; receipts of the earlier checkpoint never do."""
    from _stub_receipt import build_stub_receipt_b64

    from capsule_evidence.checkpoint import WitnessRecord
    from capsule_evidence.witness import _persist_witness_backfill, checkpoint_witness_states

    path, _ = witnessed_ledger
    older, newest = checkpoint_witness_states(str(path))[-2:]
    assert older.checkpoint.mmr_size < newest.checkpoint.mmr_size
    entry_hash = "ab" * 32
    late = WitnessRecord(
        ts_url="https://late.example", entry_hash=entry_hash, receipt_b64=build_stub_receipt_b64(entry_hash),
        leaf_index=0, tree_size=1,
    )
    _persist_witness_backfill(newest.checkpoint, late, str(path))

    out = tmp_path / "b.json"
    code, _, err = _cli(capsys, path, "--all", "-o", out)
    assert code == 0, err
    carried = json.loads(out.read_bytes())["checkpoint"]["witnesses"]
    assert {w["ts_url"] for w in carried} == {*newest.effective_witnesses, "https://late.example"}
    assert len(carried) == len(newest.effective_witnesses) + 1
    older_receipts = {w.receipt_b64 for w in older.effective_witnesses.values()}
    assert not older_receipts & {w["receipt_b64"] for w in carried}


def test_cli_mesh_directory_bundle_carries_the_checkpoint_witness_receipts(tmp_path, capsys):
    from _stub_receipt import build_stub_receipt_b64

    d, _, _ = _mesh_ledger(tmp_path, padding=False)
    lines = [json.loads(x) for x in (d / "checkpoints.jsonl").read_text().splitlines() if x.strip()]
    from cll.checkpoint import CheckpointRecord

    newest = max(lines, key=lambda raw: raw["mmr_size"])
    entry_hash = __import__("hashlib").sha256(
        bytes.fromhex(CheckpointRecord.from_dict(newest).digest())
    ).hexdigest()
    witness = {
        "ts_url": "https://witness.example",
        "entry_hash": entry_hash,
        "receipt_b64": build_stub_receipt_b64(entry_hash),
        "leaf_index": 0,
        "tree_size": 1,
    }
    newest["witnesses"] = [witness]
    (d / "checkpoints.jsonl").write_text("\n".join(json.dumps(x) for x in lines) + "\n")
    out = tmp_path / "b.json"
    code, _, err = _cli(capsys, d, "--all", "-o", out)
    assert code == 0, err
    assert json.loads(out.read_bytes())["checkpoint"]["witnesses"] == [witness]


def test_cli_bundle_of_an_unwitnessed_checkpoint_has_no_witnesses_member(tmp_path, capsys):
    d, _, _ = _mesh_ledger(tmp_path, padding=False)
    out = tmp_path / "b.json"
    code, _, err = _cli(capsys, d, "--all", "-o", out)
    assert code == 0, err
    assert "witnesses" not in json.loads(out.read_bytes())["checkpoint"]


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (lambda line: line.pop("signature"), "must both be present"),
        (lambda line: line.pop("key_id"), "must both be present"),
        (lambda line: line.__setitem__("key_id", "ab" * 32), "is not the envelope's signer"),
        (lambda line: line.__setitem__("signature", ""), "must both be present|empty"),
    ],
)
def test_a_mesh_record_with_a_broken_signature_claim_is_refused(tmp_path, edit, message):
    from capsule_evidence.artifact import InvalidError
    from capsule_evidence.evidence_bundle import MeshLedgerLog

    d, _, capsules = _mesh_ledger(tmp_path, padding=False)
    lines = [json.loads(x) for x in (d / "capsules.jsonl").read_text().splitlines()]
    assert "signature" in lines[0] and "key_id" in lines[0]
    edit(lines[0])
    (d / "capsules.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    with pytest.raises(InvalidError, match=message):
        MeshLedgerLog(d).get(capsules[0]["capsule_id"])


@pytest.mark.parametrize("change", [{"timestamp": "2001-01-01T00:00:00Z"}, {"key_id": "other"}])
def test_a_checkpoint_cose_that_states_other_fields_is_refused(tmp_path, change):
    """The newest line's statement is re-signed over the same size and root
    but with another timestamp, or by another key: only that field differs."""
    from cll.checkpoint import MmrLedger, checkpoint_to_cose

    from capsule_evidence.evidence_bundle import MeshLedgerError, MeshLedgerLog

    d, key, _ = _mesh_ledger(tmp_path, padding=False)
    rows = [json.loads(x) for x in (d / "checkpoints.jsonl").read_text().splitlines()]
    newest = max(rows, key=lambda r: r["mmr_size"])
    prev = min(rows, key=lambda r: r["mmr_size"])
    mmr = MmrLedger(_MemoryLog(), leaf_format="cll-02")
    for line in (d / "capsules.jsonl").read_text().splitlines():
        mmr.append({"capsule_id": json.loads(line)["capsule_id"]})
    signer = LocalKeypairSigner(key)
    if "key_id" in change:
        signer = LocalKeypairSigner(tmp_path / "other-key.pem")
        change = {"key_id": signer.key_id}
    from cll.checkpoint import CheckpointRecord

    cp = CheckpointRecord.from_dict({k: v for k, v in newest.items() if k != "checkpoint_cose"})
    other = dataclasses.replace(cp, **change)
    newest["checkpoint_cose"] = checkpoint_to_cose(
        other,
        signer,
        mmr.peak_hashes_at(cp.mmr_size),
        prev_peak_hashes=mmr.peak_hashes_at(prev["mmr_size"]),
        consistency_proof=mmr.consistency_proof(prev["mmr_size"], cp.mmr_size),
    ).hex()
    (d / "checkpoints.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    field = next(iter(change))
    with pytest.raises(MeshLedgerError, match=f"states another checkpoint \\({field}\\)"):
        MeshLedgerLog(d).load_cll()


def test_cli_all_leaves_out_records_past_the_checkpoint(tmp_path, capsys):
    d, _, capsules = _mesh_ledger(tmp_path, padding=False, extra_after_checkpoint=True)
    out = tmp_path / "b.json"
    code, stdout, err = _cli(capsys, d, "--all", "-o", out)
    assert code == 0, err
    bundle = json.loads(out.read_text())
    assert [r["capsule_id"] for r in bundle["records"]] == [c["capsule_id"] for c in capsules[:-1]]
    assert "1 record(s) past the checkpoint left out" in stdout


def test_cli_all_over_a_repeated_leaf_drops_the_range_and_names_it(tmp_path, capsys):
    d, _, capsules = _mesh_ledger(tmp_path, padding=False, repeat_first=True)
    out = tmp_path / "b.json"
    code, stdout, err = _cli(capsys, d, "--all", "-o", out)
    assert code == 0, err
    assert "no range: seq 4 repeats an earlier leaf" in stdout
    assert "a range over a repeated leaf stays refused" in stdout and "#339" not in stdout
    bundle = json.loads(out.read_text())
    assert [r["capsule_id"] for r in bundle["records"]] == [c["capsule_id"] for c in capsules]
    assert "range_proof" not in bundle["completeness_certificate"]
    assert verify_bundle(bundle, strict=True).verdict == "INCOMPLETE"


def test_cli_all_names_a_log_whose_records_all_follow_the_checkpoint(tmp_path, capsys, monkeypatch):
    from capsule_evidence import cli as cli_mod

    d, _, _ = _mesh_ledger(tmp_path, padding=False)
    monkeypatch.setattr(cli_mod, "_records_in_scope", lambda log, args, up_to_seq=None: ([], 3, None))
    code, _, err = _cli(capsys, d, "--all", "-o", tmp_path / "b.json")
    assert code == 1 and "no record covered by the checkpoint yet" in err


def test_bundle_selection_and_proofs_read_one_checkpoint(tmp_path):
    from capsule_evidence.cli import _PinnedLog

    class Counting:
        def __init__(self, inner):
            self.inner, self.loads = inner, 0

        def load_cll(self):
            self.loads += 1
            return self.inner.load_cll()

        def scan_entries(self, after, limit):
            return self.inner.scan_entries(after, limit)

        def get(self, capsule_id):
            return self.inner.get(capsule_id)

    d, _, _ = _mesh_ledger(tmp_path, padding=False)
    counting = Counting(MeshLedgerLog(d))
    pinned = _PinnedLog(counting)
    first, second = pinned.load_cll(), pinned.load_cll()
    assert first is second and counting.loads == 1


# -- a later receipt that does not verify hides no real one (#719) ----------


def _with_later_bad_receipt(path, url, monkeypatch, tmp_path, *, drop_real=False):
    """``path``'s newest checkpoint with a fabricated receipt for ``url``
    appended after the real one, and ``CAPSULE_WITNESS_DIRECTORY`` naming the
    witness's key. Returns the real receipt's base64."""
    from capsule_evidence.checkpoint import WitnessRecord
    from capsule_evidence.witness import _persist_witness_backfill, checkpoint_witness_states

    newest = checkpoint_witness_states(str(path))[-1]
    real = newest.effective_witnesses[url].receipt_b64
    bad = WitnessRecord(ts_url=url, entry_hash="0" * 64, receipt_b64="AAAA", leaf_index=0, tree_size=1)
    _persist_witness_backfill(newest.checkpoint, bad, str(path))
    directory = tmp_path / "witnesses.json"
    directory.write_text(json.dumps(_directory_for(url)))
    monkeypatch.setenv("CAPSULE_WITNESS_DIRECTORY", str(directory))
    return real, _directory_for(url)


def test_bundle_keeps_the_real_receipt_when_a_later_one_does_not_verify(witnessed_ledger, tmp_path, capsys, monkeypatch):
    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    real, directory = _with_later_bad_receipt(path, url, monkeypatch, tmp_path)
    out = tmp_path / "b.json"
    code, _, err = _cli(capsys, path, "--all", "-o", out)
    assert code == 0, err
    bundle = json.loads(out.read_bytes())
    assert [w["receipt_b64"] for w in bundle["checkpoint"]["witnesses"]] == [real]
    result = verify_bundle(bundle, strict=True, witness_directory=directory)
    assert [(r.ts_url, r.status) for r in result.witness_receipts] == [(url, "pass")]


@pytest.fixture
def loopback_directory(monkeypatch):
    """The stub witness listens on loopback http, which the directory validator
    (the one ``--witness-directory`` and the environment variable share) refuses;
    accept it here so the fixtures' directories load the way a real https one does."""
    from capsule_evidence import witness_directory

    monkeypatch.setattr(witness_directory, "validate_directory", lambda doc: [])


def test_status_lists_the_real_receipt_and_counts_a_url_with_only_a_bad_one(
    witnessed_ledger, tmp_path, monkeypatch, loopback_directory
):
    import cll.checkpoint as checkpoint_mod

    from capsule_evidence import status as status_mod
    from capsule_evidence.witness import checkpoint_witness_states

    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    _, directory = _with_later_bad_receipt(path, url, monkeypatch, tmp_path)
    def _no_fetch(*_a, **_k):
        raise AssertionError("status fetches no witness key")

    monkeypatch.setattr(checkpoint_mod, "verify_receipt_offline", _no_fetch)
    monkeypatch.setattr(status_mod, "_fetch_witness_identity", lambda _url: {})

    for explicit in (None, directory):  # the environment's directory, then the caller's
        if explicit is not None:
            monkeypatch.delenv("CAPSULE_WITNESS_DIRECTORY")
        result = status_mod.compute_status(str(path), offline=False, witness_directory=explicit)
        assert [(w["ts_url"], w["confirmed"]) for w in result["latest_checkpoint"]["witnesses"]] == [(url, True)]
        assert result["witness_backlog"] == {url: 0}

    # A URL whose only receipt for the newest checkpoint is the bad one has no
    # receipt there: its backlog counts both checkpoints, not one.
    states = checkpoint_witness_states(str(path))
    other = "http://other.example"
    from capsule_evidence.checkpoint import WitnessRecord
    from capsule_evidence.witness import _persist_witness_backfill

    _persist_witness_backfill(
        states[-1].checkpoint,
        WitnessRecord(ts_url=other, entry_hash="0" * 64, receipt_b64="AAAA", leaf_index=0, tree_size=1),
        str(path),
    )
    row = _directory_for(other)["witnesses"][0]
    directory = dict(directory, witnesses=[*directory["witnesses"], row])
    result = status_mod.compute_status(str(path), offline=True, ts_url=[url, other], witness_directory=directory)
    assert result["witness_backlog"] == {url: 0, other: 2}


def test_a_later_bad_receipt_does_not_change_what_the_drain_resends(witnessed_ledger, tmp_path, monkeypatch):
    from capsule_evidence.witness import checkpoint_witness_backlog, checkpoint_witness_states

    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    before = [dict(s.effective_witnesses) for s in checkpoint_witness_states(str(path))]
    _with_later_bad_receipt(path, url, monkeypatch, tmp_path)
    after = [s.effective_witnesses for s in checkpoint_witness_states(str(path))]
    # Under a witness directory that holds the URL's key, the map the drain reads
    # keeps the receipt that verifies, never the fabricated later one (#642).
    assert after[-1][url].receipt_b64 != "AAAA"
    assert [list(a) for a in after] == [list(b) for b in before]
    assert checkpoint_witness_backlog(str(path), [url]) == {url: []}


# -- a fabricated receipt does not count as delivered on a file ledger (#642) --


def _forged_for_another_url(path, monkeypatch, tmp_path, *, directory="both"):
    """``path``'s newest checkpoint with only a fabricated receipt for a second
    witness. ``directory``: "both" lists both witnesses' keys, "first" only the
    real one's, "none" sets no directory, "broken" names a file that is no JSON."""
    from capsule_evidence.checkpoint import WitnessRecord
    from capsule_evidence.witness import _persist_witness_backfill, checkpoint_witness_states

    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    other = "http://other.example"
    newest = checkpoint_witness_states(str(path))[-1]
    forged = WitnessRecord(ts_url=other, entry_hash="0" * 64, receipt_b64="AAAA", leaf_index=0, tree_size=1)
    _persist_witness_backfill(newest.checkpoint, forged, str(path))
    listed = _directory_for(url)
    if directory == "both":
        listed["witnesses"].append(_directory_for(other)["witnesses"][0])
    target = tmp_path / "witnesses.json"
    if directory == "broken":
        target.write_text("not json")
    else:
        target.write_text(json.dumps(listed))
    if directory == "none":
        monkeypatch.delenv("CAPSULE_WITNESS_DIRECTORY", raising=False)
    else:
        monkeypatch.setenv("CAPSULE_WITNESS_DIRECTORY", str(target))
    return url, other


def test_a_forged_backfill_does_not_settle_the_backlog_when_the_directory_holds_the_key(
    witnessed_ledger, tmp_path, monkeypatch
):
    from capsule_evidence.witness import checkpoint_witness_backlog

    path, _ = witnessed_ledger
    url, other = _forged_for_another_url(path, monkeypatch, tmp_path)
    backlog = checkpoint_witness_backlog(str(path), [url, other])
    assert len(backlog[url]) == 0
    assert len(backlog[other]) == 2  # both checkpoints are still owed to the witness


@pytest.mark.parametrize("directory", ["none", "first"])
def test_without_a_key_for_the_url_the_ledger_writer_is_trusted(witnessed_ledger, tmp_path, monkeypatch, directory):
    from capsule_evidence.witness import checkpoint_witness_backlog

    path, _ = witnessed_ledger
    url, other = _forged_for_another_url(path, monkeypatch, tmp_path, directory=directory)
    backlog = checkpoint_witness_backlog(str(path), [url, other])
    assert len(backlog[url]) == 0
    assert len(backlog[other]) == 1  # the forged receipt stands: nothing can verify it


def test_an_unreadable_directory_keeps_the_ledger_writer_trusted_and_warns(witnessed_ledger, tmp_path, monkeypatch):
    from capsule_evidence.witness import checkpoint_witness_backlog

    path, _ = witnessed_ledger
    url, other = _forged_for_another_url(path, monkeypatch, tmp_path, directory="broken")
    with pytest.warns(RuntimeWarning, match="CAPSULE_WITNESS_DIRECTORY"):
        backlog = checkpoint_witness_backlog(str(path), [url, other])
    assert len(backlog[url]) == 0 and len(backlog[other]) == 1


def test_the_verified_view_keeps_a_receipt_that_needs_no_stored_cose_when_it_is_not_hex(witnessed_ledger, tmp_path, monkeypatch):
    from capsule_evidence.witness import checkpoint_witness_states, verified_witnesses

    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    _with_later_bad_receipt(path, url, monkeypatch, tmp_path)
    latest = checkpoint_witness_states(str(path))[-1]
    for bad in ("not hex", 42):
        state = dataclasses.replace(latest, checkpoint_cose_hex=bad)
        assert [w.receipt_b64 for w in verified_witnesses(state).values()] != ["AAAA"]
        assert len(verified_witnesses(state)) == 1
    state = dataclasses.replace(latest, checkpoint_cose_hex="not hex")
    # A key is held; the stub receipt binds to the checkpoint, not its COSE, so it stands.
    assert [w.receipt_b64 for w in verified_witnesses(state).values()] != ["AAAA"]
    assert len(verified_witnesses(state)) == 1


def test_without_a_key_the_last_receipt_stands(witnessed_ledger, tmp_path, monkeypatch):
    from capsule_evidence.witness import checkpoint_witness_states, verified_witnesses

    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    _with_later_bad_receipt(path, url, monkeypatch, tmp_path)
    monkeypatch.delenv("CAPSULE_WITNESS_DIRECTORY")
    [w] = verified_witnesses(checkpoint_witness_states(str(path))[-1]).values()
    assert w.receipt_b64 == "AAAA"


def test_a_malformed_url_in_a_backfill_does_not_stop_the_filter(witnessed_ledger, tmp_path, monkeypatch):
    from capsule_evidence.checkpoint import WitnessRecord
    from capsule_evidence.witness import checkpoint_witness_states, verified_witnesses

    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    real, _ = _with_later_bad_receipt(path, url, monkeypatch, tmp_path)
    state = checkpoint_witness_states(str(path))[-1]
    odd = WitnessRecord(ts_url=None, entry_hash="0" * 64, receipt_b64="AAAA", leaf_index=0, tree_size=1)
    state = dataclasses.replace(state, receipts=(*state.receipts, odd))
    assert {u: w.receipt_b64 for u, w in verified_witnesses(state).items()} == {url: real}


def test_status_directory_precedence(witnessed_ledger, tmp_path, monkeypatch, loopback_directory):
    """The explicit directory wins over the environment's, for the listing and the grade."""
    import cll.checkpoint as checkpoint_mod

    from capsule_evidence import status as status_mod

    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    _, directory = _with_later_bad_receipt(path, url, monkeypatch, tmp_path)
    wrong = tmp_path / "other.json"  # a directory that holds another key for this URL
    wrong.write_text(json.dumps(_directory_for(url) | {"witnesses": [dict(_directory_for(url)["witnesses"][0], key_ids=["00" * 32])]}))
    monkeypatch.setenv("CAPSULE_WITNESS_DIRECTORY", str(wrong))
    def _no_fetch(*_a, **_k):
        raise AssertionError("status fetches no witness key")

    monkeypatch.setattr(checkpoint_mod, "verify_receipt_offline", _no_fetch)
    monkeypatch.setattr(status_mod, "_fetch_witness_identity", lambda _url: {})

    explicit = status_mod.compute_status(str(path), offline=False, witness_directory=directory)
    assert [(w["ts_url"], w["confirmed"]) for w in explicit["latest_checkpoint"]["witnesses"]] == [(url, True)]
    assert explicit["latest_checkpoint"]["grade_keys"] == "witness directory"
    assert explicit["latest_checkpoint"]["grade"] == "witnessed"
    # The environment's directory alone holds no matching key: no receipt shows and none grades.
    env_only = status_mod.compute_status(str(path), offline=False)
    assert env_only["latest_checkpoint"]["witnesses"] == [] and env_only["witness_backlog"] == {url: 2}
    assert env_only["latest_checkpoint"]["grade_keys"] == "witness directory"
    assert env_only["latest_checkpoint"]["grade"] == "self-attested"


def test_a_directory_in_the_environment_grades_as_the_flag_does(witnessed_ledger, tmp_path, monkeypatch, loopback_directory):
    import cll.checkpoint as checkpoint_mod

    from capsule_evidence import status as status_mod

    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    _, directory = _with_later_bad_receipt(path, url, monkeypatch, tmp_path)  # the environment holds the right key
    monkeypatch.setattr(checkpoint_mod, "verify_receipt_offline", lambda w, **_: (True, []))
    monkeypatch.setattr(status_mod, "_fetch_witness_identity", lambda _url: {})
    env_only = status_mod.compute_status(str(path), offline=False)
    explicit = status_mod.compute_status(str(path), offline=False, witness_directory=directory)
    assert env_only["witness_backlog"] == {url: 0}
    assert env_only["latest_checkpoint"]["grade"] == explicit["latest_checkpoint"]["grade"] == "witnessed"
    assert env_only["latest_checkpoint"]["grade_keys"] == "witness directory"
    assert env_only["witness_keys"] == "witness directory"


def test_an_explicit_trust_anchor_is_not_replaced_by_the_environments_directory(
    witnessed_ledger, tmp_path, monkeypatch, loopback_directory
):
    from _stub_receipt import TEST_TS_PUBLIC_KEY_PEM

    from capsule_evidence import status as status_mod

    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    _with_later_bad_receipt(path, url, monkeypatch, tmp_path)  # the environment holds the right key
    wrong_key = TEST_TS_PUBLIC_KEY_PEM.replace(b"A", b"B", 1)
    result = status_mod.compute_status(str(path), offline=True, trust_anchor={url: wrong_key})
    assert result["latest_checkpoint"]["grade_keys"] == "trust anchor"
    assert result["latest_checkpoint"]["grade"] == "self-attested"


def test_an_empty_trust_anchor_is_not_replaced_by_the_environments_directory(
    witnessed_ledger, tmp_path, monkeypatch, loopback_directory
):
    from capsule_evidence import status as status_mod

    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    _with_later_bad_receipt(path, url, monkeypatch, tmp_path)  # the environment holds the right key
    result = status_mod.compute_status(str(path), offline=True, trust_anchor={})
    assert result["latest_checkpoint"]["grade"] == "self-attested"
    assert result["latest_checkpoint"]["grade_keys"] == "none supplied"


def test_status_cli_counts_witnessed_receipts_from_the_flag_the_variable_both_and_neither(
    witnessed_ledger, tmp_path, monkeypatch, capsys, loopback_directory
):
    """capsule-evidence#982: the variable reads as the flag does; the flag wins over it."""
    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    _with_later_bad_receipt(path, url, monkeypatch, tmp_path)
    right = tmp_path / "witnesses.json"
    wrong = tmp_path / "wrong.json"
    wrong.write_text(
        json.dumps(_directory_for(url) | {"witnesses": [dict(_directory_for(url)["witnesses"][0], key_ids=["00" * 32])]})
    )

    def counts(*extra):
        data = _status_cli(capsys, path, *extra)
        cp = data["latest_checkpoint"]
        return cp["grade"], cp["grade_keys"]

    monkeypatch.delenv("CAPSULE_WITNESS_DIRECTORY")
    assert counts() == ("self-attested", "none supplied")  # neither
    assert counts("--witness-directory", right) == ("witnessed", "witness directory")  # the flag
    monkeypatch.setenv("CAPSULE_WITNESS_DIRECTORY", str(right))
    assert counts() == ("witnessed", "witness directory")  # the variable
    monkeypatch.setenv("CAPSULE_WITNESS_DIRECTORY", str(wrong))
    assert counts("--witness-directory", right) == ("witnessed", "witness directory")  # both: the flag wins
    assert counts() == ("self-attested", "witness directory")  # the variable's key does not match


def test_status_cli_text_after_delivery_counts_the_receipts_with_the_variable(
    witnessed_ledger, tmp_path, monkeypatch, capsys, loopback_directory
):
    path, _ = witnessed_ledger
    url = __import__("os").environ["CAPSULE_WITNESS_URL"]
    _with_later_bad_receipt(path, url, monkeypatch, tmp_path)
    assert cli.main(["status", str(path), "--offline"]) == 0
    with_variable = capsys.readouterr().out
    monkeypatch.delenv("CAPSULE_WITNESS_DIRECTORY")
    assert cli.main(["status", str(path), "--offline"]) == 0
    neither = capsys.readouterr().out
    assert "none confirmed" in neither and "CAPSULE_WITNESS_DIRECTORY" in neither
    assert "none confirmed" not in with_variable and "witness signatures not checked" not in with_variable


def test_status_cli_before_delivery_names_what_to_set(tmp_path, monkeypatch, capsys):
    """No checkpoint yet and no keys: the output says what is awaited and what to set."""
    monkeypatch.delenv("CAPSULE_WITNESS_DIRECTORY", raising=False)
    path = tmp_path / "ledger.jsonl"
    seal(None, action="a", operator="acme", anchor=False, ledger=path, witness=False)
    assert cli.main(["status", str(path), "--offline"]) == 0
    out = capsys.readouterr().out
    assert "awaiting witness              1" in out
    assert "pass --witness-directory FILE or set CAPSULE_WITNESS_DIRECTORY" in out


@pytest.mark.parametrize("content", ["{}", "not json"])
def test_status_cli_refuses_a_malformed_environment_directory_as_the_flag_does(
    tmp_path, monkeypatch, capsys, content
):
    path = tmp_path / "ledger.jsonl"
    seal(None, action="a", operator="acme", anchor=False, ledger=path, witness=False)
    bad = tmp_path / "bad.json"
    bad.write_text(content)
    assert cli.main(["status", str(path), "--offline", "--witness-directory", str(bad)]) == 1
    flag_err = capsys.readouterr().err
    monkeypatch.setenv("CAPSULE_WITNESS_DIRECTORY", str(bad))
    assert cli.main(["status", str(path), "--offline"]) == 1
    env_err = capsys.readouterr().err
    assert "CAPSULE_WITNESS_DIRECTORY" in env_err and flag_err.split(": ", 1)[1] in env_err


# A hand-written line must be skipped, never crash `status` or `bundle` (#728).


def _status_cli(capsys, path, *extra) -> dict:
    code = cli.main(["status", str(path), "--offline", "--json", *map(str, extra)])
    out = capsys.readouterr()
    assert code == 0, out.err
    return json.loads(out.out)


def _append_line(path, entry: dict) -> None:
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


@pytest.mark.parametrize("bad_url", [["https://a.example"], {"u": "https://a.example"}], ids=["array", "object"])
def test_a_backfill_with_a_non_string_ts_url_is_skipped_by_status_and_bundle(witnessed_ledger, tmp_path, capsys, bad_url):
    from capsule_evidence.witness import checkpoint_witness_states

    path, _ = witnessed_ledger
    before = checkpoint_witness_states(str(path))[-1]
    from _stub_receipt import build_stub_receipt_b64

    from capsule_evidence.checkpoint import WitnessRecord
    from capsule_evidence.witness import _backfill_entry

    entry_hash = "ab" * 32
    late = WitnessRecord(
        ts_url="https://late.example", entry_hash=entry_hash, receipt_b64=build_stub_receipt_b64(entry_hash),
        leaf_index=0, tree_size=1,
    )
    entry = _backfill_entry(before.checkpoint, late)
    entry["witness"]["ts_url"] = bad_url  # the hand edit
    _append_line(path, entry)

    after = checkpoint_witness_states(str(path))[-1]
    assert set(after.effective_witnesses) == set(before.effective_witnesses)
    report = _status_cli(capsys, path)
    assert report["latest_checkpoint"]["witnesses"], "the good receipts are still reported"
    out = tmp_path / "b.json"
    code, _, err = _cli(capsys, path, "--all", "-o", out)
    assert code == 0, err
    carried = json.loads(out.read_bytes())["checkpoint"]["witnesses"]
    assert {w["ts_url"] for w in carried} == set(before.effective_witnesses)


@pytest.mark.parametrize("bad_cose", [42, ["ab"], "not hex", "abc", None], ids=["int", "list", "text", "odd-hex", "null"])
def test_a_stamp_with_a_bad_checkpoint_cose_does_not_break_status_or_bundle(witnessed_ledger, tmp_path, capsys, bad_cose):
    from capsule_evidence.ledger import CHECKPOINT_STAMP_KIND, read_ledger_entries

    path, _ = witnessed_ledger
    stamp = [e for e in read_ledger_entries(str(path)) if e.get("kind") == CHECKPOINT_STAMP_KIND][-1]
    directory = tmp_path / "directory.json"
    directory.write_text(json.dumps(_directory_for("https://witness.example")))
    before = _status_cli(capsys, path, "--witness-directory", directory)
    _append_line(path, {**stamp, "checkpoint_cose": bad_cose})

    after = _status_cli(capsys, path, "--witness-directory", directory)
    assert after == before, "a hand-written copy of a stamp changes nothing"
    out = tmp_path / "b.json"
    code, _, err = _cli(capsys, path, "--all", "-o", out)
    assert code == 0, err


@pytest.mark.parametrize("kind", ["flat", "store"])
def test_padding_of_tells_padding_from_a_record_in_a_legacy_ledger(tmp_path, monkeypatch, kind):
    from capsule_evidence import ledger_store
    from capsule_evidence.evidence_bundle import padding_of
    from capsule_evidence.ledger import append_to_ledger
    from capsule_evidence.legacy_ledger import LegacyLedger
    from capsule_evidence.signing import LocalKeypairSigner, sign_producer_envelope

    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / ("ledger.jsonl" if kind == "flat" else "capsule-ledger")
    if kind == "store":
        ledger_store.create_store(path, lines=[])
    signer = LocalKeypairSigner(tmp_path / "k.pem", algorithm="EdDSA")
    seal(None, action="a0", operator="acme", anchor=False, ledger=path, signer=signer, witness=False)
    record_id = next(e["capsule_id"] for e in read_ledger(path) if e.get("record_type") != "padding")
    padding = _padding()
    padding["signature"], padding["key_id"] = sign_producer_envelope(signer, padding["capsule_id"])
    append_to_ledger(padding, path)
    log = LegacyLedger(path)
    found = padding_of(log, padding["capsule_id"])
    assert found is not None and found["record_type"] == "padding" and found["capsule_id"] == padding["capsule_id"]
    assert padding_of(log, record_id) is None


# -- bundle --correlation (#943) ---------------------------------------------------


@pytest.fixture
def purchases(tmp_path, monkeypatch):
    """A SQL ledger of capsules a real seal() emitted: purchase P1 as two steps (action ids ``P1`` and
    ``P1/2``, the second confirming the first), purchase P10, and a checkpoint over them."""
    from capsule_evidence.signing import LocalKeypairSigner
    from capsule_evidence.sql_ledger import SqlLedger

    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "led"
    signer = LocalKeypairSigner(tmp_path / "led.signing_key.pem", algorithm="EdDSA")

    def _seal(action, **kwargs):
        return seal(None, action=action, operator="acme", anchor=False, ledger=path, signer=signer, **kwargs).capsule

    first = _seal("pay", action_id="P1")
    second = _seal("ship", action_id="P1/2", confirms=first["capsule_id"])
    other = _seal("pay", action_id="P10")
    with SqlLedger.open(str(path)) as ledger:
        assert ledger.publish_checkpoint(signer, force=True) is not None
    return path, first, second, other


def _bundled_ids(capsys, path, tmp_path, *argv):
    out = tmp_path / "corr.json"
    code, stdout, err = _cli(capsys, path, *argv, "-o", out)
    return code, stdout, err, ([r["capsule_id"] for r in json.loads(out.read_text())["records"]] if code == 0 else [])


def test_a_correlation_selects_by_the_whole_value_of_action_id(purchases, tmp_path, capsys):
    path, first, second, other = purchases
    code, _, err, ids = _bundled_ids(capsys, path, tmp_path, "--correlation", "P1")
    assert code == 0, err
    assert ids == [first["capsule_id"]]  # neither P1/2 (a prefix match) nor P10
    code, _, err, ids = _bundled_ids(capsys, path, tmp_path, "--correlation", "P1/2")
    assert code == 0, err
    assert ids == [second["capsule_id"]]


def test_a_correlation_selects_the_records_chained_to_a_parent(purchases, tmp_path, capsys):
    path, first, second, _ = purchases
    code, _, err, ids = _bundled_ids(capsys, path, tmp_path, "--correlation", first["capsule_id"])
    assert code == 0, err
    assert ids == [second["capsule_id"]]  # the child names the parent; the parent does not name itself


def test_a_correlation_that_matches_nothing_is_an_empty_scope(purchases, tmp_path, capsys):
    path, *_ = purchases
    code, _, err, _ = _bundled_ids(capsys, path, tmp_path, "--correlation", "P")
    assert code == 1 and "no record in scope" in err


def test_a_correlation_is_one_scope_among_the_exclusive_ones(purchases, tmp_path, capsys):
    path, first, *_ = purchases
    code, _, err, _ = _bundled_ids(capsys, path, tmp_path, "--correlation", "P1", "--record", first["capsule_id"])
    assert code == 1 and "exactly one scope" in err and "--correlation" in err


def test_the_correlation_members_are_four_and_a_same_named_field_elsewhere_is_not_one():
    import importlib

    from capsule_evidence.cli import _correlated
    from capsule_evidence.produce import build as build_module  # noqa: F401

    build = importlib.import_module("capsule_evidence.produce.build")
    from capsule_evidence.produce.model import Effect

    assert _correlated({"action_id": "X"}, "X") and _correlated({"decision_id": "X"}, "X")
    assert _correlated({"chain": {"parent_capsule_id": "X", "relation": "confirms"}}, "X")
    assert not _correlated({"model_attestation": {"action_id": "X"}, "chain": {"relation": "X"}}, "X")
    assert not _correlated({"action_id": ["X"]}, "X") and not _correlated({"effect": "X"}, "X")
    # The member the producer writes for a business reference (produce/build.py:368) is where it is read.
    effect = Effect(type="payment", status="dispatched", irreversibility_class="irreversible", external_ref="order-7")
    assert _correlated({"effect": build._effect_map(effect)}, "order-7")
    assert not _correlated({"effect": build._effect_map(effect)}, "order-")


def test_a_range_over_many_padding_leaves_reads_the_leaves_once():
    from capsule_evidence.evidence_bundle import PaddingSource

    class Source:
        calls = 0

        def leaves(self):
            Source.calls += 1
            return [bytes([i]) * 32 for i in range(1, 41)]

        def record(self, capsule_id):
            return None

    class Log:
        def padding_content(self, capsule_id):
            return {"capsule_id": capsule_id}

    source = PaddingSource(Source(), Log())
    assert all(source.leaf_content(seq) for seq in range(1, 41))
    assert Source.calls == 1
    assert source.leaf_content(0) is None and source.leaf_content(41) is None


def test_a_correlation_selects_every_step_of_one_decision_id_with_or_without_an_effect(tmp_path, monkeypatch, capsys):
    from capsule_evidence.sql_ledger import SqlLedger

    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "led"
    signer = LocalKeypairSigner(tmp_path / "led.signing_key.pem", algorithm="EdDSA")

    def _seal(action_id, **kwargs):
        return seal(None, action="step", operator="acme", anchor=False, ledger=path, signer=signer, action_id=action_id, **kwargs).capsule

    quote = _seal("q-1", decision_id="D-1")  # no effect
    pay = _seal("q-2", decision_id="D-1", effect={"type": "payment", "status": "planned", "irreversibility_class": "two_way"})
    ship = _seal("q-3", decision_id="D-1")
    other = _seal("q-4", decision_id="D-10")
    _seal("q-5")
    with SqlLedger.open(str(path)) as ledger:
        assert ledger.publish_checkpoint(signer, force=True) is not None
    code, _, err, ids = _bundled_ids(capsys, path, tmp_path, "--correlation", "D-1")
    assert code == 0, err
    assert sorted(ids) == sorted([quote["capsule_id"], pay["capsule_id"], ship["capsule_id"]])
    assert other["capsule_id"] not in ids  # D-10 is not a prefix match


def test_cli_a_picked_range_never_fails_an_export_over_bad_padding(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(
        sys.modules[__name__], "_padding",
        lambda: {"capsule_id": secrets.token_hex(32), "record_type": "padding", "store_nonce": secrets.token_hex(16)},
    )
    d, _, capsules = _mesh_ledger(tmp_path)
    out = tmp_path / "b.json"
    wanted = [c["capsule_id"] for c in capsules]
    code, _, err = _cli(capsys, d, "--since", "2000-01-01T00:00:00Z", "-o", out)
    assert code == 0, err
    bundle = json.loads(out.read_text())
    assert sorted(r["capsule_id"] for r in bundle["records"]) == sorted(wanted)
    assert "range_proof" not in bundle.get("completeness_certificate", {})


def test_cli_a_line_past_the_checkpoint_cannot_turn_a_record_into_padding(tmp_path, capsys):
    d, _, capsules = _mesh_ledger(tmp_path, padding=False)
    ledger_file = next(p for p in d.iterdir() if p.name.endswith(".jsonl") and p.name != "checkpoints.jsonl")
    with ledger_file.open("a") as out_file:
        out_file.write(json.dumps({"capsule_id": capsules[2]["capsule_id"], "record_type": "padding"}) + "\n")
    out = tmp_path / "b.json"
    code, stdout, err = _cli(capsys, d, "--record", capsules[1]["capsule_id"], "-o", out)
    assert code == 0, err
    assert [r["capsule_id"] for r in json.loads(out.read_text())["records"]] == [capsules[1]["capsule_id"]]
    assert "with it 1 record(s) you did not select" in stdout


def test_cli_closure_depth_picks_no_range(tmp_path, capsys):
    d, _, capsules = _mesh_ledger(tmp_path)
    out = tmp_path / "b.json"
    code, stdout, err = _cli(capsys, d, "--record", capsules[2]["capsule_id"], "--closure-depth", "1", "-o", out)
    assert code == 0, err
    assert "did not select" not in stdout
    assert "range_proof" not in json.loads(out.read_text()).get("completeness_certificate", {})
