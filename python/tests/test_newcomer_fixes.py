"""What a first-time user is told: #1286, #1384, #1385, #1387."""

from __future__ import annotations

import importlib
import json
import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import capsule_evidence as ce
from capsule_evidence.adapters.hermes import HermesCapsuleEmitter
from capsule_evidence.cli import main


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "capsule-ledger"
    emitter = HermesCapsuleEmitter(operator="o", developer="d", ledger=str(path), witness=False)
    emitter.after_tool("t", {"a": 1}, {"b": 2})
    return path


def _run(argv, capsys):
    try:
        code = main(argv)
    except SystemExit as exc:
        code = exc.code
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def test_bundle_without_a_checkpoint_says_how_to_cut_one(ledger, tmp_path, capsys):
    code, text = _run(["bundle", str(ledger), "--all", "-o", str(tmp_path / "b.json")], capsys)
    assert code == 1
    assert "CAPSULE_WITNESS_URL" in text and "capsule_evidence.push" in text


@pytest.mark.default_algorithm
def test_unchecked_checkpoint_is_not_reported_as_missing(ledger, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    ce.push(ledger)
    out = tmp_path / "b.json"
    assert _run(["bundle", str(ledger), "--all", "-o", str(out)], capsys)[0] == 0
    _, text = _run(["verify", "--bundle", str(out)], capsys)
    assert "the checkpoint is signed but was not checked" in text
    assert "carries no signed checkpoint" not in text and "no signed checkpoint:" not in text


def test_a_changed_record_is_named(ledger, capsys):
    db = sqlite3.connect(ledger / "ledger.db")
    capsule_id, body = db.execute("select capsule_id, capsule_bytes from capsule_store_capsules").fetchone()
    db.execute("update capsule_store_capsules set capsule_bytes=?", (bytes(body).replace(b'"o"', b'"p"'),))
    db.commit()
    db.close()
    code, text = _run(["verify", "--store", str(ledger)], capsys)
    assert code != 0 and f"record {capsule_id}" in text


@pytest.mark.parametrize("as_json", [False, True])
def test_a_changed_record_in_a_bundle_names_the_finding(ledger, tmp_path, capsys, monkeypatch, as_json):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    ce.push(ledger)
    out = tmp_path / "b.json"
    assert _run(["bundle", str(ledger), "--all", "-o", str(out)], capsys)[0] == 0
    bundle = json.loads(out.read_text())
    bundle["records"][0]["developer"] += "-edited"
    out.write_text(json.dumps(bundle))
    code = main(["verify", "--bundle", str(out), *(["--json"] if as_json else [])])
    printed = capsys.readouterr().out
    result = json.loads(printed if as_json else printed.splitlines()[-1])
    assert code == 1
    assert result["requirement"] == "check_failed"
    assert result["reason"] == "The check failed: this file does not match what was signed or logged."
    assert "record_identity_invalid" in result["error"]
    assert result["status"] == "INVALID" and "error_class" not in result


@pytest.mark.default_algorithm
@pytest.mark.parametrize(
    "content, key, requirement, reason",
    [
        ("{", False, "input", "The file could not be read."),
        (None, False, "input", "The file could not be read."),
        ('{"bundle_kind": "x"}', False, "input", "This is not an evidence file the check can read."),
        ("good", False, "key_needed", "No public key was given to check this file's signatures."),
        ("good", True, "key_needed", "The public key given is not the one this file names (key id "),
    ],
)
def test_a_bundle_that_was_not_changed_is_not_called_changed(
    ledger, tmp_path, capsys, monkeypatch, content, key, requirement, reason
):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    ce.push(ledger)
    out = tmp_path / "b.json"
    extra = []
    if content == "good":
        assert _run(["bundle", str(ledger), "--all", "-o", str(out)], capsys)[0] == 0
        extra = ["--require-signature"]
        if key:
            other = Ed25519PrivateKey.generate().public_key()
            pem = tmp_path / "other.pem"
            pem.write_bytes(other.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
            extra += ["--public-key-file", str(pem)]
    elif content is not None:
        out.write_text(content)
    assert main(["verify", "--bundle", str(out), *extra]) == 1
    result = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert result["requirement"] == requirement and result["reason"].startswith(reason)


@pytest.mark.default_algorithm
def test_without_a_key_the_result_says_none_was_given(ledger, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    ce.push(ledger)
    out = tmp_path / "b.json"
    assert _run(["bundle", str(ledger), "--all", "-o", str(out)], capsys)[0] == 0
    assert main(["verify", "--bundle", str(out)]) == 2
    result = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert (result["status"], result["requirement"]) == ("INSUFFICIENT", "key_needed")
    assert result["reason"] == "No public key was given to check this file's signatures."


@pytest.mark.default_algorithm
def test_an_unsigned_checkpoint_is_not_called_signed(ledger, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    ce.push(ledger)
    out = tmp_path / "b.json"
    assert _run(["bundle", str(ledger), "--all", "-o", str(out)], capsys)[0] == 0
    bundle = json.loads(out.read_text())
    del bundle["checkpoint"]["cose"]
    out.write_text(json.dumps(bundle))
    _, text = _run(["verify", "--bundle", str(out)], capsys)
    assert "the checkpoint is signed but was not checked" not in text


def _witness_seen(monkeypatch):
    """The ``witness=`` value each adapter record reaches the emitter with."""
    seen = []
    from capsule_evidence import surface
    from capsule_evidence.adapters import _base

    for module in (_base, surface):
        real = module._emit_capsule
        monkeypatch.setattr(module, "_emit_capsule", lambda *a, _r=real, **k: (seen.append(k.get("witness")), _r(*a, **k))[1])
    return seen


@pytest.mark.parametrize("module, name", [("mcp", "MCPCapsuleEmitter"), ("langchain_listener", "LangChainListenerCore")])
def test_an_adapter_turned_off_witnesses_neither_its_own_nor_a_carried_record(module, name, ledger, monkeypatch):
    from capsule_evidence.connector import ConnectorEvent

    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    adapter = getattr(importlib.import_module(f"capsule_evidence.adapters.{module}"), name)(
        operator="o", developer="d", ledger=str(ledger), witness=False
    )
    seen = _witness_seen(monkeypatch)
    adapter.capture(ConnectorEvent(name="t", tool_input={"a": 1}, tool_output={"b": 2}))
    adapter.capture(ConnectorEvent(name="t", foreign=True, foreign_bytes=b"{}", foreign_type="application/json"))
    assert seen == [False, False]


def test_the_nemo_config_passes_witness_on():
    pytest.importorskip("nemoguardrails")
    from capsule_evidence.adapters.nemo_guardrails import get_capsule_log_adapter_class

    adapter = get_capsule_log_adapter_class()(operator="o", developer="d", witness=False)
    assert adapter.recorder._witness is False


def test_the_agentgateway_servicer_and_server_take_witness(ledger, monkeypatch):
    pytest.importorskip("grpc")
    from capsule_evidence.adapters import agentgateway

    seen = []
    real = agentgateway._emit_capsule
    monkeypatch.setattr(agentgateway, "_emit_capsule", lambda *a, **k: (seen.append(k["witness"]), real(*a, **k))[1])
    agentgateway.CapsuleEmitServicer(ledger=str(ledger), witness=False)._seal(action="a")
    assert seen == [False]
    built = []
    monkeypatch.setattr(agentgateway, "_make_server", lambda s, p, w: (built.append(s) or type("S", (), {"start": lambda self: None})(), 1))
    agentgateway.serve(ledger=str(ledger), witness=False)
    assert built[0]._witness is False
