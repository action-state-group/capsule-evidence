# SPDX-License-Identifier: Apache-2.0
"""``disclose --out /dev/stdout | verify --bundle /dev/stdin``: a pipe is read
once and dispatched on what it holds (capsule-evidence#851)."""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

import capsule_evidence
from capsule_evidence.cli import main

pytestmark = pytest.mark.skipif(
    not (os.path.exists("/dev/stdin") and os.path.exists("/dev/stdout")), reason="no /dev/stdin or /dev/stdout"
)

CLI = [sys.executable, "-m", "capsule_evidence.cli"]


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "capsule-ledger"
    sealed = capsule_evidence.seal({"n": 1}, action="a", ledger=path)
    capsule_evidence.push(path)
    (tmp_path / "input.json").write_text('{"n": 1}')
    return path, sealed.capsule_id


def _disclose_args(ledger):
    path, capsule_id = ledger
    return [
        "disclose", str(path), capsule_id, "--audience", "x", "--payloads", "selected",
        "--reveal", f"{capsule_id}:agent_input=input.json",
    ]


def _disclosure_text(ledger):
    assert main([*_disclose_args(ledger), "--out", "d.json"]) == 0
    with open("d.json", encoding="utf-8") as fh:
        return fh.read()


def _verify_piped(data, *extra):
    return subprocess.run(
        [*CLI, "verify", "--bundle", "/dev/stdin", *extra], input=data, capture_output=True, timeout=60
    )


def test_disclose_piped_into_verify(ledger):
    disclose = subprocess.Popen(
        [*CLI, *_disclose_args(ledger), "--out", "/dev/stdout"], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    verify = subprocess.run(
        [*CLI, "verify", "--bundle", "/dev/stdin"], stdin=disclose.stdout, capture_output=True, timeout=60
    )
    _, disclose_err = disclose.communicate(timeout=60)
    assert disclose.returncode == 0, disclose_err
    assert verify.returncode == 0, verify.stdout
    assert verify.stdout.decode().strip().splitlines()[-1] == "VALID"


@pytest.mark.default_algorithm
def test_disclosing_twice_back_to_back_records_two_acts(ledger, tmp_path):
    """capsule-evidence#901: the default ML-DSA signature differs per run and
    the record's id excludes it, so two runs in one second must not share an id."""
    seconds = set()
    for n in range(20):
        out = tmp_path / f"d{n}.json"
        assert main([*_disclose_args(ledger), "--out", str(out)]) == 0, n
        seconds.add(json.loads(out.read_text())["disclosure_record"]["timestamp"])
        assert json.loads(out.read_text())["disclosure_record"]["capsule_id"]
    assert len(seconds) == 20


@pytest.mark.default_algorithm
def test_the_pipe_form_works_run_after_run(ledger, tmp_path):
    from capsule_evidence.signing import public_key_path

    pub = str(public_key_path(tmp_path / "capsule-ledger.signing_key.pem"))
    for n in range(10):
        disclose = subprocess.Popen(
            [*CLI, *_disclose_args(ledger), "--out", "/dev/stdout"], stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        verify = subprocess.run(
            [*CLI, "verify", "--bundle", "/dev/stdin", "--public-key-file", pub],
            stdin=disclose.stdout, capture_output=True, timeout=60,
        )
        _, err = disclose.communicate(timeout=60)
        assert disclose.returncode == 0, (n, err)
        assert verify.returncode == 0, (n, verify.stdout)


def test_a_tampered_piped_disclosure_is_invalid(ledger):
    value = json.loads(_disclosure_text(ledger))
    (envelope,) = value["envelopes"].values()
    envelope["disclosures"]["agent_input"] = {"n": 2}
    run = _verify_piped(json.dumps(value).encode())
    assert run.returncode == 1
    assert b"agent_input payload does not match its committed digest" in run.stdout


def test_a_repeated_member_in_a_piped_disclosure_is_invalid(ledger):
    text = _disclosure_text(ledger)
    assert '"agent_input": {' in text
    repeated = text.replace('"agent_input": {', '"agent_input": 9, "agent_input": {', 1)
    run = _verify_piped(repeated.encode())
    assert run.returncode == 1
    assert b"duplicate object key" in run.stdout


def test_a_piped_evidence_bundle_is_still_read_as_one(ledger):
    path, capsule_id = ledger
    assert main(["bundle", str(path), "--record", capsule_id, "--out", "b.json"]) == 0
    with open("b.json", "rb") as fh:
        data = fh.read()
    from_file = subprocess.run([*CLI, "verify", "--bundle", "b.json", "--json"], capture_output=True, timeout=60)
    piped = _verify_piped(data, "--json")
    assert b'"kind": "disclosure"' not in piped.stdout
    assert (piped.returncode, json.loads(piped.stdout)) == (from_file.returncode, json.loads(from_file.stdout))


@pytest.mark.parametrize("data", [b"\x1f\x8b\x08\x00", b"not json", b"[" * 100_000], ids=["gzip", "text", "deeply-nested"])
def test_piped_bytes_that_are_not_json_are_refused(tmp_path, data):
    run = _verify_piped(data)
    assert run.returncode == 1
    assert b"not a readable JSON file" in run.stdout
    assert b"Traceback" not in run.stderr
