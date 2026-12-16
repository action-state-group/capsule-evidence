# SPDX-License-Identifier: Apache-2.0
"""Acceptance tests for witness-default-on: the CLL checkpoint/witness
layer flips from opt-in to default-ON in ``capsule_evidence.core.emit()``.

Covers the acceptance check verbatim:
- default `emit()` path checkpoints+witnesses a stream (checkpoint-only) with
  zero opt-in, once the ledger crosses the cadence threshold
- the disable path works (``witness=False`` and ``CAPSULE_WITNESS=off``)
- non-streaming (single, below-cadence) emit cost is unchanged -- run in a
  subprocess so no other test importing ``capsule_evidence.checkpoint`` can leave
  it warm in ``sys.modules`` and mask a regression here, same discipline as
  ``tests/test_checkpoint_layer0_cost.py``
- only the checkpoint's own fields cross the wire, to ``/checkpoints`` --
  never ledger content, never capsule content, never ``/register`` (single-
  host witness ruling, 2026-08-27)
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import subprocess
import sys
import threading
import time

import pytest

from capsule_evidence import seal, witness
from capsule_evidence.checkpoint.cose_wire import verify_checkpoint_cose_offline

_WORKTREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ---------------------------------------------------------------------------
# Hermetic stub Transparency Service -- POST /checkpoints is the only endpoint
# capsule_evidence.checkpoint.emit.register_checkpoint() ever calls.
# ---------------------------------------------------------------------------

#: The CLL CheckpointRecord fields a signature covers -- MUST match
#: ``capsule_evidence.checkpoint.emit.CheckpointRecord.signing_body()``.
_CHECKPOINT_SIGNING_FIELDS = (
    "v", "kind", "log_id", "mmr_size", "root", "prev_size", "prev_root", "key_id", "timestamp",
)


def _entry_hash_for(cp: dict) -> str:
    """Reproduce capsule-anchor's ``/checkpoints`` entry_hash derivation --
    inlined to keep this file's zero-cross-file-dependency property."""
    body = {k: cp[k] for k in _CHECKPOINT_SIGNING_FIELDS}
    signing_body = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(signing_body).hexdigest()
    return hashlib.sha256(bytes.fromhex(digest)).hexdigest()


def _checkpoint_dict_from_cose(cose_bytes: bytes) -> dict:
    """Decode+verify a COSE-wire checkpoint (real signature check, same as
    what capsule-anchor's witness route will independently do) and
    reconstruct the JSON CheckpointRecord-shaped dict this stub's own
    entry_hash/receipt logic already expects."""
    result = verify_checkpoint_cose_offline(cose_bytes)
    if not result.ok:
        raise ValueError(f"stub TS could not verify COSE checkpoint: {result.errors}")
    return result.decoded.to_checkpoint_record().to_dict()


class _StubWitnessTSHandler(http.server.BaseHTTPRequestHandler):
    received: list[dict] = []

    def log_message(self, *_args):  # silence stdlib access logging in test output
        pass

    def do_POST(self):
        if self.path == "/checkpoints":
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length)
            try:
                body = _checkpoint_dict_from_cose(raw)
            except ValueError as exc:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(str(exc).encode())
                return
            self.received.append(body)
            entry_hash = _entry_hash_for(body)
            resp = {
                "entry_hash": entry_hash,
                "receipt_b64": base64.b64encode(b"stub-receipt-not-a-real-cose-receipt").decode(),
                "leaf_index": 0,
                "tree_size": 1,
            }
            payload = json.dumps(resp).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.end_headers()


def _start_stub_ts():
    received: list[dict] = []
    handler_cls = type(
        "_BoundStubWitnessTSHandler", (_StubWitnessTSHandler,), {"received": received}
    )
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{port}", received, srv.shutdown


@pytest.fixture
def stub_ts():
    base_url, received, stop = _start_stub_ts()
    yield base_url, received
    stop()


@pytest.fixture(autouse=True)
def _clean_witness_state():
    """The witness module keeps process-global, per-ledger-path state by
    design (cheap counters + lazily-built MMR state). Reset it around every
    test so no test's counter/lock leaks into another's."""
    witness._counts.clear()
    witness._armed_at.clear()
    witness._states.clear()
    witness._dispatch_locks.clear()
    witness._notice_printed = False
    yield
    witness._counts.clear()
    witness._armed_at.clear()
    witness._states.clear()
    witness._dispatch_locks.clear()
    witness._notice_printed = False


def _wait_for(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    ok = predicate()
    while not ok and time.monotonic() < deadline:
        time.sleep(0.01)
        ok = predicate()
    return ok


# ---------------------------------------------------------------------------
# (a) default path checkpoints + registers once cadence is reached
# ---------------------------------------------------------------------------


def test_default_path_checkpoints_and_registers_a_stream(tmp_path, stub_ts, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "3")
    ts_url, received = stub_ts
    ledger = tmp_path / "ledger.jsonl"

    results = [
        seal(None, action=f"action-{i}", operator="acme", anchor=False, ledger=ledger, witness_url=ts_url)
        for i in range(5)
    ]

    assert all(r.capsule_id for r in results)
    assert _wait_for(lambda: len(received) >= 1), "checkpoint was never registered with the TS"

    # The stub TS appends to `received` inside do_POST, before it writes the
    # response body -- so `received` can go non-empty before the client
    # thread's register_checkpoint() call has returned and appended the
    # WitnessRecord to cp.witnesses. Wait on that actual completion signal
    # too, not just the server-side proxy, to close that race.
    key = witness._resolve_key(str(ledger))
    assert _wait_for(
        lambda: key in witness._states
        and witness._states[key].prev is not None
        and witness._states[key].prev.witnesses
    ), "CheckpointRecord never recorded its WitnessRecord"
    state = witness._states[key]
    assert state.prev is not None, "no CheckpointRecord was ever built"
    assert state.prev.witnesses, "CheckpointRecord never recorded its WitnessRecord"


def test_default_witness_true_matches_calling_emit_with_no_witness_kwarg(tmp_path, stub_ts, monkeypatch):
    """The acceptance check is 'zero opt-in' -- confirm the *default* kwarg
    value (leaving ``witness`` unset entirely) behaves identically to an
    explicit ``witness=True``, i.e. the feature is genuinely on by default,
    not merely available."""
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    ts_url, received = stub_ts
    ledger = tmp_path / "ledger.jsonl"

    for i in range(2):
        seal(None, action=f"action-{i}", operator="acme", anchor=False, ledger=ledger, witness_url=ts_url)

    assert _wait_for(lambda: len(received) >= 1), (
        "emit() with no witness= kwarg at all never produced a checkpoint -- "
        "the feature is not actually on by default"
    )


# ---------------------------------------------------------------------------
# (b) disable path works -- both witness=False and CAPSULE_WITNESS=off
# ---------------------------------------------------------------------------


def test_witness_false_opts_out(tmp_path, stub_ts, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    ts_url, received = stub_ts
    ledger = tmp_path / "ledger.jsonl"

    for i in range(4):
        seal(None, action=f"action-{i}", operator="acme", anchor=False, ledger=ledger,
             witness_url=ts_url, witness=False)

    time.sleep(0.2)  # give a wrongly-dispatched worker a chance to land
    assert received == [], "witness=False still registered a checkpoint with the TS"
    key = witness._resolve_key(str(ledger))
    assert key not in witness._states, "witness=False still built MMR state"


def test_capsule_witness_off_env_var_opts_out(tmp_path, stub_ts, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    ts_url, received = stub_ts
    ledger = tmp_path / "ledger.jsonl"

    for i in range(4):
        seal(None, action=f"action-{i}", operator="acme", anchor=False, ledger=ledger, witness_url=ts_url)

    time.sleep(0.2)
    assert received == [], "CAPSULE_WITNESS=off still registered a checkpoint with the TS"


def test_explicit_witness_true_overrides_env_off(tmp_path, stub_ts, monkeypatch):
    """An explicit kwarg always wins over the env var (documented in
    ``witness.witness_enabled``) -- exercise the override direction the other
    two disable tests don't cover."""
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    ts_url, received = stub_ts
    ledger = tmp_path / "ledger.jsonl"

    for i in range(2):
        seal(None, action=f"action-{i}", operator="acme", anchor=False, ledger=ledger,
             witness_url=ts_url, witness=True)

    assert _wait_for(lambda: len(received) >= 1), (
        "witness=True did not override CAPSULE_WITNESS=off"
    )


# ---------------------------------------------------------------------------
# (c) checkpoint-only -- only the checkpoint's own fields cross the wire,
#     never capsule content, never ledger content
# ---------------------------------------------------------------------------


def test_only_the_checkpoint_fields_are_posted_never_capsule_content(tmp_path, stub_ts, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    ts_url, received = stub_ts
    ledger = tmp_path / "ledger.jsonl"

    seal(
        {"account": "secret-account-number-12345", "amount": "1000.00"},
        action="transfer_funds",
        operator="a-very-identifying-operator-name",
        developer="agent-x@v9",
        anchor=False,
        ledger=ledger,
        witness_url=ts_url,
    )
    seal(None, action="transfer_funds", operator="a-very-identifying-operator-name",
         anchor=False, ledger=ledger, witness_url=ts_url)

    assert _wait_for(lambda: len(received) >= 1)
    body = received[0]

    # Since the single-host witness ruling (2026-08-27), /checkpoints requires
    # the full CheckpointRecord to verify its signature before counter-signing
    # -- so the checkpoint's OWN fields (its size, root hash, timestamp,
    # signer key_id) are expected here. What must NEVER appear is capsule
    # content or ledger-internal identifiers.
    assert set(body.keys()) == {
        "v", "kind", "log_id", "mmr_size", "root", "prev_size", "prev_root",
        "key_id", "timestamp", "signature",
    }, f"unexpected fields posted to the TS: {body}"
    assert body["kind"] == "mmr_checkpoint"
    assert isinstance(body["root"], str) and len(body["root"]) == 64
    int(body["root"], 16)  # must be hex

    raw = json.dumps(body)
    for leaked in ("secret-account-number-12345", "1000.00", "transfer_funds",
                   "a-very-identifying-operator-name", "agent-x@v9", str(ledger)):
        assert leaked not in raw, f"{leaked!r} leaked into the TS POST body: {raw}"


# ---------------------------------------------------------------------------
# (d) non-streaming cost is unchanged -- a single, below-cadence emit() never
#     imports capsule_evidence.checkpoint. Subprocess, matching
#     tests/test_checkpoint_layer0_cost.py's discipline.
# ---------------------------------------------------------------------------


def test_single_default_emit_never_imports_checkpoint_subpackage(tmp_path):
    script = (
        "import sys\n"
        "sys.path.insert(0, {!r})\n"
        "import capsule_evidence\n"
        "r = capsule_evidence.seal(None, action='single-shot', operator='acme', anchor=False, "
        "ledger={!r})\n"
        "assert 'capsule_evidence.checkpoint' not in sys.modules, ("
        "'a single below-cadence emit() call imported capsule_evidence.checkpoint -- '"
        "'non-streaming cost regression')\n"
        "print('OK')\n"
    ).format(_WORKTREE_ROOT, str(tmp_path / "capsule-ledger"))
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "OK" in result.stdout


def test_many_emits_below_cadence_still_never_import_checkpoint(tmp_path):
    """20 calls with the real default cadence (100) is still "non-streaming"
    for this purpose -- confirm the threshold, not just a single call, gates
    the import."""
    script = (
        "import sys\n"
        "sys.path.insert(0, {!r})\n"
        "import capsule_evidence\n"
        "for i in range(20):\n"
        "    capsule_evidence.seal(None, action=f'action-{{i}}', operator='acme', anchor=False, "
        "ledger={!r})\n"
        "assert 'capsule_evidence.checkpoint' not in sys.modules, ("
        "'20 calls under the default cadence (100) imported capsule_evidence.checkpoint')\n"
        "print('OK')\n"
    ).format(_WORKTREE_ROOT, str(tmp_path / "capsule-ledger"))
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "OK" in result.stdout


# ---------------------------------------------------------------------------
# (e) the library's own code imports ``cll.checkpoint``, never its own
#     deprecated ``capsule_evidence.checkpoint`` alias (capsule-evidence#725),
#     so a caller sees no DeprecationWarning from the witness path. (This
#     replaces the old check that crossing the cadence loads the alias.)
# ---------------------------------------------------------------------------


def _imports_the_checkpoint_alias(source: str, package: list) -> list:
    """The line numbers in ``source`` (a module of ``package``, its dotted
    parent as a list) that import ``capsule_evidence.checkpoint`` or a
    submodule of it, however the import is spelled."""
    import ast

    def is_alias(name: str) -> bool:
        return name == "capsule_evidence.checkpoint" or name.startswith("capsule_evidence.checkpoint.")

    lines = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            if any(is_alias(a.name) for a in node.names):
                lines.append(node.lineno)
        elif isinstance(node, ast.ImportFrom):
            base = package[: len(package) - (node.level - 1)] if node.level else []
            module = ".".join([*base, *(node.module.split(".") if node.module else [])])
            if is_alias(module) or any(is_alias(f"{module}.{a.name}") for a in node.names):
                lines.append(node.lineno)
    return lines


def test_the_alias_import_check_sees_every_spelling():
    package = ["capsule_evidence", "sub"]
    for code in (
        "from capsule_evidence import checkpoint",
        "from capsule_evidence.checkpoint import Grade",
        "import capsule_evidence.checkpoint.core",
        "from .. import checkpoint",
        "from ..checkpoint import Grade",
    ):
        assert _imports_the_checkpoint_alias(code, package) == [1], code
    for code in (
        "import capsule_evidence.checkpoint_keys",
        "from .checkpoint_keys import verify_record",
        "from cll.checkpoint import Grade",
        "from . import checkpoint_keys",
    ):
        assert _imports_the_checkpoint_alias(code, package) == [], code


def test_library_never_imports_its_deprecated_checkpoint_alias():
    import pathlib

    import capsule_evidence

    package = pathlib.Path(capsule_evidence.__file__).parent
    offenders = []
    for path in package.rglob("*.py"):
        relative = path.relative_to(package)
        if relative.parts[0] == "checkpoint":
            continue  # the alias package itself
        parts = ["capsule_evidence", *relative.parts[:-1]]
        offenders += [f"{relative}:{n}" for n in _imports_the_checkpoint_alias(path.read_text(), parts)]
    assert not offenders, offenders


def test_witness_path_raises_no_deprecation_warning(tmp_path, stub_ts):
    ts_url, received = stub_ts
    script = (
        "import sys, os, time\n"
        "sys.path.insert(0, {!r})\n"
        "os.environ['CAPSULE_WITNESS_CADENCE_ENTRIES'] = '2'\n"
        "import capsule_evidence\n"
        "from capsule_evidence import ledger_layout\n"
        "ledger_layout._allow_new_flat = True  # as tests/conftest.py does for the suite\n"
        "ledger_layout._warn_flat_writes = False\n"
        "from capsule_evidence import signing\n"
        "signing.DEFAULT_ALGORITHM = 'EdDSA'  # the stub witness takes Ed25519 checkpoints\n"
        "for i in range(3):\n"
        "    capsule_evidence.seal(None, action=f'action-{{i}}', operator='acme', anchor=False, "
        "ledger={!r}, witness_url={!r})\n"
        "time.sleep(2)\n"
        "assert 'capsule_evidence.checkpoint' not in sys.modules, 'the deprecated alias was imported'\n"
        "print('OK')\n"
    ).format(_WORKTREE_ROOT, str(tmp_path / "ledger.jsonl"), ts_url)
    result = subprocess.run(
        [sys.executable, "-W", "error:capsule_evidence.checkpoint:DeprecationWarning", "-c", script],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "OK" in result.stdout
    assert "compatibility alias" not in result.stderr, result.stderr
    assert received, "crossing the cadence never reached the witness, so this checked nothing: " + result.stderr


# ---------------------------------------------------------------------------
# (f) a burst of cadence-crossings against the same ledger never races two
#     overlapping workers into a false "rollback" (the race this module's
#     _dispatch_locks fixes -- both 1 and 2 registrations are legitimate here
#     depending on whether the first worker finishes before the second
#     crossing, since a checkpoint is a valid, separate stream event either
#     way; a RollbackError/"monotonicity violated" warning is not).
# ---------------------------------------------------------------------------


def test_burst_of_cadence_crossings_never_produces_a_rollback_race(
    tmp_path, stub_ts, monkeypatch, recwarn
):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "3")
    ts_url, received = stub_ts
    ledger = tmp_path / "ledger.jsonl"

    for i in range(7):  # crosses cadence twice (at 3 and 6) in a tight loop
        seal(None, action=f"action-{i}", operator="acme", anchor=False, ledger=ledger, witness_url=ts_url)

    assert _wait_for(lambda: len(received) >= 1)
    time.sleep(0.3)  # let a second dispatch (racing or sequential) land too

    rollback_warnings = [
        w for w in recwarn.list
        if "monotonicity" in str(w.message) or "RollbackError" in str(w.message)
    ]
    assert not rollback_warnings, (
        f"a cadence-crossing burst produced a false rollback race: "
        f"{[str(w.message) for w in rollback_warnings]}"
    )
    assert 1 <= len(received) <= 2, (
        f"expected 1 or 2 legitimate checkpoint registrations for a 7-entry/cadence-3 "
        f"burst, got {len(received)}"
    )
