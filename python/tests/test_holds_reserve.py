# SPDX-License-Identifier: Apache-2.0
"""Atomic evaluate-and-reserve: reservation counts toward the aggregate at
seal time, and evaluate-and-reserve is a single critical section per scope
so concurrent callers can never jointly over-reserve it."""
from __future__ import annotations

import contextlib
import os
import secrets
import signal
import subprocess
import sys
import threading
import time

import pytest

from capsule_evidence import seal
from capsule_evidence.approval import seal_approval
from capsule_evidence.holds import Action, HoldEngine, HoldStatus
from capsule_evidence.holds import engine as holds_engine_module
from capsule_evidence.holds import scope as holds_scope
from capsule_evidence.holds.aggregate import active_exposure_minor
from capsule_evidence.holds.scope import ScopeLocks, ledger_lock
from capsule_evidence.ledger import append_to_ledger, read_ledger
from capsule_evidence.signing import LocalKeypairSigner
from capsule_evidence.sql_ledger import SqlLedger
from capsule_evidence.sql_ledger_write import at_next_position
from capsule_evidence.verification import verify_capsule as verify

DEVELOPER = "procurement-agent@v1"
OPERATOR = "acme-research"


def _action(developer=DEVELOPER, amount_minor=100, action_id=None, target=None):
    return Action(
        verb="transfer_funds", operator=OPERATOR, developer=developer, action_class="money.transfer",
        amount_minor=amount_minor, currency="EUR", action_id=action_id, target=target,
    )


# -- reserve-at-seal cites the aggregate + reserved amount -------------------


def test_reserve_cites_aggregate_and_reserved_amount(tmp_path):
    ledger_path = tmp_path / "ledger.jsonl"
    engine = HoldEngine(ledger_path=str(ledger_path), cap_minor={"money.transfer": 1_000_000})
    decision = engine.evaluate_and_reserve(_action(amount_minor=500))
    assert decision.outcome == "allow"
    capsule = decision.capsule
    payload = capsule["asg_payload"]

    assert payload["reserved_amount_minor"] == 500
    assert isinstance(payload["reserved_amount_minor"], int)
    assert payload["aggregate_before_minor"] == 0
    assert decision.aggregate_minor == 500

    # a real, independently verifiable capsule -- no special-cased path
    result = verify(capsule)
    assert result.ok, result.findings


# -- expires_at is recorded on the reserve, never enforced by the engine -----


def test_reserve_records_expires_at_when_the_caller_supplies_it(tmp_path):
    """``expires_at`` is a plain audit field: the caller states its intended
    deadline, the engine records it on the reserve capsule verbatim, and
    never reads it back -- expiry stays caller-invoked (``engine.expire()``),
    so a later auditor can tell whether an expiry was timely or arbitrary."""
    ledger_path = tmp_path / "ledger.jsonl"
    engine = HoldEngine(ledger_path=str(ledger_path), cap_minor={"money.transfer": 1_000_000})
    action = Action(
        verb="transfer_funds", operator=OPERATOR, developer=DEVELOPER, action_class="money.transfer",
        amount_minor=500, currency="EUR", expires_at="2026-08-11T12:00:00Z",
    )
    decision = engine.evaluate_and_reserve(action)
    assert decision.outcome == "allow"
    assert decision.capsule["asg_payload"]["expires_at"] == "2026-08-11T12:00:00Z"
    assert verify(decision.capsule).ok


def test_reserve_omits_expires_at_when_the_caller_does_not_supply_it(tmp_path):
    """No default deadline is invented -- absence of ``expires_at`` means
    the caller didn't state one, not that one was silently computed."""
    ledger_path = tmp_path / "ledger.jsonl"
    engine = HoldEngine(ledger_path=str(ledger_path), cap_minor={"money.transfer": 1_000_000})
    decision = engine.evaluate_and_reserve(_action(amount_minor=500))
    assert decision.outcome == "allow"
    assert "expires_at" not in decision.capsule["asg_payload"]


# -- N concurrent calls against a cap admitting K -----------------------------


def _run_concurrency_round(n: int, k: int, unit: int, ledger_path) -> tuple[int, int]:
    """Fire ``n`` concurrent evaluate_and_reserve calls (same scope) against
    a cap sized to admit exactly ``k`` of them. Returns (allowed, denied)."""
    engine = HoldEngine(ledger_path=str(ledger_path), cap_minor={"money.transfer": unit * k})

    outcomes: list[str] = []
    lock = threading.Lock()
    barrier = threading.Barrier(n)

    def worker(i: int) -> None:
        barrier.wait()  # maximize interleaving: every thread starts together
        decision = engine.evaluate_and_reserve(_action(amount_minor=unit, action_id=f"transfer_funds/{i}"))
        with lock:
            outcomes.append(decision.outcome)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    allowed = outcomes.count("allow")
    denied = n - allowed

    # zero interleavings over-reserve: independently recompute the aggregate
    # over the resulting ledger and confirm it never exceeds the cap.
    records = read_ledger(str(ledger_path))
    agg = active_exposure_minor(records, DEVELOPER)
    assert agg <= unit * k
    reserve_count = sum(1 for r in records if (r.get("action_id") or "").startswith("hold.reserve/"))
    assert reserve_count == allowed

    return allowed, denied


@pytest.mark.parametrize("round_idx", range(100))
def test_concurrent_evaluate_and_reserve_admits_exactly_k(round_idx, tmp_path):
    """Property/soak: repeat the same N-vs-K race many times, real threads,
    no mocks. K of N unit reservations must be admitted every time."""
    n, k, unit = 12, 4, 100
    ledger_path = tmp_path / f"ledger-{round_idx}.jsonl"
    allowed, denied = _run_concurrency_round(n, k, unit, ledger_path)
    assert allowed == k, f"round {round_idx}: expected exactly {k} admitted, got {allowed}"
    assert denied == n - k


# -- a pending hold blocks a second action before any resolution -------------


def test_pending_hold_blocks_action_that_would_exceed_cap(tmp_path):
    ledger_path = tmp_path / "ledger.jsonl"
    engine = HoldEngine(ledger_path=str(ledger_path), cap_minor={"money.transfer": 10_000_000})

    first = engine.evaluate_and_reserve(
        _action(amount_minor=9_500_000, action_id="transfer_funds/1", target="acct-1")
    )
    assert first.outcome == "allow"
    assert first.hold_status == HoldStatus.ACTIVE

    # a distinct target so this is isolated to the caps/active-holds
    # mechanism, purely because of the PENDING hold, before any
    # conversion/approval has happened.
    second = engine.evaluate_and_reserve(
        _action(amount_minor=1_000_000, action_id="transfer_funds/2", target="acct-2")
    )
    assert second.outcome == "deny"


def test_a_refused_reserve_records_its_failed_check_as_blocking(tmp_path):
    engine = HoldEngine(ledger_path=str(tmp_path / "ledger.jsonl"), cap_minor={"money.transfer": 1_000})

    allowed = engine.evaluate_and_reserve(_action(amount_minor=900, action_id="transfer_funds/1"))
    refused = engine.evaluate_and_reserve(_action(amount_minor=900, action_id="transfer_funds/2"))

    assert "constraints" not in allowed.capsule
    assert refused.outcome == "deny"
    [constraint] = refused.capsule["constraints"]
    assert (constraint["result"], constraint["blocking"]) == ("fail", True)
    assert verify(refused.capsule).ok


# -- serialization point unavailable -> fail closed ---------------------------


def test_engine_unavailable_fails_closed_no_reserve(tmp_path):
    ledger_path = tmp_path / "ledger.jsonl"
    engine = HoldEngine(
        ledger_path=str(ledger_path), cap_minor={"money.transfer": 1_000_000}, engine_available=lambda: False,
    )
    decision = engine.evaluate_and_reserve(_action(amount_minor=100))
    assert decision.outcome == "deny"
    records = read_ledger(str(ledger_path))
    assert not any((r.get("action_id") or "").startswith("hold.reserve/") for r in records)


def test_engine_unavailable_mutant_disabling_the_check_flips_to_allow(tmp_path):
    """Mutant test: the fail-closed branch in ``evaluate_and_reserve`` is
    the condition under test. Disabling it (as a real code mutation would)
    must flip a would-be-denied reservation to allowed -- proving the check
    is load-bearing, not a decorative no-op."""
    real = HoldEngine(
        ledger_path=str(tmp_path / "real.jsonl"), cap_minor={"money.transfer": 1_000_000},
        engine_available=lambda: False,
    )
    real_decision = real.evaluate_and_reserve(_action(amount_minor=100))
    assert real_decision.outcome == "deny"

    # the mutant: the engine reports available even though it is not --
    # i.e. the fail-closed condition never fires.
    mutant = HoldEngine(
        ledger_path=str(tmp_path / "mutant.jsonl"), cap_minor={"money.transfer": 1_000_000},
        engine_available=lambda: True,  # mutated: the unreachable sequencer is masked
    )
    mutant_decision = mutant.evaluate_and_reserve(_action(amount_minor=100))
    assert mutant_decision.outcome == "allow", "mutant did not flip the outcome -- the fail-closed check is not load-bearing"


# -- the scope lock (critical section) is load-bearing, not decorative ------


class _UnlockedScopeLocks(ScopeLocks):
    """Mutant of the real ``ScopeLocks``: every ``get()`` returns a brand
    new, never-shared lock -- so no two callers for the same scope are ever
    actually serialized against each other. This exercises the REAL
    ``HoldEngine`` code path end to end; only the shared-lock property that
    makes the critical section a critical section is removed."""

    def get(self, scope):  # noqa: ARG002
        return threading.Lock()


def test_concurrent_reserve_mutant_no_shared_scope_lock_over_reserves(tmp_path):
    """Mutant test for the critical section itself (not just the fail-closed
    availability check above): defeat scope-lock sharing and confirm the
    same N-vs-K race that is exact under the real lock now over-reserves.

    A race is intrinsically timing-dependent, so this injects a small,
    deterministic delay between "read the current aggregate" and "append
    the reservation" -- exactly the window the scope lock exists to close.
    With the real (shared) lock this delay changes nothing (callers are
    already serialized, so nobody's read overlaps anybody else's write).
    With the lock defeated, every thread's read happens before any thread's
    write lands, so the mutant reliably over-reserves on every run -- not a
    flaky one-off.
    """
    real_aggregate = holds_engine_module.active_exposure_minor

    def _delayed_aggregate(*args, **kwargs):
        result = real_aggregate(*args, **kwargs)
        time.sleep(0.01)
        return result

    real_lock = holds_engine_module.ledger_lock
    holds_engine_module.ledger_lock = lambda ledger: contextlib.nullcontext()
    holds_engine_module.active_exposure_minor = _delayed_aggregate
    try:
        n, k, unit = 10, 4, 100
        ledger_path = tmp_path / "mutant-race.jsonl"
        engine = HoldEngine(
            ledger_path=str(ledger_path), cap_minor={"money.transfer": unit * k},
            scope_locks=_UnlockedScopeLocks(),
        )

        outcomes: list[str] = []
        lock = threading.Lock()
        barrier = threading.Barrier(n)

        def worker(i: int) -> None:
            barrier.wait()
            decision = engine.evaluate_and_reserve(_action(amount_minor=unit, action_id=f"transfer_funds/{i}"))
            with lock:
                outcomes.append(decision.outcome)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        allowed = outcomes.count("allow")
        assert allowed > k, (
            "mutant (no shared scope lock) did not over-reserve -- "
            "the scope lock is not load-bearing"
        )
    finally:
        holds_engine_module.active_exposure_minor = real_aggregate
        holds_engine_module.ledger_lock = real_lock


# -- writers that share no thread lock ----------------------------------------


def _ledger_at(backend, tmp_path, monkeypatch):
    if backend == "directory":
        return str(tmp_path / "ledger")
    variable, scheme = backend
    if not os.environ.get(variable):
        pytest.skip(f"set {variable}")
    LocalKeypairSigner(tmp_path / "signing.pem")
    monkeypatch.setenv("CAPSULE_SIGNING_KEY_PATH", str(tmp_path / "signing.pem"))
    url = f"{scheme}@{os.environ[variable]}/capsule_storage_test#h{secrets.token_hex(16)}"
    SqlLedger.open(*url.split("#")).close()
    return url


_BACKENDS = [
    "directory",
    ("CAPSULE_STORAGE_TEST_MYSQL", "mysql://root"),
    ("CAPSULE_STORAGE_TEST_POSTGRES", "postgres://postgres"),
]

_WRITER = """
import sys
from capsule_evidence.holds import Action, HoldEngine

engine = HoldEngine(ledger_path=sys.argv[1], cap_minor={"money.transfer": 100})
print("ready", flush=True)
sys.stdin.readline()
print(engine.evaluate_and_reserve(Action(
    verb="transfer_funds", operator="o", developer="d", action_class="money.transfer",
    amount_minor=100, currency="USD", target=sys.argv[2])).outcome)
"""


@pytest.mark.parametrize("processes", [2, 4])
@pytest.mark.parametrize("backend", _BACKENDS, ids=["directory", "mysql", "postgres"])
def test_processes_on_one_ledger_admit_exactly_the_cap(backend, processes, tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    ledger = _ledger_at(backend, tmp_path, monkeypatch)
    # The ledger and its key exist before the race.
    HoldEngine(ledger_path=ledger).evaluate_and_reserve(_action(developer="other", amount_minor=1))
    for _ in range(5 if backend == "directory" else 2):
        developer_records = read_ledger(ledger)
        for hold in developer_records:
            if hold["developer"] == "d" and hold["action_id"].startswith("hold.reserve/"):
                HoldEngine(ledger_path=ledger).release(hold["capsule_id"])
        writers = [
            subprocess.Popen([sys.executable, "-c", _WRITER, ledger, f"t{i}"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            for i in range(processes)
        ]
        assert [w.stdout.readline().strip() for w in writers] == ["ready"] * processes
        for w in writers:
            w.stdin.write("go\n")
            w.stdin.flush()
        outcomes = sorted(w.communicate(timeout=120)[0].strip() for w in writers)
        assert outcomes == ["allow"] + ["deny"] * (processes - 1)


@pytest.mark.parametrize("backend", _BACKENDS, ids=["directory", "mysql", "postgres"])
def test_engines_sharing_no_locks_and_a_killed_holder(backend, tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    ledger = _ledger_at(backend, tmp_path, monkeypatch)
    holder = subprocess.Popen(
        [sys.executable, "-c", "import sys, time\nfrom capsule_evidence.holds.scope import ledger_lock\n"
         "with ledger_lock(sys.argv[1]):\n    print('held', flush=True)\n    time.sleep(120)", ledger],
        stdout=subprocess.PIPE, text=True,
    )
    assert holder.stdout.readline().strip() == "held"
    engines = [HoldEngine(ledger_path=ledger, cap_minor={"money.transfer": 100}) for _ in range(2)]
    outcomes: list[str] = []
    threads = [
        threading.Thread(target=lambda e=e, i=i: outcomes.append(
            e.evaluate_and_reserve(_action(amount_minor=100, action_id=f"transfer_funds/{i}")).outcome))
        for i, e in enumerate(engines)
    ]
    for t in threads:
        t.start()
    time.sleep(0.3)
    assert outcomes == []  # both wait for the holder
    holder.kill()
    holder.wait()
    for t in threads:
        t.join(60)
    assert sorted(outcomes) == ["allow", "deny"]


def test_the_lock_is_inside_a_ledger_directory_and_not_reentrant(tmp_path):
    ledger = tmp_path / "ledger"
    with ledger_lock(ledger):
        assert (ledger / "holds.lock").is_file()
        with pytest.raises(OSError, match="already holds"), ledger_lock(ledger):
            pass
    assert HoldEngine(ledger_path=ledger).evaluate_and_reserve(_action(amount_minor=1)).outcome == "allow"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
def test_a_forked_child_does_not_keep_the_lock(tmp_path):
    ledger = str(tmp_path / "ledger")
    script = (
        "import os, sys, time\nfrom capsule_evidence.holds.scope import ledger_lock\n"
        "with ledger_lock(sys.argv[1]):\n    child = os.fork()\n"
        "    if not child:\n        os.close(1)\n        os.close(2)\n        time.sleep(30)\n        os._exit(0)\n"
        "    print(child, flush=True)\n    os._exit(0)\n"
    )
    child = int(subprocess.run([sys.executable, "-c", script, ledger], capture_output=True, text=True).stdout)
    try:
        start = time.monotonic()
        with ledger_lock(ledger):
            assert time.monotonic() - start < 10
    finally:
        os.kill(child, signal.SIGKILL)


@pytest.mark.parametrize("backend", _BACKENDS, ids=["directory", "mysql", "postgres"])
def test_writers_without_any_lock_still_admit_one(backend, tmp_path, monkeypatch):
    """A lock the server dropped is as good as none: the record lands only right
    after what was read, so the writer that was overtaken reads again."""
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    ledger = _ledger_at(backend, tmp_path, monkeypatch)
    HoldEngine(ledger_path=ledger).evaluate_and_reserve(_action(developer="other", amount_minor=1))
    monkeypatch.setattr(holds_engine_module, "ledger_lock", lambda ledger: contextlib.nullcontext())
    real = holds_engine_module.active_exposure_minor
    together = threading.Barrier(2)
    first = threading.local()

    def both_read_first(*args, **kwargs):
        total = real(*args, **kwargs)
        if not getattr(first, "done", False):
            first.done = True
            together.wait(timeout=30)
        return total

    monkeypatch.setattr(holds_engine_module, "active_exposure_minor", both_read_first)
    outcomes: list[str] = []
    threads = [
        threading.Thread(target=lambda i=i: outcomes.append(
            HoldEngine(ledger_path=ledger, cap_minor={"money.transfer": 100}).evaluate_and_reserve(
                _action(amount_minor=100, action_id=f"transfer_funds/{i}")).outcome))
        for i in range(2)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    assert sorted(outcomes) == ["allow", "deny"]


def test_an_approval_overtaken_by_a_release_reads_again(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    ledger = str(tmp_path / "ledger")
    engine = HoldEngine(ledger_path=ledger, cap_minor={"money.transfer": 100})
    reserve = engine.evaluate_and_reserve(_action(amount_minor=100)).capsule["capsule_id"]
    real = HoldEngine.hold_status
    released: list[bool] = []

    def release_after_the_first_reading(self, capsule_id):
        seen = real(self, capsule_id)
        if not released:
            released.append(True)
            HoldEngine(ledger_path=ledger).release(capsule_id)
        return seen

    monkeypatch.setattr(HoldEngine, "hold_status", release_after_the_first_reading)
    monkeypatch.setattr(holds_scope, "ledger_lock", lambda ledger: contextlib.nullcontext())
    monkeypatch.setattr(holds_engine_module, "ledger_lock", lambda ledger: contextlib.nullcontext())
    result = seal_approval(
        blocked_capsule_id=reserve, approver_id="a@acme.example", decision="approve",
        action_digest="a" * 64, ledger=ledger, anchor=False, operator=OPERATOR, developer=DEVELOPER, resume_ok=True,
    )
    assert result.capsule["disposition"]["decision"] == "deny"
    assert result.capsule.get("effect") is None


def test_a_record_written_before_the_deciding_one_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    ledger = str(tmp_path / "ledger")
    seal({"n": 0}, ledger=ledger)
    other = read_ledger(ledger)[0]
    with pytest.raises(OSError, match="nothing else is written"):
        at_next_position(ledger, lambda: append_to_ledger(dict(other), ledger), lambda line: False)
    assert len(read_ledger(ledger)) == 1


def test_a_signer_that_comes_back_into_the_engine_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    engine = HoldEngine(ledger_path=str(tmp_path / "ledger"))
    real = engine._append_signed

    def reentering(capsule):
        engine._append(dict(capsule))
        real(capsule)

    monkeypatch.setattr(engine, "_append_signed", reentering)
    with pytest.raises(OSError, match="signer that appends"):
        engine.evaluate_and_reserve(_action())
    assert read_ledger(tmp_path / "ledger") == []


# -- replay reproduces the cited aggregate byte-exactly -----------------------


def test_replay_reproduces_cited_aggregate_byte_exactly(tmp_path):
    ledger_path = tmp_path / "ledger.jsonl"
    engine = HoldEngine(ledger_path=str(ledger_path), cap_minor={"money.transfer": 10_000_000})

    engine.evaluate_and_reserve(_action(amount_minor=300_000, action_id="transfer_funds/a"))
    engine.evaluate_and_reserve(_action(amount_minor=150_000, action_id="transfer_funds/b", developer="other-dev"))
    d3 = engine.evaluate_and_reserve(_action(amount_minor=200_000, action_id="transfer_funds/c"))
    assert d3.outcome == "allow"

    cited_aggregate_before = d3.capsule["asg_payload"]["aggregate_before_minor"]

    # independent verifier: fresh evaluation over the ledger, including the
    # hold capsules, must reproduce the same aggregate byte-exactly.
    records = read_ledger(str(ledger_path))
    full_agg = active_exposure_minor(records, DEVELOPER)
    assert full_agg == cited_aggregate_before + 200_000  # includes d3's own reservation

    # the cited aggregate is BEFORE this action's own reservation lands;
    # the independent recompute over the same prefix (excluding d3 itself)
    # must match exactly.
    prefix_records = records[:-1]
    prefix_agg = active_exposure_minor(prefix_records, DEVELOPER)
    assert prefix_agg == cited_aggregate_before
