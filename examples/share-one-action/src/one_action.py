"""One-action tutorial. Use a fresh private directory for this lab."""

import hashlib
import json
import os
import secrets
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from tempfile import mkstemp

if __name__ == "_one_action_service":
    HOME = Path(__file__).resolve().parent.parent
elif not os.getenv("ONE_ACTION_HOME"):
    raise SystemExit("Run the starter setup from the app root in this shell first.")
else:
    HOME = Path(os.environ["ONE_ACTION_HOME"]).resolve()
if any((p / ".git").exists() for p in (HOME, *HOME.parents)):
    raise SystemExit("Choose a private workspace outside Git.")
LEDGER = HOME / "ledger"
KEY = HOME / "ledger.signing_key.pub.pem"
PICK = HOME / "selected.json"
GOOD = HOME / "original.json"
BAD = HOME / "edited.json"
DIRECTORY = Path(__file__).with_name("witnesses.json")
URL = "https://witness.agentactioncapsule.org"
CLI = [sys.executable, "-m", "capsule_evidence.cli"]


def require(ok, why):
    if not ok:
        raise ValueError(why)


def read(path):
    return json.loads(path.read_bytes())


def write(path, obj):
    with path.open("x", encoding="utf8") as out:
        json.dump(obj, out, indent=2)


def record(
    agent_id,
    action,
    inputs,
    output,
    *,
    operator="",
    traced=False,
    owner=None,
    folder=HOME,
):
    """Call once after an existing successful, dispatched action."""
    from capsule_evidence import seal

    require(isinstance(agent_id, str) and agent_id.strip(), "Use the existing agent id")
    require(isinstance(action, str) and action.strip(), "Name the actual operation")
    require(
        not os.getenv("CAPSULE_SIGNING_KEY_PATH"), "Use an isolated lab environment"
    )
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(
        not (folder / "original.json").exists(),
        "Finished lab. Use a fresh ONE_ACTION_HOME for a new run",
    )
    if owner is not None:
        require(isinstance(owner, str) and owner.strip(), "Use a nonempty account ID")
    private = {"input": secrets.token_hex(16), "output": secrets.token_hex(16)}
    result = seal(
        {"value": inputs, "random": private["input"]},
        action=action,
        developer=agent_id,
        operator=operator,
        agent_output={"value": output, "random": private["output"]},
        verdict="executed",
        effect={"type": action, "status": "dispatched", "irreversibility_class": None},
        ledger=str(folder / "ledger"),
        witness=False,
        anchor=False,
        **({"trace_context": "current"} if traced else {}),
    )
    path = folder / f"{result.capsule_id}.private.json"
    with os.fdopen(
        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf8"
    ) as out:
        json.dump(private, out)
    selection = {"id": result.capsule_id, "seq": result.seq, "agent": agent_id}
    if owner is not None:
        selection["owner"] = owner
    pick = folder / "selected.json"
    # One read, so the owner checked is the owner of the id offered.
    last = read(pick) if pick.exists() else {}
    if last and last.get("owner") == owner:
        selection["previous"] = last["id"]
    # A name of its own, so an interrupted write never blocks the next one.
    fd, tmp = mkstemp(prefix="selecting-", suffix=".json", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf8") as out:
            json.dump(selection, out, indent=2)
        os.replace(tmp, pick)
    finally:
        Path(tmp).unlink(missing_ok=True)
    print(
        "Recorded",
        action,
        "for",
        agent_id,
        "at",
        result.seq,
        result.capsule_id,
        file=sys.stderr,
    )
    return result.capsule_id


def observe(*args, **kwargs):
    """Report a lab recording failure without replaying the action."""
    try:
        return record(*args, **kwargs)
    except Exception as exc:
        print(
            "Recording failed:",
            type(exc).__name__,
            "Do not repeat the action.",
            file=sys.stderr,
        )
        return None


def check(path, key=KEY, *, witnessed=False, show=True):
    cmd = CLI + [
        "verify",
        "--bundle",
        str(path),
        "--public-key-file",
        str(key),
        "--require-signature",
    ]
    if witnessed:
        cmd += ["--witness-directory", str(DIRECTORY)]
    if show:
        import shlex

        # Show the words; the machine result below is only read.
        print(shlex.join(cmd), flush=True)
        outcome = subprocess.run(cmd)
        require(outcome.returncode in (0, 1, 2), "Verifier failed")
        if not witnessed:
            return {"verdict": ("VALID", "INVALID", "INCOMPLETE")[outcome.returncode]}
    cmd.append("--json")
    run = subprocess.run(cmd, stdout=subprocess.PIPE, text=True)
    result = json.loads(run.stdout)
    require(
        {"VALID": 0, "INVALID": 1, "INCOMPLETE": 2}.get(result["verdict"])
        == run.returncode,
        "Unexpected verifier exit",
    )
    return result


def bound(bundle, wanted):
    require(
        len(bundle["records"]) == 1
        and bundle["root"] == wanted
        and bundle["records"][0]["capsule_id"] == wanted,
        "Refusing: expected exactly the requested record",
    )
    return bundle["records"][0]


def export(dest):
    pick = read(PICK)
    require(not dest.exists(), "Keep the existing export. Use a fresh directory")
    subprocess.run(
        CLI
        + [
            "bundle",
            "--record",
            pick["id"],
            "--public-key-file",
            str(KEY),
            "-o",
            str(dest),
            str(LEDGER),
        ],
        check=True,
    )
    item = bound(read(dest), pick["id"])
    require(item["developer"] == pick["agent"], "Agent id changed")
    print("Selected:", item["developer"], item["action_id"], item["capsule_id"])
    return item


def prepare():
    with write_lock():
        _prepare()


def _prepare():
    from capsule_evidence.keys import ledger_public_keys
    from capsule_evidence.signing import resolve_signer
    from capsule_evidence.sql_ledger import SqlLedger

    require(PICK.exists() and KEY.exists(), "Run the instrumented app first")
    require(not GOOD.exists(), "Already prepared. Use check")
    with SqlLedger.open(LEDGER, keys=ledger_public_keys(LEDGER), create=False) as log:
        log.publish_checkpoint(resolve_signer(LEDGER), force=True)
    export(GOOD)


NOTICE = "Public and linkable at https://witness.agentactioncapsule.org: signed checkpoint, stable log ID (random for a new ledger), current and previous sizes and root hashes, consistency proof, timestamp, signing key ID, signature and ML-DSA public key. Registration adds the log time and inclusion receipt. No action contents or private key are sent."


def witness():
    from capsule_evidence import push

    require(
        hashlib.sha256(DIRECTORY.read_bytes()).hexdigest()
        == "702c0db1a8c16defa50ce37bfa1b6c01b389832fb093d1db939f1236dae014a1",
        "Witness directory changed. Stop and confirm its keys",
    )
    require(check(GOOD, show=False)["verdict"] == "VALID", "Check original first")
    require(not os.getenv("CAPSULE_SIGNING_KEY_PATH"), "Unexpected key override")
    require(
        os.getenv("CAPSULE_WITNESS", "").lower() not in ("off", "stub"),
        "Witness disabled or simulated. Stop",
    )
    os.environ["CAPSULE_WITNESS_DIRECTORY"] = str(DIRECTORY)
    dest = HOME / "witnessed.json"
    require(not dest.exists(), "Export already exists. Inspect it before retrying")
    print(
        NOTICE,
        file=sys.stderr,
        flush=True,
    )
    push(str(LEDGER), ts_url=URL)
    export(dest)
    require(
        read(dest)["root"] == read(GOOD)["root"]
        and read(dest)["checkpoint"]["root"] == read(GOOD)["checkpoint"]["root"],
        "Different action or checkpoint",
    )
    result = check(dest, witnessed=True)
    w = result["witnesses"]
    require(
        result["verdict"] == "VALID"
        and w["status"] == "pass"
        and any(
            receipt["status"] == "pass" and receipt["ts_url"] == URL
            for receipt in w["receipts"]
        ),
        "No checked witness receipt. Do not count witness success",
    )
    print("Receipt in", dest, "under checkpoint.witnesses")


def main(args):
    if args in ([], ["--help"], ["witness"], ["witness", "--help"]):
        print(NOTICE)
        print(
            "No publication. Commands: prepare, check, edit, check-edit, witness --publish-checkpoint"
        )
    elif args == ["prepare"]:
        prepare()
    elif args == ["check"]:
        # Before the check, so the verdict stays the last line. An empty string
        # only: a record without the member says nothing.
        try:
            unnamed = read(GOOD)["records"][0].get("operator") == ""
        except (OSError, ValueError, LookupError, TypeError, AttributeError):
            unnamed = False  # the verifier says what is wrong with the file
        if unnamed:
            print("operator: not given", flush=True)
        require(check(GOOD)["verdict"] == "VALID", "Original did not pass")
    elif args == ["edit"]:
        copy = read(GOOD)
        copy["records"][0]["developer"] += "-edited"
        write(BAD, copy)
        print("Changed records[0].developer only in", BAD)
    elif args == ["check-edit"]:
        result = check(BAD)
        original, edited = read(GOOD), read(BAD)
        agent = original["records"][0]["developer"]
        original["records"][0]["developer"] = agent + "-edited"
        if original == edited and result["verdict"] == "INVALID":
            print("Changed field: records[0].developer (agent ID).", flush=True)
        sys.exit({"VALID": 0, "INVALID": 1, "INCOMPLETE": 2}[result["verdict"]])
    elif args == ["witness", "--publish-checkpoint"]:
        witness()
    else:
        sys.exit(
            "Choose prepare, check, edit, check-edit or read the witness disclosure"
        )


_locks = {}
_state = "starting"


def set_state(state):
    global _state
    _state = state
    for handle in _locks.values():
        try:
            handle.truncate(0)
            handle.write(state.encode("ascii"))
            handle.flush()
        except OSError:
            print(
                "Cannot update recording status. Check the private kit folder.",
                file=sys.stderr,
            )


def repair(state):
    if state == "marker":
        return "Cannot write the readiness marker in the private starter folder. Restore write access for the server, restart the server and run READY again."
    if state == "settings":
        return "Run `unset CAPSULE_SIGNING_KEY_PATH` in the test shell and restart the server."
    if state == "write":
        return "The last write failed. Check the server log, restart, then run `python ../guide/ready.py ADDRESS`."
    if state == "package":
        return "Run `python -m pip install --upgrade --only-binary=:all: 'capsule-evidence>=0.31.0'` in the server environment and restart."
    return "Restore write access to the private kit folder and restart the server. Run `python ../guide/ready.py ADDRESS` again."


def storage_ready():
    import tempfile

    folder = HOME / "later" if GOOD.exists() else HOME
    if folder.is_symlink():
        return False
    ledger = folder / "ledger"
    if ledger.is_symlink() or (
        ledger.exists() and (not ledger.is_dir() or not os.access(ledger, os.W_OK))
    ):
        return False
    for path in (
        ledger / "ledger.db",
        folder / "selected.json",
        HOME / "service.lock",
    ):
        if path.is_symlink() or (
            path.exists() and (not path.is_file() or not os.access(path, os.W_OK))
        ):
            return False
    with tempfile.TemporaryFile(dir=folder if folder.exists() else HOME) as probe:
        probe.write(b"ok")
        probe.flush()
    return True


def recording_state():
    if os.getenv("CAPSULE_SIGNING_KEY_PATH"):
        return "settings"
    try:
        from capsule_evidence import seal

        if not callable(seal):
            return "package"
    except (Exception, SystemExit):
        return "package"
    try:
        with write_lock():
            if storage_ready():
                return "on"
    except (Exception, SystemExit):
        pass
    return "storage"


def version(path, raw):
    stamp = path.stat().st_mtime_ns
    return hashlib.sha256(os.fsencode(path) + str(stamp).encode() + raw).hexdigest()


def loaded():
    """Called at module level by the service itself, never by a business request."""
    frame = sys._getframe(1)
    code = frame.f_code
    path = Path(code.co_filename).resolve()
    raw = path.read_bytes()
    if code.co_name != "<module>" or code != compile(
        raw, code.co_filename, "exec", dont_inherit=True
    ):
        raise ValueError("Reload the current server file")
    if not _locks:
        os.register_at_fork(after_in_child=mark_child)
    try:
        hold(path, version(path, raw))
    except OSError:
        print("Recording off.", repair("marker"), file=sys.stderr)
        return None
    state = recording_state()
    set_state(state)
    if state != "on":
        print("Recording off.", repair(state), file=sys.stderr)
    return answer_armed, record_for


def mark_child():
    # Preloaded workers inherit the parent's module, even without another import.
    for path, handle in list(_locks.items()):
        hold(path, Path(handle.name).name.split("-")[1])


def hold(path, stamp):
    import fcntl

    mark = HOME / f"loaded-{stamp}-{os.getpid()}"
    if path in _locks:
        _locks.pop(path).close()
    handle = mark.open("a+b")
    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    _locks[path] = handle
    set_state(_state)


@contextmanager
def write_lock():
    """Serialize worker writes and freeze the tutorial selection during export."""
    import fcntl

    with (HOME / "service.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def answer_armed():
    try:
        return (HOME / "pending").exists() or (HOME / "in" / "requests.json").exists()
    except OSError:
        print(
            "Cannot read answer settings. Check the private kit folder.", file=sys.stderr
        )
        return False


def record_for(account):
    def note(agent_id, action, reference, *, operator=""):
        try:
            with write_lock():
                folder = HOME / "later" if GOOD.exists() else HOME
                require(not folder.is_symlink(), "Use a private recording folder")
                traced = False
                if "opentelemetry.trace" in sys.modules:
                    from opentelemetry import trace

                    span = trace.get_current_span().get_span_context()
                    traced = span.is_valid
                cid = record(
                    agent_id,
                    action,
                    {"reference": reference},
                    None,
                    owner=account,
                    operator=operator,
                    traced=traced,
                    folder=folder,
                )
                if _state != "on":
                    set_state("on")
                if cid:
                    print("Local log reference:", reference, file=sys.stderr)
                    if traced:
                        print("Trace:", format(span.trace_id, "032x"), file=sys.stderr)
        except (Exception, SystemExit) as exc:
            if _state == "on":
                set_state("write")
            print(
                "Recording failed:",
                type(exc).__name__,
                "Do not repeat the action.",
                file=sys.stderr,
            )

    return note


if __name__ == "__main__":
    main(sys.argv[1:])
