"""Print the edit for your app, and compare its logs. Never import or change the app."""

import hashlib
import os
import sys
from pathlib import Path

from one_action import HOME, read, write

SNAP = HOME / "answer-before.json"
ROOT = Path.cwd()
SKIP = {
    "venv",
    "env",
    "node_modules",
    "build",
    "dist",
    "site-packages",
    "__pycache__",
    "vendor",
}


def files(suffixes):
    for base, dirs, names in os.walk(ROOT):
        path = Path(base)
        dirs[:] = [
            d
            for d in dirs
            if not d.startswith(".")
            and d not in SKIP
            and not (path / d).is_symlink()
            and not (path / d / "pyvenv.cfg").exists()
        ]
        for name in sorted(names):
            p = path / name
            if (
                not name.startswith(".")
                and p.suffix in suffixes
                and not p.is_symlink()
                and p.is_file()
            ):
                yield p


def digest(p):
    with p.open("rb") as f:
        h = hashlib.sha256()
        for data in iter(lambda: f.read(65536), b""):
            h.update(data)
    return h.hexdigest()


def logs():
    return {
        str(p.relative_to(ROOT)): digest(p)
        for p in files({".jsonl", ".ndjson", ".log"})
    }


def snapshot():
    write(SNAP, logs())


def report():
    old = read(SNAP)
    new = logs()
    if not (old or new):
        print("No .log, .jsonl or .ndjson files to compare. Check your trace.")
    for name in sorted(set(old) | set(new)):
        print(
            "Answer comparison",
            name,
            "byte-identical" if old.get(name) == new.get(name) else "CHANGED",
        )


MANUAL = """Paste these into the handler that does the action, with your own variable names. Keep this import after sign-in and before any action:

import os, pathlib
if os.getenv("ONE_ACTION_HOME"):
    from exchange import for_owner
    if (note := for_owner(account)) is None: return "Answer only. No action taken."
else:
    try:
        waiting = os.listdir(pathlib.Path.home() / ".one-action-waiting")
    except FileNotFoundError:
        waiting = []
    if waiting: return "Not run: an exchange is waiting. Finish it in its setup shell first."


After success before returning:

if os.getenv("ONE_ACTION_HOME"):
    note(agent_id, "operation", ref)

Keep the original return. Continue to step 2 for the READY check.

To name the organisation accountable for the app, write the line as note(agent_id, "operation", ref, operator=name), where name comes from your app's own configuration. The name goes into the record, and so to whoever receives it. Without it the record names no operator."""


def main():
    if sys.argv[1:] == []:
        print(MANUAL)
    elif sys.argv[1:] == ["service"]:
        from action_ready import SERVICE

        if not SERVICE.exists():
            with SERVICE.open("x") as flag:
                flag.write(str(ROOT))
        source = HOME / "kit" / "one_action.py"
        print(f"""Use the server's existing sign-in. Run the test server from this shell.
After sign-in, block business dispatch while the answer route is armed.

if _receipt is not None:
    answer_armed, record_for = _receipt
    if answer_armed():
        return paused_response()
    note = record_for(account)

After successful dispatch, before the original return:

if _receipt is not None:
    note(agent_id, "operation", ref)
else:
    print("Recording off. Payment or action completed without a record. Do not repeat the action.", file=_receipt_sys.stderr)

Use your authenticated account ID, safe values and your framework's paused response (409).
To name the organisation accountable for the app, write the line as note(agent_id, "operation", ref, operator=name), where name comes from your app's own configuration. The name goes into the record, and so to whoever receives it. Without it the record names no operator.
After the handler, at module level before server startup, add this private local loader:

try:
    import sys as _receipt_sys
    import hashlib as _receipt_hash
    from pathlib import Path as _receipt_path
    _receipt_file = {str(source)!r}
    _receipt_bytes = _receipt_path(_receipt_file).read_bytes()
    if _receipt_hash.sha256(_receipt_bytes).hexdigest() != "{digest(source)}":
        raise ValueError("Starter changed")
    _receipt_module = {{"__file__": _receipt_file, "__name__": "_one_action_service"}}
    exec(compile(_receipt_bytes, _receipt_file, "exec", dont_inherit=True), _receipt_module)
    _receipt_start = _receipt_module["loaded"]
    _receipt = _receipt_start()
except (Exception, SystemExit):
    _receipt = None
    print("Recording off. Restore the original private kit folder and restart the server.", file=_receipt_sys.stderr)

Restart the test server in the background in this shell. Before testing, run python ../guide/ready.py with the local URL your test calls.
At ANSWER ONLY run python -m exchange answer from the app root.
It writes and calls a separate POST /answer route in process. No payment route is called.""")
    else:
        sys.exit("Use action_setup or action_setup service")


if __name__ == "__main__":
    main()
