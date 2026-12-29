"""Route adapter and file delivery. Inspector runs its own program."""

import os
import subprocess
import sys

# Include setup and import failures in the answer command's safety message.
if __name__ == "__main__" and sys.argv[1:2] == ["answer"]:
    try:
        if len(sys.argv) != 2:
            sys.exit("Use python -m exchange answer without arguments.")
        from answer_entry import main as serve_answer

        serve_answer()
    except (SystemExit, KeyboardInterrupt, Exception) as exc:
        reason = (
            exc.code
            if isinstance(exc, SystemExit) and isinstance(exc.code, str)
            else type(exc).__name__
        )
        sys.exit(f"{reason} Not answered: do not run your test in its place.")
    sys.exit(0)

from action_mail import IN, OUT, WAIT, WAITING, ask, check, hold, offer, only, reply  # noqa: E402
from one_action import GOOD, HOME, PICK, observe, read, require  # noqa: E402

PEER = HOME / "peer"


def answer_armed():
    return WAIT.exists() or (IN / "requests.json").exists()


def answer_request(account):
    """Call only from a separate authenticated request."""
    if answer_armed():
        permitted = only(account)
        print(
            "Signed-in account matches recording account:",
            "yes" if permitted(read(PICK)["id"]) else "no",
            file=sys.stderr,
        )
        reply(permitted)
        print("Answer only. Stopped before dispatch.", file=sys.stderr)
        return True
    return False


def for_owner(account):
    """Return a recorder, or None when the caller must return before dispatch."""
    if answer_request(account):
        return None
    try:
        waiting = os.listdir(WAITING)
    except FileNotFoundError:
        waiting = []
    if waiting:
        # Another set-up's exchange, or requests that have not arrived yet.
        print("Not run: an exchange is waiting.", file=sys.stderr)
        return None
    return record_for(account)


def record_for(account):
    def note(agent_id, action, reference, *, operator=""):
        if GOOD.exists():
            return
        trace = False
        if "opentelemetry.trace" in sys.modules:
            from opentelemetry import trace as ot

            trace = ot.get_current_span().get_span_context().is_valid
        cid = observe(
            agent_id,
            action,
            {"reference": reference},
            None,
            owner=account,
            operator=operator,
            traced=trace,
        )
        if cid:
            print("Local log reference:", reference, file=sys.stderr)
            if trace:
                print(
                    "Trace:",
                    format(ot.get_current_span().get_span_context().trace_id, "032x"),
                    file=sys.stderr,
                )

    return note


def transfer(src, dest, names):
    for name in names.split():
        # Overwrites, so a corrected reply can be sent again.
        (dest / "in" / name).write_bytes((src / "out" / name).read_bytes())


def peer(turn):
    subprocess.run(
        [sys.executable, "-m", "inspector", turn],
        env=dict(
            PATH=os.environ["PATH"],
            INSPECTOR_PARENT=str(os.getpid()),
            HOME=str(PEER),
            PYTHONPATH=str(HOME / "kit"),
            ONE_ACTION_HOME=str(PEER),
            PYTHONDONTWRITEBYTECODE="1",
        ),
        cwd=PEER,
        check=True,
    )


def local_start():
    PEER.mkdir(mode=0o700)
    (PEER / "in").mkdir()
    offer()
    transfer(HOME, PEER, "offer.json producer.pub.pem")
    peer("ask")
    hold()
    transfer(PEER, HOME, "requests.json")
    from action_setup import snapshot

    snapshot()
    WAIT.touch()
    print(
        "ANSWER ONLY. Never repeat a payment, send or real action. Use python -m exchange answer for the separate signed-in route."
    )


def local_finish():
    require((OUT / "answers.json").exists(), "Your app has not answered")
    transfer(HOME, PEER, "answers.json")
    print("Inspector checks your reply", flush=True)
    peer("inspect")
    transfer(PEER, HOME, "offer.json producer.pub.pem")
    ask()
    transfer(HOME, PEER, "requests.json")
    peer("respond")
    transfer(PEER, HOME, "answers.json")
    print("You check the inspector's reply", flush=True)
    finish_check()
    from action_setup import report

    report()


def finish_check():
    check()
    (IN / "requests.json").rename(HOME / "handled.json")
    WAIT.unlink(missing_ok=True)
    (WAITING / HOME.name).unlink(missing_ok=True)
    print("Answer route closed.")


def main():
    commands = {
        "start": local_start,
        "finish": local_finish,
        "offer": offer,
        "ask": ask,
        "check": finish_check,
    }
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit("Choose start, answer, finish, offer, ask or check")
    commands[sys.argv[1]]()
    if sys.argv[1] in ("offer", "ask"):
        hold()  # a partner's requests are copied in by hand


if __name__ == "__main__":
    main()
