"""Standalone requester with a private directory and its own keys."""

import json
import os
import sys
from pathlib import Path

from action_mail import IN, ask, check, offer, only, reply
from one_action import HOME, KEY, read, record, require


def main(turn):
    require(
        HOME == Path.cwd()
        and HOME.name == "peer"
        and os.getppid() == int(os.environ["INSPECTOR_PARENT"]),
        "Use exchange start or finish",
    )
    rid = read(IN / "offer.json")["record"]
    if turn == "ask":
        record(
            "Inspector", "request", {"record": rid}, {"requested": True}, owner="local"
        )
    else:
        require(KEY.exists(), "Inspector key missing")
    (HOME / (turn + ".process.json")).write_text(
        json.dumps(dict(pid=os.getpid(), parent=os.getppid(), folder=str(HOME)))
    )
    print("Inspector PID", os.getpid(), "in", HOME, flush=True)
    if turn == "ask":
        ask()
    elif turn == "inspect":
        check()
        record("Inspector", "inspect", {"record": rid}, {"received": 1}, owner="local")
        offer()
    elif turn == "respond":
        reply(only("local"))
    else:
        sys.exit("Unknown turn")


if __name__ == "__main__":
    main(sys.argv[1])
