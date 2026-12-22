# SPDX-License-Identifier: Apache-2.0
"""Run the README's commands as two organisations and check what they say.

Every command here is a fenced block of README.md, so the page and the test
cannot drift apart. `capsulectl` must be on PATH.
"""

import json
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
BLOCKS = {name: body for name, body in re.findall(r"^```sh (\S+)\n(.*?)^```$", (HERE / "README.md").read_text(), re.M | re.S)}
ORGS = ("org-a", "org-b")


def test_readme_has_every_step():
    assert set(BLOCKS) == {"setup-org-a", "setup-org-b", "keys", "profile", "record", "serve", "ask", "verify", "show", "refused"}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Organisation:
    """One organisation's terminal: the variables of its setup block, on free ports."""

    def __init__(self, work, name, ports):
        peer = ORGS[1 - ORGS.index(name)]
        self.work = work
        self.env = {**os.environ, "ORG": name, "PEER": peer, "PORT": str(ports[name]), "PEER_PORT": str(ports[peer])}
        # The `keys` block exports it; the later blocks run in the same terminal.
        self.env["XDG_CONFIG_HOME"] = str(work / name / "config")

    def run(self, block, check=True):
        done = subprocess.run(
            ["sh", "-eu", "-c", BLOCKS[block]], cwd=self.work, env=self.env,
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120,
        )
        if check:
            assert done.returncode == 0, f"{block} ({self.env['ORG']}): {done.stdout}{done.stderr}"
        return done

    def json(self, name):
        return json.loads((self.work / self.env["ORG"] / name).read_text())


def wait_for(port):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise AssertionError(f"nothing answers on port {port}")


@pytest.fixture(scope="module")
def recorded(tmp_path_factory):
    """Both organisations set up, with the booking recorded."""
    work = tmp_path_factory.mktemp("two-organisations")
    for name in ("booking.json", "serve.py", "show.py"):
        shutil.copy(HERE / name, work / name)
    ports = {name: free_port() for name in ORGS}
    a, b = (Organisation(work, name, ports) for name in ORGS)
    for block in ("keys", "profile", "record"):
        a.run(block)
        b.run(block)
    return work, ports, a, b


@pytest.fixture(scope="module")
def orgs(recorded):
    """Both servers running, and each organisation's ask verified."""
    work, ports, a, b = recorded
    # Temporary, while #1087 is unmerged: remove before this example merges.
    if "--request-head" not in subprocess.run(["capsulectl", "respond", "--help"], capture_output=True, text=True).stdout:
        pytest.skip("this capsulectl has no `respond --request-head` yet (#1087): the HTTP steps are NOT RUN")
    servers = [
        # `exec`, so that terminating the process stops the server, not only its shell.
            subprocess.Popen(["sh", "-c", BLOCKS["serve"].replace("python3 ", "exec python3 ")], cwd=work, env=o.env, stdin=subprocess.DEVNULL)
        for o in (a, b)
    ]
    try:
        for port in ports.values():
            wait_for(port)
        for block in ("ask", "verify"):
            a.run(block)
            b.run(block)
        yield a, b
    finally:
        for server in servers:
            server.terminate()
            server.wait(timeout=10)


def test_both_record_the_same_booking(recorded):
    _, _, a, b = recorded
    assert a.json("publish.json")["sealed_id"] == b.json("publish.json")["sealed_id"]
    assert a.json("publish.json")["capsule_id"] != b.json("publish.json")["capsule_id"]


@pytest.mark.parametrize("side", [0, 1])
def test_each_gets_and_verifies_the_others_record(orgs, side):
    org = orgs[side]
    assert org.json("verified.json")["outcome"] == "artifact"
    assert "Same booking" in org.run("show").stdout


def test_an_unsigned_ask_gets_a_refusal_and_no_record(orgs):
    a, _ = orgs
    a.run("refused")
    refusal = a.json("refused.json")
    assert refusal["reason"] in ("request_unauthenticated", "policy_declined") and "artifact" not in refusal


def verify_reply(org, reply, signer_key_file, checkpoint_key_file):
    """The verify step with the reply and the keys swapped, under a new request."""
    env = org.env["ORG"]
    command = (
        f'capsulectl --profile {env} request --for "$(python3 -c \'import json,sys; print(json.load(sys.stdin)["record_id"])\' < {env}/asked.json)" '
        f'--response {reply} --responder-key "$(cat {signer_key_file})" --responder-checkpoint-key "$(cat {checkpoint_key_file})"'
    )
    return subprocess.run(["sh", "-c", command], cwd=org.work, env=org.env, capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("wrong", ["responder key", "checkpoint key", "changed reply"])
def test_a_reply_that_does_not_check_out_is_refused(orgs, wrong):
    a, _ = orgs
    a.run("ask")
    reply = "org-a/reply.json"
    signer, checkpoint = "exchange/org-b.pub", "exchange/org-b.checkpoint.pub"
    if wrong == "responder key":
        signer = "exchange/org-a.pub"
    elif wrong == "checkpoint key":
        checkpoint = "exchange/org-a.checkpoint.pub"
    else:
        changed = a.json("reply.json")
        changed["issued_at"] = "2020-01-01T00:00:00Z"
        (a.work / "org-a" / "changed.json").write_text(json.dumps(changed))
        reply = "org-a/changed.json"
    done = verify_reply(a, reply, signer, checkpoint)
    assert done.returncode != 0, done.stdout


def test_a_different_booking_does_not_match(orgs, tmp_path):
    a, _ = orgs
    other = {**a.json("publish.json"), "sealed_id": "0" * 64}
    (tmp_path / "publish.json").write_text(json.dumps(other))
    done = subprocess.run(["python3", "show.py", "org-a/verified.json", str(tmp_path / "publish.json")], cwd=a.work, capture_output=True, text=True)
    assert done.returncode != 0 and "Not the same booking" in done.stderr
