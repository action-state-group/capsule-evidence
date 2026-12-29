# SPDX-License-Identifier: Apache-2.0
"""examples/share-one-action, run as its page says: in temporary folders outside
Git, with real processes and local listeners, and no network beyond loopback.

Needs capsule-evidence installed, a POSIX shell and lsof.
"""

import base64
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "share-one-action"

# Loaded by every process of a test: refuses any connection off this machine.
NO_NETWORK = """
import socket

_connect, _connect_ex = socket.socket.connect, socket.socket.connect_ex
_resolve = socket.getaddrinfo
LOCAL = ("127.0.0.1", "::1", "localhost", None)


def _allow(sock, address):
    if sock.family in (socket.AF_INET, socket.AF_INET6) and address[0] not in LOCAL:
        raise OSError("network is blocked in tests")


def connect(self, address):
    _allow(self, address)
    return _connect(self, address)


def connect_ex(self, address):
    _allow(self, address)
    return _connect_ex(self, address)


def getaddrinfo(host, *args, **kwargs):
    if host not in LOCAL:
        raise OSError("network is blocked in tests")
    return _resolve(host, *args, **kwargs)


socket.socket.connect, socket.socket.connect_ex = connect, connect_ex
socket.getaddrinfo = getaddrinfo
"""


class Lab:
    """A work folder with guide/ beside an app that is its own Git repository."""

    def __init__(self, base):
        self.base = base
        self.app = base / "app"
        self.app.mkdir()
        (self.app / ".git").mkdir()
        shutil.copytree(EXAMPLE / "guide", base / "guide")
        guard = base / "nonet"
        guard.mkdir()
        (guard / "sitecustomize.py").write_text(NO_NETWORK)
        bin_dir = base / "bin"
        bin_dir.mkdir()
        # A wrapper, not a symlink: a symlink would lose the environment's packages.
        script = bin_dir / "python"
        script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        script.chmod(0o755)
        self.env = {
            "PATH": os.pathsep.join([str(bin_dir), os.environ["PATH"]]),
            "HOME": str(base / "home"),
            "PYTHONPATH": str(guard),
            "PYTHONDONTWRITEBYTECODE": "1",
            "CAPSULE_WITNESS": "off",
        }
        self.home = None

    def run(self, *args, status=0, env=None, cwd=None):
        done = subprocess.run(
            ["python", *args],
            cwd=cwd or self.app,
            env={**self.env, **(env or {})},
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert done.returncode == status, (args, done.stdout, done.stderr)
        return done.stdout + done.stderr

    def setup(self):
        """`. ../guide/start.sh`, keeping what it exports."""
        done = subprocess.run(
            ["sh", "-c", '. ../guide/start.sh >/dev/null && printf %s "$ONE_ACTION_HOME"'],
            cwd=self.app,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert done.returncode == 0, done.stderr
        self.home = Path(done.stdout)
        kit = self.home / "kit"
        # The inspector gets only the kit on its path, so the guard goes there too.
        (kit / "sitecustomize.py").write_text(NO_NETWORK)
        self.env["ONE_ACTION_HOME"] = str(self.home)
        self.env["PYTHONPATH"] = os.pathsep.join([str(kit), self.env["PYTHONPATH"]])
        return self.home


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path.resolve())


# --- the archive ------------------------------------------------------------


def check_archive(folder):
    return subprocess.run(
        [sys.executable, str(folder / "build.py"), "--check"],
        capture_output=True,
        text=True,
    )


def test_the_archive_and_the_page_match_the_source():
    done = check_archive(EXAMPLE)
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize(
    "changed, stale",
    [
        ("src/one_action.py", "one-action.zip, start.sh"),
        ("guide/one-action.zip", "one-action.zip"),
        ("guide/start.sh", "start.sh"),
    ],
)
def test_the_archive_check_fails_on_a_changed_file(tmp_path, changed, stale):
    copy = tmp_path / "example"
    shutil.copytree(EXAMPLE, copy)
    path = copy / changed
    if path.name == "start.sh":
        path.write_text(re.sub(r"[0-9a-f]{64}", "0" * 64, path.read_text()))
    else:
        path.write_bytes(path.read_bytes() + b"\n")
    done = check_archive(copy)
    assert done.returncode == 1
    assert f"Out of date: {stale}." in done.stderr


# --- setup ------------------------------------------------------------------


def test_setup_keeps_its_private_folder_out_of_the_app_repository(lab):
    home = lab.setup()
    assert home.parent == lab.base
    assert lab.app not in home.parents
    assert home.stat().st_mode & 0o077 == 0
    assert sorted(p.name for p in lab.app.iterdir()) == [".git"]


def test_setup_refuses_the_home_folder_and_a_changed_archive(lab):
    digest = re.search(r"[0-9a-f]{64}", (lab.base / "guide/start.sh").read_text())[0]
    out = lab.run("../guide/unpack.py", digest, status=1, env={"HOME": str(lab.base)})
    assert "dedicated work folder" in out
    out = lab.run("../guide/unpack.py", "0" * 64, status=1)
    assert "Starter checksum mismatch" in out
    assert not list(lab.base.glob("action-*"))


@pytest.mark.parametrize("module", ["action_ready.py", "target.py", "witnesses.json"])
def test_ready_refuses_a_changed_or_missing_file(lab, module):
    command_app(lab)
    path = lab.home / "kit" / module
    original = path.read_bytes()
    path.write_bytes(original + b"\n")
    assert "Recording off" in lab.run("../guide/ready.py", status=1)
    path.unlink()
    assert "Recording off" in lab.run("../guide/ready.py", status=1)
    path.write_bytes(original)
    assert "READY (file only, no server checked)" in lab.run("../guide/ready.py")


# --- a command app: record, check, edit, exchange ---------------------------

LOGIN = """def current_user():
    return "tester"


def require_user():
    return current_user()
"""

COMMAND_APP = """import base64
import json

from login import require_user

AGENT = "shop-agent"


def create(agent_id):
    with open("orders.jsonl", "a") as out:
        out.write(json.dumps({"agent_id": agent_id, "order_id": "o-1"}) + "\\n")
    return "o-1"


def main():
    user = require_user()
    order_id = create(AGENT)
    print("made", order_id, "for", user)


main()
"""


def paste_the_edit(lab):
    """Paste the two blocks `action_setup` prints, as a reader would."""
    path = lab.app / "app.py"
    text = lab.run("-m", "action_setup")
    assert path.read_text() == COMMAND_APP  # setup changes no file
    assert "The edit is not in" in lab.run("../guide/ready.py", status=1)
    before = printed(text, "import os, pathlib\n", "\n\nAfter success").replace("(account)", "(user)")
    after = printed(text, 'if os.getenv("ONE_ACTION_HOME"):\n    note(', "\n\nKeep the")
    after = after.replace('note(agent_id, "operation", ref)', 'note(AGENT, "create", order_id)')
    edited = COMMAND_APP.replace(
        "    order_id = create(AGENT)\n",
        indented(before) + "\n    order_id = create(AGENT)\n" + indented(after) + "\n",
    )
    path.write_text(edited)


def command_app(lab):
    (lab.app / "login.py").write_text(LOGIN)
    (lab.app / "app.py").write_text(COMMAND_APP)
    lab.setup()
    paste_the_edit(lab)
    assert "READY (file only" in lab.run("../guide/ready.py")
    assert "Recorded create for shop-agent" in lab.run("app.py")


def orders(lab):
    return len((lab.app / "orders.jsonl").read_text().splitlines())


def use_the_app_sign_in(lab):
    out = lab.run("-m", "exchange", "answer", status=1)
    assert "App sign-in not found" in out and "Not answered" in out
    (route,) = lab.home.glob("answer-*.py")
    text = route.read_text()
    route.write_text(
        re.sub(
            r"    account = None  #.*",
            "    from login import current_user\n    account = current_user()",
            text,
        )
    )
    return route


def test_record_check_edit_and_exchange(lab):
    command_app(lab)
    assert "VALID" in lab.run("-m", "one_action", "prepare")
    assert "VALID" in lab.run("-m", "one_action", "check")
    lab.run("-m", "one_action", "edit")
    out = lab.run("-m", "one_action", "check-edit", status=1)
    assert "INVALID" in out and "Changed field: records[0].developer" in out

    log = (lab.app / "orders.jsonl").read_bytes()
    assert "ANSWER ONLY" in lab.run("-m", "exchange", "start")
    use_the_app_sign_in(lab)
    assert "204" in lab.run("-m", "exchange", "answer")
    out = lab.run("-m", "exchange", "finish")
    assert "Received 1 from shop-agent" in out and "Received 1 from Inspector" in out
    assert "Signed refusal" in out and "byte-identical" in out
    assert (lab.app / "orders.jsonl").read_bytes() == log
    assert not list(lab.app.rglob("*.pem")) and not list(lab.app.rglob("ledger*"))


CHAT_APP = """import secrets

SESSIONS = {}


def cancel(token, order_id):
    account = SESSIONS[token]
    with open("orders.jsonl", "a") as out:
        out.write(order_id + "\\n")
    return "cancelled " + order_id


def main():
    # The sign-in lives only in this process: no other one can answer for it.
    token = secrets.token_hex(16)
    SESSIONS[token] = "ana"
    for order_id in iter(input, "quit"):
        print(cancel(token, order_id), flush=True)


main()
"""


def chat(lab, typed, env=None):
    done = subprocess.run(
        ["python", "app.py"],
        cwd=lab.app,
        env=env or lab.env,
        input=typed + "\nquit\n",
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout + done.stderr


def test_a_chat_that_signs_in_itself_answers_without_acting(lab):
    (lab.app / "app.py").write_text(CHAT_APP)
    lab.setup()
    text = lab.run("-m", "action_setup")
    before = printed(text, "import os, pathlib\n", "\n\nAfter success")
    after = printed(text, 'if os.getenv("ONE_ACTION_HOME"):\n    note(', "\n\nKeep the")
    after = after.replace('note(agent_id, "operation", ref)', 'note("shop-agent", "cancel", order_id)')
    action = '    with open("orders.jsonl"'
    done = '    return "cancelled "'
    edited = CHAT_APP.replace(action, indented(before) + "\n" + action)
    (lab.app / "app.py").write_text(edited.replace(done, indented(after) + "\n" + done))
    assert "cancelled o-1" in chat(lab, "o-1")
    assert "VALID" in lab.run("-m", "one_action", "prepare")

    log = (lab.app / "orders.jsonl").read_bytes()
    bare = {name: value for name, value in lab.env.items() if name != "ONE_ACTION_HOME"}
    assert "ANSWER ONLY" in lab.run("-m", "exchange", "start")

    # Set-up missing: a chat started from another shell refuses to act.
    out = chat(lab, "o-1", env=bare)
    assert "Not run: an exchange is waiting." in out and "cancelled" not in out
    assert (lab.app / "orders.jsonl").read_bytes() == log

    # Another set-up, made in a new shell, refuses too.
    env = dict(lab.env)
    del env["ONE_ACTION_HOME"]
    other = subprocess.run(
        ["sh", "-c", '. ../guide/start.sh >/dev/null && printf %s "$ONE_ACTION_HOME"'],
        cwd=lab.app,
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout
    out = chat(lab, "o-1", env={**lab.env, "ONE_ACTION_HOME": other})
    assert "Not run: an exchange is waiting." in out and "cancelled" not in out
    assert (lab.app / "orders.jsonl").read_bytes() == log

    # Set-up present: it answers, and acts no more than that.
    out = chat(lab, "o-1")
    assert "Answer only. No action taken." in out and "Answer only. Stopped before dispatch." in out
    assert "matches recording account: yes" in out and "cancelled" not in out
    assert (lab.app / "orders.jsonl").read_bytes() == log
    out = lab.run("-m", "exchange", "finish")
    assert "Received 1 from shop-agent" in out and "Received 1 from Inspector" in out

    # Once finished, nothing is refused.
    assert "cancelled o-2" in chat(lab, "o-2", env=bare)


def test_two_builders_hold_the_action_from_the_offer_to_the_check(lab):
    (lab.app / "login.py").write_text(LOGIN)
    (lab.app / "app.py").write_text(COMMAND_APP)
    lab.setup()
    waiting = Path(lab.env["HOME"]) / ".one-action-waiting"
    # An offer with no record yet fails and holds nothing.
    lab.run("-m", "exchange", "offer", status=1)
    assert not waiting.exists()
    paste_the_edit(lab)
    lab.run("app.py")
    lab.run("-m", "exchange", "offer")
    assert [p.read_text() for p in waiting.iterdir()] == [str(lab.home)]
    before = orders(lab)
    assert "Not run: an exchange is waiting." in lab.run("app.py")
    assert orders(lab) == before


def test_the_answer_route_takes_the_token_line_the_page_gives(lab):
    """An app with no current user: START.md's line reads a token from the shell."""
    page = (EXAMPLE / "guide" / "START.md").read_text()
    (line,) = re.findall(r"`(import os; from auth import verify_token; [^`]+)`", page)
    command_app(lab)
    (lab.app / "auth.py").write_text('def verify_token(token):\n    return {"t-1": "tester"}[token]\n')
    lab.run("-m", "exchange", "start")
    route = use_the_app_sign_in(lab)
    route.write_text(route.read_text().replace(
        "from login import current_user\n    account = current_user()", line))
    lab.env["APP_TOKEN"] = "wrong"
    assert "App sign-in failed (KeyError)" in lab.run("-m", "exchange", "answer", status=1)
    lab.env["APP_TOKEN"] = "t-1"
    assert "204" in lab.run("-m", "exchange", "answer")


def test_the_answer_route_never_guesses_the_sign_in(lab):
    command_app(lab)
    lab.run("-m", "exchange", "start")
    assert "App sign-in not found" in lab.run("-m", "exchange", "answer", status=1)
    assert not (lab.home / "out" / "answers.json").exists()


@pytest.mark.parametrize("user, status", [(None, "401"), ("", "401"), ("mallory", "204")])
def test_the_answer_route_gives_the_record_only_to_its_account(lab, user, status):
    command_app(lab)
    lab.run("-m", "exchange", "start")
    route = use_the_app_sign_in(lab)
    out = lab.run(
        "-c",
        "import runpy, sys\n"
        "entry = runpy.run_path(sys.argv[1])\n"
        f"env = dict(REQUEST_METHOD='POST', PATH_INFO='/answer', REMOTE_USER={user!r})\n"
        "entry['application'](env, lambda code, headers: print('STATUS', code))\n",
        str(route),
    )
    assert f"STATUS {status}" in out
    answers = lab.home / "out" / "answers.json"
    if status == "401":
        assert not answers.exists()
    else:
        assert out.count("refused") == 2 and "answered" not in out
        lab.run("-m", "exchange", "finish", status=1)
        # Answered again by the right account, the same exchange completes.
        assert "204" in lab.run("-m", "exchange", "answer")
        assert "Received 1 from shop-agent" in lab.run("-m", "exchange", "finish")
        assert not (lab.home / "pending").exists()


def test_the_witness_step_sends_only_when_the_witness_is_on(lab):
    command_app(lab)
    lab.run("-m", "one_action", "prepare")
    args = ("-m", "one_action", "witness", "--publish-checkpoint")
    for setting in ("off", "stub"):
        out = lab.run(*args, status=1, env={"CAPSULE_WITNESS": setting})
        assert "Witness disabled or simulated" in out
    stubbed = (
        "import capsule_evidence, one_action\n"
        "capsule_evidence.push = lambda ledger, ts_url: print('PUSH', ts_url)\n"
        "one_action.main(['witness', '--publish-checkpoint'])\n"
    )
    out = lab.run("-c", stubbed, status=1, env={"CAPSULE_WITNESS": ""})
    assert "PUSH https://witness.agentactioncapsule.org" in out
    assert "No checked witness receipt" in out


def test_the_witnessed_check_prints_words_and_keeps_the_json_to_itself(lab, monkeypatch):
    # A receipt from a local stub witness, built by the package's own test helpers.
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "python" / "tests"))
    from _stub_receipt import TEST_TS_PUBLIC_KEY_PEM, build_stub_receipt_b64, checkpoint_entry_hash
    from cryptography.hazmat.primitives import serialization

    from capsule_evidence.checkpoint_keys import verify_statement
    from capsule_evidence.keys import ledger_public_keys

    WITNESS = "https://witness.example"

    command_app(lab)
    lab.run("-m", "one_action", "prepare")
    bundle = json.loads((lab.home / "original.json").read_bytes())
    cose = bundle["checkpoint"]["cose"]
    statement = base64.urlsafe_b64decode(cose + "=" * (-len(cose) % 4))
    checked = verify_statement(statement, ledger_public_keys(lab.home / "ledger"))
    entry = checkpoint_entry_hash(checked.decoded.to_checkpoint_record().to_dict())
    bundle["checkpoint"]["witnesses"] = [
        {
            "ts_url": WITNESS,
            "entry_hash": entry,
            "receipt_b64": build_stub_receipt_b64(entry),
            "leaf_index": "0",
            "tree_size": "1",
        }
    ]
    (lab.home / "stubbed.json").write_text(json.dumps(bundle))
    key = serialization.load_pem_public_key(TEST_TS_PUBLIC_KEY_PEM).public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    witness = {"name": "test witness", "endpoint": WITNESS, "since": "2026-01-01", "key_ids": [key.hex()]}
    (lab.home / "stub-witnesses.json").write_text(
        json.dumps({"directory_version": "1", "witnesses": [witness]})
    )
    script = (
        "import one_action as o\n"
        "o.DIRECTORY = o.HOME / 'stub-witnesses.json'\n"
        "r = o.check(o.HOME / 'stubbed.json', witnessed=True)\n"
        "print('RESULT', r['verdict'], r['witnesses']['status'])\n"
    )
    out = lab.run("-c", script)
    assert f"{WITNESS}: ok" in out
    assert "\nVALID\n" in out  # the whole line, as step 7 of the page says
    assert "The verifier’s last line is `VALID`" in (lab.base / "guide" / "START.md").read_text()
    assert '"proven"' not in out and "RESULT VALID pass" in out


def rows(out, mark):
    return [line for line in out.splitlines() if line.startswith(f"  {mark} ")]


@pytest.mark.skipif(
    os.environ.get("SHARE_ONE_ACTION_PAGE") != "published",
    reason="START.md describes the published release, not this checkout",
)
def test_the_page_says_what_the_published_release_prints(lab):
    page = (lab.base / "guide" / "START.md").read_text()
    command_app(lab)

    lab.run("-m", "one_action", "prepare")
    out = lab.run("-m", "one_action", "check")
    assert out.rstrip().endswith("\nVALID") and "The last line is `VALID`" in page
    assert len(rows(out, "NOT SHOWN")) == 1 and "One row says `NOT SHOWN`" in page
    assert not rows(out, "EARLIER FORM") and "EARLIER FORM" not in page
    assert "Not independently verified" not in out and "Not independently verified" not in page

    lab.run("-m", "one_action", "edit")
    out = lab.run("-m", "one_action", "check-edit", status=1)
    assert len(rows(out, "FAIL")) == 4 and "Four checks fail together" in page
    assert "INVALID" in out and "**INVALID**" in page
    assert "Changed field: records[0].developer" in out and "`Changed field: records[0].developer`" in page

    lab.run("-m", "exchange", "start")
    use_the_app_sign_in(lab)
    lab.run("-m", "exchange", "answer")
    out = lab.run("-m", "exchange", "finish")
    assert "INCOMPLETE" in out and "**INCOMPLETE**" in page
    assert "Exit 2" in out and not rows(out, "FAIL") and "Exit 2, with no FAIL row" in page
    assert not rows(out, "EARLIER FORM") and "earlier form" not in page
    assert "Received 1" in out and "byte-identical" in out


def test_an_interrupted_write_or_another_account_does_not_reach_the_offer(lab):
    lab.setup()
    (lab.home / "selecting.json").write_text("{")
    script = (
        "import one_action\n"
        "first = one_action.record('a', 'act', 1, 2, owner='alice')\n"
        "one_action.record('a', 'act', 1, 2, owner='mallory')\n"
        "assert 'previous' not in one_action.read(one_action.PICK)\n"
        "one_action.record('a', 'act', 1, 2, owner='alice')\n"
        "assert 'previous' not in one_action.read(one_action.PICK)\n"
        "second = one_action.read(one_action.PICK)['id']\n"
        "one_action.record('a', 'act', 1, 2, owner='alice')\n"
        "assert one_action.read(one_action.PICK)['previous'] == second != first\n"
    )
    lab.run("-c", script)
    assert not list(lab.home.glob("selecting-*"))


# --- a server ---------------------------------------------------------------

# One process by default. "fork" keeps a listening supervisor, which never loads
# the app's edit, above the workers;
# "shared" starts one of several workers that each listen on the port themselves.
SERVER = '''import os
import socket
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


sock = None
if "fork" in sys.argv:
    sock = socket.socket()
    sock.bind(("127.0.0.1", int(sys.argv[1])))
    sock.listen()
    for _ in range(2):
        if os.fork() == 0:
            break
    else:
        os.wait()
        sys.exit()


def pay(user):
#BEFORE
    with open("payments.log", "a") as out:
        out.write(user + "\\n")
    ref = "p-1"
#AFTER
    return 200


#LOADER

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.send_response(pay("alice"))
        self.end_headers()

    def log_message(self, *args):
        pass


class Server(HTTPServer):
    def server_bind(self):
        if "shared" in sys.argv:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        super().server_bind()


server = Server(("127.0.0.1", int(sys.argv[1])), Handler, bind_and_activate=sock is None)
if sock is not None:
    server.socket = sock
server.serve_forever()
'''

NO_EDIT = SERVER.replace("#BEFORE\n", "").replace("#AFTER\n", "").replace("#LOADER\n", "")


def printed(text, start, end):
    begin = text.index(start)
    return text[begin : text.index(end, begin)].strip("\n")


def indented(block):
    return "\n".join("    " + line if line else "" for line in block.splitlines())


def server_app(lab):
    """Apply the three blocks `action_setup service` prints, as a reader would."""
    (lab.app / "server.py").write_text(NO_EDIT)
    lab.setup()
    text = lab.run("-m", "action_setup", "service")
    before = printed(text, "if _receipt is not None:\n    answer_armed", "\n\nAfter successful")
    before = before.replace("record_for(account)", "record_for(user)")
    before = before.replace("paused_response()", "409")
    after = printed(text, "if _receipt is not None:\n    note(", "\n\nUse your authenticated")
    after = after.replace('note(agent_id, "operation", ref)', 'note("shop-agent", "pay", ref)')
    loader = printed(text, "try:\n    import sys as _receipt_sys", "\n\nRestart the test server")
    edited = SERVER.replace("#BEFORE", indented(before)).replace("#AFTER", indented(after))
    (lab.app / "server.py").write_text(edited.replace("#LOADER", loader))


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Servers:
    """Servers started the usual way: a new shell, without the setup variables."""

    def __init__(self, lab):
        self.lab = lab
        self.port = free_port()
        self.running = []

    def start(self, *mode):
        env = {k: v for k, v in self.lab.env.items() if k != "ONE_ACTION_HOME"}
        env["PYTHONPATH"] = str(self.lab.base / "nonet")
        log = self.lab.base / f"server-{len(self.running)}.log"
        with log.open("w") as out:
            proc = subprocess.Popen(
                ["python", "server.py", str(self.port), *mode],
                cwd=self.lab.app,
                env=env,
                stdout=out,
                stderr=out,
                start_new_session=True,
            )
        self.running.append((proc, log))
        for _ in range(200):
            assert proc.poll() is None, log.read_text()
            found = subprocess.run(
                ["lsof", "-nP", "-a", "-p", str(proc.pid), f"-iTCP:{self.port}"],
                capture_output=True,
            )
            if found.returncode == 0:
                time.sleep(0.3)
                return proc
            time.sleep(0.05)
        raise AssertionError("server did not listen: " + log.read_text())

    def ready(self, status=0):
        return self.lab.run(
            "../guide/ready.py", f"http://127.0.0.1:{self.port}", status=status
        )

    def pay(self):
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}/", data=b"")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=30) as reply:
            return reply.status

    def said(self):
        return "".join(log.read_text() for _, log in self.running)

    def stop(self):
        for proc, _ in self.running:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
        self.running = []


@pytest.fixture
def servers(lab):
    started = Servers(lab)
    yield started
    started.stop()


def payments(lab):
    path = lab.app / "payments.log"
    return len(path.read_text().splitlines()) if path.exists() else 0


def records(lab):
    return len(list(lab.home.rglob("*.private.json")))


def test_a_server_restarted_the_usual_way_records_and_undoes(lab, servers):
    server_app(lab)
    servers.start()
    assert f"READY for http://127.0.0.1:{servers.port}" in servers.ready()
    assert (payments(lab), records(lab)) == (0, 0)  # READY dispatches nothing
    assert servers.pay() == 200
    servers.stop()
    servers.start()
    assert servers.pay() == 200
    assert (payments(lab), records(lab)) == (2, 2)
    assert "VALID" in lab.run("-m", "one_action", "prepare")
    original = (lab.home / "original.json").read_bytes()
    assert servers.pay() == 200
    assert len(list((lab.home / "later").glob("*.private.json"))) == 1
    assert (lab.home / "original.json").read_bytes() == original

    servers.stop()
    (lab.app / "server.py").write_text(NO_EDIT)
    servers.start()
    assert servers.pay() == 200
    assert (payments(lab), records(lab)) == (4, 3)
    assert "Recording" not in servers.said() and "Error" not in servers.said()


def test_two_workers_that_both_listen_are_ready_and_both_record(lab, servers):
    server_app(lab)
    servers.start("shared")
    servers.start("shared")
    assert "READY for" in servers.ready()
    for _ in range(6):
        assert servers.pay() == 200
    assert (payments(lab), records(lab)) == (6, 6)
    assert "VALID" in lab.run("-m", "one_action", "prepare")


def test_a_listening_supervisor_is_refused(lab, servers):
    server_app(lab)
    servers.start("fork")
    assert "A supervising process holds port" in servers.ready(status=1)


@pytest.mark.parametrize("stale", ["without the edit", "with an older edit"])
def test_a_mixed_set_of_workers_is_refused(lab, servers, stale):
    server_app(lab)
    edited = (lab.app / "server.py").read_text()
    if stale == "without the edit":
        (lab.app / "server.py").write_text(NO_EDIT)
    servers.start("shared")
    (lab.app / "server.py").write_text(edited + "\n# changed since\n")
    servers.start("shared")
    assert "has not loaded the edit" in servers.ready(status=1)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write a read-only folder")
def test_an_unwritable_folder_warns_and_never_blocks_the_action(lab, servers):
    server_app(lab)
    lab.home.chmod(0o500)
    try:
        servers.start()
        assert "Restore write access" in servers.ready(status=1)
        assert servers.pay() == 200
        assert (payments(lab), records(lab)) == (1, 0)
        assert "Do not repeat the action" in servers.said()
    finally:
        lab.home.chmod(0o700)
    servers.stop()
    servers.start()
    assert "READY for" in servers.ready()
    assert servers.pay() == 200
    assert (payments(lab), records(lab)) == (2, 1)


def test_an_armed_answer_route_dispatches_nothing(lab, servers):
    server_app(lab)
    servers.start()
    assert servers.pay() == 200
    assert "ANSWER ONLY" in lab.run("-m", "exchange", "start")
    with pytest.raises(urllib.error.HTTPError) as refused:
        servers.pay()
    assert refused.value.code == 409
    assert (payments(lab), records(lab)) == (1, 1 + 1)  # the app's and the inspector's


NAMES_AN_OPERATOR = """
from one_action import record_for

record_for("acct-1")("shop-agent", "pay", "ref-1", operator="Acme Ltd")
"""

STUBBED_CHECK = """
import sys

import one_action

record = {} if sys.argv[1] == "missing" else {"operator": sys.argv[1]}
one_action.check = lambda path: print("VALID") or {"verdict": "VALID"}
one_action.read = lambda path: {"records": [record]}
one_action.main(["check"])
"""


def test_the_server_recorder_takes_the_operator(lab):
    lab.setup()
    (lab.app / "pay.py").write_text(NAMES_AN_OPERATOR)
    assert "Recorded pay for shop-agent" in lab.run("pay.py")
    assert "VALID" in lab.run("-m", "one_action", "prepare")
    out = lab.run("-m", "one_action", "check")
    assert "VALID" in out and "not given" not in out


def test_check_says_not_given_for_an_empty_operator_only(lab):
    lab.setup()
    (lab.app / "stub.py").write_text(STUBBED_CHECK)
    out = lab.run("stub.py", "")
    assert "operator: not given" in out and out.rstrip().endswith("\nVALID")
    for named in ("Acme Ltd", "missing"):
        assert "not given" not in lab.run("stub.py", named)


def test_check_leaves_a_file_it_cannot_read_to_the_verifier(lab):
    lab.setup()
    (lab.app / "stub.py").write_text(STUBBED_CHECK)
    for broken in ("not json", "{}", '{"records": []}', '{"records": null}', '{"records": [1]}'):
        script = (lab.app / "stub.py").read_text()
        (lab.app / "raw.py").write_text(script.replace(
            'one_action.read = lambda path: {"records": [record]}',
            f"one_action.read = lambda path: json.loads({broken!r})",
        ).replace("import sys\n", "import json\nimport sys\n"))
        assert lab.run("raw.py", "").rstrip().endswith("VALID")
