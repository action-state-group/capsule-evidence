"""Generate a private, one-route answer file. Never invoke a business handler."""

import os
import runpy
import sys
from pathlib import Path
from tempfile import mkstemp

from action_setup import ROOT
from exchange import answer_armed
from one_action import HOME, read, write

INDEX = HOME / "answer-entry.json"
PLACEHOLDER = "    account = None  # Replace this line with your app's sign-in call."
TEMPLATE = '''"""Local POST /answer. Mount only behind the app's authentication middleware."""
from exchange import answer_request


def sign_in():
    # Obtain an authenticated account ID, never a stored ID or a token.
    # Example replacement: from my_login import current_user; account = current_user()
{login}
    return account


def application(environ, start_response):
    if environ.get("PATH_INFO") != "/answer":
        status = "404 Not Found"
    elif environ.get("REQUEST_METHOD") != "POST":
        status = "405 Method Not Allowed"
    else:
        # REMOTE_USER belongs to the server, never an HTTP request header.
        user = environ.get("REMOTE_USER")
        if not isinstance(user, str) or not user.strip():
            status = "401 Unauthorized"
        elif answer_request(user):
            status = "204 No Content"
        else:
            status = "409 Conflict"
    start_response(status, [] if status.startswith("204") else [("Content-Type", "text/plain")])
    return []
'''


def create():
    # The reader names the sign-in: a guess could answer as someone else.
    source = TEMPLATE.format(login=PLACEHOLDER)
    fd, filename = mkstemp(prefix="answer-", suffix=".py", dir=HOME)
    with os.fdopen(fd, "w") as out:
        out.write(source)
    path = Path(filename)
    write(INDEX, dict(file=path.name, root=str(ROOT)))


def main():
    if not answer_armed():
        sys.exit("No waiting requests. Start the exchange first.")
    if not INDEX.exists():
        create()
    index = read(INDEX)
    path = HOME / index["file"]
    if (
        index["root"] != str(ROOT)
        or path.parent != HOME
        or path.is_symlink()
        or not path.is_file()
    ):
        sys.exit("Use the original app folder and private answer file.")
    source = path.read_text()
    if PLACEHOLDER in source:
        line = source.splitlines().index(PLACEHOLDER) + 1
        sys.exit(
            f"App sign-in not found. In {path} line {line}, replace account = None with your app’s signed-in account lookup (keep indentation), then rerun."
        )
    print("Answer route:", path, flush=True)
    try:
        entry = runpy.run_path(str(path))
        user = entry["sign_in"]()
    except Exception as exc:
        sys.exit(f"App sign-in failed ({type(exc).__name__}). No action was called.")
    status = []
    entry["application"](
        {"REQUEST_METHOD": "POST", "PATH_INFO": "/answer", "REMOTE_USER": user},
        lambda code, headers: status.append(code),
    )
    if status != ["204 No Content"]:
        sys.exit("The route did not answer: " + status[0])
    print("POST /answer 204. No business action called.")
