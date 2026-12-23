"""The ``capsule-cli-result/v1`` failure object ``verify`` prints when it exits
non-zero, the same object ``capsulectl`` prints for a failed command
(``capsulectl/schemas/capsule-cli-result-v1.json``).

A step is offered only where repeating it is safe: the same ``verify`` command,
for a ledger that could not be opened or was locked. Nothing that writes,
signs, approves or changes a setting is ever named.
"""

from __future__ import annotations

import shlex
import sqlite3
from typing import Any

from ._locator import display

# The built-in wording's sentences for the two requirement codes used here
# (capsulectl/cli/assets/wording/capsulectl-en.json, say.error.cause.*).
_REASONS = {
    "input": "Something in the request was not right.",
    "partial": "Part of it could not be checked.",
    "other": "Something went wrong on this device.",
}
_SERVER_DRIVERS = ("psycopg", "psycopg2", "pymysql", "MySQLdb", "mysql")


def cannot_open(exc: BaseException) -> bool:
    """Whether the ledger could not be opened or was locked, which the same
    command can get past later. Damage is not: it reads the same every time."""
    if isinstance(exc, PermissionError):
        return True
    if isinstance(exc, sqlite3.Error):
        text = str(exc).lower()
        return "unable to open database file" in text or "database is locked" in text
    # By any base: psycopg raises subclasses, ConnectionTimeout among them.
    operational = any(base.__name__ == "OperationalError" for base in type(exc).__mro__)
    if type(exc).__module__.split(".")[0] not in _SERVER_DRIVERS or not operational:
        return False
    return not _refused_login(exc)


def _refused_login(exc: BaseException) -> bool:
    """A server that turned the login down: the same command is turned down
    again."""
    if exc.args and exc.args[0] in (1044, 1045):  # MySQL: access denied
        return True
    if str(getattr(exc, "sqlstate", None) or "").startswith("28"):
        return True
    text = str(exc).lower()
    return "authentication failed" in text or "access denied" in text


def usage() -> dict[str, Any]:
    """The object for a ``verify`` command line that was not accepted (exit 2)."""
    return {
        "spec_version": "capsule-cli-result/v1",
        "error_class": "invalid_input",
        "requirement": "input",
        "reason": _REASONS["input"],
        "retryable": False,
        "available_actions": [],
    }


def locked_or_unreachable(exc: BaseException) -> bool:
    """For a ``SqlLedgerError``: the ledger stayed locked, or could not be
    opened for a reason :func:`cannot_open` knows."""
    from .sql_ledger import ContendedError, OpenError

    if isinstance(exc, ContendedError):
        return True
    return isinstance(exc, OpenError) and exc.__context__ is not None and cannot_open(exc.__context__)


def again(path: str, require_signature: bool, public_key_files: list[str]) -> str | None:
    """The same ``verify --store`` command, or ``None`` when naming the path
    would print a database URL's credentials."""
    if str(display(path)) != path:
        return None
    command = ["capsule-evidence", "verify", "--store", path]
    if require_signature:
        command.append("--require-signature")
    for key_file in public_key_files:
        command += ["--public-key-file", key_file]
    return shlex.join(command)


class Outcome:
    """What a ``verify`` run learns about its own failure."""

    def __init__(self) -> None:
        self.error: str | None = None
        self.retryable = False
        self.action: str | None = None
        self.merged = False

    def fields(self, code: int) -> dict[str, Any]:
        """The failure object for exit ``code``: 2 is evidence not shown, any
        other non-zero code is a failed verification."""
        cause = "partial" if code == 2 else "other"
        out: dict[str, Any] = {"spec_version": "capsule-cli-result/v1"}
        if self.error:
            out["error"] = self.error
        if code == 2:
            out["status"] = "INSUFFICIENT"
        else:
            out["error_class"] = "operation_failed"
        out["requirement"] = cause
        out["reason"] = _REASONS[cause]
        out["retryable"] = self.retryable
        out["available_actions"] = [{"action": self.action}] if self.action else []
        return out

    def merge(self, result: dict[str, Any], code: int) -> dict[str, Any]:
        """``result``, the JSON object ``verify --json`` prints, with the
        failure fields added when ``code`` is non-zero, so that stdout stays
        one document."""
        self.merged = True
        if not code:
            return result
        return {**result, **{k: v for k, v in self.fields(code).items() if k not in result}}
