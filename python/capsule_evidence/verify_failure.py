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
# (capsulectl/internal/bundlecore/assets/wording/capsulectl-en.json, say.error.cause.*).
_REASONS = {
    "input": "Something in the request was not right.",
    "partial": "Part of it could not be checked.",
    "other": "Something went wrong on this device.",
}

# ``verify --bundle``'s own sentences: a check ran, or the file could not be read.
_BUNDLE_REASONS = {
    "changed": ("check_failed", "The check failed: this file does not match what was signed or logged."),
    "no_key": ("key_needed", "No public key was given to check this file's signatures."),
    "wrong_key": ("key_needed", "The public key given is not the one this file names (key id {key_id})."),
    "not_a_bundle": ("input", "This is not an evidence file the check can read."),
    "unreadable": ("input", "The file could not be read."),
    "failed": ("check_failed", "The check failed. The finding codes say which part."),
}
# Finding codes that mean the content differs from what was signed or logged.
_CHANGED = (
    "record_identity_invalid",
    "producer_signature_invalid",
    "checkpoint_signature_invalid",
    "membership_proof_invalid",
    "membership_record_unknown",
    "range_proof_invalid",
)
_UNCHECKED = ("record_signer_untrusted", "producer_signature_unchecked")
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
        self.findings: list[str] = []  # the codes of the checks that failed
        self.kind: str | None = None  # a key of ``_BUNDLE_REASONS``
        self.key_id = ""  # the key id the file names, for ``wrong_key``

    def fields(self, code: int) -> dict[str, Any]:
        """The failure object for exit ``code``: 2 is evidence not shown, any
        other non-zero code is a failed verification."""
        cause = "partial" if code == 2 else "other"
        out: dict[str, Any] = {"spec_version": "capsule-cli-result/v1"}
        if self.error:
            out["error"] = self.error
        elif self.findings:
            out["error"] = "verify: failed: " + ", ".join(self.findings)
        reason = _REASONS[cause]
        if code == 2:
            out["status"] = "INSUFFICIENT"
            if self.kind == "no_key":
                cause, reason = _BUNDLE_REASONS[self.kind]
        elif self.kind:
            cause, reason = _BUNDLE_REASONS[self.kind]
            if self.kind == "unreadable":
                out["error_class"] = "invalid_input"
            else:
                out["status"] = "INVALID"  # the check ran: a verdict, not a fault
        else:
            out["error_class"] = "operation_failed"
        out["requirement"] = cause
        out["reason"] = reason.format(key_id=self.key_id)
        out["retryable"] = self.retryable
        out["available_actions"] = [{"action": self.action}] if self.action else []
        return out

    def failed(self, findings: list[str], key_given: bool, named: str | None = None) -> None:
        """Say why a bundle's verdict is ``INVALID``, from its failing findings.
        ``named`` is a key id the file names that no given key has."""
        self.findings = list(dict.fromkeys(findings))
        codes = {finding.split(":")[0] for finding in self.findings}
        if codes & set(_CHANGED):
            self.kind = "changed"
        elif "not_an_evidence_bundle_v2" in codes:
            self.kind = "not_a_bundle"
        elif codes & set(_UNCHECKED) and not key_given:
            self.kind = "no_key"
        elif codes & set(_UNCHECKED) and named:
            self.kind, self.key_id = "wrong_key", named
        else:
            self.kind = "failed"

    def not_checked(self, findings: list[str], key_given: bool) -> None:
        """An ``INCOMPLETE`` bundle: say so when no key was given to check it."""
        if not key_given and {finding.split(":")[0] for finding in findings} & set(_UNCHECKED):
            self.kind = "no_key"

    def merge(self, result: dict[str, Any], code: int) -> dict[str, Any]:
        """``result``, the JSON object ``verify --json`` prints, with the
        failure fields added when ``code`` is non-zero, so that stdout stays
        one document."""
        self.merged = True
        if not code:
            return result
        return {**result, **{k: v for k, v in self.fields(code).items() if k not in result}}
