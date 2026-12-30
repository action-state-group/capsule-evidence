# SPDX-License-Identifier: Apache-2.0
"""Per-scope single-writer locking for evaluate-and-reserve.

Appending a line to the ledger file is not, by itself, business atomicity:
two concurrent evaluate-and-reserve calls for the same scope can each read
the current aggregate, each see room under the cap, and each append a
reservation — over-reserving the scope even though every individual append
was itself a well-formed write. This is the serialization boundary that
closes that race: the read (current aggregate), the decide (cap check), and
the append (reservation) run as one atomic critical section per scope, so N
concurrent calls for the same scope can never jointly over-reserve it.

A scope is (cap identity, subject identity) — narrower than the whole
ledger: two different subjects, or two different caps, don't contend on
each other's lock.

The thread lock reaches one :class:`ScopeLocks` object only, so
:func:`ledger_lock` is what serializes writers that do not share it: other
engines and other processes. A ledger on disk is locked with ``flock`` on
``holds.lock`` inside a ledger directory (``<ledger>.holds.lock`` beside a
ledger file), and a database ledger with the server's own session lock. A
holder that dies leaves nothing held: the kernel drops the ``flock`` (the empty
file stays), and the server releases the lock when it sees the session end. A
forked child does not keep its parent's lock.

The lock keeps writers in turn. On a SQL ledger the record also lands only
right after what was read (``sql_ledger_write.at_next_position``), so a lock
the server drops under a live writer cannot let it write on an old reading.
"""
from __future__ import annotations

import contextlib
import hashlib
import os
import threading
from collections.abc import Iterator

from .._locator import is_url
from ..ledger_store import store_root

__all__ = ["ScopeKey", "ScopeLocks", "ledger_lock", "require_held"]

#: Seconds MySQL waits for the lock before the call fails closed.
_MYSQL_WAIT = 600

#: The locks this thread holds: ledger name to the process that took it.
_held = threading.local()
#: The descriptors that hold a lock, in any thread.
_descriptors: set[int] = set()


def _drop_in_child() -> None:
    """A forked child points its copies at nothing, so a lock ends with its
    holder; no goodbye is sent to a database server."""
    if _descriptors:
        nothing = os.open(os.devnull, os.O_RDWR)
        for descriptor in _descriptors:
            os.dup2(nothing, descriptor)
        os.close(nothing)
        _descriptors.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_drop_in_child)


def _name(ledger: str) -> str:
    # A database ledger's lock is named by its fragment, however its server is spelled.
    return "url:" + ledger.partition("#")[2] if is_url(ledger) else str(store_root(ledger))


@contextlib.contextmanager
def ledger_lock(ledger: str | os.PathLike) -> Iterator[None]:
    """Hold the one holds lock of ``ledger`` across a read, a decision and the
    append, among every thread, engine and process that writes holds there.
    A thread that already holds it is refused, where waiting would never end."""
    text = os.fspath(ledger)
    name = _name(text)
    holders = _held.__dict__.setdefault("holders", {})
    with _server_lock(text, holders) if is_url(text) else _file_lock(text, holders) as taken:
        holders[taken] = holders[name] = os.getpid()
        try:
            yield
        finally:
            holders.pop(taken, None)
            holders.pop(name, None)


def require_held(ledger: str | os.PathLike) -> None:
    """``OSError`` in a child forked while its parent held the lock: the lock
    is the parent's. Called right before a write."""
    holder = _held.__dict__.get("holders", {}).get(_name(os.fspath(ledger)))
    if holder is not None and holder != os.getpid():
        raise OSError("this process was forked while the holds lock was held; it writes nothing")


def _refuse_reentry(taken: object, holders: dict) -> None:
    if taken in holders:
        raise OSError("this thread already holds the ledger's holds lock")


@contextlib.contextmanager
def _holding(descriptor: int) -> Iterator[None]:
    _descriptors.add(descriptor)
    try:
        yield
    finally:
        _descriptors.discard(descriptor)


def _lock_file(path: str) -> str:
    """Inside a ledger directory, so every mount of the directory shares it;
    beside a ledger file."""
    from .. import ledger as _ledger
    from .. import ledger_layout

    if os.path.isdir(path) or _ledger._is_new_ledger(path):
        # A new ledger is created first: a lock file alone would make it "not new".
        ledger_layout.provision(ledger_layout.resolve_ledger(path))
    root = store_root(path)
    if root.is_dir():
        return str(root / "holds.lock")
    os.makedirs(root.parent, exist_ok=True)
    return f"{root}.holds.lock"


@contextlib.contextmanager
def _file_lock(path: str, holders: dict) -> Iterator[object]:
    import fcntl

    # Opened per call: flock belongs to the open file, so two threads of one
    # process contend as two processes do. Closing it releases the lock.
    with open(_lock_file(path), "a", encoding="utf-8") as handle, _holding(handle.fileno()):
        # The file's identity, not its spelling: two mounts of one directory
        # name one lock, and waiting for one's own would never end.
        status = os.fstat(handle.fileno())
        taken = (status.st_dev, status.st_ino)
        _refuse_reentry(taken, holders)
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        yield taken


@contextlib.contextmanager
def _server_lock(url: str, holders: dict) -> Iterator[object]:
    """A session lock on a connection of its own, named for the ledger."""
    address, _, name = url.partition("#")
    key = "capsule-holds:" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:32]
    connection = None
    mysql = address.startswith("mysql:")
    _refuse_reentry(key, holders)
    try:
        try:
            if mysql:
                import pymysql
                from cll.log import mysql as log_mysql

                connection = pymysql.connect(**log_mysql.connect_args(address), autocommit=True)
                descriptor = connection._sock.fileno()
            else:
                import psycopg

                connection = psycopg.connect(address, autocommit=True)
                descriptor = connection.fileno()
        except Exception as exc:
            raise _refused(exc) from None
        with _holding(descriptor):
            try:
                if mysql:
                    with connection.cursor() as cursor:
                        cursor.execute("SELECT GET_LOCK(%s, %s)", (key, _MYSQL_WAIT))
                        if cursor.fetchone() != (1,):
                            raise OSError("not granted")
                else:
                    connection.execute("SELECT pg_advisory_lock(hashtextextended(%s, 0))", (key,))
            except Exception as exc:
                raise _refused(exc) from None

            yield key
    finally:
        if connection is not None:
            with contextlib.suppress(Exception):
                connection.close()


def _refused(exc: Exception) -> OSError:
    # Driver errors can quote the URL and its password.
    return OSError(f"the holds lock on the database ledger is not held: {type(exc).__name__}")


ScopeKey = tuple[str, str]


class ScopeLocks:
    """A registry of per-scope locks, created lazily on first use.

    Locks are never removed — bounded by the number of distinct scope pairs
    ever seen by this process, which is acceptable for a v0 (an eviction
    policy is a later concern).
    """

    def __init__(self) -> None:
        self._registry_lock = threading.Lock()
        self._locks: dict[ScopeKey, threading.Lock] = {}

    def get(self, scope: ScopeKey) -> threading.Lock:
        with self._registry_lock:
            lock = self._locks.get(scope)
            if lock is None:
                lock = threading.Lock()
                self._locks[scope] = lock
            return lock
