# SPDX-License-Identifier: Apache-2.0
"""Move a flat ``ledger.jsonl`` into a ledger store, and write a store back out
as plain JSON lines: ``capsule-evidence ledger import`` and ``ledger export``.

**Import** copies every line of the flat file, in order and unchanged as JSON,
into a new store (``capsule_evidence.ledger_store``), so the store holds the same
leaves: every checkpoint the old file recorded covers the same leaf count and
root over the store's prefix, and its stamps verify there. It is one shot and
all or nothing: the destination must be new (a non-existent name without a
dot, or an empty directory), the store is built in a staging directory and
renamed into place, and nothing is written when the source cannot be copied
whole. A line that does not parse (a fragment a crashed writer left) is not a
leaf, so it is skipped and reported. A line without a 64-hex ``capsule_id``, or
a ``capsule_id`` that repeats, refuses the import: a store admits one line per
``capsule_id``, so a repeat would shift every later leaf. Witnessing starts a
new log, because a ledger's log id is its path. The producer key is carried
over: the old ledger's default key is copied beside the store when the store
has none. The source is never modified and stays readable.

**Export** writes a store's entries, in order and as stored, the line form a
flat ledger holds. Importing an export gives the same lines and roots.
"""
from __future__ import annotations

import errno
import json
import os
import re
import secrets
import shlex
import shutil
import warnings
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import ledger as _ledger
from . import ledger_store as _store
from ._locator import display
from .artifact.record import MAX_RECORD_BYTES_CEILING, ArtifactError, ConflictError
from .legacy_ledger import _line_form

__all__ = ["ImportRefused", "ImportReport", "export_ledger", "import_ledger", "import_to_sql", "suggested_store"]

_HEX64 = re.compile(r"[0-9a-f]{64}")


class ImportRefused(ValueError):
    """The flat ledger cannot be copied whole, so no store was created.
    ``lines`` names the 1-based source lines at fault. A producer key copied
    beside the store before the refusal stays: it is the same key."""

    def __init__(self, message: str, lines: list[int]) -> None:
        super().__init__(message)
        self.lines = lines


@dataclass
class ImportReport:
    source: Path
    store: Path
    imported: Counter = field(default_factory=Counter)
    skipped_unparseable: list[int] = field(default_factory=list)
    reserialized: list[int] = field(default_factory=list)
    key_copied: Path | None = None
    #: How many of the old ledger's public (verification) keys went into the new ledger directory.
    public_keys_copied: int = 0
    #: The store already had a key (``store_key``) that is not the old ledger's.
    key_differs: bool = False
    store_key: Path | None = None
    replaced_utf8: list[int] = field(default_factory=list)
    #: The key seal() to this store will sign with, and why.
    key_in_use: Path | None = None
    #: A rerun found the old ledger's producer key and none beside the new ledger: the command that places it.
    key_note: str = ""
    key_source: str = ""
    #: Lines the SQL ledger holds as opaque entries (not bookkeeping): see import_to_sql.
    held_as_entry: int = 0
    #: ``DIR DIR``: the old files were moved to ``backup`` and the SQL ledger takes their place.
    in_place: bool = False
    backup: Path | None = None
    #: An in-place run that finished a complete staging ledger an earlier run left.
    resumed: bool = False
    #: A rerun: every line was already there.
    already: bool = False
    #: The old ledger's checkpoint chain continues in the SQL ledger: the chosen stamp's position (1-based)
    #: and its checkpoint size, or ``None`` for a new chain.
    continued_at: int | None = None
    continued_size: int | None = None
    #: The producer key the next checkpoint needs (the old stamps' key id), when the import continues a chain.
    chain_key_id: str = ""


def _kind(obj: dict) -> str:
    if obj.get("kind"):
        return str(obj["kind"])
    if obj.get("record_type") == _ledger.PADDING_RECORD_TYPE:
        return "padding"
    return "capsule"


def _source_key(source: Path) -> Path:
    from .signing import _default_key_path

    return _default_key_path(source)


def _store_key(root: Path) -> Path:
    return Path(os.fspath(root) + ".signing_key.pem")


def suggested_store(path: str | os.PathLike) -> str:
    """The store directory the deprecation messages print for a flat ledger:
    ``./capsule-ledger`` for ``./ledger.jsonl``; otherwise, beside the file,
    its name with leading dots dropped, each other ``.`` replaced by ``-`` and
    ``-store`` added. If that path exists and is not an empty directory, the
    first free ``-2``, ``-3``, ... suffix. Always printed with a directory
    prefix, so it never reads as a command-line option."""
    p = Path(path)
    parent = p.parent
    if p.name == "ledger.jsonl" and os.path.realpath(parent) == os.path.realpath(os.curdir):
        base = "capsule-ledger"
    else:
        base = p.name.lstrip(".").replace(".", "-") + "-store"
    def taken(candidate: Path) -> bool:
        # A leftover key beside a name would become the new store's identity.
        return (candidate.exists() and not (candidate.is_dir() and not any(candidate.iterdir()))) or _store_key(
            candidate
        ).exists()

    candidate = parent / base
    n = 2
    while taken(candidate):
        candidate = parent / f"{base}-{n}"
        n += 1
    text = os.fspath(candidate)
    if not os.path.dirname(text) or text.startswith("-"):
        text = os.path.join(os.curdir, text)
    return text


def _check_destination(dest: Path) -> None:
    root = _store.store_root(dest)
    if _store.interrupted_in_place(dest) is not None:
        raise ImportRefused(
            f"an in-place import of {display(dest)} was interrupted; finish it with "
            f"capsule-evidence ledger import --sql {display(dest)} {display(dest)}",
            [],
        )
    for parent in (dest.parent, root.parent):
        if not parent.is_dir():
            raise ImportRefused(f"{parent} does not exist; create it first", [])
    if dest.exists():
        if not dest.is_dir() or any(dest.iterdir()):
            raise ImportRefused(f"{dest} exists and is not an empty directory; choose a new name", [])
    elif "." in dest.name:
        raise ImportRefused(f"{dest}: a new ledger store's name has no '.'; choose a name without one", [])


def _publish_key(source_key: Path, dest_key: Path) -> None:
    """Copy ``source_key`` to ``dest_key`` without ever replacing a key
    (``ledger_store.publish_new_file``): a key that appeared meanwhile (a
    ``seal()`` that created one is signing with it) refuses the import."""
    if not _store.publish_new_file(dest_key, source_key.read_bytes()):
        raise ImportRefused(
            f"a producer key appeared at {dest_key} during the import, so it was not replaced; "
            "nothing was imported. Check which key that ledger should use, then import again.",
            [],
        )
    _store._fsync(dest_key.parent)


def _copy_exclusive(source: Path, target: Path) -> None:
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    except FileExistsError:
        raise _store.LedgerLayoutError(f"{target} appeared during the export; it was not replaced") from None
    try:
        with os.fdopen(fd, "wb") as out, open(source, "rb") as src:
            shutil.copyfileobj(src, out)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        target.unlink(missing_ok=True)
        raise


def _same_file(a: Path, b: Path) -> bool:
    if os.path.realpath(a) == os.path.realpath(b):
        return True
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _key_in_use(dest_key: Path) -> tuple[Path | None, str]:
    """The key seal() to the new store will sign with, and how it was chosen."""
    from .signing import SIGNING_KEY_PATH_ENV_VAR

    override = os.environ.get(SIGNING_KEY_PATH_ENV_VAR)
    if override:
        return Path(override), SIGNING_KEY_PATH_ENV_VAR
    if dest_key.exists():
        return dest_key, "default"
    return None, "new"


def _cp_command(source_key: Path, dest_key: Path) -> str:
    return f"cp -n -- {shlex.quote(os.fspath(source_key))} {shlex.quote(os.fspath(dest_key))}"


def _collect(source: Path, report: ImportReport, root: Path) -> list[str]:
    """The lines of the flat ledger ``source`` in order, as the flat reader
    counts them; refuses (nothing written) a line without a 64-hex
    ``capsule_id`` and a repeated ``capsule_id``."""
    texts: list[str] = []
    seen: dict[str, int] = {}
    bad_ids: list[int] = []
    repeats: list[int] = []
    with open(source, "rb") as fh:
        for number, raw in enumerate(fh, start=1):
            # Decoded, then stripped, exactly as the flat reader reads it
            # (LegacyLedger._parse), so a line it counts as a leaf is a
            # leaf here too.
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                obj = json.loads(text)
            except ValueError:
                report.skipped_unparseable.append(number)
                continue
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError:
                report.replaced_utf8.append(number)
            if not isinstance(obj, dict) or not isinstance(obj.get("capsule_id"), str) or not _HEX64.fullmatch(obj["capsule_id"]):
                bad_ids.append(number)
                continue
            if obj["capsule_id"] in seen:
                repeats.append(number)
                continue
            seen[obj["capsule_id"]] = number
            line = _line_form(obj)
            if line.encode() != raw.strip() and number not in report.replaced_utf8:
                report.reserialized.append(number)
            texts.append(line)
            report.imported[_kind(obj)] += 1
    if bad_ids:
        raise ImportRefused(
            f"{source}: line(s) {_lines(bad_ids)} have no lowercase 64-hex capsule_id, which a ledger store "
            "needs; nothing was imported",
            bad_ids,
        )
    if repeats:
        message = (
            f"{source}: line(s) {_lines(repeats)} repeat a capsule_id already on an earlier line, "
            "which a ledger store admits only once (likely repeated hold lines, which capsule-evidence "
            "wrote before it checked for repeats); nothing was imported. Keep the file for reading "
            "and verifying, and seal new records to a new ledger directory."
        )
        source_key, dest_key = _source_key(source), _store_key(root)
        if source_key.is_file() and not dest_key.exists():
            message += (
                " To keep the producer identity, run this before the first seal to the new directory: "
                + _cp_command(source_key, dest_key)
            )
        raise ImportRefused(message, repeats)
    return texts


def import_ledger(source: str | os.PathLike, dest: str | os.PathLike) -> ImportReport:
    """Copy the flat ledger ``source`` into a new ledger store ``dest``.
    Raises :class:`ImportRefused` (nothing written) when it cannot be copied
    whole; see the module docstring."""
    source = Path(source)
    if not source.is_file():
        raise ImportRefused(f"{source} is not a flat ledger file", [])
    dest = Path(dest)
    _check_destination(dest)
    root = _store.store_root(dest)
    # Taking the locks rewrites the lock files: a source that is one of them
    # (by name, symlink or hard link) would be destroyed before it is read.
    for lock in (Path(os.fspath(root) + ".lock"), Path(os.fspath(source) + ".lock")):
        if _same_file(source, lock):
            raise ImportRefused(f"{source} is the lock file {lock}; it is not a ledger", [])
    report = ImportReport(source=source, store=root)
    with _ledger._writer_lock(root, wait=True), _ledger._writer_lock(source, wait=True):
        _check_destination(dest)
        texts = _collect(source, report, root)

        source_key, dest_key = _source_key(source), _store_key(root)
        if source_key.is_file() and not dest_key.exists():
            _publish_key(source_key, dest_key)
            report.key_copied = dest_key
        elif source_key.is_file() and dest_key.is_file():
            report.key_differs = source_key.read_bytes() != dest_key.read_bytes()
        # The public keys kept beside the source's key file, whether or not its
        # private key is there to copy (a key file elsewhere signed on it).
        _carry_public_keys(source, dest_key)
        report.store_key = dest_key
        report.key_in_use, report.key_source = _key_in_use(dest_key)
        try:
            _store.create_store(root, lines=texts)
        except ValueError as exc:
            raise ImportRefused(f"{source}: a line cannot be stored ({exc}); nothing was imported", []) from exc
    return report


def _carry_public_keys(source: Path, dest_key: Path) -> None:
    """The public keys the source ledger's readers find (beside its own key
    file and the ``CAPSULE_SIGNING_KEY_PATH`` one, with their rotation history)
    go with it, so the copy still resolves old records."""
    from .keys import ledger_public_keys, public_key_from_raw, record_public_key

    for raw in ledger_public_keys(source):
        record_public_key(dest_key, public_key_from_raw(raw))


def format_lines(numbers: list[int]) -> str:
    """Line numbers for a message: the first ten, then a count."""
    return _lines(numbers)


def _lines(numbers: list[int]) -> str:
    shown = ", ".join(str(n) for n in numbers[:10])
    return shown + (f" and {len(numbers) - 10} more" if len(numbers) > 10 else "")


@dataclass
class ExportReport:
    lines: int = 0
    skipped_repeats: int = 0


def _not_json(token: str) -> None:
    raise ValueError(f"{token} is not JSON")


def _one_json_line(raw: bytes) -> bool:
    if b"\n" in raw or b"\r" in raw:
        return False
    try:
        json.loads(raw.decode("utf-8"), parse_constant=_not_json)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    return True


def export_ledger(store: str | os.PathLike, out, *, raw: bool = False) -> ExportReport:
    """Write the entries of ``store`` to the binary stream ``out`` as JSON
    lines, in order and as stored. Raises
    ``ledger_store.LedgerArchivedError`` when a segment is archived."""
    from . import sql_ledger_read as _sql

    if _sql.is_sql_ledger(store):
        report = ExportReport()
        with _sql.open_for_read(store) as ledger:
            for row in _sql.read_rows(ledger):
                if not raw and not _one_json_line(row.raw):
                    raise _store.LedgerLayoutError(
                        f"position {row.seq} is not one JSON value on a single line; --raw writes its bytes as stored"
                    )
                out.write(row.raw + b"\n")
                report.lines += 1
        return report
    root = Path(store)
    if not _ledger.is_ledger_store(root):
        raise _store.LedgerLayoutError(f"{root} is not a ledger store directory")
    lines = _store.StoreLines(root)
    _, entries = lines.refresh()
    report = ExportReport(skipped_repeats=len(lines.skipped))
    for line in entries:
        out.write(line.raw + b"\n")
        report.lines += 1
    return report


def export_to_file(store: str | os.PathLike, target: str | os.PathLike, *, raw: bool = False) -> ExportReport:
    """Export to the new file ``target``: written to a temp file beside it
    (with the usual file mode), fsynced, then hard-linked to ``target``, which
    fails if anything exists under that name. So an export never replaces a
    file, whatever its name or case or what a symlink there points at: the
    store's key and lock, a key a concurrent ``seal()`` creates, or any other
    file. A failed export leaves no partial file, except that on a disk
    without hard links a process killed mid-copy can leave a partial
    ``target``. Paths inside the store and its key and lock names are also
    refused up front, with a clearer message; all of these comparisons ignore
    letter case."""
    from .sql_ledger_read import is_url

    target = Path(target)
    if is_url(store):  # no directory of its own to protect
        root, store_paths = store, set()
    else:
        root, store_paths = _store.store_root(store), {Path(store).absolute()}
        store_paths.add(root)
    names = {Path(os.fspath(p) + suffix) for p in store_paths for suffix in (".signing_key.pem", ".lock")}
    # Each reserved name, and where it resolves to if it is a symlink (even to
    # a file that does not exist yet), compared without letter case, since a
    # case-insensitive disk treats S.LOCK and s.lock as one file.
    sidecars = {os.fspath(p).casefold() for p in names} | {os.path.realpath(p).casefold() for p in names}
    entry, real = Path(os.path.abspath(target)), Path(os.path.realpath(target))
    reserved = os.fspath(entry).casefold() in sidecars or os.fspath(real).casefold() in sidecars
    folded = [Path(os.fspath(p).casefold()) for p in store_paths]
    inside = any(Path(os.fspath(c).casefold()).is_relative_to(p) for c in (entry, real) for p in folded)
    if inside or reserved:
        raise _store.LedgerLayoutError(f"{target} is part of the store {root} (or its key or lock); write the export elsewhere")
    if os.path.lexists(target):
        raise _store.LedgerLayoutError(f"{target} already exists; export writes a new file, choose another name")
    while True:
        tmp = target.parent / f".{target.name}.{secrets.token_hex(8)}"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
            break
        except FileExistsError:
            continue
    try:
        with os.fdopen(fd, "wb") as fh:
            report = export_ledger(root, fh, raw=raw)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.link(tmp, target)
        except FileExistsError:
            raise _store.LedgerLayoutError(f"{target} appeared during the export; it was not replaced") from None
        except OSError:
            # A disk without hard links (FAT, exFAT, some network mounts):
            # create the target exclusively instead, still never replacing.
            _copy_exclusive(tmp, target)
        try:
            _store._fsync(target.parent)
        except OSError as exc:
            # The target is complete and fsynced; a disk that cannot fsync a
            # directory (some network and FAT mounts) only loses that step.
            if exc.errno not in (errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP):
                raise
    finally:
        tmp.unlink(missing_ok=True)
    return report


def _record_size(record) -> int:
    return (
        len(record.capsule)
        + len(record.producer_envelope)
        + sum(len(a.content or b"") for a in record.artifacts)
    )


def _is_expected_entry(record) -> bool:
    """Whether an ``entry`` record is one the SQL ledger keeps as an entry by
    design (a bookkeeping kind or an unsigned padding record), not a line held
    back because it failed the capsule checks."""
    try:
        line = json.loads(record.capsule)
    except ValueError:
        return False
    if line.get("kind") in _ledger.NON_CAPSULE_KINDS:
        return True
    # An unsigned padding record only: one carrying a signature that was not
    # accepted as a capsule is a held line like any other.
    return line.get("record_type") == _ledger.PADDING_RECORD_TYPE and "signature" not in line and "key_id" not in line


class _Staged:
    """A local destination built beside its final name and published by one
    rename, so the destination appears whole or not at all: a process killed
    meanwhile leaves only a hidden sibling directory, never an empty ledger
    that the next seal would take for the default. A failed import removes the
    staging directory."""

    def __init__(self, dest: Path, backup: Path | None = None) -> None:
        self.dest = dest
        self.backup = backup  # in place: where the directory being replaced goes first
        self.published = False
        self.path = dest.parent / f".{dest.name}.importing-{secrets.token_hex(4)}"

    def begin(self) -> None:
        os.mkdir(self.path)

    def publish(self) -> None:
        """Folds the database's write-ahead log in, then renames the staging
        directory onto the destination (an empty directory, or no entry)."""
        import sqlite3

        database = self.path / "ledger.db"
        if database.exists():
            connection = sqlite3.connect(database)
            try:
                busy, _, _ = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            finally:
                connection.close()
            if busy:
                raise OSError(f"{database}: the write-ahead log could not be folded in")
        _store._fsync(self.path)
        try:
            if self.backup is not None and self.dest.exists() and not self.backup.exists():
                os.rename(self.dest, self.backup)
                _store._fsync(self.dest.parent)
                _step("moved")
            os.rename(self.path, self.dest)
        except OSError as exc:
            # Nothing is put back or deleted here: with the old ledger in the backup and no ledger at
            # the path, the same command finishes the conversion (no writer can start a new one).
            if self.backup is not None and _store.interrupted_in_place(self.dest, resumable=True) is not None:
                raise ImportRefused(
                    f"the old ledger is now {display(self.backup)} and {display(self.dest)} does not exist yet ({exc}); "
                    f"nothing was lost: run the same command again to finish: capsule-evidence ledger import --sql "
                    f"{shlex.quote(display(self.dest))} {shlex.quote(display(self.dest))}",
                    [],
                ) from exc
            raise ImportRefused(f"{display(self.dest)} appeared meanwhile; choose a new name", []) from exc
        self.published = True
        _store._fsync(self.dest.parent)

    def rollback(self) -> None:
        if not self.published:
            shutil.rmtree(self.path, ignore_errors=True)


@dataclass(frozen=True)
class ChainPlan:
    """What an import does with the old ledger's checkpoint chain. ``state`` is
    the CLL state to commit with the records (the chain continues from the
    newest stamp that proves it), ``None`` for a new chain. ``refused`` says why
    the import cannot go on: a stamp of this very public ``log_id`` exists that
    the destination cannot prove it continues, so a new chain under that id
    could fork the one a witness holds."""

    state: object | None = None
    position: int | None = None
    refused: str = ""


def _line_checkpoint(line: dict):
    """The ``CheckpointRecord`` of a stamp line, or ``None`` when it does not decode."""
    from cll.checkpoint.emit import CheckpointRecord

    try:
        return CheckpointRecord.from_dict(line["checkpoint"])
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def stamp_log_ids(line: dict, keys: tuple) -> set[str]:
    """Every ``log_id`` a stamp line names: its JSON checkpoint's and its verified COSE statement's. Either
    names the log: a damaged JSON checkpoint beside an intact statement (or the other way round) is still a
    stamp of that chain, never a reason to start a new one under the same id."""
    from .checkpoint_keys import verify_statement
    from .legacy_ledger import stamp_statement

    found: set[str] = set()
    decoded = _line_checkpoint(line)
    if decoded is not None:
        found.add(decoded.log_id)
    statement = stamp_statement(line)
    checked = verify_statement(statement, keys) if statement else None
    if checked is not None and checked.ok and checked.decoded is not None:
        found.add(checked.decoded.log_id)
    return found


def public_log_id_of(dest: str | os.PathLike) -> str:
    """The public ``log_id`` a SQLite ledger at ``dest`` signs its checkpoints under (a hash of the
    resolved path, as ``SqlLedger.open`` derives it)."""
    from . import witness

    return witness._public_log_id(witness._resolve_key(os.fspath(dest)))


def plan_chain(
    lines: list[dict], leaf_ids: list[str], keys: tuple, log_id: str, key_id: str | None
) -> ChainPlan:
    """Decide whether the old ledger's checkpoint chain continues in a SQL
    ledger whose public ``log_id`` will be ``log_id`` and whose next checkpoint
    is signed by ``key_id`` (``None``: not known here; the checkpoint layer then
    refuses a wrong key when it publishes).

    A stamp qualifies when its COSE statement verifies, its JSON checkpoint,
    entry digest and statement agree, its ``log_id`` is ``log_id`` and its key
    is ``key_id``, and the log's first leaves rebuild its signed root. The
    newest qualifying stamp wins. The chain continues from it only when no
    later stamp has a receipt (inline, or a witness backfill) and, with no
    qualifying stamp at all, no stamp has a receipt; otherwise the import is
    refused, because the destination cannot prove it continues the chain a
    witness already holds. A ledger none of whose stamps carry this ``log_id``
    starts a new chain: its first checkpoint is under an id no witness has seen."""
    from .checkpoint_keys import verify_statement
    from .legacy_ledger import _cll_state_at, stamp_statement
    from .sql_ledger import _stamp_agrees

    stamps = [(i, line) for i, line in enumerate(lines) if line.get("kind") == _ledger.CHECKPOINT_STAMP_KIND]
    if not stamps:
        return ChainPlan()
    backfilled = {
        line.get("checkpoint_entry_digest") for line in lines if line.get("kind") == _ledger.WITNESS_BACKFILL_KIND
    }

    def receipt(line: dict) -> bool:
        checkpoint = line.get("checkpoint")
        inline = isinstance(checkpoint, dict) and bool(checkpoint.get("witnesses"))
        decoded = _line_checkpoint(line)
        digests = {line.get("capsule_id"), decoded.entry_digest() if decoded is not None else None}
        return inline or bool(digests & backfilled)

    def under_id(line: dict) -> bool:
        return log_id in stamp_log_ids(line, keys)

    if not any(under_id(line) for _, line in stamps):
        return ChainPlan()
    values = [bytes.fromhex(i) for i in leaf_ids]
    for index, line in reversed([(i, line) for i, line in stamps if under_id(line)]):
        statement = stamp_statement(line)
        decoded = _line_checkpoint(line)
        if not statement or decoded is None:
            continue
        checked = verify_statement(statement, keys)
        if not checked.ok or checked.decoded is None:
            continue
        if not _stamp_agrees(decoded, statement, keys) or decoded.entry_digest() != line.get("capsule_id"):
            continue
        if key_id is not None and checked.decoded.key_id != key_id:
            continue
        try:
            state = _cll_state_at(values, statement, keys)
        except Exception:  # a root that does not rebuild, or an undecodable statement
            continue
        if any(receipt(later) for at, later in stamps if at > index):
            return ChainPlan(
                refused=(
                    "a checkpoint stamp after the newest one this import can continue carries a witness receipt, so "
                    "the new ledger cannot prove it continues the chain the witness holds"
                )
            )
        return ChainPlan(state=state, position=index + 1)
    if any(receipt(line) for _at, line in stamps if under_id(line)):
        return ChainPlan(
            refused=(
                "the ledger holds witness receipts, and no checkpoint stamp of it verifies under this ledger's "
                "log_id and signing key with a root its entries rebuild, so the new ledger cannot continue the chain"
            )
        )
    return ChainPlan(
        refused=(
            "its checkpoint stamps do not verify under this ledger's signing key and log_id with a root its "
            "entries rebuild, and a new chain under the same log_id could fork one a witness holds"
        )
    )


def _known_key_id(key_file: Path | None) -> str | None:
    """The checkpoint key id of the producer key at ``key_file`` (or the key
    ``CAPSULE_SIGNING_KEY_PATH`` names, which seal() prefers), ``None`` when no
    key is there to say."""
    from .signing import SIGNING_KEY_PATH_ENV_VAR, key_id_of_file

    override = os.environ.get(SIGNING_KEY_PATH_ENV_VAR)
    path = Path(override) if override else key_file
    if path is None or not path.is_file():
        return None
    try:
        return key_id_of_file(path)
    except Exception:  # an unreadable key: the checkpoint layer says so when it signs
        return None


def import_to_sql(
    source: str | os.PathLike, dest: str | os.PathLike, *, _in_place: Path | None = None, _published: bool = False
) -> ImportReport:
    """Copy an older ledger (a flat ``ledger.jsonl`` or a ledger store
    directory) into the SQL ledger ``dest`` in one transaction, one-way. Every
    line is stored as the class its content supports (``sql_ledger_write.record_for``),
    in source order, so the SQL ledger holds the same ids at the same positions.

    ``dest`` is a new directory (or an empty one) or a database URL naming its
    ledger after ``#``. The imported ledger starts a new checkpoint chain, no
    old stamp is delivered again to a witness, and old stamp and backfill lines
    stay in the ledger as entries; the one exception is a destination whose
    public ``log_id`` is the old stamps' (the store converted in place, or a
    database named by that id): it continues the chain from the newest stamp
    that proves it (``plan_chain``) or is refused.
    Running it again on the same source is a no-op; a ``dest`` holding other
    records is refused. The source is not modified."""
    import io

    from . import sql_ledger_read as _sql
    from ._locator import is_url
    from .sql_ledger import RefusedError, SqlLedger
    from .sql_ledger_write import record_for

    source = Path(source)
    if _in_place is None and not is_url(os.fspath(dest)) and os.path.abspath(source) == os.path.abspath(dest):
        return import_in_place(source)
    fields: list[str] = []
    fields_store = False
    report = ImportReport(source=source, store=Path(os.fspath(dest)))
    if _sql.is_sql_ledger(source):
        raise ImportRefused(f"{source} is already a SQL ledger", [])
    if source.is_file():
        texts = _collect(source, report, source)
    elif _ledger.is_ledger_store(source):
        fields_store = True
        from .ledger_io import _correlation_fields

        fields = list(_correlation_fields(source))
        buffer = io.BytesIO()
        export_ledger(source, buffer)
        texts = []
        for line in buffer.getvalue().splitlines():
            texts.append(line.decode("utf-8", errors="replace"))
            report.imported[_kind(json.loads(texts[-1]))] += 1
    else:
        raise ImportRefused(f"{source} is not a flat ledger file or a ledger store directory", [])

    locator = os.fspath(dest)
    name = None
    if is_url(locator):
        locator, _, name = locator.partition("#")
        if not name:
            raise ImportRefused("a database URL names its ledger after '#'", [])
    elif _in_place is None:
        if Path(locator).resolve() == source.resolve():
            raise ImportRefused(f"{display(dest)} is the source; import into a new directory", [])
        if _store.is_store_path(Path(locator)) and (Path(locator) / _store.MANIFEST_FILENAME).exists():
            raise ImportRefused(f"{display(dest)} is an older ledger store; import into a new directory", [])
        if not _sql.is_sql_ledger(locator):
            _check_destination(Path(locator))
    from .keys import ledger_public_keys

    # The public keys kept beside the old ledger resolve an ML-DSA signature,
    # which the SQL ledger then keeps with the record.
    if _in_place is None and not is_url(locator):
        source_key = _source_key(source)
        try:
            if source_key.is_file():
                source_key.read_bytes()
        except OSError as exc:
            raise ImportRefused(
                f"the producer key {source_key} cannot be read ({type(exc).__name__}); fix its permissions, and do "
                "not delete it, because it is the signing identity of the old ledger. Nothing was imported.",
                [],
            ) from exc
    try:
        keys = ledger_public_keys(_in_place or source, strict=True)
    except (OSError, ValueError) as exc:
        raise ImportRefused(
            f"a public key file kept with {display(source)} cannot be read ({type(exc).__name__}); "
            "fix its permissions or content, then import again, so no key the old checkpoints need is lost",
            [],
        ) from exc
    records = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # held-as-entry lines are reported below
        for position, text in enumerate(texts, start=1):
            try:
                records.append(record_for(json.loads(text), keys=keys))
            except ArtifactError as exc:
                raise ImportRefused(f"line {position} cannot be stored in a SQL ledger: {exc}", [position]) from exc
    # A flat ledger had no size limit; the SQL ledger's is its record ceiling.
    # Refuse, listing every larger record by its 1-based position.
    too_big = [
        position
        for position, record in enumerate(records, start=1)
        if _record_size(record) > MAX_RECORD_BYTES_CEILING
    ]
    if too_big:
        raise ImportRefused(
            f"line(s) {format_lines(too_big)} exceed the SQL ledger's record limit of {MAX_RECORD_BYTES_CEILING} bytes; "
            "nothing was imported",
            too_big,
        )
    final = Path(os.fspath(dest)) if not is_url(os.fspath(dest)) else None
    # A flat ledger always starts a new chain (its stamps' log_id came from another path), so only a store plans
    # one; but a destination whose public log_id is a flat stamp's would start that chain over, forking it.
    if not fields_store:
        target = public_log_id_of(final) if final is not None else name
        for text in texts:
            line = json.loads(text)
            if line.get("kind") == _ledger.CHECKPOINT_STAMP_KIND and target in stamp_log_ids(line, keys):
                raise ImportRefused(
                    f"{display(source)} holds checkpoint stamps under the log_id of {display(dest)}: a new chain "
                    "there would fork the chain a witness may hold; import it to a different path or name",
                    [],
                )
    plan = plan_chain(
        [json.loads(text) for text in texts] if fields_store else [],
        [record.capsule_id for record in records],
        keys,
        public_log_id_of(final) if final is not None else name,
        _known_key_id(_store_key(_store.store_root(final)) if final is not None else None),
    )
    if plan.refused:
        elsewhere = (
            f": capsule-evidence ledger import --sql {shlex.quote(display(source))} {shlex.quote(suggested_store(source))}"
            if _in_place is not None
            else ""
        )
        raise ImportRefused(
            f"{display(source)}: {plan.refused}; import it into a new directory instead (a new chain under a new "
            f"log_id, which a witness sees as a different log){elsewhere}",
            [],
        )
    if plan.state is not None:
        report.continued_at = plan.position
        report.continued_size = plan.state.checkpoint.size
        report.chain_key_id = _known_key_id(_store_key(_store.store_root(final))) or "" if final is not None else ""
    where = display(dest)  # a database URL never shows its credentials
    if fields:
        # Refuse a set the index cannot hold before anything is written, so the
        # index declaration after the records cannot fail the import.
        from .artifact.index import normalize_paths
        from .sql_ledger import INDEX_PATHS

        try:
            normalize_paths(sorted({*INDEX_PATHS, *fields}))
        except ArtifactError as exc:
            raise ImportRefused(f"the old store's correlation fields cannot be indexed: {exc}", []) from exc
    local = not is_url(os.fspath(dest))
    fresh = local and not _sql.is_sql_ledger(locator)
    staged = None
    if fresh:
        target = Path(os.fspath(dest))
        staged = _Staged(target, target.with_name(target.name + _store.BACKUP_SUFFIX) if _in_place is not None else None)
    try:
        if staged is not None:
            staged.begin()
            locator = os.fspath(staged.path)
        if staged is not None:
            # The old ledger's public keys (verification only, never a signing key) go
            # inside the staging directory, so the one rename publishes them with the ledger.
            from .keys import public_key_from_raw, record_public_key

            for raw in keys:
                record_public_key(staged.path / "imported.pem", public_key_from_raw(raw))
            report.public_keys_copied = len(keys)
        with SqlLedger.open(locator, name, create=True, new_log_id=plan.state is None) as ledger:
            held = ledger.count()
            if (held > len(records) and not _published) or (
                local and not fresh and held != len(records) and not (_published and held > len(records))
            ):
                # A local ledger that exists is only ever re-read, never written to.
                raise ImportRefused(f"{where} already holds other entries; import needs a new destination", [])
            if fields and (fresh or (not local and held == 0)):
                # The old store's correlation fields become declared index paths
                # (its `consequential` fsync flag has no meaning here and is not
                # kept), on a ledger this run made or an empty one a database
                # administrator provisioned.
                ledger.declare_index(fields)
            if plan.state is not None and held == 0:
                ledger._drop_log_id()
            try:
                # Each record must land at its own position, checked in the
                # appending transaction: a rerun of the same source passes, any
                # other content or order is refused whole.
                done = ledger.append_many(records, from_start=True, checkpoint=plan.state)
            except (RefusedError, ConflictError) as exc:
                raise ImportRefused(f"{where} already holds other entries; import needs an empty ledger", []) from exc
            if held == len(records) and not ledger.has_checkpoint_state(plan.state):
                # A rerun after a lost commit answer: the destination must be what this import would have made,
                # the checkpoint state included.
                raise ImportRefused(
                    f"{where} holds these records but not the checkpoint state this import would have made "
                    f"({'the old chain continued' if plan.state is not None else 'an empty one, a new chain'}); "
                    "import needs an empty ledger",
                    [],
                )
            report.held_as_entry = sum(1 for r in records if r.record_class == "entry" and not _is_expected_entry(r))
            report.already = not any(d.inserted for d in done) and bool(done)
        if staged is not None:
            staged.publish()
    except BaseException:
        if staged is not None:
            staged.rollback()
        raise
    if staged is None and local and _in_place is None:
        # A rerun on a ledger some run published: never place a key here (it could be another
        # run's identity), only say what to do when none is there.
        source_key, dest_key = _source_key(source), _store_key(_store.store_root(Path(os.fspath(dest))))
        if source_key.is_file() and not dest_key.exists():
            report.key_note = (
                f"{display(dest)} has no producer key beside it, so its next seal() makes a new one; to keep the old "
                f"identity: {_cp_command(source_key, dest_key)}"
            )
    if staged is not None and staged.published and _in_place is None:
        # Only by the run that published the ledger, and after it (the key file sits beside
        # the directory, outside the one rename): a refused, raced or killed import leaves
        # no key behind, and a rerun never puts a second source's key on a published ledger.
        _carry_signing_key(source, Path(os.fspath(dest)), report)
    return report


def _carry_signing_key(source: Path, dest: Path, report: ImportReport) -> None:
    """The producer key kept beside the old ledger goes beside the new one, so
    new records are signed by the same identity. A key already there is never
    replaced; one that differs from the old ledger's is reported."""
    source_key, dest_key = _source_key(source), _store_key(_store.store_root(dest))
    if source_key.is_file() and not dest_key.exists():
        try:
            _publish_key(source_key, dest_key)
        except (OSError, ImportRefused) as exc:
            raise ImportRefused(
                f"{display(dest)} was imported, but the producer key could not be placed ({exc}); copy it with: "
                f"{_cp_command(source_key, dest_key)}",
                [],
            ) from exc
        report.key_copied = dest_key
    elif source_key.is_file() and dest_key.is_file():
        report.key_differs = source_key.read_bytes() != dest_key.read_bytes()
    report.store_key = dest_key
    report.key_in_use, report.key_source = _key_in_use(dest_key)


def import_in_place(directory: Path) -> ImportReport:
    """``ledger import --sql DIR DIR``: convert the ledger store ``DIR`` where it
    is. The SQL ledger is built whole in a hidden sibling directory by the copy
    import, then two renames swap it in: ``DIR`` becomes ``DIR.pre-sql`` and the
    built ledger becomes ``DIR``. A process killed between the two leaves the
    old ledger complete in ``DIR.pre-sql`` and no ``DIR`` (a SQL ledger is never
    created there meanwhile: ``SqlLedger`` refuses to), and the same command
    finishes it by copying ``DIR.pre-sql`` again, so no half-built file is ever
    trusted. The old writer's lock is held for the whole run, and the producer
    key (named by ``DIR``) is already where the new ledger finds it. A store that
    holds checkpoint stamps keeps its public ``log_id`` (it comes from the
    ledger's path), so the chain must continue (``plan_chain``) and the import is
    refused when it cannot prove that. A symbolic link is followed, as every
    writer of the old ledger does."""
    from . import sql_ledger_read as _sql
    from .ledger import _writer_lock

    directory = Path(os.path.realpath(directory))
    backup = directory.with_name(directory.name + _store.BACKUP_SUFFIX)
    report = ImportReport(source=directory, store=directory, in_place=True, backup=backup)
    with _writer_lock(directory):
        if _store.interrupted_in_place(directory, resumable=True) is not None:
            # Killed between the two renames: the old ledger is complete in the backup, and
            # what the path holds is nothing or the old manifest alone.
            built = import_to_sql(backup, directory, _in_place=directory)
            report.resumed = True
        elif not directory.exists():
            raise ImportRefused(f"{directory} does not exist", [])
        else:
            if _sql.is_sql_ledger(directory):
                if backup.exists():
                    # A rerun: the published ledger must still hold what this import makes of the backup (the
                    # records in order, and the checkpoint state while nothing was written since), not just exist.
                    built = import_to_sql(backup, directory, _in_place=directory, _published=True)
                    report.already = True
                    report.imported, report.held_as_entry = built.imported, built.held_as_entry
                    report.continued_at, report.continued_size = built.continued_at, built.continued_size
                    report.chain_key_id = built.chain_key_id
                    report.skipped_unparseable = built.skipped_unparseable
                    return report
                raise ImportRefused(f"{directory} is already a SQL ledger", [])
            if not _ledger.is_ledger_store(directory):
                raise ImportRefused(f"{directory} is not a ledger store; in place applies to a store directory", [])
            if backup.exists():
                raise ImportRefused(f"{backup} exists from an earlier import; move it away first", [])
            built = import_to_sql(directory, directory, _in_place=directory)
        report.imported, report.held_as_entry = built.imported, built.held_as_entry
        report.continued_at, report.continued_size = built.continued_at, built.continued_size
        report.chain_key_id = built.chain_key_id
        report.skipped_unparseable = built.skipped_unparseable
        report.public_keys_copied = built.public_keys_copied
    return report


#: Test hook: called with the name of each step; a test raises to stop there.
_step = lambda name: None  # noqa: E731


def converts_in_place(path: str | os.PathLike) -> bool:
    """Whether the ledger store ``path`` can be converted where it is: it holds no
    checkpoint stamp of its own ``log_id``, or its chain continues (``plan_chain``)."""
    import io

    from .keys import ledger_public_keys

    buffer = io.BytesIO()
    export_ledger(Path(path), buffer)
    lines = [json.loads(line) for line in buffer.getvalue().splitlines()]
    if not any(line.get("kind") == _ledger.CHECKPOINT_STAMP_KIND for line in lines):
        return True
    ids = [line.get("capsule_id") for line in lines]
    if not all(isinstance(i, str) and _HEX64.fullmatch(i) for i in ids):
        return False
    real = Path(os.path.realpath(path))
    try:
        keys = ledger_public_keys(real, strict=True)
    except (OSError, ValueError):
        return False
    plan = plan_chain(lines, ids, keys, public_log_id_of(real), _known_key_id(_store_key(_store.store_root(real))))
    return not plan.refused


def holds_checkpoint_stamp(path: str | os.PathLike) -> bool:
    """Whether the older ledger at ``path`` holds a checkpoint stamp."""
    import io

    buffer = io.BytesIO()
    export_ledger(Path(path), buffer)
    return any(json.loads(line).get("kind") == "checkpoint_stamp" for line in buffer.getvalue().splitlines())
