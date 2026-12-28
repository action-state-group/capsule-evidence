"""Read the edit without importing the app. Service processes hold a private lock."""

import ast
import os

from action_setup import ROOT, files
from one_action import HOME, repair, storage_ready, version

SERVICE = HOME / "service"


def live_workers():
    import fcntl

    # Include workers still running an older version in this private session.
    for mark in HOME.glob("loaded-*-*"):
        _, stamp, pid = mark.name.split("-", 2)
        if not pid.isdecimal() or int(pid) < 1 or mark.is_symlink():
            continue
        with mark.open("r") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                try:
                    os.kill(int(pid), 0)
                except ProcessLookupError:
                    continue
                yield int(pid), stamp, handle.read(32)


def connected(tree, service):
    """Match the two guarded snippets in the same handler, allowing a nested write."""
    if not service and not any(
        isinstance(n, ast.Import)
        and any(item.name == "os" and not item.asname for item in n.names)
        for n in ast.walk(tree)
    ):
        return False
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for i, before in enumerate(fn.body):
            if not guard(before, service):
                continue
            note = recorder(before.body, service)
            if not note:
                continue
            for step in fn.body[i + 1 :]:
                if isinstance(step, (ast.Return, ast.Raise)):
                    break
                for after in guards(step, service):
                    for expr in after.body:
                        if isinstance(expr, ast.Expr) and calls(expr.value, note, 3):
                            return True
    return False


def guard(node, service):
    return isinstance(node, ast.If) and ast.unparse(node.test) == (
        "_receipt is not None" if service else "os.getenv('ONE_ACTION_HOME')"
    )


def guards(node, service):
    if guard(node, service):
        yield node
    elif isinstance(node, (ast.With, ast.AsyncWith, ast.If, ast.Try)):
        for step in node.body:
            if isinstance(step, (ast.Return, ast.Raise)):
                break
            yield from guards(step, service)


def calls(node, name, count):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == name
        and len(node.args) == count
    )


def stops(body):
    for stmt in body:
        if isinstance(stmt, (ast.Raise, ast.Return)):
            return True
        if isinstance(stmt, ast.If) and stops(stmt.body) and stops(stmt.orelse):
            return True
    return False


def recorder(parts, service):
    first = parts[0]
    if (
        service
        and len(parts) == 3
        and ast.unparse(first) == "answer_armed, record_for = _receipt"
    ):
        pause, assign = parts[1:]
        if (
            isinstance(pause, ast.If)
            and calls(pause.test, "answer_armed", 0)
            and stops(pause.body)
            and isinstance(assign, ast.Assign)
            and isinstance(assign.targets[0], ast.Name)
            and calls(assign.value, "record_for", 1)
        ):
            return assign.targets[0].id
    if not isinstance(first, ast.ImportFrom) or first.module != "exchange":
        return None
    names = {n.name for n in first.names if not n.asname}
    if not service and "for_owner" in names and len(parts) == 2:
        pause = parts[1]
        if isinstance(pause, ast.If) and isinstance(pause.body[-1], ast.Return):
            test = pause.test
            if (
                isinstance(test, ast.Compare)
                and isinstance(test.left, ast.NamedExpr)
                and ast.unparse(test).endswith(" is None")
                and calls(test.left.value, "for_owner", 1)
            ):
                return test.left.target.id
    return None


def check(args=()):
    service = SERVICE.exists()
    if service and len(args) != 1:
        from target import ADDRESS_REQUIRED

        return ADDRESS_REQUIRED
    if args and not service:
        return "Run python -m action_setup service in the server folder first."
    if service and SERVICE.read_text() != str(ROOT):
        return "Use the server’s original app folder."
    matches, hints, issues = [], [], []
    for path in files({".py"}):
        raw = path.read_bytes()
        if b"ONE_ACTION_HOME" not in raw and b"_receipt" not in raw:
            continue
        hints.append(path)
        try:
            tree = ast.parse(raw)
            compile(raw, str(path), "exec")
        except (ValueError, SyntaxError, UnicodeError) as exc:
            issues.append(
                f"{path.relative_to(ROOT)} line {getattr(exc, 'lineno', None) or 1}: fix the Python source before checking."
            )
            continue
        if service:
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.If)
                    and calls(node.test, "answer_armed", 0)
                    and not stops(node.body)
                ):
                    issues.append(
                        f"{path.relative_to(ROOT)} line {node.lineno}: the answer guard must return or raise before the action."
                    )
        if connected(tree, service):
            if service and not any(
                isinstance(n, ast.Call) and ast.unparse(n.func) == "_receipt_start"
                for n in ast.walk(tree)
            ):
                issues.append(
                    f"{path.relative_to(ROOT)} line {tree.body[-1].end_lineno}: add the module-level server hook after the handler."
                )
                continue
            matches.append((path, raw))
    if not matches and issues:
        return issues[0]
    if len(matches) != 1:
        choices = hints or list(files({".py"}))
        label = ", ".join(str(p.relative_to(ROOT)) for p in choices[:3]) or str(ROOT)
        if matches:
            return f"Multiple edited handlers in {label}. Use one."
        return f"The edit is not in {label}."
    if service:
        from tempfile import NamedTemporaryFile

        from target import verify

        # A missing lock cannot diagnose an old worker if the marker cannot be created.
        try:
            with NamedTemporaryFile(dir=HOME, prefix="ready-probe-"):
                pass
        except OSError:
            return repair("marker")

        def current():
            expected = version(*matches[0])
            statuses = {}
            for pid, stamp, state in live_workers():
                if stamp != expected:
                    continue
                if state == "on":
                    try:
                        if not storage_ready():
                            state = "storage"
                    except OSError:
                        state = "storage"
                statuses[pid] = None if state == "on" else repair(state)
            return statuses

        return verify(args[0], current)
    return None
