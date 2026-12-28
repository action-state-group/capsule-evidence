"""Resolve only the local TCP endpoint named by the test. Never connect to it."""

import ipaddress
import re
import shlex
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

ADDRESS_REQUIRED = "Give the local test address, for example python ../guide/ready.py http://127.0.0.1:8000."


def endpoint(value):
    parsed = urlsplit(value if "://" in value else "//" + value)
    if (
        parsed.scheme not in ("", "http", "https")
        or parsed.username is not None
        or not parsed.port
    ):
        raise ValueError
    host = parsed.hostname
    if not host or "%" in host:
        raise ValueError
    if host != "localhost":
        addr = ipaddress.ip_address(host)
        if not addr.is_loopback:
            raise ValueError
        host = str(addr)
    return host, parsed.port


def listeners(host, port):
    # Avoid names, DNS, service resolution and any request to the app.
    if sys.platform not in ("darwin", "linux"):
        raise OSError
    result = subprocess.run(
        ["lsof", "-nP", "-a", f"-iTCP:{port}", "-sTCP:LISTEN", "-R", "-FpRtn"],
        capture_output=True,
        text=True,
        timeout=4,
    )
    if result.stderr.strip() or result.returncode not in (0, 1):
        raise OSError
    if result.returncode == 1 and not result.stdout.strip():
        return {}
    if result.returncode or not result.stdout.strip():
        raise OSError
    pid = family = None
    pids = set()
    parents = {}
    definite = False
    pending = False
    for row in result.stdout.splitlines():
        if row.startswith("p"):
            if pending:
                raise ValueError
            pending = True
            pid = int(row[1:])
            family = None
        elif row.startswith("R"):
            if not pid:
                raise ValueError
            parents[pid] = int(row[1:])
        elif row.startswith("t"):
            pending = True
            family = row[1:]
        elif row.startswith("n"):
            addr, sep, number = row[1:].rpartition(":")
            if (
                not pid
                or not sep
                or number != str(port)
                or family not in ("IPv4", "IPv6")
            ):
                raise ValueError
            pending = False
            addr = addr.strip("[]")
            if addr != "*":
                addr = str(ipaddress.ip_address(addr))
            if addr in ("*", "0.0.0.0", "::"):
                if host == "localhost" or family == ("IPv6" if ":" in host else "IPv4"):
                    definite = True
                    pids.add(pid)
                elif family == "IPv6":
                    # A dual-stack wildcard may also receive IPv4.
                    pids.add(pid)
            elif addr == host or (host == "localhost" and addr in ("127.0.0.1", "::1")):
                definite = True
                pids.add(pid)
    if not pid or pending or (pids and not definite):
        raise ValueError
    return {pid: parents.get(pid) for pid in pids}


def local_module(target):
    """Check paths only. Importing the user's module could start the app."""
    if not re.fullmatch(
        r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*",
        target,
        re.ASCII,
    ):
        return False
    try:
        root = Path.cwd()
        path = root.joinpath(*target.split(":")[0].split("."))
        for candidate in (path.with_suffix(".py"), path / "__init__.py"):
            if candidate.resolve().is_relative_to(root) and candidate.is_file():
                return True
    except (RuntimeError, OSError):
        pass
    return False


def launch_target(args, gunicorn):
    """Only one unambiguous positional import may appear in advice."""
    target = None
    factory = other = False
    worker = None
    consumed = (
        {"--workers", "--host", "--port"}
        if not gunicorn
        else {"-w", "--workers", "-k", "--worker-class", "--bind", "-b"}
    )
    values = {
        "--env-file",
        "--root-path",
        "--log-level",
        "--log-config",
        "--timeout",
        "--reload-dir",
        "--reload-include",
        "--reload-exclude",
        "--reload-delay",
        "--timeout-keep-alive",
        "--forwarded-allow-ips",
        "--limit-concurrency",
        "--backlog",
        "--lifespan",
        "--loop",
        "--http",
        "--ws",
        "--header",
        "-n",
        "--name",
        "-c",
        "--config",
        "--access-logfile",
        "--error-logfile",
    }
    flags = {
        "--no-access-log",
        "--access-log",
        "--proxy-headers",
        "--no-proxy-headers",
        "--no-server-header",
        "--no-date-header",
        "--use-colors",
        "--no-use-colors",
        "--preload",
    }
    tokens = iter(args)
    for word in tokens:
        if not word.startswith("-"):
            if target is not None or not local_module(word):
                return None
            target = word
            continue
        key, eq, value = word.partition("=")
        if key == "--reload" and not eq:
            continue
        if key == "--factory" and not eq and not gunicorn:
            factory = True
            continue
        if key in flags and not eq:
            other = True
            continue
        if key not in consumed and key not in values:
            return None  # Never guess whether the next word is an option value.
        if not eq:
            value = next(tokens, None)
        if not value or value.startswith("-"):
            return None
        if key in ("--worker-class", "-k"):
            worker = value
        if key not in consumed:
            other = True
    if not target or (
        gunicorn
        and worker
        not in ("uvicorn.workers.UvicornWorker", "uvicorn_worker.UvicornWorker")
    ):
        return None
    return target, factory, other


def single_process(pid, host, port):
    # Only the listener's parent command matters. Never echo arbitrary arguments.
    fallback = "Stop it and start your server as a single process."
    try:
        proc = subprocess.run(
            ["ps", "-ww", "-p", str(pid), "-o", "args="],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if proc.returncode or proc.stderr or len(proc.stdout.splitlines()) != 1:
            return fallback
        words = shlex.split(proc.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return fallback
    if words and re.fullmatch(r"python[0-9.]*", words[0].rsplit("/", 1)[-1], re.I):
        words = words[1:]
        if words[:1] == ["-m"]:
            words = words[1:]
    if not words:
        return fallback
    server = words[0].rsplit("/", 1)[-1]
    gunicorn = server in ("gunicorn", "gunicorn:")
    if gunicorn:
        fallback = "Stop Gunicorn and start the same app directly with Uvicorn for this first test."
        # A shortened master title need not contain the actual application import.
        if server == "gunicorn:":
            return fallback
    elif server != "uvicorn":
        return fallback
    else:
        fallback = "Restart Uvicorn without --workers or --reload."
    parsed = launch_target(words[1:], gunicorn)
    if parsed is None:
        return fallback
    target, factory, other = parsed
    suffix = " Add your own other options." if other else ""
    flag = " --factory" if factory else ""
    command = f"python -m uvicorn {target}{flag} --host {host} --port {port}"
    if gunicorn:
        return f"Stop Gunicorn. For this first test, start the same app directly with Uvicorn: `{command}`.{suffix}"
    return f"Stop it, then run `{command}`.{suffix}"


def verify(address, current):
    try:
        host, port = endpoint(address)
    except (ValueError, TypeError, OSError):
        return ADDRESS_REQUIRED
    try:
        owners = listeners(host, port)
        if not owners:
            return f"Nothing is listening on port {port} at that address."
        loaded = current()
        missing = owners.keys() - loaded.keys()
        if missing:
            # Ancestry changes the message only. Never exempt a socket holder.
            parents = owners.keys() & set(owners.values())
            if parents:
                advice = (
                    single_process(next(iter(parents)), host, port)
                    if len(parents) == 1
                    else "Stop it and start your server as a single process."
                )
                return f"A supervising process holds port {port}, and READY cannot check the workers behind it. {advice}"
            return f"The process on port {port} has not loaded the edit."
        for pid in owners:
            if loaded[pid]:
                remedy = loaded[pid].replace(
                    "ready.py ADDRESS",
                    f"ready.py {host if ':' not in host else '[' + host + ']'}:{port}",
                )
                return f"Recording off on port {port}. {remedy}"
        if listeners(host, port) != owners:
            return f"The listener on port {port} changed. Run the check again."
    except (OSError, ValueError, subprocess.SubprocessError):
        return f"Cannot identify the process on port {port}. Check local lsof access."
    scheme = "https" if address.lower().startswith("https://") else "http"
    authority = f"[{host}]" if ":" in host else host
    return f"READY for {scheme}://{authority}:{port}"
