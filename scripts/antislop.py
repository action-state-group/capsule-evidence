#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run anti-slop-go over every Go module here and hold its findings to a floor that only falls.

    scripts/antislop.py check [--base REF]   fail on a new finding or a count above the baseline
    scripts/antislop.py baseline             rewrite scripts/antislop-baseline.json from today's findings

The linter is golangci-lint with the anti-slop-go plugin, both pinned in .custom-gcl.yml; its settings and the
written exceptions are in .golangci-antislop.yml. The first run builds the binary (a few minutes); ANTISLOP_BIN
names one already built. The baseline holds a count per package and rule. --base also lints REF and names every
finding the change added (see added()), so a finding added while another is fixed still fails; it also refuses a
baseline whose total for a rule grew. A count below the baseline is only a notice, so that changes merged one after
another do not fail each other; the next `baseline` run takes it in. An inline exception is //nolint:antislop // <reason>.
"""
import argparse
import collections
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE = "scripts/antislop-baseline.json"
CONFIG = ".golangci-antislop.yml"
CUSTOM = ".custom-gcl.yml"
# One platform, so the baseline is the same wherever it is taken; files built only elsewhere are not linted.
PLATFORM = {"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0", "GOFLAGS": "", "GOENV": "off"}


def run(cmd, cwd, **kw):
    return subprocess.run(cmd, cwd=cwd, check=True, stdin=subprocess.DEVNULL, **kw)


def binary() -> str:
    if named := os.environ.get("ANTISLOP_BIN"):
        return named
    custom = (ROOT / CUSTOM).read_text()
    version = re.search(r"^version: (\S+)", custom, re.M).group(1)
    cache = pathlib.Path(tempfile.gettempdir()) / f"antislop-{hashlib.sha256(custom.encode()).hexdigest()[:12]}"
    built = cache / "custom-gcl"
    if not built.exists():
        cache.mkdir(exist_ok=True)
        env = {**os.environ, "GOBIN": str(cache), "GOTOOLCHAIN": "auto"}
        run(["go", "install", f"github.com/golangci/golangci-lint/v2/cmd/golangci-lint@{version}"], cache, env=env)
        (cache / CUSTOM).write_text(custom)
        run([str(cache / "golangci-lint"), "custom"], cache, env=env)
    return str(built)


def modules(root: pathlib.Path) -> list[pathlib.Path]:
    listed = run(["git", "ls-files", "go.mod", "*/go.mod"], root, capture_output=True, text=True).stdout.split()
    return [root / p.rpartition("/")[0] for p in listed if not {"testdata", "third_party"} & set(p.split("/"))]


def lint(root: pathlib.Path, tool: str) -> list[dict]:
    """Every finding under root, with the config of this checkout."""
    found = {}
    for module in modules(root):
        with tempfile.TemporaryDirectory() as tmp:
            config = root / CONFIG
            # Both sides of --base are linted with this checkout's settings: a base still counting what the head
            # excludes could pay for a finding the change moved into shipped code.
            before = config.read_text() if config.exists() else None
            settings = (ROOT / CONFIG).read_text()
            if before != settings:
                config.write_text(settings)
            out = pathlib.Path(tmp) / "report.json"
            try:
                run([tool, "run", "-c", str(config), "--path-mode=abs", "--issues-exit-code=0", "--allow-parallel-runners",
                     f"--output.json.path={out}", "--output.text.path=/dev/null", "./..."], module,
                    env={**os.environ, **PLATFORM, "GOTOOLCHAIN": "auto", "GOWORK": "off"}, stdout=subprocess.DEVNULL)
            finally:
                if before is None:
                    config.unlink()
                elif before != settings:
                    config.write_text(before)
            for issue in json.loads(out.read_text()).get("Issues") or []:
                path = os.path.relpath(os.path.realpath(issue["Pos"]["Filename"]), os.path.realpath(root))
                rule, _, message = issue["Text"].partition(": ")
                line, column = issue["Pos"]["Line"], issue["Pos"]["Column"]
                found[path, line, column, rule] = {
                    "path": path, "line": line, "rule": rule, "message": message,
                    "source": " ".join(" ".join(issue.get("SourceLines") or []).split())}
    return [found[k] for k in sorted(found)]


def counts(findings: list[dict]) -> dict[str, dict[str, int]]:
    by = collections.Counter((f["path"].rpartition("/")[0] or ".", f["rule"]) for f in findings)
    table: dict[str, dict[str, int]] = {}
    for (package, rule), n in sorted(by.items()):
        table.setdefault(package, {})[rule] = n
    return table


def against_baseline(now: dict, floor: dict) -> tuple[list[str], list[str]]:
    """(problems, notices): a count that rose is a problem, one that fell is a notice."""
    problems, notices = [], []
    for package in sorted(set(now) | set(floor)):
        for rule in sorted(set(now.get(package, {})) | set(floor.get(package, {}))):
            have, allowed = now.get(package, {}).get(rule, 0), floor.get(package, {}).get(rule, 0)
            if have > allowed:
                problems.append(f"{package}: {rule} rose from {allowed} to {have}")
            elif have < allowed:
                notices.append(f"{package}: {rule} fell from {allowed} to {have}: the next "
                               f"`scripts/antislop.py baseline` run takes it in")
    return problems, notices


def diff(root: pathlib.Path, base: str) -> dict[str, dict]:
    """Per changed Go file of the head: the path it had in base, and its hunks as (old start, old count, new start,
    new count)."""
    text = run(["git", "-c", "core.quotepath=off", "diff", "-M", "-U0", "--no-color", "--src-prefix=a/", "--dst-prefix=b/",
                base, "--", "*.go"], root, capture_output=True, text=True).stdout
    files, old, new = {}, None, None
    for line in text.splitlines():
        if line.startswith("diff --git "):
            old = new = None
        elif line.startswith("rename from "):
            old = line[len("rename from "):]
        elif line.startswith("rename to "):
            new = line[len("rename to "):]
            files[new] = {"old": old, "hunks": []}
        elif line.startswith("--- a/"):
            old = line[6:]
        elif line == "+++ /dev/null":
            new = old  # a deleted file: its lines are removed ones
            files.setdefault(new, {"old": old, "hunks": []})
        elif line == "+++ /dev/null":
            new = old  # a deleted file: its lines are removed ones
            files.setdefault(new, {"old": old, "hunks": []})
        elif line.startswith("+++ b/"):
            new = line[6:]
            files.setdefault(new, {"old": old or new, "hunks": []})
        elif line.startswith("@@ ") and new in files:
            a, b = re.match(r"@@ -(\S+) \+(\S+) @@", line).groups()
            (a_start, a_count), (b_start, b_count) = ((int(x.split(",")[0]), int(x.split(",")[1]) if "," in x else 1)
                                                      for x in (a, b))
            files[new]["hunks"].append((a_start, a_count, b_start, b_count))
    return files


def added(head: list[dict], base: list[dict], files: dict[str, dict]) -> list[dict]:
    """The findings of head that the change added. A finding is an old one when, one for one:
    its line is unchanged and base had it there; or it sits in a changed block whose old lines had the same rule and
    message (the line was edited); or a line base had it on was removed, with the same source text (the code moved).
    What this cannot tell from an edit or a move passes: one finding replaced by another of the same rule and message
    inside one changed block, or removed here and written with the same text elsewhere. The count does not grow."""
    left = collections.defaultdict(list)
    for f in base:
        left[f["path"], f["rule"], f["message"]].append(f)
    edited, rest = [], []
    for f in head:
        change = files.get(f["path"], {"old": f["path"], "hunks": []})
        offset, block = 0, None
        for a_start, a_count, b_start, b_count in change["hunks"]:
            if b_start <= f["line"] < b_start + b_count:
                block = (a_start, a_start + a_count)
                break
            if f["line"] >= b_start + max(b_count, 1):
                offset += b_count - a_count
        candidates = left[change["old"], f["rule"], f["message"]]
        if block:
            edited.append((f, candidates, block))
            continue
        same = next((c for c in candidates if c["line"] == f["line"] - offset), None)
        candidates.remove(same) if same else rest.append(f)
    for f, candidates, (start, end) in edited:
        same = next((c for c in candidates if start <= c["line"] < end), None)
        candidates.remove(same) if same else rest.append(f)
    # Code that moved: only a base finding whose own line the change removed can be taken from elsewhere.
    gone = collections.Counter()
    removed = {c["old"]: [(a, a + n) for a, n, _, _ in c["hunks"]] for c in files.values()}
    for findings in left.values():
        for f in findings:
            if any(a <= f["line"] < b for a, b in removed.get(f["path"], [])):
                gone[f["rule"], f["message"], f["source"]] += 1
    new = []
    for f in rest:
        key = (f["rule"], f["message"], f["source"])
        if gone[key]:
            gone[key] -= 1
        else:
            new.append(f)
    return new


def raised(now: dict, before: dict) -> list[str]:
    """The baseline may move a count between packages with the code, but no rule's total may grow."""
    totals = [collections.Counter(), collections.Counter()]
    for total, table in zip(totals, (now, before)):
        for rules in table.values():
            total.update(rules)
    return [f"{BASELINE}: {rule} rose from {totals[1][rule]} to {n}: the baseline only falls"
            for rule, n in sorted(totals[0].items()) if n > totals[1][rule]]


def unexplained(root: pathlib.Path) -> list[str]:
    """An inline exception names its linter and its reason: //nolint:antislop // why."""
    listed = run(["git", "ls-files", "*.go"], root, capture_output=True, text=True).stdout.split("\n")
    problems = []
    for path in filter(None, listed):
        for n, line in enumerate((root / path).read_text(errors="replace").splitlines(), 1):
            # golangci-lint reads a directive that names no linter as naming all, and names in any case.
            # Test files are exempt from most rules by path, and a line directive moves a finding's path. None is
            # allowed in any file, whatever file it names, so no spelling of a path has to be read.
            if re.search(r"^//line |/\*line ", line):
                problems.append(f"{path}:{n}: no line directive (it moves where a finding is reported)")
            m = re.search(r"//\s*nolint(?![\w-])(?::([^/]*))?(.*)$", line, re.I)
            if not m:
                continue
            names = {x.strip().lower() for x in m.group(1).split(",")} if m.group(1) else {"all"}
            tail = m.group(2).strip()
            if (m.group(1) or "all").lower().startswith("all") or "all" in names or ("antislop" in names and not (tail.startswith("//") and tail[2:].strip())):
                problems.append(f"{path}:{n}: write the exception as //nolint:antislop // <reason>")
    return problems


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["check", "baseline"])
    ap.add_argument("--base", help="also name every finding that this ref does not have")
    args = ap.parse_args(argv)
    tool = binary()
    head = lint(ROOT, tool)
    if args.command == "baseline":
        (ROOT / BASELINE).write_text(json.dumps(counts(head), indent=1, sort_keys=True) + "\n")
        print(f"{BASELINE}: {len(head)} findings")
        return 0
    floor = json.loads((ROOT / BASELINE).read_text())
    problems, notices = against_baseline(counts(head), floor)
    problems += unexplained(ROOT)
    if args.base:
        before = subprocess.run(["git", "show", f"{args.base}:{BASELINE}"], cwd=ROOT, capture_output=True, text=True)
        if before.returncode == 0:
            problems += raised(floor, json.loads(before.stdout))
        with tempfile.TemporaryDirectory() as tmp:
            tree = pathlib.Path(tmp) / "base"
            sha = run(["git", "rev-parse", f"{args.base}^{{commit}}"], ROOT, capture_output=True, text=True).stdout.strip()
            run(["git", "clone", "--quiet", "--shared", "--no-checkout", str(ROOT), str(tree)], ROOT)
            run(["git", "checkout", "--quiet", "--detach", sha], tree)
            new = added(head, lint(tree, tool), diff(ROOT, args.base))
        problems += [f"new finding: {f['path']}:{f['line']}: {f['rule']}: {f['message']}" for f in new]
    for notice in notices:
        print(f"notice: {notice}")
    for problem in problems:
        print(problem)
    print(f"antislop: {len(head)} findings, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
