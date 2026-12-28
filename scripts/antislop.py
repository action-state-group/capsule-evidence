#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run anti-slop-go over every Go module here and hold its findings to a floor that only falls.

    scripts/antislop.py check [--base REF]   fail on a new finding, a count above the baseline, or one below it
    scripts/antislop.py baseline             rewrite scripts/antislop-baseline.json from today's findings

The linter is golangci-lint with the anti-slop-go plugin, both pinned in .custom-gcl.yml; its settings and the
written exceptions are in .golangci-antislop.yml. The first run builds the binary (a few minutes); ANTISLOP_BIN
names one already built. The baseline holds a count per package and rule. --base also lints REF and names every
finding that is not there (same rule, message and source line, wherever it moved), so a finding added while another
is fixed still fails.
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
            borrowed = not config.exists()  # a base from before this check: lint it with today's settings
            if borrowed:
                config.write_text((ROOT / CONFIG).read_text())
            out = pathlib.Path(tmp) / "report.json"
            try:
                run([tool, "run", "-c", str(config), "--path-mode=abs", "--issues-exit-code=0", "--allow-parallel-runners",
                     f"--output.json.path={out}", "--output.text.path=/dev/null", "./..."], module,
                    env={**os.environ, "GOTOOLCHAIN": "auto", "GOWORK": "off"}, stdout=subprocess.DEVNULL)
            finally:
                if borrowed:
                    config.unlink()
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


def against_baseline(now: dict, floor: dict) -> list[str]:
    problems = []
    for package in sorted(set(now) | set(floor)):
        for rule in sorted(set(now.get(package, {})) | set(floor.get(package, {}))):
            have, allowed = now.get(package, {}).get(rule, 0), floor.get(package, {}).get(rule, 0)
            if have > allowed:
                problems.append(f"{package}: {rule} rose from {allowed} to {have}")
            elif have < allowed:
                problems.append(f"{package}: {rule} fell from {allowed} to {have}: lower the baseline "
                                f"(scripts/antislop.py baseline)")
    return problems


def added(head: list[dict], base: list[dict]) -> list[dict]:
    """The findings of head that base has no equal of: rule, message and source line, each counted."""
    left = collections.Counter((f["rule"], f["message"], f["source"]) for f in base)
    new = []
    # A file that had the finding keeps it first, so a copy elsewhere is the one named.
    where = collections.Counter((f["path"], f["rule"], f["message"], f["source"]) for f in base)
    rest = []
    for f in head:
        key = (f["rule"], f["message"], f["source"])
        if where[(f["path"], *key)] and left[key]:
            where[(f["path"], *key)] -= 1
            left[key] -= 1
        else:
            rest.append(f)
    for f in rest:
        key = (f["rule"], f["message"], f["source"])
        if left[key]:
            left[key] -= 1
        else:
            new.append(f)
    return new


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
    problems = against_baseline(counts(head), json.loads((ROOT / BASELINE).read_text()))
    if args.base:
        with tempfile.TemporaryDirectory() as tmp:
            tree = pathlib.Path(tmp) / "base"
            run(["git", "worktree", "add", "--quiet", "--detach", str(tree), args.base], ROOT)
            try:
                new = added(head, lint(tree, tool))
            finally:
                run(["git", "worktree", "remove", "--force", str(tree)], ROOT)
        problems += [f"new finding: {f['path']}:{f['line']}: {f['rule']}: {f['message']}" for f in new]
    for problem in problems:
        print(problem)
    print(f"antislop: {len(head)} findings, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
