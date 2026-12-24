#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""change-guard: what a pull request the change guard applies to needs before it may merge.

.github/guard/guard.sh compares the pull request with its base and prints one line
per finding: FAIL for a change such a pull request must not make by itself, REVIEW
for a change someone should look at. This script turns that output, and the reviews
on the pull request, into a verdict:

  nothing found            the pull request may merge
  REVIEW lines only        it needs one approval of its head commit from a reviewer
                           other than its author
  any FAIL line            it needs an approval of its head commit from a maintainer
                           (a handle listed in MAINTAINERS.md)

A reviewer is a maintainer, a member of the organization that owns the repository
or a collaborator on it. An approval of an earlier commit does not count, and
neither does one from the author. A reviewer whose latest review requests changes
blocks the pull request whatever else is true.

Usage:
  python .github/change_guard.py verdict --guard-output FILE --reviews FILE \\
      --author LOGIN --head-sha SHA --maintainers MAINTAINERS.md
  python .github/change_guard.py wait --repo OWNER/NAME --sha SHA --self PATH [--self PATH ...]
  python .github/change_guard.py rerun --repo OWNER/NAME --sha SHA --workflow FILE

verdict exits 0 when the pull request may merge and 1 when it may not. --reviews is
what `gh api --paginate .../pulls/N/reviews` prints: JSON values one after another,
each a review or a list of reviews.

wait polls until every other check on the commit has finished, and exits 0 when all
passed and 1 when one failed or the time ran out, so that this one check is enough
for a merge rule. The other checks are the newest run of each workflow for the
commit, and the checks other apps report on it. --self names the workflow files
to leave out: this one, and the one that starts it again.

rerun starts the newest run of the workflow for the commit again, after a review
that can change the verdict. It stops that run first if it has not finished. It
exits 0 when the run was started again or there was none.

Every command exits 2 when it could not do its work.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

REVIEWER_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}
DECIDING_STATES = {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}
PASSING_CONCLUSIONS = {"success", "skipped", "neutral"}


def classify(guard_output: str) -> tuple[list[str], list[str]]:
    """The FAIL lines and the REVIEW lines of guard.sh's output.

    Raises ValueError when the output has no closing GUARD line, or when that
    line disagrees with the lines above it: the guard did not finish, and an
    unfinished run is never read as a clean one.
    """
    failures: list[str] = []
    reviews: list[str] = []
    closing = None
    for line in guard_output.splitlines():
        if line.startswith("FAIL    "):
            failures.append(line[8:].strip())
        elif line.startswith("REVIEW  "):
            reviews.append(line[8:].strip())
        elif line.startswith("GUARD: "):
            closing = line
    if closing is None:
        raise ValueError("the guard's output has no closing GUARD line: it did not finish")
    passed = closing.startswith("GUARD: PASS")
    if passed == bool(failures):
        raise ValueError(f"the guard's closing line disagrees with its findings: {closing!r}")
    return failures, reviews


def maintainers_of(text: str) -> set[str]:
    """The GitHub handles MAINTAINERS.md links, lower-cased."""
    return {handle.lower() for handle in re.findall(r"\[@([A-Za-z0-9-]+)\]\(https://github\.com/", text)}


def standing_reviews(reviews: list[dict]) -> dict[str, dict]:
    """Each reviewer's latest review that approves, requests changes or was dismissed.

    A plain comment after an approval leaves the approval standing, as on GitHub.
    """
    latest: dict[str, dict] = {}
    for review in sorted(reviews, key=lambda r: r.get("submitted_at") or ""):
        login = ((review.get("user") or {}).get("login") or "").lower()
        if login and review.get("state") in DECIDING_STATES:
            latest[login] = review
    return latest


def verdict(
    failures: list[str],
    review_items: list[str],
    reviews: list[dict],
    author: str,
    head_sha: str,
    maintainers: set[str],
    excluded: set[str] = frozenset(),
) -> tuple[bool, str]:
    """Whether the pull request may merge, and the reason in one sentence."""
    author = author.lower()
    approvers: set[str] = set()
    blockers: set[str] = set()
    for login, review in standing_reviews(reviews).items():
        # GitHub can report a member whose membership is private as a plain
        # contributor, so a maintainer counts by the handle alone.
        reviewer = login in maintainers or review.get("author_association") in REVIEWER_ASSOCIATIONS
        if login == author or not reviewer:
            continue
        if login in excluded and review.get("state") == "APPROVED":
            continue
        if review.get("state") == "CHANGES_REQUESTED":
            blockers.add(login)
        elif review.get("state") == "APPROVED" and review.get("commit_id") == head_sha:
            approvers.add(login)
    if blockers:
        return False, "changes are requested by " + ", ".join(sorted(blockers))
    if failures:
        by = sorted(approvers & maintainers)
        if by:
            return True, f"{len(failures)} finding(s) the guard fails on, approved at this commit by maintainer {by[0]}"
        return False, f"{len(failures)} finding(s) the guard fails on: a maintainer must approve this commit"
    if review_items:
        by = sorted(approvers)
        if by:
            return True, f"{len(review_items)} item(s) for review, approved at this commit by {by[0]}"
        return False, f"{len(review_items)} item(s) for review: a reviewer other than the author must approve this commit"
    return True, "the guard found nothing"


def newest_runs(runs: list[dict], self_paths: set[str]) -> list[dict]:
    """The newest run of each workflow, for each event, leaving the named workflow files out.

    A commit can carry several runs of one workflow: one that a later run
    replaced and cancelled, or one from before the pull request was closed and
    reopened. Only the newest says where that workflow stands, as on the pull
    request's own page.
    """
    newest: dict[tuple, dict] = {}
    for run in runs:
        if (run.get("path") or "").split("@")[0] in self_paths:
            continue
        key = (run.get("workflow_id"), run.get("event"))
        mark = (run.get("created_at") or "", run.get("id") or 0)
        kept = newest.get(key)
        if kept is None or mark > (kept.get("created_at") or "", kept.get("id") or 0):
            newest[key] = run
    return list(newest.values())


def other_app_checks(check_runs: list[dict]) -> list[dict]:
    """The newest check of each name from each app other than GitHub Actions, whose jobs the runs cover."""
    newest: dict[tuple, dict] = {}
    for check in check_runs:
        app = check.get("app") or {}
        if app.get("slug") == "github-actions":
            continue
        key = (app.get("id"), check.get("name"))
        if key not in newest or (check.get("id") or 0) > (newest[key].get("id") or 0):
            newest[key] = check
    return list(newest.values())


def checks_state(runs: list[dict], check_runs: list[dict], self_paths: set[str]) -> tuple[str, list[str]]:
    """("failed" | "pending" | "green", the names concerned) over everything but this check."""
    items = [(f"{run.get('name')} on {run.get('event')}", run) for run in newest_runs(runs, self_paths)]
    items += [(check.get("name") or "", check) for check in other_app_checks(check_runs)]
    failed: list[str] = []
    pending: list[str] = []
    for name, item in items:
        if item.get("status") != "completed":
            pending.append(name)
        elif item.get("conclusion") not in PASSING_CONCLUSIONS:
            failed.append(f"{name} ({item.get('conclusion')})")
    if failed:
        return "failed", sorted(failed)
    if pending:
        return "pending", sorted(pending)
    return "green", sorted(name for name, _ in items)


def json_values(text: str) -> list[dict]:
    """The objects in a run of JSON values written one after another, lists flattened.

    `gh api --paginate` writes one value per page with nothing between them, and
    writes them on one line or on many depending on where its output goes.
    """
    decoder = json.JSONDecoder()
    values: list[dict] = []
    index = 0
    while True:
        while index < len(text) and text[index].isspace():
            index += 1
        if index == len(text):
            return values
        value, index = decoder.raw_decode(text, index)
        for item in value if isinstance(value, list) else [value]:
            if not isinstance(item, dict):
                raise ValueError(f"expected a JSON object, found {type(item).__name__}")
            values.append(item)


def _gh(args: list[str]) -> str:
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def fetch_checks(repo: str, sha: str) -> tuple[list[dict], list[dict]]:
    """The workflow runs for the commit, and the check runs on it."""
    runs = _gh(["api", "--paginate", f"repos/{repo}/actions/runs?head_sha={sha}&per_page=100", "--jq", ".workflow_runs[]"])
    checks = _gh(["api", "--paginate", f"repos/{repo}/commits/{sha}/check-runs?per_page=100", "--jq", ".check_runs[]"])
    return json_values(runs), json_values(checks)


def wait_for_checks(
    repo: str,
    sha: str,
    self_paths: set[str],
    min_seconds: float,
    timeout_seconds: float,
    interval_seconds: float,
    fetch=fetch_checks,
    clock=time.monotonic,
    sleep=time.sleep,
) -> tuple[bool, str]:
    """Poll until every other check on the commit has finished.

    Green counts only after min_seconds and on two polls in a row, because a
    workflow that starts late has no run yet when the first poll looks. It also
    counts only when the list of runs shows this workflow's own run for the
    commit: a list without it is not a list of this commit's runs, and "nothing
    failed" read from it would mean nothing.
    """
    start = clock()
    green_polls = 0
    while True:
        runs, check_runs = fetch(repo, sha)
        runs = [run for run in runs if run.get("head_sha") == sha]
        state, names = checks_state(runs, check_runs, self_paths)
        if state == "green" and not any((run.get("path") or "").split("@")[0] in self_paths for run in runs):
            state, names = "pending", ["this workflow's own run, which the list of runs does not show"]
        elapsed = clock() - start
        if state == "failed":
            return False, "failed: " + "; ".join(names)
        green_polls = green_polls + 1 if state == "green" else 0
        if green_polls >= 2 and elapsed >= min_seconds:
            return True, f"{len(names)} other workflow run(s) and check(s) passed or were skipped"
        if elapsed >= timeout_seconds:
            waiting = "; ".join(names) if state == "pending" else "the minimum wait"
            return False, f"timed out after {int(elapsed)} s waiting for: {waiting}"
        sleep(interval_seconds)


def rerun_newest(
    repo: str,
    workflow: str,
    sha: str,
    settle_seconds: float = 180,
    interval_seconds: float = 5,
    gh=_gh,
    clock=time.monotonic,
    sleep=time.sleep,
    branch: str | None = None,
) -> str:
    """Start the newest pull_request run of the workflow for the commit again.

    A run that has not finished read the reviews before this one arrived, or may
    have: it is stopped first, so that the verdict is always made after the review.
    Raises RuntimeError when the run did not stop in time.
    """
    listed = gh(
        ["run", "list", "--repo", repo, "--workflow", workflow, "--event", "pull_request", "--commit", sha,
         "--limit", "50", "--json", "databaseId,status,createdAt"]
        + (["--branch", branch] if branch else [])
    )
    runs = json.loads(listed or "[]")
    if not runs:
        return f"no {workflow} run for {sha}: nothing to start again"
    run_id = str(max(runs, key=lambda run: run.get("createdAt") or "")["databaseId"])

    def finished() -> bool:
        return json.loads(gh(["run", "view", run_id, "--repo", repo, "--json", "status"])).get("status") == "completed"

    if not finished():
        try:
            gh(["run", "cancel", run_id, "--repo", repo])
        except subprocess.CalledProcessError:
            pass  # it finished in between: the wait below sees that
        start = clock()
        while not finished():
            if clock() - start >= settle_seconds:
                raise RuntimeError(f"run {run_id} did not stop within {int(settle_seconds)} s")
            sleep(interval_seconds)
    gh(["run", "rerun", run_id, "--repo", repo])
    return f"started run {run_id} again"


def _read_reviews(path: Path) -> list[dict]:
    return json_values(path.read_text(encoding="utf-8"))


def _summary(failures: list[str], review_items: list[str], allowed: bool, reason: str) -> str:
    lines = ["## Change guard", "", ("May merge: " if allowed else "May not merge yet: ") + reason + "."]
    for title, items in (("Fails on", failures), ("For review", review_items)):
        if items:
            lines += ["", f"### {title}", ""] + [f"- {item}" for item in items]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    v = commands.add_parser("verdict")
    v.add_argument("--guard-output", type=Path, required=True)
    v.add_argument("--reviews", type=Path, required=True)
    v.add_argument("--author", required=True)
    v.add_argument("--head-sha", required=True)
    v.add_argument("--maintainers", type=Path, required=True)
    v.add_argument("--exclude", default="", help="logins, comma separated, whose approval does not count")
    w = commands.add_parser("wait")
    w.add_argument("--repo", required=True)
    w.add_argument("--sha", required=True)
    w.add_argument("--self", dest="self_paths", action="append", required=True)
    w.add_argument("--min-seconds", type=float, default=120)
    w.add_argument("--timeout-seconds", type=float, default=2700)
    w.add_argument("--interval-seconds", type=float, default=20)
    r = commands.add_parser("rerun")
    r.add_argument("--repo", required=True)
    r.add_argument("--sha", required=True)
    r.add_argument("--workflow", required=True)
    r.add_argument("--branch")
    args = parser.parse_args(argv)

    if args.command == "verdict":
        try:
            # A detail line cut at a byte count can end inside a character: replace it,
            # or the verdict could never be given.
            failures, review_items = classify(args.guard_output.read_text(encoding="utf-8", errors="replace"))
            maintainers = maintainers_of(args.maintainers.read_text(encoding="utf-8"))
            if not maintainers:
                raise ValueError(f"{args.maintainers} links no maintainer handle")
            reviews = _read_reviews(args.reviews)
        except (OSError, ValueError) as error:
            print(f"change-guard: {error}", file=sys.stderr)
            return 2
        allowed, reason = verdict(failures, review_items, reviews, args.author, args.head_sha, maintainers,
                                  {login for login in args.exclude.lower().split(",") if login})
        print(_summary(failures, review_items, allowed, reason))
        return 0 if allowed else 1

    if args.command == "rerun":
        try:
            print(rerun_newest(args.repo, args.workflow, args.sha, branch=args.branch))
        except (OSError, subprocess.CalledProcessError, ValueError, KeyError, RuntimeError) as error:
            detail = (getattr(error, "stderr", "") or "").strip()
            print(f"change-guard: could not start the run again: {error} {detail}".rstrip(), file=sys.stderr)
            print("Run the change guard job again from the pull request's checks.", file=sys.stderr)
            return 2
        return 0

    try:
        ok, reason = wait_for_checks(
            args.repo, args.sha, set(args.self_paths), args.min_seconds, args.timeout_seconds, args.interval_seconds
        )
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        print(f"change-guard: could not read the commit's checks: {error}", file=sys.stderr)
        return 2
    print(("Other checks: " if ok else "Other checks did not pass: ") + reason)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
