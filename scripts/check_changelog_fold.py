#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that every released changelog.d fragment is folded into CHANGELOG.md.

A release folds each ``changelog.d/*.md`` fragment into ``CHANGELOG.md`` under
the version that ships it, and the fragment stays in the tree. Nothing else
reads ``changelog.d``, so an unfolded fragment ships without notice. This check
fails when the first line of a fragment (its ``###`` heading) is not a whole
line of ``CHANGELOG.md``, for every fragment that a release tag contains.

Release tags are those whose name ends in ``v<major>.<minor>.<patch>``, with
nothing after (``python/v0.25.0``, ``crates/capsule-emit-v0.9.1``, ``v0.8.6``);
``-rc`` and ``-gate`` tags and milestone tags are not releases. The fragments
are read from the trees of those tags, not from the working tree, so a fragment
deleted or replaced after its release is still checked, and one added after
the latest release is not yet required.

Usage: check_changelog_fold.py [--releasing COMMIT] [REPO_ROOT]
(default: the current directory). ``--releasing`` also requires every fragment
in COMMIT's tree, as if a release tag already contained it: run it before
tagging COMMIT, since afterwards an unfolded fragment fails every branch.

A shallow clone, or a repository with no release tag, would check nothing and
pass, so the check refuses both: fetch full history and tags first.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

FRAGMENT_DIR = "changelog.d"
CHANGELOG = "CHANGELOG.md"
RELEASE_TAG = re.compile(r"(^|[/-])v\d+\.\d+\.\d+$")


def git(root: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        encoding="utf-8",
    )
    return done.stdout


def release_fragments(root: Path, releasing: str | None = None) -> dict[str, list[str]]:
    """Map each distinct fragment heading to the paths that carry it in a release tag,
    or in the tree of the commit about to be tagged."""
    tags = [t for t in git(root, "tag", "--list").splitlines() if RELEASE_TAG.search(t)]
    if not tags:
        raise SystemExit("check_changelog_fold: no release tag; fetch tags (git fetch --tags)")
    blobs: dict[str, str] = {}
    for tag in tags + ([releasing] if releasing else []):
        listing = git(root, "ls-tree", "-rz", tag, "--", FRAGMENT_DIR)
        for line in listing.split("\0"):
            if not line:
                continue
            meta, path = line.split("\t", 1)
            blob = meta.split()[2]
            name = path.rsplit("/", 1)[-1]
            if name.endswith(".md") and name != "README.md":
                blobs.setdefault(blob, path)
    headings: dict[str, list[str]] = {}
    for blob, path in blobs.items():
        first = git(root, "cat-file", "blob", blob).split("\n", 1)[0].rstrip("\r")
        headings.setdefault(first, []).append(path)
    return headings


def main(argv: list[str]) -> int:
    args = argv[1:]
    releasing = None
    if args[:1] == ["--releasing"]:
        if len(args) < 2:
            raise SystemExit("check_changelog_fold: --releasing needs a commit")
        releasing, args = args[1], args[2:]
    root = Path(args[0] if args else ".").resolve()
    if git(root, "rev-parse", "--is-shallow-repository").strip() == "true":
        raise SystemExit("check_changelog_fold: shallow clone; fetch full history (fetch-depth: 0)")
    # The changelog of what is about to be tagged, not of the working tree.
    changelog = (
        git(root, "show", f"{releasing}:{CHANGELOG}") if releasing else (root / CHANGELOG).read_text(encoding="utf-8")
    )
    lines = set(changelog.splitlines())
    missing = {h: p for h, p in release_fragments(root, releasing).items() if h not in lines}
    for heading, paths in sorted(missing.items()):
        print(
            f"not in {CHANGELOG}: {heading}\n    fragment: {', '.join(sorted(set(paths)))}", file=sys.stderr
        )
    if missing:
        print(
            f"check_changelog_fold: {len(missing)} released fragment(s) are not folded into "
            f"{CHANGELOG}; add each under the release that shipped it",
            file=sys.stderr,
        )
        return 1
    print("every released changelog.d fragment is folded into CHANGELOG.md")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
