#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Print a GitHub release's notes, linking the package's own changelog.

``.github/releases.json`` gives each package a ``changelog`` path. The notes
name that file and link it at the release tag, so a crate's release points at
``rust/<crate>/CHANGELOG.md`` and not the root file.

    release_notes.py PACKAGE VERSION TAG --commit SHA --repository OWNER/NAME

The tag may not exist yet (the release creates it), so the path is checked in
the tree of ``--commit``. A package with no ``changelog``, or one whose path is
not a file at that commit, is an error: no notes are printed, and the caller
must not create the release.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

CONFIG = Path(".github/releases.json")


def notes(repo: Path, package: str, version: str, tag: str, commit: str, repository: str) -> str:
    config = json.loads((repo / CONFIG).read_text())
    if package not in config:
        raise ValueError(f"unknown package {package!r}; {CONFIG} lists {sorted(config)}")
    changelog = config[package].get("changelog")
    if not changelog:
        raise ValueError(f"{CONFIG} gives {package!r} no changelog path")
    kind = subprocess.run(
        ["git", "cat-file", "-t", f"{commit}:{changelog}"], cwd=repo, capture_output=True, text=True, check=False
    )
    if kind.returncode != 0 or kind.stdout.strip() != "blob":
        raise ValueError(f"{changelog!r} is not a file at {commit}")
    # Percent-encode so a `#` or `?` in a path or tag cannot end the URL path;
    # `/` stays, as tag and path both use it as a separator.
    url = f"https://github.com/{repository}/blob/refs/tags/{quote(tag)}/{quote(changelog)}"
    label = changelog.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")
    return f"{package} {version}. See [{label}]({url})."


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", type=Path, default=Path("."))
    parser.add_argument("--commit", required=True)
    parser.add_argument("--repository", required=True, help="OWNER/NAME")
    parser.add_argument("package")
    parser.add_argument("version")
    parser.add_argument("tag")
    args = parser.parse_args(argv)
    try:
        print(notes(args.repo, args.package, args.version, args.tag, args.commit, args.repository))
    except ValueError as err:
        sys.exit(f"release_notes.py: {err}")


if __name__ == "__main__":
    main()
