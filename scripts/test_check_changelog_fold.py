# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/check_changelog_fold.py, against throwaway git repositories."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_changelog_fold as lint  # noqa: E402

HEAD_A = "### Added (python): thing A"
HEAD_B = "### Fixed (go): thing B"


def git(where: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(where), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        check=True,
        capture_output=True,
    )


class FoldCheck(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        git(self.root, "init", "-q")
        (self.root / "changelog.d").mkdir()
        self.write_changelog()

    def write_changelog(self, *headings: str) -> None:
        body = "# Changelog\n\n## 1.0.0\n\n" + "".join(f"{h}\n\nbody\n\n" for h in headings)
        (self.root / "CHANGELOG.md").write_text(body, encoding="utf-8")

    def fragment(self, name: str, heading: str) -> None:
        (self.root / "changelog.d" / name).write_text(f"{heading}\n\ntext\n", encoding="utf-8")

    def commit(self, tag: str | None = None) -> None:
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "c")
        if tag:
            git(self.root, "tag", tag)

    def run_check(self, *options: str) -> tuple[int, str]:
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = lint.main(["check", *options, str(self.root)])
        return code, err.getvalue()

    def test_folded_released_fragment_passes(self) -> None:
        self.fragment("a.md", HEAD_A)
        self.write_changelog(HEAD_A)
        self.commit("python/v1.0.0")
        self.assertEqual(self.run_check()[0], 0)

    def test_unfolded_released_fragment_fails_and_names_it(self) -> None:
        self.fragment("a.md", HEAD_A)
        self.commit("python/v1.0.0")
        code, err = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn(HEAD_A, err)
        self.assertIn("changelog.d/a.md", err)

    def test_fragment_added_after_the_latest_release_passes(self) -> None:
        self.fragment("a.md", HEAD_A)
        self.write_changelog(HEAD_A)
        self.commit("v1.0.0")
        self.fragment("b.md", HEAD_B)
        self.commit()
        self.assertEqual(self.run_check()[0], 0)

    def test_releasing_a_commit_requires_its_fragments(self) -> None:
        self.fragment("a.md", HEAD_A)
        self.write_changelog(HEAD_A)
        self.commit("v1.0.0")
        self.fragment("b.md", HEAD_B)
        self.commit()
        code, err = self.run_check("--releasing", "HEAD")
        self.assertEqual(code, 1)
        self.assertIn("changelog.d/b.md", err)
        self.write_changelog(HEAD_A, HEAD_B)
        self.commit()
        self.assertEqual(self.run_check("--releasing", "HEAD")[0], 0)

    def test_releasing_reads_the_changelog_of_that_commit(self) -> None:
        self.fragment("a.md", HEAD_A)
        self.commit("v1.0.0")
        self.write_changelog(HEAD_A)  # folded in the working tree only
        self.assertEqual(self.run_check("--releasing", "HEAD")[0], 1)

    def test_fragment_deleted_after_release_is_still_checked(self) -> None:
        self.fragment("a.md", HEAD_A)
        self.commit("v1.0.0")
        (self.root / "changelog.d" / "a.md").unlink()
        self.commit()
        code, err = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn(HEAD_A, err)

    def test_fragment_replaced_at_same_path_still_checks_the_original(self) -> None:
        self.fragment("a.md", HEAD_A)
        self.commit("v1.0.0")
        self.fragment("a.md", HEAD_B)
        self.write_changelog(HEAD_B)
        self.commit("v1.1.0")
        code, err = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn(HEAD_A, err)
        self.assertNotIn(HEAD_B, err)

    def test_non_release_tags_are_ignored(self) -> None:
        self.commit("v1.0.0")  # a release tag at a commit with no fragment
        self.fragment("a.md", HEAD_A)
        self.commit("v0.1.0-rc1")
        git(self.root, "tag", "v0.1.1-gate")
        git(self.root, "tag", "milestone-demo")
        self.assertEqual(self.run_check()[0], 0)

    def test_crate_style_release_tag_counts(self) -> None:
        self.fragment("a.md", HEAD_A)
        self.commit("crates/capsule-emit-v0.9.1")
        self.assertEqual(self.run_check()[0], 1)

    def test_readme_is_not_a_fragment(self) -> None:
        self.fragment("README.md", "# Changelog fragments")
        self.commit("v1.0.0")
        self.assertEqual(self.run_check()[0], 0)

    def test_non_ascii_fragment_name_is_checked(self) -> None:
        self.fragment("caf\u00e9.md", HEAD_A)
        self.commit("v1.0.0")
        code, err = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn(HEAD_A, err)

    def test_no_release_tag_refuses(self) -> None:
        self.fragment("a.md", HEAD_A)
        self.commit("v0.1.0-rc1")
        with self.assertRaises(SystemExit) as caught:
            self.run_check()
        self.assertIn("no release tag", str(caught.exception))

    def test_shallow_clone_refuses(self) -> None:
        self.fragment("a.md", HEAD_A)
        self.commit("v1.0.0")
        self.fragment("b.md", HEAD_B)
        self.commit()
        shallow = self.root.parent / (self.root.name + "-shallow")
        subprocess.run(
            ["git", "clone", "-q", "--depth", "1", self.root.as_uri(), str(shallow)],
            check=True,
            capture_output=True,
        )
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(shallow)]))
        with self.assertRaises(SystemExit) as caught:
            lint.main(["check", str(shallow)])
        self.assertIn("shallow", str(caught.exception))


REPO = Path(__file__).resolve().parent.parent


def release_step() -> str:
    """The shell script of the workflow's "A release folds its fragments first" step."""
    lines = (REPO / ".github/workflows/changelog-fold.yml").read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "- name: A release folds its fragments first")
    run = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[run]) - len(lines[run].lstrip())
    body = []
    for line in lines[run + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line[indent + 2 :])
    return "\n".join(body)


class ReleaseStep(unittest.TestCase):
    """The workflow step, run as CI runs it: on the merge of a pull request into its base branch."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "repo"
        for name in (".github/release.py", "scripts/check_changelog_fold.py"):
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(REPO / name, self.root / name)
        entry = {"kind": "python", "manifest": "pyproject.toml", "tag_prefix": "python/v", "workflow": "publish.yml"}
        (self.root / ".github/releases.json").write_text(json.dumps({"python": entry}), encoding="utf-8")
        (self.root / "changelog.d").mkdir()
        (self.root / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
        git(self.root, "init", "-q", "-b", "main")
        self.version("1.0.0")
        self.commit("python/v1.0.0")
        # The pull request: a fragment, not released.
        git(self.root, "checkout", "-q", "-b", "pr")

    def version(self, value: str) -> None:
        body = f'[project]\nname = "p"\nversion = "{value}"\n'
        (self.root / "pyproject.toml").write_text(body, encoding="utf-8")

    def commit(self, tag: str | None = None) -> None:
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "c")
        if tag:
            git(self.root, "tag", tag)

    def fragment(self) -> None:
        (self.root / "changelog.d" / "new.md").write_text(f"{HEAD_A}\n\ntext\n", encoding="utf-8")

    def run_step(self) -> subprocess.CompletedProcess[str]:
        bin_dir = Path(self._tmp.name) / "bin"
        bin_dir.mkdir(exist_ok=True)
        (bin_dir / "python").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
        (bin_dir / "python").chmod(0o755)
        base = subprocess.run(
            ["git", "-C", str(self.root), "rev-parse", "pr~1"], check=True, capture_output=True, text=True
        ).stdout.strip()
        # BASE is what the event carries: the base sha when the pull request was last updated.
        env = {**os.environ, "BASE": base, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}
        git(self.root, "checkout", "-q", "-B", "merge", "main")
        git(self.root, "merge", "-q", "--no-ff", "-m", "m", "pr")
        return subprocess.run(["bash", "-c", release_step()], cwd=self.root, env=env, capture_output=True, text=True)

    def test_a_release_on_the_base_branch_is_not_the_pull_requests(self) -> None:
        # capsule-evidence#1407: main released after the pull request's base.
        self.fragment()
        self.commit()
        git(self.root, "checkout", "-q", "main")
        self.version("1.1.0")
        self.commit("python/v1.1.0")
        done = self.run_step()
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_pull_request_that_releases_must_fold_its_fragments(self) -> None:
        self.fragment()
        self.version("1.1.0")
        self.commit()
        done = self.run_step()
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn(HEAD_A, done.stderr)


if __name__ == "__main__":
    unittest.main()
