# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/check_changelog_fold.py, against throwaway git repositories."""

from __future__ import annotations

import contextlib
import io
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


if __name__ == "__main__":
    unittest.main()
