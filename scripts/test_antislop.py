# SPDX-License-Identifier: Apache-2.0
"""The floor's arithmetic (scripts/antislop.py): python3 -m unittest scripts/test_antislop.py"""
import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import antislop  # noqa: E402


def finding(path, line, source="func A(m map[string]any)", rule="nountypedmap"):
    return {"path": path, "line": line, "rule": rule, "message": "m", "source": source}


def change(old, *hunks):
    return {"old": old, "hunks": list(hunks)}


BASE = [finding("p/a.go", 10), finding("p/b.go", 20, "func B(m map[string]any)")]


class Floor(unittest.TestCase):
    def test_the_same_findings_pass(self):
        self.assertEqual(antislop.against_baseline(antislop.counts(BASE), antislop.counts(BASE)), ([], []))
        self.assertEqual(antislop.added(BASE, BASE, {}), [])

    def test_a_count_above_the_baseline_fails(self):
        more = BASE + [finding("p/c.go", 7)]
        self.assertEqual(antislop.against_baseline(antislop.counts(more), antislop.counts(BASE)),
                         (["p: nountypedmap rose from 2 to 3"], []))
        self.assertEqual(antislop.added(more, BASE, {"p/c.go": change("p/c.go", (0, 0, 7, 1))}), [more[2]])

    def test_a_count_below_the_baseline_is_a_notice(self):
        problems, [notice] = antislop.against_baseline(antislop.counts(BASE[:1]), antislop.counts(BASE))
        self.assertEqual(problems, [])
        self.assertIn("fell from 2 to 1", notice)

    def test_lines_that_only_shift_are_not_new(self):
        head = [finding("p/a.go", 13), BASE[1]]
        self.assertEqual(antislop.added(head, BASE, {"p/a.go": change("p/a.go", (0, 0, 2, 3))}), [])

    def test_an_edited_line_is_not_new(self):
        head = [finding("p/a.go", 10, "func A(values map[string]any)"), BASE[1]]
        self.assertEqual(antislop.added(head, BASE, {"p/a.go": change("p/a.go", (10, 1, 10, 1))}), [])

    def test_a_renamed_file_and_moved_code_are_not_new(self):
        renamed = [finding("q/a.go", 10), BASE[1]]
        self.assertEqual(antislop.added(renamed, BASE, {"q/a.go": change("p/a.go")}), [])
        moved = [finding("p/c.go", 4), BASE[1]]
        files = {"p/a.go": change("p/a.go", (10, 1, 9, 0)), "p/c.go": change("p/c.go", (0, 0, 4, 1))}
        self.assertEqual(antislop.added(moved, BASE, files), [])

    def test_one_fixed_and_another_added_in_the_same_package_and_rule_fails(self):
        swapped = [finding("p/a.go", 10), finding("p/b.go", 40, "func D(m map[string]any)")]
        files = {"p/b.go": change("p/b.go", (20, 1, 19, 0), (38, 0, 40, 1))}
        self.assertEqual(antislop.against_baseline(antislop.counts(swapped), antislop.counts(BASE)), ([], []))
        self.assertEqual(antislop.added(swapped, BASE, files), [swapped[1]])

    def test_an_unchanged_finding_cannot_pay_for_a_new_one(self):
        base = [finding("p/a.go", 11, "return v.(string)")]
        head = [finding("p/b.go", 88, "return v.(string)")]
        files = {"p/b.go": change("p/b.go", (0, 0, 88, 1))}
        self.assertEqual(antislop.added(base + head, base, files), head)

    def test_a_baseline_may_move_between_packages_but_not_grow(self):
        before = {"p": {"r": 2}}
        self.assertEqual(antislop.raised({"q": {"r": 2}}, before), [])
        [problem] = antislop.raised({"p": {"r": 2}, "q": {"r": 1}}, before)
        self.assertIn("r rose from 2 to 3", problem)


class Check(unittest.TestCase):
    """The exit status of `check`, with the linter's findings given."""

    def check(self, findings, floor):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "scripts").mkdir()
            (root / antislop.BASELINE).write_text(json.dumps(antislop.counts(floor)))
            out = io.StringIO()
            with mock.patch.object(antislop, "ROOT", root), mock.patch.object(antislop, "binary", lambda: "tool"), \
                    mock.patch.object(antislop, "lint", lambda *_: findings), \
                    mock.patch.object(antislop, "unexplained", lambda _: []), contextlib.redirect_stdout(out):
                return antislop.main(["check"]), out.getvalue()

    def test_a_fallen_count_passes_with_a_notice(self):
        status, out = self.check(BASE[:1], BASE)
        self.assertEqual(status, 0)
        self.assertIn("notice: p: nountypedmap fell from 2 to 1", out)

    def test_a_risen_count_fails(self):
        status, out = self.check(BASE, BASE[:1])
        self.assertEqual(status, 1)
        self.assertIn("p: nountypedmap rose from 1 to 2", out)


class Inline(unittest.TestCase):
    def test_an_exception_needs_its_linter_and_its_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "a.go").write_text("x //nolint\ny //nolint:antislop\nz //nolint:antislop // decoder of foreign JSON\n"
                                       "w //nolint:errcheck\n"
                                       "a //nolint:ANTISLOP\nb //nolint:ALL // r\nc //nolint because\nd //nolint:allowed\n")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "a.go"], cwd=root, check=True)
            self.assertEqual([p.split(": ")[0] for p in antislop.unexplained(root)], ["a.go:1", "a.go:2", "a.go:5", "a.go:6", "a.go:7", "a.go:8"])


class LineDirective(unittest.TestCase):
    def test_no_file_has_a_line_directive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "a.go").write_text("//line x_test.go:1\ny /*line x_test.go:2*/\n//line x_test.go/:4:1\n// a line about lines\n")
            (root / "a_test.go").write_text("//line x_test.go:1\n")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "a.go", "a_test.go"], cwd=root, check=True)
            self.assertEqual([p.split(": ")[0] for p in antislop.unexplained(root)], ["a.go:1", "a.go:2", "a.go:3", "a_test.go:1"])


class Settings(unittest.TestCase):
    def test_another_tree_is_linted_with_this_checkouts_settings_and_left_as_it_was(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = pathlib.Path(tmp)
            (tree / antislop.CONFIG).write_text("old settings\n")
            seen = []

            def run(cmd, cwd, **kw):
                seen.append((tree / antislop.CONFIG).read_text())
                pathlib.Path(next(a for a in cmd if a.startswith("--output.json.path=")).split("=", 1)[1]).write_text("{}")

            with mock.patch.object(antislop, "modules", lambda root: [root]), mock.patch.object(antislop, "run", run):
                self.assertEqual(antislop.lint(tree, "tool"), [])
            self.assertEqual(seen, [(antislop.ROOT / antislop.CONFIG).read_text()])
            self.assertEqual((tree / antislop.CONFIG).read_text(), "old settings\n")


class Diff(unittest.TestCase):
    def test_renames_and_hunks_are_read_from_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)

            def git(*args):
                subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=root, check=True,
                               capture_output=True)

            git("init", "-q")
            (root / "a.go").write_text("".join(f"line {i}\n" for i in range(20)))
            git("add", "a.go")
            git("commit", "-qm", "a")
            git("mv", "a.go", "b.go")
            (root / "b.go").write_text("new\n" + "".join(f"line {i}\n" for i in range(20)))
            git("add", "b.go")
            self.assertEqual(antislop.diff(root, "HEAD"), {"b.go": {"old": "a.go", "hunks": [(0, 0, 1, 1)]}})
            git("commit", "-qm", "b")
            git("rm", "-q", "b.go")
            self.assertEqual(antislop.diff(root, "HEAD"), {"b.go": {"old": "b.go", "hunks": [(1, 21, 0, 0)]}})


if __name__ == "__main__":
    unittest.main()
