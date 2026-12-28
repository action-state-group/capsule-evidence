# SPDX-License-Identifier: Apache-2.0
"""The floor's arithmetic (scripts/antislop.py): python3 -m unittest scripts/test_antislop.py"""
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import antislop  # noqa: E402


def finding(path, line, source="func A(m map[string]any)", rule="nountypedmap"):
    return {"path": path, "line": line, "rule": rule, "message": "m", "source": source}


def change(old, *hunks):
    return {"old": old, "hunks": list(hunks)}


BASE = [finding("p/a.go", 10), finding("p/b.go", 20, "func B(m map[string]any)")]


class Floor(unittest.TestCase):
    def test_the_same_findings_pass(self):
        self.assertEqual(antislop.against_baseline(antislop.counts(BASE), antislop.counts(BASE)), [])
        self.assertEqual(antislop.added(BASE, BASE, {}), [])

    def test_a_count_above_the_baseline_fails(self):
        more = BASE + [finding("p/c.go", 7)]
        self.assertEqual(antislop.against_baseline(antislop.counts(more), antislop.counts(BASE)),
                         ["p: nountypedmap rose from 2 to 3"])
        self.assertEqual(antislop.added(more, BASE, {"p/c.go": change("p/c.go", (0, 0, 7, 1))}), [more[2]])

    def test_a_count_below_the_baseline_fails_until_it_is_lowered(self):
        [problem] = antislop.against_baseline(antislop.counts(BASE[:1]), antislop.counts(BASE))
        self.assertIn("fell from 2 to 1: lower the baseline", problem)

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
        self.assertEqual(antislop.against_baseline(antislop.counts(swapped), antislop.counts(BASE)), [])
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


class Inline(unittest.TestCase):
    def test_an_exception_needs_its_linter_and_its_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "a.go").write_text("x //nolint\ny //nolint:antislop\nz //nolint:antislop // decoder of foreign JSON\n"
                                       "w //nolint:errcheck\n"
                                       "a //nolint:ANTISLOP\nb //nolint:ALL // r\nc //nolint because\nd //nolint:alligator\n")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "a.go"], cwd=root, check=True)
            self.assertEqual([p.split(": ")[0] for p in antislop.unexplained(root)], ["a.go:1", "a.go:2", "a.go:5", "a.go:6", "a.go:7", "a.go:8"])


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
