# SPDX-License-Identifier: Apache-2.0
"""The floor's arithmetic (scripts/antislop.py): python3 -m unittest scripts/test_antislop.py"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import antislop  # noqa: E402


def finding(path, source, rule="nountypedmap", line=1):
    return {"path": path, "line": line, "rule": rule, "message": "m", "source": source}


BASE = [finding("p/a.go", "func A(m map[string]any)"), finding("p/b.go", "func B(m map[string]any)")]


class Floor(unittest.TestCase):
    def test_the_same_findings_pass(self):
        self.assertEqual(antislop.against_baseline(antislop.counts(BASE), antislop.counts(BASE)), [])
        self.assertEqual(antislop.added(BASE, BASE), [])

    def test_a_count_above_the_baseline_fails(self):
        more = BASE + [finding("p/c.go", "func C(m map[string]any)", line=7)]
        self.assertEqual(antislop.against_baseline(antislop.counts(more), antislop.counts(BASE)),
                         ["p: nountypedmap rose from 2 to 3"])
        self.assertEqual(antislop.added(more, BASE), [more[2]])

    def test_a_count_below_the_baseline_fails_until_it_is_lowered(self):
        [problem] = antislop.against_baseline(antislop.counts(BASE[:1]), antislop.counts(BASE))
        self.assertIn("fell from 2 to 1: lower the baseline", problem)

    def test_a_new_package_and_an_emptied_one_are_both_seen(self):
        moved = [finding("q/a.go", BASE[0]["source"]), BASE[1]]
        self.assertEqual(len(antislop.against_baseline(antislop.counts(moved), antislop.counts(BASE))), 2)
        self.assertEqual(antislop.added(moved, BASE), [])  # a move is not a new finding

    def test_one_fixed_and_another_added_in_the_same_package_and_rule_fails(self):
        swapped = [BASE[0], finding("p/b.go", "func D(m map[string]any)")]
        self.assertEqual(antislop.against_baseline(antislop.counts(swapped), antislop.counts(BASE)), [])
        self.assertEqual(antislop.added(swapped, BASE), [swapped[1]])

    def test_a_second_copy_of_an_old_finding_is_new(self):
        copied = [finding("o/z.go", BASE[0]["source"])] + BASE
        self.assertEqual(antislop.added(copied, BASE), [copied[0]])


if __name__ == "__main__":
    unittest.main()
