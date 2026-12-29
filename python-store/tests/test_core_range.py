# SPDX-License-Identifier: Apache-2.0
"""The range this package requires admits the capsule-evidence of the same tree."""

import pathlib
import re

from packaging.requirements import Requirement

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_the_range_admits_this_trees_capsule_evidence():
    version = re.search(r'(?m)^version = "([^"]+)"', (ROOT / "python/pyproject.toml").read_text(encoding="utf-8")).group(1)
    found = re.findall(r'"(capsule-evidence[<>=][^"]+)"', (ROOT / "python-store/pyproject.toml").read_text(encoding="utf-8"))
    assert [version in Requirement(r).specifier for r in found] == [True], (version, found)


def test_the_range_takes_the_next_core_and_stops_before_the_one_after():
    found = re.findall(r'"(capsule-evidence[<>=][^"]+)"', (ROOT / "python-store/pyproject.toml").read_text(encoding="utf-8"))
    specifier = Requirement(found[0]).specifier
    assert "0.31.0" in specifier and "0.32.0" not in specifier, found
