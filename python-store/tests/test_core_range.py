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
