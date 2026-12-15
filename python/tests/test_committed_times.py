# SPDX-License-Identifier: Apache-2.0
"""Times this package commits to are RFC 3339 UTC in the one form every
checkpoint verifier accepts: a hold action's ``timestamp`` is whole seconds; a
disclosure record's ``timestamp`` keeps microseconds (capsule-evidence#901),
with no trailing zero in the fraction."""
from __future__ import annotations

import pytest
from _timestamp_rule import cll_ts_accepts_time, is_whole_second


@pytest.mark.parametrize(
    "module, helper",
    [
        ("capsule_evidence.holds.action", "_utc_now"),
    ],
)
def test_committed_times_are_whole_seconds(module, helper):
    import importlib

    now = getattr(importlib.import_module(module), helper)()
    assert is_whole_second(now), f"{module}.{helper}() -> {now}"


def test_a_disclosure_time_is_the_form_the_typescript_verifier_accepts(monkeypatch):
    import datetime as datetime_module

    from capsule_evidence import disclose

    micro = {"value": 0}

    class Clock(datetime_module.datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 1, 2, 3, 4, 5, micro["value"], tzinfo=tz)

    monkeypatch.setattr(datetime_module, "datetime", Clock)
    wanted = {
        0: "2026-01-02T03:04:05Z",
        500000: "2026-01-02T03:04:05.5Z",
        120000: "2026-01-02T03:04:05.12Z",
        1: "2026-01-02T03:04:05.000001Z",
        999999: "2026-01-02T03:04:05.999999Z",
        100000: "2026-01-02T03:04:05.1Z",
    }
    for value, text in wanted.items():
        micro["value"] = value
        assert disclose._now_iso() == text
        assert cll_ts_accepts_time(text)


def test_two_disclosure_times_in_one_second_differ():
    from capsule_evidence import disclose

    assert len({disclose._now_iso() for _ in range(50)}) > 1
