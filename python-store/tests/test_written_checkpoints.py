# SPDX-License-Identifier: Apache-2.0
"""Checkpoints this repository's writers made are still read, in both commitment
forms: capsulectl (a released one and main, both kinds of log), go/store, the
Rust store and the capsule-evidence Python ledger (data/written_checkpoints.json,
each row naming its writer), and this package's own, written here. ML-DSA signed
checkpoints are not this reader's: it takes Ed25519 only."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from test_checkpoint_reader import parity

from capsule_evidence_store._cll import read_checkpoint

ROWS = json.loads((Path(__file__).parent / "data" / "written_checkpoints.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("row", ROWS, ids=[f"{r['writer']}, size {r['log_size']}" for r in ROWS])
def test_a_written_checkpoint_is_read(row):
    cp = read_checkpoint(bytes.fromhex(row["statement"]))
    assert (cp.form, cp.tree_size, cp.prev_size) == (row["form"], row["log_size"], row["prev_size"])


@pytest.mark.parametrize("form_04, form", [(False, "-01"), (True, "-04")])
def test_this_package_s_checkpoints_are_read(form_04, form):
    for written in parity.base_book(form_04=form_04):
        assert read_checkpoint(written.statement).form == form


def test_both_forms_are_among_the_rows():
    assert {r["form"] for r in ROWS} == {"-01", "-04"}
