# SPDX-License-Identifier: Apache-2.0
"""The two refusals a 0.26.0 upgrade can meet say what to do (#1280)."""

import json

import pytest

from capsule_evidence import seal
from capsule_evidence.bilateral import BilateralHandshake
from capsule_evidence.numbers import FloatInDigestError


@pytest.mark.parametrize(
    "text, where",
    [
        ('{"total": 1.0}', "total"),
        ('{"total": 1e0}', "total"),
        ('{"lines": [{"qty": 2}, {"price": 1.5}]}', "lines[1].price"),
    ],
)
def test_a_refused_float_names_its_field(tmp_path, text, where):
    with pytest.raises(FloatInDigestError) as err:
        seal(
            json.loads(text),
            action="a",
            operator="o",
            developer="d@v1",
            witness=False,
            ledger=str(tmp_path / "ledger"),
        )
    assert repr(where) in str(err.value)
    assert "decimal string" in str(err.value)


def test_a_handshake_without_a_verifier_says_what_to_pass():
    with pytest.raises(TypeError, match="pass your verifier"):
        BilateralHandshake()
