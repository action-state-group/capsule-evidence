"""A stored cadence receipt's positions are unsigned integers, as Go reads them."""

import json

import pytest
from capsule_evidence_store.cadence import WitnessReceipt
from capsule_evidence_store.errors import CorruptError, InvalidError

STORED = {"ts_url": "https://w", "entry_hash": "a", "receipt": "cg==", "leaf_index": 0, "tree_size": 1}


def test_a_stored_receipt_reads():
    assert WitnessReceipt.decode(json.dumps(STORED)).tree_size == 1


@pytest.mark.parametrize("position", ["+0", "-0", " 0", "\u0660", "", 1.0, True, -1, None])
def test_a_position_that_is_not_an_unsigned_integer_is_corrupt(position):
    with pytest.raises(CorruptError):
        WitnessReceipt.decode(json.dumps({**STORED, "leaf_index": position}))


def test_a_position_written_as_text_is_not_stored():
    with pytest.raises(InvalidError):
        WitnessReceipt("https://w", "a", b"r", "0", 1).encode()


def test_a_handover_writes_no_position_as_text():
    from capsule_evidence_store.shelf_handover import _receipt_value

    with pytest.raises(InvalidError):
        _receipt_value(WitnessReceipt("https://w", "a", b"r", "0", 1))


def test_a_row_written_by_a_released_store_with_a_text_position_reads():
    # As python-store 0.0.18 writes a receipt handed to it with a text leaf_index.
    row = '{"ts_url":"https://w","entry_hash":"a","receipt":"cg==","leaf_index":"0","tree_size":1}'
    stored = WitnessReceipt.decode(row)
    assert (stored.leaf_index, stored.tree_size) == (0, 1)
