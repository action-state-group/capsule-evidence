# SPDX-License-Identifier: Apache-2.0
"""The checkpoint reader's verdict on every case of the differential test
(python-store/interop/checkpoint_parity.py) where the spec
decides against Go's reader. CI runs the whole differential against Go."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[1] / "interop" / "checkpoint_parity.py"
_spec = importlib.util.spec_from_file_location("checkpoint_parity", _PATH)
parity = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(parity)

CASES = parity.cases()


def test_the_base_checkpoints_are_read():
    assert parity.python_verdict(CASES["base-first"]) == "accept"
    assert parity.python_verdict(CASES["base-second"]) == "accept"


@pytest.mark.parametrize("name", [n for n in CASES if parity.departure(n)])
def test_where_go_departs_the_reader_gives_the_specs_verdict(name):
    verdict = parity.python_verdict(CASES[name])
    assert ("accept" if verdict == "accept" else "refuse") == parity.departure(name)[0], verdict


def test_every_go_departure_names_a_case():
    names = set(CASES)
    for case, _, _ in parity.GO_DEPARTS:
        assert case in names or {f"first-{case}", f"second-{case}"} & names, case


def test_cbor2_decodes_no_tag_semantically_beyond_the_kept_list():
    """The reader keeps SEMANTIC_TAGS raw; a cbor2 that decodes another tag
    into a Python value would let it pass as the type it wraps."""
    import cbor2

    from capsule_evidence_store._cll import SEMANTIC_TAGS

    found = []
    for n in range(0, 70000):
        try:
            value = cbor2.loads(cbor2.dumps(cbor2.CBORTag(n, 0)))
        except Exception:  # noqa: BLE001 -- a tag cbor2 cannot decode over 0 is semantic too
            found.append(n)
            continue
        if not (isinstance(value, cbor2.CBORTag) and value.tag == n):
            found.append(n)
    assert tuple(found) == SEMANTIC_TAGS


def test_the_cwt_subject_is_the_log_id_or_the_pre_02_per_checkpoint_form():
    """CLL -02 makes sub the log id; the pre-02 <log id>#<log_size> stays
    readable; any other subject is refused."""
    assert parity.python_verdict(CASES["first-protected-cwt-sub-log-id"]) == "accept"
    assert parity.python_verdict(CASES["second-protected-cwt-sub-log-id"]) == "accept"
    assert parity.python_verdict(CASES["first-protected-cwt-sub-foreign"]) != "accept"
    assert parity.python_verdict(CASES["first-protected-cwt-sub-mismatch"]) != "accept"


@pytest.mark.parametrize("name", ["null", "bool", "text", "zero", "2^53"])
@pytest.mark.parametrize("label", ["first", "second"])
def test_a_cadence_claim_never_refuses_the_checkpoint(label, name):
    """-03 Table 1: cadence is OPTIONAL and the draft names no refusal for a bad
    one; checkpointed-local-log Go v0.6.0 accepts the checkpoint and reports the
    cadence as invalid (its changelog, "cadence no longer fails a checkpoint")."""
    assert parity.python_verdict(CASES[f"{label}-claims-cadence-{name}"]) == "accept"


@pytest.mark.parametrize("label", ["first", "second"])
def test_the_fully_specified_ed25519_alg_is_verified_as_eddsa_is(label):
    """-03 §4.1 Table 2: a verifier MUST verify Ed25519 under -19 (RFC 9864)."""
    assert parity.python_verdict(CASES[f"{label}-protected-alg-ed25519-fully-specified"]) == "accept"


@pytest.mark.parametrize("label", ["first", "second"])
def test_the_log_size_bound_is_two_to_the_fiftieth_as_go_has_it(label):
    """The draft sets no size bound; Go v0.6.0 (wire02SizeBound) accepts the last
    size below 2^50 and refuses 2^50 and above."""
    assert parity.python_verdict(CASES[f"{label}-claims-log-size-2^50-1"]) == "accept"
    for name in ("2^50", "2^51-1"):
        assert "is not a complete MMR size" in parity.python_verdict(CASES[f"{label}-claims-log-size-{name}"])


@pytest.mark.parametrize("label", ["first", "second"])
def test_a_non_shortest_unprotected_head_is_pinned_as_a_go_departure(label):
    """RFC 9052 §9 requires deterministic encoding of the Sig_structure only, so
    the spec accepts it where Go v0.6.0 refuses (the sibling of the outer
    payload long length)."""
    name = f"{label}-outer-unprotected-noncanonical-empty"
    assert parity.python_verdict(CASES[name]) == "accept"
    assert parity.departure(name)[0] == "accept"


@pytest.mark.parametrize("label", ["first", "second"])
def test_a_claims_map_nested_past_go_s_sixteen_levels_is_pinned_as_a_go_departure(label):
    """-03 sets no nesting limit, so the spec accepts a cadence or an unknown claim
    nested 17 levels where Go v0.6.0 refuses; 16 levels both accept."""
    assert parity.python_verdict(CASES[f"{label}-claims-extra-depth-16"]) == "accept"
    for name in ("extra-depth-17", "cadence-depth-17"):
        assert parity.python_verdict(CASES[f"{label}-claims-{name}"]) == "accept"
        assert parity.departure(f"{label}-claims-{name}")[0] == "accept"


def test_the_04_commitment_is_read_and_the_01_one_still_is():
    """checkpointed-local-log 0.18 writes the commitment as the peaks concatenated (-04);
    a checkpoint it or an earlier release wrote as the CBOR array (-01) is still read."""
    for name in ("base-04-first", "base-04-second", "base-first", "base-second"):
        assert parity.python_verdict(CASES[name]) == "accept", name


@pytest.mark.parametrize("name", [
    "first-claims-04-commitment-one-byte-short",
    "first-claims-04-commitment-extra-peak",
    "second-claims-04-commitment-one-byte-short",
    "second-claims-04-commitment-extra-peak",
    "second-claims-04-commitment-with-01-prev-commitment",
    "second-claims-04-01-commitment-with-prev-commitment",
])
def test_a_04_commitment_of_the_wrong_length_or_mixed_with_the_01_form_is_refused(name):
    assert parity.python_verdict(CASES[name]) != "accept"


@pytest.mark.parametrize("label", ["first", "second"])
@pytest.mark.parametrize("name", ["crit", "kid-again", "iv-text"])
def test_the_unprotected_header_is_read_as_sent(label, name):
    """The unprotected header is not signed, so nothing in it is read: a crit, a
    repeated kid or a text iv there is accepted, as checkpointed-local-log Go
    v0.10.0 (#341, #346) and -05 (only the map key rule applies) have it (#1005)."""
    assert parity.python_verdict(CASES[f"{label}-unprotected-{name}"]) == "accept"


@pytest.mark.parametrize("label", ["first", "second"])
@pytest.mark.parametrize("name", ["unprotected-nested-bool-key-in-crit", "unprotected-nested-bool-key",
                                  "protected-iv-alone", "protected-partial-iv-alone",
                                  "unprotected-partial-iv-beside-protected-iv"])
def test_the_rules_that_stay_refuse(label, name):
    """-05: every map's keys are integers or texts, at any depth, in the
    unprotected header too; Go refuses a protected IV or Partial IV on its own."""
    assert parity.python_verdict(CASES[f"{label}-{name}"]) != "accept"


@pytest.mark.parametrize("label", ["first", "second"])
@pytest.mark.parametrize("name", ["claims-extra-items", "unprotected-items"])
def test_the_item_budget_is_pinned_at_go_s_edge(label, name):
    """Go reads at most 10000 array elements and map entries per item
    (strictMaxItems); the spec sets none. At the budget both accept; one over,
    Python gives the spec's verdict and the case is pinned (#1008)."""
    assert parity.python_verdict(CASES[f"{label}-{name}-at-budget"]) == "accept"
    over = f"{label}-{name}-over-budget"
    assert parity.python_verdict(CASES[over]) == "accept"
    assert parity.departure(over)[0] == "accept"
