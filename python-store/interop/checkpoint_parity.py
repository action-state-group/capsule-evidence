# SPDX-License-Identifier: Apache-2.0
"""Differential test of the CLL checkpoint reader: the Python package's
against Go's (checkpointed-local-log checkpoint.ParseRecord, as
checkpointFromStatement applies it).

    python checkpoint_parity.py cases cases.json
    go -C go/store run ./interop/checkpoint-parity < cases.json > go.json
    python checkpoint_parity.py compare cases.json go.json

Each case is one field of a real checkpoint statement changed by one rule
(its type, range, null, absence, encoding), signed again under the log key,
so the signature never decides it.

The Python reader must agree with Go on every case, and the cases
BOTH_REFUSE and BOTH_ACCEPT list must get that verdict: two readers that
agree on the wrong one fail too.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone

import cbor2

from cll.checkpoint import cose_wire

import capsule_evidence_store as eb
from capsule_evidence_store import _cll
from capsule_evidence_store._cll import read_checkpoint

LOG_KEY = eb.Ed25519Signer(hashlib.sha256(b"checkpoint parity: log key").digest())

#: Cases both readers must refuse, named without the first-/second- prefix
#: when the rule holds for both checkpoints.
BOTH_REFUSE = (
    "claims-consistency_proof-missing", "claims-consistency_proof-null", "claims-consistency_proof-bool",
    "claims-consistency_proof-text", "claims-consistency_proof-int", "claims-proof-on-first",
    "claims-proof-size-a-text", "claims-proof-size-a-wrong", "claims-proof-old-peaks-int",
    "claims-proof-witness-text", "claims-proof-witness-null-path", "claims-proof-witness-tampered",
    "claims-proof-missing-member", "second-claims-prev-commitment-of-commitment", "claims-prev-size-equal",
    "claims-indefinite", "claims-noncanonical-order", "protected-indefinite", "outer-payload-long-length",
    "outer-unprotected-noncanonical-empty", "outer-unprotected-noncanonical-key", "claims-issued-at-lowercase",
    "claims-issued-at-leap-second-1990", "claims-issued-at-leap-second-1990-offset",
    "claims-issued-at-leap-second-2016", "claims-extra-nonscalar-keys", "claims-extra-depth-17",
    "claims-cadence-depth-17", "claims-extra-depth-32", "claims-extra-one-and-true",
    "claims-extra-items-over-budget", "unprotected-items-over-budget",
    "second-claims-04-consistency-proof-missing", "second-claims-04-consistency-proof-of-another-commitment",
    "first-claims-04-first-with-consistency-proof", "protected-cwt-iss-empty",
    "unprotected-depth-17",
)
#: Cases both readers must accept, at the edge of what Go's reader allows; the
#: comparison checks the verdicts, not only that they agree.
#: CLL -06 refuses no checkpoint for the characters in its log id, and one in the draft -01
#: claims form, as base-first and base-second are, stays readable.
BOTH_ACCEPT = ("claims-extra-items-at-budget", "unprotected-items-at-budget", "claims-extra-depth-16",
               "protected-cwt-iss-not-identifier", "base-first", "base-second", "base-04-first", "base-04-second",
               "unprotected-depth-16", "first-claims-empty-log-04", "first-claims-empty-log-01")
def go_items(value: object) -> int:
    """The array elements and map entries of a value, nested ones included, as
    Go's strictReader counts them against strictMaxItems."""
    if isinstance(value, dict):
        return len(value) + sum(go_items(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return len(value) + sum(go_items(v) for v in value)
    return 0


def required(name: str) -> str | None:
    """The verdict a listed case must get, or None for one that is only compared."""
    for verdict, listed in (("refuse", BOTH_REFUSE), ("accept", BOTH_ACCEPT)):
        if name in listed or name.split("-", 1)[1] in listed:
            return verdict
    return None


def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for width, code in ((1, 24), (2, 25), (4, 26), (8, 27)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | code]) + n.to_bytes(width, "big")
    raise ValueError(n)


def raw_map(pairs: list[tuple[object, object]], indefinite: bool = False) -> bytes:
    """A CBOR map in exactly this order, duplicates kept; a value that is
    bytes already encoded is passed as ("raw", bytes)."""
    def item(v):
        return v[1] if isinstance(v, tuple) and v and v[0] == "raw" else cbor2.dumps(v)
    body = b"".join(item(k) + item(v) for k, v in pairs)
    return (b"\xbf" + body + b"\xff") if indefinite else _head(5, len(pairs)) + body


def sign(protected: bytes, payload: bytes, *, unprotected=None, tag: int | None = 18, extra=None,
         signature=None) -> bytes:
    to_be_signed = cbor2.dumps(["Signature1", protected, b"", payload])
    sig = LOG_KEY.sign(to_be_signed) if signature is None else signature
    body = [protected, {} if unprotected is None else unprotected, payload, sig]
    if extra is not None:
        body.append(extra)
    return cbor2.dumps(cbor2.CBORTag(tag, body) if tag is not None else body)


def base_book(form_04: bool = False):
    """Two checkpoints of one log in the older format (-01: the commitment a CBOR array of
    peaks, the consistency proof a map), or with ``form_04`` in the new one (the peaks
    concatenated)."""
    clock = [datetime(2026, 10, 12, tzinfo=timezone.utc)]

    def now():
        clock[0] += timedelta(seconds=1)
        return clock[0]

    book = eb.Book("parity", "parity-operator", signer=LOG_KEY, now=now, substrate=_cll.CLLSubstrate(
        "parity-log", LOG_KEY, _cll.LOG_FORMAT_NEW if form_04 else _cll.LOG_FORMAT_OLDER))
    write = _cll.encode_checkpoint_claims
    if not form_04:  # what an earlier release wrote; the store writes -04 whatever the leaves
        _cll.encode_checkpoint_claims = lambda *args, **kwargs: write(*args, **{**kwargs, "legacy": True})
    try:
        book.append(eb.Entry("observation", eb.OBSERVED_EVENT))
        first = book.checkpoint()
        book.append(eb.Entry("observation", eb.OBSERVED_EVENT))
        second = book.checkpoint()
    finally:
        _cll.encode_checkpoint_claims = write
    return first, second


def parts(statement: bytes) -> tuple[dict, dict]:
    protected_bstr, _, payload, _ = cbor2.loads(statement).value
    return cbor2.loads(protected_bstr), cbor2.loads(payload)


def canonical(claims: dict) -> bytes:
    return cbor2.dumps(claims, canonical=True)


def cases() -> dict[str, bytes]:
    first, second = base_book()
    out: dict[str, bytes] = {"base-first": first.statement, "base-second": second.statement}
    for label, cp in (("first", first), ("second", second)):
        out.update(mutations(label, cp, second))
    first04, second04 = base_book(form_04=True)
    out.update({"base-04-first": first04.statement, "base-04-second": second04.statement})
    out.update(mutations_04("first", first04))
    out.update(mutations_04("second", second04))
    return out


def mutations_04(label: str, cp) -> dict[str, bytes]:
    """The -04 commitment (the peaks concatenated, tallest first): one change each.
    The two forms are never mixed in one statement."""
    out: dict[str, bytes] = {}
    prot, claims = parts(cp.statement)

    def case(name: str, changed: dict) -> None:
        out[f"{label}-claims-04-{name}"] = sign(cbor2.dumps(prot), canonical(changed))

    case("commitment-one-byte-short", dict(claims, commitment=claims["commitment"][:-1]))
    if claims["prev_commitment"]:
        proof = claims["consistency_proof"]
        case("consistency-proof-missing", {k: v for k, v in claims.items() if k != "consistency_proof"})
        case("consistency-proof-of-another-commitment", dict(claims, consistency_proof=proof[:-1] + bytes([proof[-1] ^ 1])))
    else:
        case("first-with-consistency-proof", dict(claims, consistency_proof=b"\x84\x00\x01\x80\x80"))
    case("commitment-extra-peak", dict(claims, commitment=claims["commitment"] + b"\x00" * 32))
    if claims["prev_commitment"]:
        old = cbor2.dumps([claims["prev_commitment"][i:i + 32] for i in range(0, len(claims["prev_commitment"]), 32)])
        case("commitment-with-01-prev-commitment", dict(claims, prev_commitment=old))
        new = cbor2.dumps([claims["commitment"][i:i + 32] for i in range(0, len(claims["commitment"]), 32)])
        case("01-commitment-with-prev-commitment", dict(claims, commitment=new))
    return out


def mutations(label: str, cp, second) -> dict[str, bytes]:
    """Every case for one checkpoint (a first one, or one extending another)."""
    out: dict[str, bytes] = {}
    prot, claims = parts(cp.statement)
    prot_bstr = cbor2.dumps(prot)

    def claims_case(name: str, changed: dict, payload: bytes | None = None) -> None:
        body = canonical(changed) if payload is None else payload
        # CLL -02: the CWT sub is the log id whatever the claims say, so it stays as signed.
        p = dict(prot)
        out[f"{label}-claims-{name}"] = sign(cbor2.dumps(p), body)

    # Each claim missing, null, or of another type.
    for name in [*claims, "cadence"]:
        if name in claims:
            claims_case(f"{name}-missing", {k: v for k, v in claims.items() if k != name})
        claims_case(f"{name}-null", dict(claims, **{name: None}))
        claims_case(f"{name}-bool", dict(claims, **{name: True}))
        claims_case(f"{name}-text", dict(claims, **{name: "x"}))
        claims_case(f"{name}-int", dict(claims, **{name: 1}))
    claims_case("extra-member", dict(claims, extra=1))
    claims_case("indefinite", claims, raw_map(sorted(claims.items(), key=lambda kv: (len(kv[0]), kv[0])),
                                            indefinite=True))
    claims_case("noncanonical-order", claims, raw_map(list(reversed(list(claims.items())))))
    claims_case("duplicate-kind", claims,
                raw_map([("kind", "cll-checkpoint"), *sorted(claims.items(), key=lambda kv: (len(kv[0]), kv[0]))]))
    claims_case("kind-other", dict(claims, kind="checkpoint"))
    claims_case("log-size-zero", dict(claims, log_size=0))
    # The empty log's own checkpoint, in either claims form: both stores read it.
    empty = {k: v for k, v in claims.items() if k != "consistency_proof"}
    for form, commitment in (("04", b""), ("01", b"\x80")):
        claims_case(f"empty-log-{form}", dict(empty, log_size=0, prev_size=0, prev_commitment=b"", commitment=commitment))
    claims_case("log-size-float", dict(claims, log_size=float(claims["log_size"])))
    claims_case("log-size-uint64-max", dict(claims, log_size=(1 << 64) - 1))
    claims_case("prev-size-above-log-size", dict(claims, prev_size=claims["log_size"] + 1))
    claims_case("commitment-empty-array", dict(claims, commitment=b"\x80"))
    claims_case("commitment-indefinite", dict(claims, commitment=b"\x9f" + claims["commitment"][1:] + b"\xff"))
    claims_case("commitment-short-peak", dict(claims, commitment=cbor2.dumps([b"\x00" * 31])))
    claims_case("commitment-not-array", dict(claims, commitment=cbor2.dumps(b"\x00" * 32)))
    claims_case("prev-commitment-empty", dict(claims, prev_commitment=b""))
    claims_case("prev-commitment-empty-array", dict(claims, prev_commitment=b"\x80"))
    claims_case("prev-commitment-of-commitment", dict(claims, prev_commitment=claims["commitment"]))
    for name, text in (("offset", claims["issued_at"][:-1] + "+01:00"), ("lowercase", claims["issued_at"].lower()),
                       ("fraction-10", claims["issued_at"][:-1] + ".1234567890Z"),
                       ("fraction", claims["issued_at"][:-1] + ".5Z"), ("empty", ""),
                       ("no-zone", claims["issued_at"][:-1]), ("date-only", claims["issued_at"][:10]),
                       ("leap-second", claims["issued_at"][:17] + "60Z"), ("hour-24", claims["issued_at"][:11] + "24:00:00Z")):
        claims_case(f"issued-at-{name}", dict(claims, issued_at=text))
    for name, value in (("zero", 0), ("one", 1), ("2^53-1", (1 << 53) - 1), ("2^53", 1 << 53)):
        claims_case(f"cadence-{name}", dict(claims, cadence=value))
    for name, text in (("comma-fraction", claims["issued_at"][:-1] + ",5Z"),
                       ("offset-plus-24", claims["issued_at"][:-1] + "+24:00"),
                       ("offset-minus-24", claims["issued_at"][:-1] + "-24:00"),
                       ("year-0000", "0000" + claims["issued_at"][4:]),
                       ("year-0000-offset", "0000-01-01T05:00:00+05:00"),
                       ("leap-second-end-of-day", claims["issued_at"][:11] + "23:59:60Z"),
                       ("february-30", claims["issued_at"][:5] + "02-30" + claims["issued_at"][10:])):
        claims_case(f"issued-at-{name}", dict(claims, issued_at=text))
    # A one-mountain MMR beyond cll Python's 2^50 limit, and one past the portable range.
    first_of_size = {k: v for k, v in claims.items() if k != "consistency_proof"}
    claims_case("log-size-2^51-1", dict(first_of_size, log_size=(1 << 51) - 1, prev_size=0, prev_commitment=b"",
                                        commitment=cbor2.dumps([claims_peak(claims)])))
    # The bound of Go v0.6.0 (wire02SizeBound): 2^50-1 is the last size below it, one mountain;
    # 2^50 is a complete size too (two peaks) and the first one refused.
    claims_case("log-size-2^50-1", dict(first_of_size, log_size=(1 << 50) - 1, prev_size=0, prev_commitment=b"",
                                        commitment=cbor2.dumps([claims_peak(claims)])))
    claims_case("log-size-2^50", dict(first_of_size, log_size=1 << 50, prev_size=0, prev_commitment=b"",
                                      commitment=cbor2.dumps([claims_peak(claims)] * 2)))
    claims_case("log-size-2^54-1", dict(first_of_size, log_size=(1 << 54) - 1, prev_size=0, prev_commitment=b"",
                                        commitment=cbor2.dumps([claims_peak(claims)])))
    claims_case("oversized", dict(claims, padding=bytes(70000)))
    for name, text in (("leap-second-1990", "1990-12-31T23:59:60Z"), ("leap-second-1990-offset", "1990-12-31T15:59:60-08:00"),
                       ("leap-second-2016", "2016-12-31T23:59:60Z"), ("leap-second-not-at-day-end", "1990-12-31T23:58:60Z")):
        claims_case(f"issued-at-{name}", dict(claims, issued_at=text))
    claims_case("extra-nonscalar-keys", dict(claims, extra={(1, 2): 0, True: [1], "k": {(): b""}}))
    nested: object = 0
    for _ in range(31):
        nested = [nested]
    claims_case("extra-depth-32", dict(claims, extra=nested))  # the claims map is the 32nd level
    claims_case("extra-depth-33", dict(claims, extra=[nested]))
    # Go v0.6.0 reads at most 16 levels of a claims map (strictMaxDepth), before it looks at any claim.
    shallow: object = 0
    for _ in range(15):
        shallow = [shallow]
    # Go counts each array element and map entry of an item against strictMaxItems (10000), the claims map's own entries included.
    budget = 10000 - (go_items(claims) + 1)
    claims_case("extra-items-at-budget", dict(claims, extra=[0] * budget))
    claims_case("extra-items-over-budget", dict(claims, extra=[0] * (budget + 1)))
    claims_case("extra-depth-16", dict(claims, extra=shallow))
    claims_case("extra-depth-17", dict(claims, extra=[shallow]))
    claims_case("cadence-depth-17", dict(claims, cadence=[shallow]))
    claims_case("log-size-bignum", claims, payload_with(claims, "log_size", "c2" + cbor2.dumps(claims["log_size"].to_bytes(2, "big")).hex()))
    claims_case("extra-simple-two-byte", claims, payload_with(claims, "extra", "f800"))
    claims_case("extra-one-and-true", claims, payload_with(claims, "extra", raw_map([(1, "a"), (True, "b")]).hex()))
    claims_case("extra-repeated-key", claims, payload_with(claims, "extra", raw_map([(1, "a"), (1, "b")]).hex()))
    claims_case("extra-repeated-key-long-head", claims,
                payload_with(claims, "extra", raw_map([(1, "a"), (("raw", b"\x18\x01"), "b")]).hex()))
    claims_case("extra-break-in-tag", claims, payload_with(claims, "extra", "c1ff"))
    if claims["prev_size"]:
        claims_case("prev-size-equal", dict(claims, prev_size=claims["log_size"], prev_commitment=claims["commitment"]))
    if "consistency_proof" in claims:
        proof = claims["consistency_proof"]
        for name, changed in (("size-a-text", dict(proof, size_a=str(proof["size_a"]))),
                              ("size-a-wrong", dict(proof, size_a=proof["size_a"] + 1)),
                              ("old-peaks-int", dict(proof, old_peaks=[1])),
                              ("witness-text", dict(proof, witness=[["x"]])),
                              ("witness-tampered", dict(proof, witness=[[b"\x00" * 32 for _ in path]
                                                                        for path in proof["witness"]])),
                              ("extra-member", dict(proof, extra=1)),
                              ("witness-null-path", dict(proof, witness=[None for _ in proof["witness"]])),
                              ("missing-member", {k: v for k, v in proof.items() if k != "new_peaks"})):
            claims_case(f"proof-{name}", dict(claims, consistency_proof=changed))
    else:
        _, later = parts(second.statement)
        claims_case("proof-on-first", dict(claims, consistency_proof=later["consistency_proof"]))

    payload = canonical(claims)

    def header_case(name: str, protected_bstr: bytes) -> None:
        out[f"{label}-protected-{name}"] = sign(protected_bstr, payload)

    cwt, kid = prot[15], prot[4]
    header_case("noncanonical-order", raw_map([(3, prot[3]), (1, prot[1]), (4, kid), (15, cwt)]))
    header_case("duplicate-alg", raw_map([(1, prot[1]), (1, prot[1]), (3, prot[3]), (4, kid), (15, cwt)]))
    header_case("indefinite", raw_map(list(prot.items()), indefinite=True))
    header_case("extra-label", cbor2.dumps({**prot, 99: "x"}))
    header_case("missing-kid", cbor2.dumps({k: v for k, v in prot.items() if k != 4}))
    header_case("alg-es256", cbor2.dumps({**prot, 1: -7}))
    header_case("alg-text", cbor2.dumps({**prot, 1: "EdDSA"}))
    header_case("alg-label-text", raw_map([("1", prot[1]), (3, prot[3]), (4, kid), (15, cwt)]))
    header_case("alg-label-bool", raw_map([(True, prot[1]), (3, prot[3]), (4, kid), (15, cwt)]))
    header_case("content-type-other", cbor2.dumps({**prot, 3: "application/cbor"}))
    header_case("content-type-int", cbor2.dumps({**prot, 3: 60}))
    header_case("kid-short", cbor2.dumps({**prot, 4: kid[:31]}))
    header_case("kid-text", cbor2.dumps({**prot, 4: kid.hex()}))
    header_case("kid-other-key", cbor2.dumps({**prot, 4: hashlib.sha256(b"other").digest()}))
    header_case("empty", b"")
    header_case("cwt-extra-claim", cbor2.dumps({**prot, 15: {**cwt, 3: "x"}}))
    header_case("cwt-iss-int", cbor2.dumps({**prot, 15: {1: 7, 2: cwt[2]}}))
    header_case("cwt-sub-log-id", cbor2.dumps({**prot, 15: {1: cwt[1], 2: cwt[1]}}))
    header_case("cwt-sub-foreign", cbor2.dumps({**prot, 15: {1: cwt[1], 2: "other-log"}}))
    header_case("cwt-sub-mismatch", cbor2.dumps({**prot, 15: {1: cwt[1], 2: cwt[1] + "#1"}}))
    header_case("cwt-label-bool", cbor2.dumps({**prot, 15: {True: cwt[1], 2: cwt[2]}}))
    header_case("cwt-duplicate-iss", raw_map([(1, prot[1]), (3, prot[3]), (4, kid),
                                              (15, ("raw", raw_map([(1, cwt[1]), (1, cwt[1]), (2, cwt[2])])))]))
    header_case("cwt-not-map", cbor2.dumps({**prot, 15: [cwt[1], cwt[2]]}))
    header_case("cwt-iss-not-identifier",
                cbor2.dumps({**prot, 15: {1: "not an id!", 2: "not an id!"}}))
    header_case("cwt-iss-empty", cbor2.dumps({**prot, 15: {1: "", 2: ""}}))

    header_case("alg-ed25519-fully-specified", cbor2.dumps({**prot, 1: -19}))
    header_case("crit-understood", cbor2.dumps({**prot, 2: [1]}))
    header_case("crit-not-understood", cbor2.dumps({**prot, 2: [99], 99: "x"}))
    header_case("crit-empty", cbor2.dumps({**prot, 2: []}))
    header_case("iv-and-partial-iv", cbor2.dumps({**prot, 5: b"\x00" * 16, 6: b"\x00"}))
    header_case("iv-alone", cbor2.dumps({**prot, 5: b"\x00" * 16}))
    header_case("partial-iv-alone", cbor2.dumps({**prot, 6: b"\x00"}))
    header_case("text-label-1-beside-alg", cbor2.dumps({**prot, "1": -8}))
    header_case("true-label-beside-alg", raw_map([*prot.items(), (True, "x")]))
    header_case("crit-lists-crit", cbor2.dumps({**prot, 2: [2]}))
    sig = LOG_KEY.sign(cbor2.dumps(["Signature1", prot_bstr, b"", payload]))
    for name, unprotected in (("crit", {2: [1]}), ("kid-again", {4: kid}), ("partial-iv-beside-protected-iv", {6: b"\x00"}),
                              ("iv-text", {5: "x"})):
        base = cbor2.dumps({**prot, 5: b"\x00" * 16}) if name == "partial-iv-beside-protected-iv" else prot_bstr
        out[f"{label}-unprotected-{name}"] = sign(base, payload, unprotected=unprotected)
    out[f"{label}-outer-payload-nested-indefinite"] = b"\xd2\x84" + cbor2.dumps(prot_bstr) + b"\xa0" + b"\x5f\x5f" + \
        cbor2.dumps(payload) + b"\xff\xff" + cbor2.dumps(sig)
    for name, size in (("at-budget", 9999), ("over-budget", 10000)):  # the map's one entry counts too
        out[f"{label}-unprotected-items-{name}"] = sign(prot_bstr, payload, unprotected={33: [0] * size})
    # The unprotected header nests as deep as the claims map: 16 levels, its own map counted (CLL #456).
    out[f"{label}-unprotected-depth-16"] = sign(prot_bstr, payload, unprotected={33: shallow})
    out[f"{label}-unprotected-depth-17"] = sign(prot_bstr, payload, unprotected={33: [shallow]})
    for name, unprotected in (("nested-bool-key-in-crit", {2: {True: 0}}), ("nested-bool-key", {33: [{True: 0}]})):
        out[f"{label}-unprotected-{name}"] = sign(prot_bstr, payload, unprotected=unprotected)
    out[f"{label}-outer-unprotected-noncanonical-key"] = b"\xd2\x84" + cbor2.dumps(prot_bstr) + b"\xa1\x18\x02\x81\x01" + \
        cbor2.dumps(payload) + cbor2.dumps(LOG_KEY.sign(cbor2.dumps(["Signature1", prot_bstr, b"", payload])))
    out[f"{label}-outer-unprotected-noncanonical-empty"] = b"\xd2\x84" + cbor2.dumps(prot_bstr) + b"\xb8\x00" + \
        cbor2.dumps(payload) + cbor2.dumps(LOG_KEY.sign(cbor2.dumps(["Signature1", prot_bstr, b"", payload])))
    out[f"{label}-outer-untagged"] = sign(prot_bstr, payload, tag=None)
    out[f"{label}-outer-tag-17"] = sign(prot_bstr, payload, tag=17)
    out[f"{label}-outer-unprotected-label"] = sign(prot_bstr, payload, unprotected={33: b"x"})
    sig = LOG_KEY.sign(cbor2.dumps(["Signature1", prot_bstr, b"", payload]))
    out[f"{label}-outer-unprotected-null"] = cbor2.dumps(cbor2.CBORTag(18, [prot_bstr, None, payload, sig]))
    out[f"{label}-outer-detached"] = cbor2.dumps(cbor2.CBORTag(18, [prot_bstr, {}, None, sig]))
    out[f"{label}-outer-five-elements"] = sign(prot_bstr, payload, extra=b"")
    out[f"{label}-outer-empty-signature"] = sign(prot_bstr, payload, signature=b"")
    out[f"{label}-outer-bad-signature"] = sign(prot_bstr, payload, signature=bytes(64))
    long_head = b"\x59" + len(payload).to_bytes(2, "big") if len(payload) < 256 else None
    if long_head:
        out[f"{label}-outer-payload-long-length"] = b"\xd2\x84" + cbor2.dumps(prot_bstr) + b"\xa0" + long_head + \
            payload + cbor2.dumps(sig)
    return out


def payload_with(claims: dict, name: str, value_hex: str) -> bytes:
    """The claims map with ``name``'s value replaced by raw CBOR octets."""
    items = [(k, ("raw", bytes.fromhex(value_hex)) if k == name else v) for k, v in claims.items()]
    if name not in claims:
        items.append((name, ("raw", bytes.fromhex(value_hex))))
    return raw_map(items)


def claims_peak(claims: dict) -> bytes:
    return cbor2.loads(claims["commitment"])[0]


def python_verdict(statement: bytes) -> str:
    try:
        read_checkpoint(statement)
    except eb.BookError as exc:
        return str(exc)
    except Exception as exc:  # noqa: BLE001 -- any other failure is a reader defect, reported as such
        return f"UNEXPECTED {type(exc).__name__}: {exc}"
    return "accept"


def main() -> int:
    if sys.argv[1:2] == ["cases"] and len(sys.argv) == 3:
        rows = [{"name": name, "statement_hex": statement.hex(), "python": python_verdict(statement)}
                for name, statement in cases().items()]
        with open(sys.argv[2], "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=1)
        return 0
    if sys.argv[1:2] == ["compare"] and len(sys.argv) == 4:
        rows = json.load(open(sys.argv[2], encoding="utf-8"))
        go = json.load(open(sys.argv[3], encoding="utf-8"))
        wrong = 0
        for row in rows:
            py, g = row["python"], go[row["name"]]
            py_v, go_v = ("accept" if v == "accept" else "refuse" for v in (py, g))
            ok = py_v == go_v == (required(row["name"]) or py_v) and not py.startswith("UNEXPECTED")
            wrong += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {row['name']}: go={go_v} python={py_v}"
                  + ("" if ok else f"\n     go: {g}\n     py: {py}"))
        print(f"\n{len(rows)} cases: {len(rows) - wrong} as required, {wrong} not")
        return 1 if wrong else 0
    raise SystemExit("usage: checkpoint_parity.py cases OUT | compare CASES GO_VERDICTS")


if __name__ == "__main__":
    sys.exit(main())
