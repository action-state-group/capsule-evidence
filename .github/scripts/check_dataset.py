#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check examples/claims-dataset/claims.json against its README's promises.

- It is labelled fictitious and Apache-2.0.
- No JSON float token anywhere; every money value is a decimal string with
  two places.
- Every policy has a fictitious policyholder (non-empty id and display name),
  at least two policies share one policyholder id, and one id has one name.
- Ids are non-empty and unique; every claim has an id, policy id, loss date,
  amount and expected decision, and every reference resolves.
- The decision rules, applied here independently of the quickstarts' agent,
  reproduce every claim's expected path, decision, reason and payout.
- Each path capsule-emit#524 requires has at least one claim: clean approve,
  over-limit, lapsed policy, excluded peril, duplicate of a prior claim.

Standard library only. ``--self-test`` also checks that broken copies fail.
"""
from __future__ import annotations

import copy
import json
import re
import sys
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

DATASET = Path(__file__).resolve().parents[2] / "examples" / "claims-dataset" / "claims.json"
MONEY = re.compile(r"(0|[1-9][0-9]*)\.[0-9]{2}")
#: The paths capsule-emit#524 requires a claim for.
REQUIRED_PATHS = {"clean_approve", "over_limit", "lapsed_policy", "excluded_peril", "duplicate_of_prior"}
#: Each rule's reason and the path it tests.
PATH_FOR_REASON = {
    "policy_lapsed": "lapsed_policy",
    "excluded_peril": "excluded_peril",
    "duplicate_of_prior": "duplicate_of_prior",
    "over_limit": "over_limit",
    "below_deductible": "below_deductible",
    "covered": "clean_approve",
}
CLAIM_FIELDS = ("claim_id", "policy_id", "loss_date", "peril", "amount", "expected")


def load(text: str) -> Any:
    def no_floats(token: str) -> Any:
        raise ValueError(f"number token {token!r}: amounts must be decimal strings")

    def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError(f"repeated key in object with keys {keys}")
        return dict(pairs)

    return json.loads(text, parse_float=no_floats, parse_constant=no_floats, object_pairs_hook=unique_keys)


def expected_for(claim: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
    """The decision rules in the README's order, with the path each tests."""
    policy = next(p for p in data["policies"] if p["policy_id"] == claim["policy_id"])
    amount = Decimal(claim["amount"])

    def result(decision: str, reason: str, **extra: str) -> dict[str, Any]:
        return {"path": PATH_FOR_REASON[reason], "decision": decision, "reason": reason, **extra}

    if not policy["active"]:
        return result("deny", "policy_lapsed")
    if claim["peril"] in policy["exclusions"]:
        return result("deny", "excluded_peril", exclusion_code=claim["peril"])
    window = data["rules"]["duplicate_window_days"]
    loss = date.fromisoformat(claim["loss_date"])
    for prior in data["prior_claims"]:
        if (
            prior["policy_id"] == claim["policy_id"]
            and prior["peril"] == claim["peril"]
            and abs((loss - date.fromisoformat(prior["loss_date"])).days) <= window
        ):
            return result("refer", "duplicate_of_prior", duplicate_of=prior["claim_id"])
    if amount > Decimal(policy["coverage_limit"]):
        return result("refer", "over_limit")
    if amount <= Decimal(policy["deductible"]):
        return result("deny", "below_deductible")
    return result("approve", "covered", payout=f"{amount - Decimal(policy['deductible']):.2f}")


def check(data: Any) -> list[str]:
    errors: list[str] = []

    def money(value: Any, where: str) -> bool:
        if isinstance(value, str) and MONEY.fullmatch(value):
            return True
        errors.append(f"{where}: {value!r} is not a decimal string with two places")
        return False

    def valid_date(value: Any, where: str) -> bool:
        try:
            # fromisoformat also takes forms such as 20260515; the file's promise is YYYY-MM-DD.
            if not (isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value)):
                raise ValueError(value)
            date.fromisoformat(value)
            return True
        except (TypeError, ValueError):
            errors.append(f"{where}: {value!r} is not a YYYY-MM-DD date")
            return False

    def ids(rows: list[Any], key: str, kind: str) -> list[str]:
        found = [r.get(key) if isinstance(r, dict) else None for r in rows]
        for value in found:
            if not isinstance(value, str) or not value:
                errors.append(f"{kind}: {key} {value!r} is not a non-empty string")
        dupes = sorted({v for v in found if isinstance(v, str) and found.count(v) > 1})
        if dupes:
            errors.append(f"{kind}: repeated {key} {dupes}")
        return found

    if data.get("fictitious") is not True:
        errors.append("top level: fictitious must be true")
    if data.get("license") != "Apache-2.0":
        errors.append("top level: license must be Apache-2.0")
    window = data.get("rules", {}).get("duplicate_window_days")
    if not isinstance(window, int) or isinstance(window, bool) or window < 0:
        errors.append(f"rules: duplicate_window_days {window!r} is not a non-negative integer")
    exclusions = data.get("exclusions", {})
    policy_rows = data.get("policies", [])
    claims = data.get("claims", [])
    priors = data.get("prior_claims", [])
    ids(policy_rows, "policy_id", "policies")
    ids(claims + priors, "claim_id", "claims and prior claims")
    if errors:
        return errors

    policies = {p["policy_id"]: p for p in policy_rows}
    for pid, policy in policies.items():
        money(policy.get("coverage_limit"), f"policy {pid} coverage_limit")
        money(policy.get("deductible"), f"policy {pid} deductible")
        if not isinstance(policy.get("active"), bool):
            errors.append(f"policy {pid}: active must be true or false")
        for code in policy.get("exclusions", []):
            if code not in exclusions:
                errors.append(f"policy {pid}: exclusion {code!r} is not in the exclusions table")
    holder_ids: list[str] = []
    names_by_id: dict[str, set[str]] = {}
    for pid, policy in policies.items():
        holder = policy.get("policyholder")
        if not isinstance(holder, dict):
            errors.append(f"policy {pid}: policyholder must be an object")
            continue
        for key in ("policyholder_id", "display_name"):
            value = holder.get(key)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"policy {pid}: policyholder {key} {value!r} is not a non-empty string")
        if isinstance(holder.get("policyholder_id"), str) and holder["policyholder_id"]:
            holder_ids.append(holder["policyholder_id"])
            if isinstance(holder.get("display_name"), str):
                names_by_id.setdefault(holder["policyholder_id"], set()).add(holder["display_name"])
    for holder_id, names in sorted(names_by_id.items()):
        if len(names) > 1:
            errors.append(f"policyholder {holder_id}: display names differ across policies {sorted(names)}")
    if not errors and len(holder_ids) == len(set(holder_ids)):
        errors.append("policies: no policyholder holds two policies; grouping by policyholder must differ from grouping by policy")
    for prior in priors:
        where = f"prior claim {prior['claim_id']}"
        money(prior.get("amount"), f"{where} amount")
        valid_date(prior.get("loss_date"), f"{where} loss_date")
        if prior.get("policy_id") not in policies:
            errors.append(f"{where}: unknown policy {prior.get('policy_id')!r}")
    if errors:
        return errors

    covered: set[str] = set()
    for claim in claims:
        cid = claim["claim_id"]
        before = len(errors)
        missing = [f for f in CLAIM_FIELDS if f not in claim]
        if missing:
            errors.append(f"claim {cid}: missing {missing}")
            continue
        money(claim["amount"], f"claim {cid} amount")
        valid_date(claim["loss_date"], f"claim {cid} loss_date")
        if claim["policy_id"] not in policies:
            errors.append(f"claim {cid}: unknown policy {claim['policy_id']!r}")
        if "payout" in claim["expected"]:
            money(claim["expected"]["payout"], f"claim {cid} expected payout")
        if len(errors) > before:
            continue
        derived = expected_for(claim, data)
        if derived != claim["expected"]:
            errors.append(f"claim {cid}: expected {claim['expected']} but the rules give {derived}")
        else:
            covered.add(derived["path"])
    for path in sorted(REQUIRED_PATHS - covered):
        errors.append(f"no claim covers the {path} path")
    return errors


def self_test(text: str) -> list[str]:
    """Each broken copy must fail; returns the copies that wrongly passed."""
    base = load(text)
    claim = next(c for c in base["claims"] if c["claim_id"] == "C-1042")
    broken: dict[str, Any] = {}

    def mutate(name: str, change: Any) -> None:
        data = copy.deepcopy(base)
        change(data, next(c for c in data["claims"] if c["claim_id"] == "C-1042"))
        broken[name] = data

    mutate("amount without two decimal places", lambda d, c: c.update(amount="2250"))
    mutate("amount with a trailing newline", lambda d, c: c.update(amount="2250.00\n"))
    mutate("lapsed policy path removed",
           lambda d, c: d.update(claims=[x for x in d["claims"] if x["expected"]["path"] != "lapsed_policy"]))
    mutate("loss date without dashes", lambda d, c: c.update(loss_date="20260515"))
    mutate("wrong expected payout", lambda d, c: c["expected"].update(payout="1250.01"))
    mutate("wrong path label", lambda d, c: c["expected"].update(path="over_limit"))
    mutate("null claim id", lambda d, c: c.update(claim_id=None))
    mutate("repeated policy id", lambda d, c: d["policies"].append(copy.deepcopy(d["policies"][0])))
    mutate("not labelled fictitious", lambda d, c: d.update(fictitious=False))
    mutate("policy without a policyholder", lambda d, c: d["policies"][1].pop("policyholder"))
    mutate("policyholder that is not an object", lambda d, c: d["policies"][1].update(policyholder="PH-7001"))
    mutate("empty policyholder id", lambda d, c: d["policies"][1]["policyholder"].update(policyholder_id=""))
    mutate("blank policyholder display name", lambda d, c: d["policies"][1]["policyholder"].update(display_name=" "))
    mutate("one policyholder id with two display names",
           lambda d, c: d["policies"][2]["policyholder"].update(display_name="Someone Else (fictitious)"))
    mutate("no policyholder with two policies",
           lambda d, c: d["policies"][2]["policyholder"].update(policyholder_id="PH-7099"))

    wrong = [name for name, data in broken.items() if not check(data)]
    amount = f'"amount": "{claim["amount"]}"'
    bad_texts = {
        "float amount token": text.replace(amount, f'"amount": {claim["amount"]}', 1),
        "NaN amount token": text.replace(amount, '"amount": NaN', 1),
        "repeated amount key": text.replace(amount, f'{amount}, "amount": "1.00"', 1),
    }
    for name, bad in bad_texts.items():
        if bad == text:
            wrong.append(f"{name} (mutation did not apply)")
            continue
        try:
            load(bad)
            wrong.append(name)
        except ValueError:
            pass
    return wrong


def main(argv: list[str]) -> int:
    text = DATASET.read_text(encoding="utf-8")
    try:
        data = load(text)
    except ValueError as exc:
        print(f"FAIL {DATASET}: {exc}")
        return 1
    errors = check(data)
    for error in errors:
        print(f"FAIL {error}")
    if errors:
        return 1
    print(f"ok: {DATASET.name}: {len(data['claims'])} claims cover all {len(REQUIRED_PATHS)} required paths; "
          "every expected decision matches the rules")
    if "--self-test" in argv:
        wrong = self_test(text)
        for name in wrong:
            print(f"FAIL self-test: a dataset with {name} passed the check")
        if wrong:
            return 1
        print("ok: self-test: every broken copy fails the check")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
