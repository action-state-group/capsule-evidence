# SPDX-License-Identifier: Apache-2.0
"""Capsule-native ledger viewer — zero engine imports.

Ports the display semantics from the hermes demo's viewer_transform.py
as pure capsule-dict functions.  Works directly on JSONL ledger records.

The terminal table ``capsule-evidence ledger view`` draws. The HTML page
(``render_html`` and ``ledger view --html``) moved to capsule-viewer, as
``python -m capsule_viewer.ledger``.

Public API
----------
render_table(capsules, *, verify_results=None, out=None, path="") -> None
"""
from __future__ import annotations

import sys
from typing import Any

from agent_action_capsule.contracts import derive_effect_mode

from ._record_class import Listed, apart_summary, count_phrase, mark_of
from .display import typed_view, verdict_label

__all__ = ["render_table"]

# ---------------------------------------------------------------------------
# Vocabulary bridges
# ---------------------------------------------------------------------------

_EFFECT_MODE: dict[str, str] = {
    "effect_applied": "confirmed",
    "effect_dispatched": "dispatched_unconfirmed",
    "not_applicable": "not_applicable",
}

# A listener's marks for a call of which it cannot tell whether it went out at all.
_UNSEEN_MARKS = (
    "openai_span_no_output", "openai_call_state_lost", "agent_framework_no_result", "agno_no_result",
)

_STATUS: dict[str, str] = {
    "confirmed": "applied",
    # Sent, with no confirmation: the verifier's word for it, never "applied".
    "dispatched": "dispatched_unconfirmed",
    "planned": "pending",
    "failed": "failed",
}

# ---------------------------------------------------------------------------
# Category + actor — capsule-native
# ---------------------------------------------------------------------------


#: Where the adapters seal the framework's id of a call, under a name of that framework
#: alone. Not ``tool_call_id``, which a refusal has from an adapter with no name of its own.
_CALL_ID_KEYS = ("openai_tool_call_id", "adk_function_call_id", "inspect_tool_call_id")


def _framework_call_id(ca: dict) -> tuple[str, str] | None:
    """The call's id with the framework it belongs to: Dapr Agents keeps it in its extension."""
    ext = ca.get("dapr_agents")
    found = [(key, ca.get(key)) for key in _CALL_ID_KEYS]
    found.append(("dapr_agents", ext.get("tool_call_id") if isinstance(ext, dict) else None))
    return next(((key, value) for key, value in found if isinstance(value, str) and value), None)


def _tool(ca: dict) -> object:
    """The tool as the record names it beside its action: Inspect's action is the same for
    every tool, and Dapr Agents' action is cut at a ``/`` in the row's."""
    ext = ca.get("dapr_agents")
    return _id_text(ca.get("inspect_tool_name") or (ext.get("tool_name") if isinstance(ext, dict) else "") or "")


def _category(effect_type: str, chain_relation: str | None, disp_decision: str) -> str:
    if effect_type == "memory_write" and chain_relation is None:
        return "rule_change"
    if chain_relation == "memory_delta":
        return "acknowledge_info_only"
    return "apply_candidate"


def _actor(
    cap: dict,
    effect_status: str | None,
    disp_decision: str,
    chain_relation: str | None,
    chain_parent: str | None,
) -> str:
    short = (chain_parent or "")[:8]
    if chain_parent is None and (cap.get("effect") or {}).get("type") == "memory_write":
        return f"{_id_text(cap.get('operator', 'operator'))} (authority-grant)"
    if effect_status == "planned" and disp_decision == "denied":
        return f"agent [↑ grant:{short}] — REFUSED (over-authority)"
    if chain_relation == "acted_under_authority":
        return f"agent [↑ grant:{short}]"
    if chain_relation == "confirms":
        # The link says which dispatch this follows; only the record's own
        # effect says whether it confirms it.
        confirmed = " (confirmed)" if effect_status == "confirmed" else ""
        return f"agent [↑ dispatched:{short}]{confirmed}"
    if chain_relation == "memory_delta":
        return "agent (memory-delta)"
    return _id_text(cap.get("developer", "agent")) or "agent"


def _id_text(value: object) -> object:
    """An id as text a table can cut: a ledger line may hold anything there."""
    return value if value is None or isinstance(value, str) else repr(value)


def _candidates(pairing: object) -> list[str]:
    """The planned records that an outcome which could not be paired may belong to."""
    found = pairing.get("candidates") if isinstance(pairing, dict) else None
    return [cid for cid in found if isinstance(cid, str)] if isinstance(found, list) else []


def _row(cap: dict, verify_ok: bool | None = None) -> dict:
    """Flatten a capsule dict into display fields."""
    states_effect = "effect" in cap
    cap = typed_view(cap)
    effect_d: dict = cap["effect"]
    disp_d: dict = cap["disposition"]
    chain_d: dict = cap["chain"]

    effect_status = effect_d.get("status")
    # "confirmed" with no response digest is not confirmed, as the verifier reads
    # it, and neither is a status that merely spells the label "applied".
    if effect_status in ("confirmed", "applied") and derive_effect_mode(effect_d) != "confirmed":
        effect_status = "dispatched"
    effect_type = effect_d.get("type", "")
    disp_decision = disp_d.get("decision", "")
    verdict = verdict_label(cap)
    if disp_d.get("verdict_class") == "errored" and not states_effect:
        # As the verifier derives it: the action ended in an error, and the record,
        # such as one of a failed crew from before 0.28.0, does not state its effect.
        effect_status = "dispatched"
    chain_relation = chain_d.get("relation")
    chain_parent = _id_text(chain_d.get("parent_capsule_id"))

    category = _category(effect_type or "unknown", chain_relation, disp_decision)
    actor = _actor(cap, effect_status, disp_decision, chain_relation, chain_parent)

    status_display = _STATUS.get(effect_status or "", effect_status or "")
    if disp_decision == "denied":
        status_display = "rejected"

    is_refusal = disp_decision in ("denied", "reject") or verdict in ("blocked", "denied")

    action_id = _id_text(cap.get("action_id", "?"))
    if not isinstance(action_id, str):
        action_id = "?"
    action = action_id.split("/")[0] if "/" in action_id else action_id

    chain_label = ""
    if chain_parent:
        short_parent = chain_parent[:8]
        chain_label = f"{chain_relation}→{short_parent}…" if chain_relation else f"→{short_parent}…"

    gate_checks = []
    ca = cap["model_attestation"]["compute_attestation"]
    if ca.get("gate_checks"):
        gate_checks = ca["gate_checks"]

    return {
        "capsule_id": _id_text(cap.get("capsule_id", "?")) or "?",
        "action": action,
        "action_id": action_id,
        "actor": actor,
        "category": category,
        "effect_type": effect_type,
        "effect_status": status_display,
        "verdict": verdict,
        "is_refusal": is_refusal,
        "chain_label": chain_label,
        "chain_parent": chain_parent or "",
        "chain_relation": chain_relation or "",
        "ts": _id_text(cap.get("ts", cap.get("timestamp", ""))),
        "operator": _id_text(cap.get("operator", "")),
        "developer": _id_text(cap.get("developer", "")),
        "gate_checks": gate_checks,
        # A call of which the listener could not tell whether it went out at all.
        "unseen": (
            any(ca.get(mark) is True for mark in _UNSEEN_MARKS)
            or ca.get("adk_outcome") == "awaiting_confirmation"
        ),
        "call_id": _id_text(ca.get("openai_tool_call_id") or ""),
        "app_refusal": ca.get("refusal_stated_by") == "application",
        # With its key: another framework's id is another call.
        "framework_call_id": _framework_call_id(ca),
        "tool": _tool(ca) or action,
        "openai_view": (
            (ca.get("openai_span_id"), ca.get("openai_surface")) if ca.get("runtime") == "openai-agents" else None
        ),
        # agentgateway shows its hook a call before it forwards it, and nothing more when
        # a later processor refuses the call or the upstream or the client is lost.
        "gateway_plan": effect_status == "planned" and "ext.agentgateway.backends" in ca,
        "gateway_outcome": ca.get("runtime") == "agentgateway" and chain_relation == "confirms",
        "maybe_outcome_of": _candidates(ca.get("ext.agentgateway.pairing")),
        "verify_ok": verify_ok,
    }


def _verify_map(capsules: list[dict], verify_results: list | None) -> dict[str, bool | None]:
    """Build capsule_id → verify_ok mapping from an ordered verify_results list."""
    vmap: dict[str, bool | None] = {}
    if not verify_results:
        return vmap
    for i, vr in enumerate(verify_results):
        cid = ""
        if hasattr(vr, "capsule_id") and vr.capsule_id:
            cid = vr.capsule_id
        elif hasattr(vr, "capsule") and vr.capsule:
            cid = (vr.capsule or {}).get("capsule_id", "")
        if not cid and i < len(capsules):
            cid = capsules[i].get("capsule_id", "")
        if cid:
            vmap[cid] = bool(vr.ok)
    return vmap


# ---------------------------------------------------------------------------
# CLI table renderer
# ---------------------------------------------------------------------------

_COL_ID = 14
_COL_ACTOR = 42
_COL_VERDICT = 12
_COL_EFFECT = 20


def _failure(result: Any) -> str:
    """Why a record failed, in the words that follow its ✗."""
    codes = {f.code for f in getattr(result, "findings", ())}
    return "changed after sealing" if "capsule_id_mismatch" in codes else "failed verification"


def render_table(
    capsules: list[dict],
    *,
    verify_results: list | None = None,
    out: Any = None,
    path: str = "",
    found: list[Listed] | None = None,
) -> None:
    """Render enhanced L1 table: actor lineage labels, refusal flags, verify
    status. With ``found`` (``ledger view`` passes it) the records, their check
    results and their classes come from it, and ``capsules`` is not read."""
    if out is None:
        out = sys.stdout

    label = path or "<ledger>"
    held = None
    if found is not None:
        records = [position for position in found if position.record is not None]
        capsules = [position.record for position in records]
        classes = [position.apart for position in records]
        held = apart_summary(found)
    else:
        classes = [None] * len(capsules)

    if not capsules:
        if held:
            print(held, file=out)
        print(f"ledger: {label} — empty or not found", file=out)
        return

    if found is not None:
        # By position: two records may carry one capsule_id and differ in result.
        rows = [_row(position.record, position.ok) for position in records]
        for row, position in zip(rows, records):
            if not position.ok:
                row["failure"] = _failure(position.result)
    else:
        vmap = _verify_map(capsules, verify_results)
        rows = [_row(cap, vmap.get(cap.get("capsule_id", ""))) for cap in capsules]

    same_call, disagree = _second_views(rows)
    print(f"\ncapsule ledger: {label}  ({count_phrase(classes)})", file=out)
    if held:
        print(held, file=out)
    print(file=out)

    effects = [":".join(part for part in (row["effect_type"], row["effect_status"]) if part) for row in rows]
    # Wide enough for every effect: a cut status could hide "unconfirmed".
    col_effect = max([_COL_EFFECT, *map(len, effects)])
    # And for the refusal of an action that ran; other verdicts are cut as before.
    col_verdict = max([_COL_VERDICT, *(len(row["verdict"]) for row in rows if row["is_refusal"])])

    header = (
        f"  {'capsule_id':<{_COL_ID}}  "
        f"{'actor':<{_COL_ACTOR}}  "
        f"{'verdict':<{col_verdict}}  "
        f"{'effect':<{col_effect}}  "
        f"chain  "
        f"  verify"
    )
    sep = "-" * len(header)
    print(header, file=out)
    print(sep, file=out)

    for at, (row, apart, effect_str) in enumerate(zip(rows, classes, effects)):
        cid = row["capsule_id"][:_COL_ID]
        actor = row["actor"][:_COL_ACTOR]
        verdict = row["verdict"][:col_verdict]
        chain = row["chain_label"]
        vok = row["verify_ok"]
        v_str = "✓" if vok is True else ("✗" if vok is False else "—")
        if vok is False:
            v_str = f"✗ {row.get('failure', 'failed verification')}"
        if apart:
            v_str = f"{'checks_ok' if vok is True else v_str}  {mark_of(apart)}"
        if at in same_call:
            v_str += f"  same call as {same_call[at][:_COL_ID]}"
        marker = "⊛" if row["is_refusal"] else " "
        print(
            f"{marker} {cid:<{_COL_ID}}  "
            f"{actor:<{_COL_ACTOR}}  "
            f"{verdict:<{col_verdict}}  "
            f"{effect_str:<{col_effect}}  "
            f"{chain:<10}  "
            f"{v_str}",
            file=out,
        )
    print(file=out)
    if same_call:
        print(f"{len(same_call)} records marked \"same call as\" are a second view of a call that is listed "
              "already: count the call once.\n", file=out)
    for one, other in disagree:
        print(f"{one['capsule_id'][:_COL_ID]} and {other['capsule_id'][:_COL_ID]} are the same call and say "
              f"different things: {_state(one)}, {_state(other)}.\n", file=out)
    # A record that fails verification says nothing about another one.
    sound = [row for row in rows if row["verify_ok"] is not False]
    # What a later record says of such a call: one chained to it, or one of the same
    # operator, developer and tool with the same call id.
    by_parent: dict[str, dict] = {}
    by_call: dict[tuple, tuple[int, dict]] = {}
    for at, row in enumerate(rows):
        if not row["unseen"] and row["verify_ok"] is not False:
            by_parent[row["chain_parent"]] = row
            by_call[_call_key(row)] = (at, row)
    for at, row in enumerate(rows):
        if not row["unseen"]:
            continue
        line = f"{row['capsule_id'][:_COL_ID]}: the listener cannot tell whether the call went out."
        later, how = by_parent.get(row["capsule_id"]), "chained to it"
        if later is None and row["call_id"]:
            where, found_row = by_call.get(_call_key(row), (-1, None))
            if where > at:
                later, how = found_row, "with the same call id"
        if later is not None:
            said = ", ".join(part for part in (later["verdict"], later["effect_status"]) if part)
            line += f" A later record {how}, {later['capsule_id'][:_COL_ID]}, says {said}."
        print(f"{line}\n", file=out)
    for at, row in enumerate(rows):
        ran = _ran_after(rows, at) if row["app_refusal"] and row["verify_ok"] is not False else None
        if ran is not None:
            print(f"{row['capsule_id'][:_COL_ID]}: the application states that it refused the call. A later record "
                  f"with the same call id, {ran['capsule_id'][:_COL_ID]}, says {_state(ran)}.\n", file=out)
    # ``rows`` is the whole ledger: an option that shows fewer must still look here in all.
    has_outcome = {row["chain_parent"] for row in sound if row["gateway_outcome"]}
    failed = {r["chain_parent"]: r["capsule_id"] for r in rows if r["gateway_outcome"] and r["verify_ok"] is False}
    maybe: dict[str, list[str]] = {}
    for row in sound:
        for cid in dict.fromkeys(row["maybe_outcome_of"]):
            maybe.setdefault(cid, []).append(row["capsule_id"])
    alone = [r["capsule_id"] for r in rows if r["gateway_plan"] and r["capsule_id"] not in has_outcome]
    if alone:
        said = "written before agentgateway forwarded the call, and no outcome is chained to it in this ledger"
        print(f"{', '.join(cid[:_COL_ID] for cid in alone)}: {said}. "
              "Whether the call went out is not known.", file=out)
        for cid in alone:
            if cid in failed:
                print(f"  {failed[cid][:_COL_ID]} is chained to {cid[:_COL_ID]}, but fails verification.", file=out)
            for outcome in maybe.get(cid, ()):
                print(f"  {outcome[:_COL_ID]} may be the outcome of {cid[:_COL_ID]}.", file=out)
        print(file=out)
    if any(row["effect_status"] == "dispatched_unconfirmed" and not row["unseen"] for row in rows):
        which = "dispatched_unconfirmed" + (" in the other rows" if any(row["unseen"] for row in rows) else "")
        print(f"{which}: the call went out; whether it took effect is not known.\n", file=out)


def _state(row: dict) -> str:
    return " ".join(part for part in (row["verdict"], row["effect_status"]) if part)


def _same_tool(one: dict, other: dict) -> bool:
    """The same operator, developer and tool; a span names a tool with its namespace, a hook without it."""
    names = (f".{one['action']}", f".{other['action']}")
    return (
        all(one[key] == other[key] for key in ("operator", "developer"))
        and (names[0].endswith(names[1]) or names[1].endswith(names[0]))
    )


def _same_call_tool(one: dict, other: dict) -> bool:
    """:func:`_same_tool`, except for Dapr Agents and Inspect: there the tool is the one the
    record names, matched whole, where ``pay`` and ``admin.pay`` are two tools."""
    if one["framework_call_id"][0] in ("dapr_agents", "inspect_tool_call_id"):
        return all(one[key] == other[key] for key in ("operator", "developer", "tool"))
    return _same_tool(one, other)


def _ran_after(rows: list[dict], at: int) -> dict | None:
    """The last later record that shows the call running which the application says it refused."""
    refusal = rows[at]
    return next((
        row for row in reversed(rows[at + 1:])
        if refusal["framework_call_id"] and row["framework_call_id"] == refusal["framework_call_id"]
        and row["verify_ok"] is not False and not row["unseen"] and not row["is_refusal"]
        and row["effect_status"] != _STATUS["planned"] and _same_call_tool(row, refusal)
    ), None)


def _second_views(rows: list[dict]) -> tuple[dict[int, str], list[tuple[dict, dict]]]:
    """The OpenAI Agents processor's records of a call that the run hooks recorded too.

    Maps the position of each to the hooks' planned record, and gives the last records of
    each pair that disagrees. The two are joined by the id of the call's span, for one
    operator, developer and tool, and only when each surface has exactly one chain of
    records for it: an application may give its spans ids of its own, and two real calls
    are never one.
    """
    spans: dict[str, dict[str, list[tuple[int, dict]]]] = {}
    for at, row in enumerate(rows):
        span_id, surface = row["openai_view"] or (None, None)
        if isinstance(span_id, str) and surface in ("hooks", "processor") and row["verify_ok"] is not False:
            spans.setdefault(span_id, {"hooks": [], "processor": []})[surface].append((at, row))
    found: dict[int, str] = {}
    disagree: list[tuple[dict, dict]] = []
    for views in spans.values():
        hooks, processor = (_one_chain([row for _, row in views[name]]) for name in ("hooks", "processor"))
        if hooks and processor and _same_tool(hooks, processor):
            found.update({at: hooks["capsule_id"] for at, _ in views["processor"]})
            # The outcome is the record with a parent; the first one, where there is no outcome.
            one, other = (max((row for _, row in views[name]), key=lambda row: bool(row["chain_parent"]))
                          for name in ("hooks", "processor"))
            if _state(one) != _state(other):
                disagree.append((one, other))
    return found, disagree


def _one_chain(records: list[dict]) -> dict | None:
    """The first record, if the others are its one outcome or none; else ``None``."""
    firsts = [row for row in records if not row["chain_parent"]]
    if len(firsts) != 1 or len(records) > 2:
        return None
    return firsts[0] if all(r["chain_parent"] in ("", firsts[0]["capsule_id"]) for r in records) else None


def _call_key(row: dict) -> tuple:
    return tuple(str(row[key]) for key in ("operator", "developer", "action", "call_id"))
