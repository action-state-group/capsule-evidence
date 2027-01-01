### Changed (python): a record says only what was stated

- **Breaking:** `seal_request`, `seal_action`, `seal_bilateral` and `seal_ghost` refuse an `extra_compute` member named for one they write, such as `action_digest` or `role`, instead of letting it replace theirs (#1457).
- **Breaking:** `build_capsule()` writes no `disposition` block for an `fyi` record given none. Before, it wrote `decision: "accept"`, `approver: "policy"`, `verdict_class: "executed"`, which nobody had stated. A caller who means that states a `disposition`, or passes `default_disposition=True` (#1563).
- **Breaking:** `seal()` refuses an `approver` without a `decision`, also beside a `verdict`. Before, it recorded `decision: "accept"`. State the decision: `seal(payload, decision="accept", approver="human")` (#1600).
- **Breaking:** a `log()` entry has no `disposition` block. Before, it carried `decision: "accept"` and `approver: "policy"`, though `log()` takes neither. Code that reads `disposition` from its own entries must expect none (#1563).

Records already written do not change and still verify. If you use the everyday rules: on the everyday rule set 0.4.0, the changed-account check does not compare with a record without a decision, such as one written with `build_capsule()` and none of these arguments ([actionstate#4166](https://github.com/action-state-group/actionstate/issues/4166)).
