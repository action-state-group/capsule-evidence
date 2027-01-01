### Changed (python): a record says only what was stated

- **Breaking:** `seal_request`, `seal_action`, `seal_bilateral` and `seal_ghost` refuse an `extra_compute` member named for one they write, such as `action_digest` or `role`, instead of letting it replace theirs (#1457).
- **Breaking:** `build_capsule()` writes no `disposition` block for an `fyi` record given none. Before, it wrote `decision: "accept"`, `approver: "policy"`, `verdict_class: "executed"`, which nobody had stated. A caller who means that states a `disposition`, or passes `default_disposition=True` (#1563).
- **Breaking:** `seal()` refuses an `approver` without a `decision`, also beside a `verdict`. Before, it recorded `decision: "accept"`. State the decision: `seal(payload, decision="accept", approver="human")` (#1600).
