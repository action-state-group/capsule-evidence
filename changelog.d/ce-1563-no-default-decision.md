### Changed: `seal()` states no decision you did not

- A `seal()` call with no `decision`, `approver` or `verdict` writes no `disposition` block, and its `action_type` is `fyi`. It used to record `decision: "accept"`, `approver: "policy"` and `verdict_class: "executed"`. To keep the old record, pass `verdict="executed"`. A call that states any of them is unchanged.
