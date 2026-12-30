### Changed: `seal()` states no decision you did not

- A `seal()` call with no `decision`, `approver` or `verdict`, a confirmation included, now writes no `disposition` block and gets `action_type` `fyi`. Such a record no longer carries a verdict, so code that reads `disposition` from its own records must expect the block to be absent. With `disposition_authority` alone the call is refused. A call with a `verdict` and no `decision` still records `decision: "accept"`, `approver: "policy"` for now, until the specification has words for it.

On the everyday rule set 0.4.0, a changed account after a record without a decision is not flagged. A caller who wants it flagged states the decision.
