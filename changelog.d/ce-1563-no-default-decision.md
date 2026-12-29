### Changed: `seal()` states no decision you did not

- A `seal()` call with no `decision`, `approver` or `verdict`, a confirmation included, now writes no `disposition` block and gets `action_type` `fyi`: add `verdict="executed"` (or your own decision) to keep the old record; with `disposition_authority` alone the call is refused.
