### Changed (python, capsulectl): a pass that leaves something open says so (#1492, #1497)

- `verify --bundle --json` and `capsulectl verify --bundle` name, in a new member `not_independently_verified`, the checks that pass but rest on a checkpoint in the earlier form. The member is present only when there is one. `verdict`, `proven`, `status`, `findings` and the exit code are unchanged.
- `verify --store` says, on the line of an `errored` record that states no effect, that whether the action took effect is not known. `verify --bundle --json` adds `errored_effect_unknown` to that record's `messages`. Verdicts and exit codes are unchanged.
