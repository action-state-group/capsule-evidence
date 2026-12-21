### Changed (capsulectl): a failure that names a local command offers it in `available_actions`

When a `capsulectl` failure's `error` names a local command, the `capsule-cli-result/v1` failure object now lists it in `available_actions` as `{"action": "<command>"}`, where the command is `profile list`, `plugin ls`, `store init` or `help`. Only the commands the message itself names are offered, and a failure that names none keeps the empty list. The `error` text, `error_class` and exit codes are unchanged. ([#1042](https://github.com/action-state-group/capsule-evidence/issues/1042))
