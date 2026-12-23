### Added: `verify` says what failed in a form an agent can read

When `capsule-evidence verify` exits non-zero it now prints one `capsule-cli-result/v1` failure object on stdout, as `capsulectl` does: the last line, or, with `--json`, added to the JSON it already prints. Exit codes and the text are unchanged. It is `retryable`, naming the same command, only for a ledger that cannot be opened or is locked. A script that expected an empty stdout on failure now finds the object there. ([#1155](https://github.com/action-state-group/capsule-evidence/issues/1155))
