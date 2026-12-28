### Changed (python): a failed check on an MCP tool stops the call

**Breaking.** The checks given as `@emitter.tool(constraints=[...])` of the MCP adapter now run before the tool. When one fails or raises, the tool is not called. Up to 0.28.0 the tool ran first and the checks followed, so a limit set there did not stop a payment ([security notice](https://github.com/action-state-group/capsule-evidence/security/advisories/GHSA-7crv-35cq-q5gm), [#1463](https://github.com/action-state-group/capsule-evidence/issues/1463)).

- **The record:** a stopped call is sealed as `blocked`, `decision` `reject`, effect `planned`, with the failed check in `gate_checks`. It is sealed before `on_block` runs and before `GateBlockedError` is raised. If it cannot be sealed, that is a warning, and the call stays stopped.
- **With `on_block`:** the caller now gets `GateBlockedError` too, after the callback. Before, it got the tool's result; now there is none. Code that relied on `on_block` to go on has to catch the error.
- **Checks that need the tool's result:** a check gets `None` as the output. Move such a check to `gate_and_emit(..., ran=True)` after the tool.
- **Reads:** the checks also run for a tool with `action_type="fyi"` under `seal_reads=False`, which skipped them. A refusal is recorded; a call that passes is not.
- **Arguments:** a check also sees the members of a `**` parameter by name.
- **`AmountUnderCap`** refuses inputs without an `amount`, in `gate_and_emit` too. Before, it read a missing amount as 0 and passed, also when the amount was nested in another input. A tool that takes its amount nested or under another name now needs its own check.
