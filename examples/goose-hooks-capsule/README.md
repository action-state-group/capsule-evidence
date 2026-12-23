# goose hooks example

`capsule-hooks/` is a goose plugin that records the agent's tool calls in a `capsulectl`
profile's log. Setup, what it records and what it cannot see:
[docs/adapters/goose-hooks.md](../../docs/adapters/goose-hooks.md).

| File | What it is |
|---|---|
| `capsule-hooks/plugin.json` | the plugin's name and version |
| `capsule-hooks/hooks/hooks.json` | the goose events it listens to, the profile name and the failure setting |
| `capsule-hooks/host.json` | what the members and events of goose's hook messages mean, for `capsulectl hook` |
| `capsule-hooks/record.sh` | runs `capsulectl hook`, and keeps a failed recorder from denying the call |

[TRANSCRIPT.md](TRANSCRIPT.md) is a real goose v1.64.0 run with a scripted model: a built-in
shell call, a call to a second extension, a denied call and a failed one.

The plugin's tests are in `capsulectl/cli/hook_test.go`. They run the command in
`hooks.json` with messages in goose v1.64.0's format; goose itself is not part of them.
