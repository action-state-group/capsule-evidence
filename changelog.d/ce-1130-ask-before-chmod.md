### Changed (capsulectl): the refusal for a folder others can write says to ask first

For a folder outside `~/.local/lib/capsulectl` and `~/.config/capsule`, the plugin-discovery refusal now says the person should be asked before its permissions change, and addresses the `chmod` to them; the refusal for a folder another user owns says to ask first too. ([#1130](https://github.com/action-state-group/capsule-evidence/issues/1130))
