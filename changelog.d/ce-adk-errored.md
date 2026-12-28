### Fixed (python): an ADK tool call that raised is recorded as `errored`

`ADKCapsuleEmitter.emit_errored` sealed a tool that raised as `executed` with no effect, so the record read like a successful call. It now seals `errored` with an effect of status `failed`: the effect declared for the tool, or else one typed by the tool's name. Records already sealed keep the old form. A reader that looked for a raise by its `executed` verdict and error-shaped output should look for `errored`. ([#1447](https://github.com/action-state-group/capsule-evidence/issues/1447))
