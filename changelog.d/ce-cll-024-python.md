### Changed (python, python-store): `checkpointed-local-log` 0.24 is allowed

`capsule-evidence` and `capsule-evidence-store` accept `checkpointed-local-log` up to 0.24.x. The new release refuses more than 0.23 did; nothing in these packages changes for it. pip installs it only together with `agent-action-capsule` 0.29.0 or newer, because 0.28.0 itself asks for a version below 0.24. ([#1420](https://github.com/action-state-group/capsule-evidence/issues/1420))
