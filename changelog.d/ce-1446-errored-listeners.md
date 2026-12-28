### Fixed (python): a failed CrewAI crew or LangChain chain is recorded with its effect

Both listeners sealed the failure of a whole run as `errored` with no `effect`. The draft reads that as "nothing was dispatched" and does not allow it, and `agent-action-capsule` 0.29.0 fails such a record. The record now carries an effect with status `failed`, as the listeners' tool-error records do. Upgrade before `agent-action-capsule` 0.29.0. ([#1446](https://github.com/action-state-group/capsule-evidence/issues/1446))
