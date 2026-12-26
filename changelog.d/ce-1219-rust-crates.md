### Changed (Rust): the crates require the published log and Capsule crates

`capsule-evidence`, `capsule-evidence-artifact` and `capsule-evidence-store` require `checkpointed-local-log` 0.14.1 and `agent-action-capsule` 0.23.0, and `capsule-evidence-store` requires `evidence-request` 0.13.0. The workspace took them from Git commits before, so the crates could not be released. ([#1219](https://github.com/action-state-group/capsule-evidence/issues/1219))
