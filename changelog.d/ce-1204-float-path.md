### Changed (Go, Rust): a refused float names its field and what to do

A float in a digest-bearing value is still refused. The error now names the field's path (`float at $.score: ...`), from agent-action-capsule 0.35.1, and says to send a decimal value as a string. An unsafe integer's error names its path too. ([#1204](https://github.com/action-state-group/capsule-evidence/issues/1204))
