### Changed (rust): the Rust crates depend on agent-action-capsule 0.18.0 and checkpointed-local-log 0.9

`capsule-evidence`, `capsule-evidence-artifact`, `capsule-evidence-store` and the unpublished interop crate move from agent-action-capsule 0.17.0 to 0.18.0, and from checkpointed-local-log 0.8 to 0.9 where they depend on it directly. A new `bundle_mldsa` test pins that a bundle whose checkpoint carries no `cose` is not reported fully verified by `verify_bundle` or `verify_bundle_with_keys`. ([#1030](https://github.com/action-state-group/capsule-evidence/issues/1030))
