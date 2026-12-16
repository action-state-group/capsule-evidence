### Changed (python-store): admit agent-action-capsule 0.24

`capsule-evidence-store` now accepts `agent-action-capsule>=0.21.0,<0.25`, so the Shelf storage interlock, which installs agent-action-capsule from its main head (0.24.0), resolves again. The store's tests pass against AAC 0.24.0. ([#936](https://github.com/action-state-group/capsule-evidence/issues/936))
