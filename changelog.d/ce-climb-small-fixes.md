### Fixed (python): what a first-time user is told

- `bundle` on a log with no checkpoint says how to cut one. ([#1286](https://github.com/action-state-group/capsule-evidence/issues/1286))
- A signed checkpoint that was not checked is no longer reported as absent. ([#1384](https://github.com/action-state-group/capsule-evidence/issues/1384))
- A damaged ledger error names the record. ([#1385](https://github.com/action-state-group/capsule-evidence/issues/1385))
- The witnessing notice names the log id, the key id and, for ML-DSA, the public key. ([#1386](https://github.com/action-state-group/capsule-evidence/issues/1386))
- The adapters take `witness=False`. ([#1387](https://github.com/action-state-group/capsule-evidence/issues/1387))
