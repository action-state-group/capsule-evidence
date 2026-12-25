### Fixed (python): a refused float names its field, and `BilateralHandshake` says what to pass

`seal()` now names the path of a refused float (`a float at 'lines[1].price'`) and says to send a decimal string. `BilateralHandshake()` without `verify_fn` still raises `TypeError`, now saying what a verifier is. ([#1280](https://github.com/action-state-group/capsule-evidence/issues/1280))
