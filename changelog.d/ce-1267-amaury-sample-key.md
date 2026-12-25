### Fixed (examples): the amaury receipt pack verifies again

The sample ledger's signed records use ML-DSA, whose public key a record does not carry, so the documented command reported `0/2 VALID`. `generate.py` now signs with a key made for the run and writes its public half beside the sample, and the README passes it with `--public-key-file`. ([#1267](https://github.com/action-state-group/capsule-evidence/issues/1267))
