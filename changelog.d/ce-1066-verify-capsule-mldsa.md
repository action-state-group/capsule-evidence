### Added (rust): `verify_capsule` takes ML-DSA-65 and ML-DSA-87 public keys

The `verify_capsule` binary's public key file may now be an ML-DSA-65 or ML-DSA-87 SPKI PEM (RFC 9881) as well as an Ed25519 one, so a statement signed with either ML-DSA algorithm verifies offline, and a flat ledger directory holding that producer's ML-DSA lines opens under the same key. Ed25519 output is unchanged. `keys::load_public_key_pem` and `keys::ml_dsa_public_key_pem` read and write the keys. ([#1066](https://github.com/action-state-group/capsule-evidence/issues/1066))
