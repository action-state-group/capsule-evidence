### Changed: the store's bundle check names unsigned and unchecked records

`VerifyBundle` (Go), `verify_bundle` (Rust) and `read_bundle` (Python store) accept a record with no signature, or one whose key nothing resolves, and reported nothing. `findings` now holds `producer_signature_unclaimed:<capsule_id>` or `producer_signature_unchecked:<capsule_id>` for each. The verdict does not change. ([#1209](https://github.com/action-state-group/capsule-evidence/issues/1209))
