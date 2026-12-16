### Changed (python): `ledger view` and `ledger show` print a record whose fields were retyped, with its failure line

A changed ledger line whose `effect`, `disposition`, `chain`, `model_attestation`, `action_id`, `operator` or `developer` holds another type no longer stops either command with `AttributeError`; the record is printed with the same "this record fails verification" line as any other changed record. ([#835](https://github.com/action-state-group/capsule-evidence/issues/835))

### Added (go/artifact): `artifact.ErrKeyUnresolvable` names an ML-DSA record whose stored producer key was purged

A store opened with `artifact.ResolveStoredKeys()` now reports `artifact.ErrKeyUnresolvable` ("no key to check this signature with") from `Get` of an ML-DSA record whose stored `producer_public_key` was purged, when the caller supplies no key. It also matches `artifact.ErrInvalid`, so existing checks keep working; a reader that grades "could not check" apart from "does not verify" tests it first. A wrong stored key stays `artifact.ErrInvalid` alone. `artifacttest.RunStoredKeys` runs the case against every backend. ([#881](https://github.com/action-state-group/capsule-evidence/issues/881))

### Changed (python): the PostgreSQL SQL ledger takes the log's session from `PostgresStore.session()`; the package declares its licence as an SPDX expression

The ledger no longer reads a private attribute of the log's store, and `python/pyproject.toml` uses `license = "Apache-2.0"` with `setuptools>=77.0.3`, as `python-store` does. ([#712](https://github.com/action-state-group/capsule-evidence/issues/712), [#550](https://github.com/action-state-group/capsule-evidence/issues/550))

### Changed (docs): the README no longer says a witness confirms a log was not rewritten

A witness's stamp shows that a checkpoint, and the records it commits to in their order, existed by the stamp's time; the README and `docs/checkpoint.md` now say that and point to the check that catches a deleted or reordered record. ([#852](https://github.com/action-state-group/capsule-evidence/issues/852))

### Added (go/store, rust): `PolicyRecordProof.may_be_unservable` stops `policy_check` blaming a responder for refusing a record it never serves

A refusal `no_such_subject` for a record the responder signed and may never serve (it cites a pack the asker cannot show is not a conduct pack, or it is a request-answered, disclosure or policy record) was read as `MISMATCH`. When the asker sets the new optional member (`MayBeUnservable` in Go, `may_be_unservable` in Rust and in the evidence JSON), the result is `NOT_CHECKED`; without it nothing changes. A caller that does not set it, such as Mesh's `policy_check`, keeps the old result. ([#835](https://github.com/action-state-group/capsule-evidence/issues/835))
