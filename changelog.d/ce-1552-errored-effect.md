### Changed

- **Break:** a record with verdict `errored` and no effect, or a `planned` or `confirmed` effect (draft -07 5.5.2 pairs `errored` with `dispatched_unconfirmed`, which neither derives), is now refused, in Python (`seal`, `build_capsule`, `produce.build`), Go (`Build`), TypeScript (`build`) and Rust (`produce::build`). Nothing is filled in. `seal` also refuses an errored effect with no `status`. An `errored` record may state `dispatched`, `failed` or `reverted`. Records already written read as before.

  Before: `seal(payload, verdict="errored")`

  After: `seal(payload, verdict="errored", effect={"status": "dispatched"})`

  The other calls take the action's own `type` and irreversibility class with `status="dispatched"` and `effect_attestation="runtime_claimed"`; each refusal message shows the call.
- Rust: `assurance.effect_mode` of an `errored` record sealed by `seal_local_record_with_options` (and the calls that pass `verdict_class` to it) now follows the effect member, `dispatched_unconfirmed` for a `dispatched` one; it was always `not_applicable`. Only new `errored` records change; records already written verify unchanged.
