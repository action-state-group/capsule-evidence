### Changed

- **Break:** a record with verdict `errored` and no effect is now refused, in Python (`seal`, `build_capsule`, `produce.build`), Go (`Build`), TypeScript (`build`) and Rust (`produce::build`). Nothing is filled in. `seal` also refuses an errored effect with no `status`. Records already written read as before.

  Before: `seal(payload, verdict="errored")`

  After: `seal(payload, verdict="errored", effect={"status": "dispatched"})`

  The other calls take the action's own `type` and irreversibility class with `status="dispatched"` and `effect_attestation="runtime_claimed"`; each refusal message shows the call.
