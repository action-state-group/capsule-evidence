### Changed (Rust, TypeScript): the effect states its class, or that it is not known

- **Break:** Rust `capsule::seal` and `capsule::seal_body` write the effect's `irreversibility_class`. `CapsuleInput` has a new field for it, `effect_irreversibility_class`, and an empty one is refused: only the caller knows whether its action can be undone. These calls sealed records without the member before; records already written verify as before.

  Before: `CapsuleInput { effect_type: "write_order".into(), .. }`

  After: `CapsuleInput { effect_type: "write_order".into(), effect_irreversibility_class: Some("one_way_recoverable".into()), .. }`
- **Break:** Rust `capsule::finish_seal` and the `seal_local_record` calls refuse an `effect` member without a non-empty `irreversibility_class`.
- **Break:** the same Rust calls, and every TypeScript call that builds a Capsule from an `effect` (`build`, `received`, `carry`, `buildComposition`, `seal`) when it is made without type checking, refuse an effect status other than `planned`, `dispatched`, `confirmed`, `failed` or `reverted`. Rust `produce::build`, Go and Python refuse it already.
- A caller that does not know the class says so: `None` in Rust's `CapsuleInput`, null in a local record's or finished body's `effect`, `null` in TypeScript. The record is then sealed without `irreversibility_class`, which a reader takes as "not stated". Leaving the member out is refused.
- **Break:** Rust `produce::Effect::irreversibility_class` is an `Option<String>`. `None` says that you do not know the class; the Capsule is then sealed without it. An empty class, also one left out through `Effect::default()`, is still refused.

  Before: `Effect { irreversibility_class: "two_way".into(), .. }`

  After: `Effect { irreversibility_class: Some("two_way".into()), .. }`
