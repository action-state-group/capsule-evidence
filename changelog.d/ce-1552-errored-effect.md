### Changed

- Sealing a record with verdict `errored` and no effect is refused, with a message that names `effect`: an errored action may have done something, and nothing is filled in. Python (`seal`, `build_capsule`, `produce.build`), Go (`Build`), TypeScript (`build`) and Rust (`produce::build`).
