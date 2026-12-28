### Fixed (go): an artifact index lists a record that already holds a lone surrogate escape

The stores' writes refuse a lone surrogate escape, but a store may already hold one, and `Get` reads it as U+FFFD. `InitIndex`, `Reindex` and the indexed JSONL store left that record out of `Find` without saying so; they now list it under the values `Get` reads. A SQL store whose index was already built over such a record needs `Reindex` to list it. ([#1185](https://github.com/action-state-group/capsule-evidence/issues/1185))
