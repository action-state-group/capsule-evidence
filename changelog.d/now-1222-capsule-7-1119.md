### Fixed (store): a shelf keeps each of two checkpoints of one root and size, in Python and Rust

A producer with no new entries signs another checkpoint of the same size (CLL -02). The shelf stored only the first, so after a reload later checkpoints moved to other positions. It now keeps each one whose signed content (protected header and claims) differs; existing shelves are not rewritten. Go does not do this yet: a Go writer on a shared shelf still drops the second. ([#1119](https://github.com/action-state-group/capsule-evidence/issues/1119))
