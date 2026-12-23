### Fixed (store): a listed checkpoint may have the size of the one before it, in Python and Rust

A producer with no new entries meets its cadence with a checkpoint whose `log_size` equals its `prev_size` (CLL -02). History cards and checkpoint ranges now list such a checkpoint, with a consistency proof, and accept it when reading. It must name the checkpoint before it in `prev_size` and commit to the same entries; a smaller one, or one of the same size over other entries, stays refused. ([#1111](https://github.com/action-state-group/capsule-evidence/issues/1111))
