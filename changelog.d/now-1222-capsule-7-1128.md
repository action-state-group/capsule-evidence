### Fixed (store): the Python and Rust `history_card/2` readers refuse a repeated checkpoint anywhere

A `history_card/2` that listed one signed checkpoint twice, with another between them, was accepted. It is now refused as `checkpoint_not_successor`, as ER -05 §8.1.2 check 4 says. ([#1128](https://github.com/action-state-group/capsule-evidence/issues/1128))
