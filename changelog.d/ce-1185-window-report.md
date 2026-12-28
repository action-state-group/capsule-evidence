### Fixed (go): `RecordWindowChain` refuses a lone surrogate escape and a repeated member name

A window chain whose carried receipt holds a lone UTF-16 surrogate escape such as `"\ud800"` was sealed with U+FFFD in its place; it is now refused, as is a receipt with a repeated member name, of which only the last value was sealed. A book that already holds such a record still opens. ([#1185](https://github.com/action-state-group/capsule-evidence/issues/1185))
