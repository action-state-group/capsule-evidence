### Fixed (go/store): `BookEvidence` reports a row error instead of returning partial evidence

`Cadence.BookEvidence` did not check the error that ended its read of a book's shelf facts, so a failed read returned evidence with some or all facts missing and no error. It now returns that error. ([#1289](https://github.com/action-state-group/capsule-evidence/issues/1289))
