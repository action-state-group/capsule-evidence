### Changed (python): `bundle --record` of the newest record is checkable without `--interval-from`

A scoped `bundle` now adds the range proof itself when the range carries no record beyond the selection. Otherwise it writes what it wrote before and names the `--interval-from` that would add one, and how many other records that discloses. ([#1396](https://github.com/action-state-group/capsule-evidence/issues/1396))
