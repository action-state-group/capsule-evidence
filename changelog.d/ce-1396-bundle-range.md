### Changed (python): `bundle --record` of the newest record is checkable without `--interval-from`

A scoped `bundle` with `--closure-depth` 0 or unset now adds the range proof itself when one can be built and carries no record beyond the selection (no range can cover a checkpoint stamp or a repeated leaf). Otherwise it writes what it wrote before and names, where a wider range can be built, the `--interval-from` that would add one, and how many other records that discloses. ([#1396](https://github.com/action-state-group/capsule-evidence/issues/1396))
