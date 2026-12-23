### Changed (capsulectl): a `--log store` write no longer costs in proportion to the store's size

A `--log store` profile's journals gain derived, deletable indexes, built by the first write after the upgrade by reading the whole store once. A normal write no longer re-checks old records; the new `capsulectl store verify` checks every record, log position and original, changes nothing and names the first failure. ([#1105](https://github.com/action-state-group/capsule-evidence/issues/1105))

### Fixed (capsulectl): `go install ...@vX.Y.Z` reports the version it installed

A capsulectl installed with `go install` reported `0.1.0-dev`, so `plugin install` did not check plugin versions against it. It now reports the module's version; a checkout build is unchanged. ([#1110](https://github.com/action-state-group/capsule-evidence/issues/1110))
