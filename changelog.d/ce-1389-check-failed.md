### Fixed (python): `verify --bundle` says why a check failed

The closing result carries a sentence for a changed file, a missing or wrong key, and an unreadable file, with the finding codes; a check that ran is `status: INVALID`, not a fault. ([#1389](https://github.com/action-state-group/capsule-evidence/issues/1389))
