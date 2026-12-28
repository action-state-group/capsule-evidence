### Added (go/store): helpers that read a checkpoint in either claims form

`VerifyCheckpointSignature` and `ParseSignedCheckpoint` accept the draft -01 form as well as the draft -04 one. ([#1356](https://github.com/action-state-group/capsule-evidence/issues/1356))

### Changed (go/store, python, python-store, rust): a log that has a draft -04 checkpoint keeps that form

A log in the older format is still written in the -01 form, as before, until it holds a checkpoint in the -04 form; from then on it is written in -04, and its leaves stay as they are. The writers of this release never move a log there themselves. A named log of `capsule-emit`'s file ledger no longer chains from a checkpoint with no log id. ([#1400](https://github.com/action-state-group/capsule-evidence/issues/1400))
