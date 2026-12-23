### Added (go/store): indexed journals, so that a write does not cost in proportion to the store's size

`OpenIndexedFileStore`, `OpenCLLIndexed`, `OpenOriginalsFileIndexed` and `artifact/jsonl.NewIndexed` keep a derived, deletable index beside each journal; the journals are unchanged. A book opened on them appends and looks up one record without reading its history, which it loads and checks the first time it answers from it. A normal open no longer re-checks old records; the new `Verify` checks them all and changes nothing. The first open of an existing store builds the indexes by reading it once: about 8 seconds for 17,000 records on a laptop, so it is not a hang. The `capsulectl` release that adopts this follows. ([#1105](https://github.com/action-state-group/capsule-evidence/issues/1105))

### Fixed (Go): doctor asks the checkpoint form the node advertises

When a disclosure pack answers `checkpoint_range` to a stranger and not `checkpoints`, `Book.Doctor`'s probe now asks `checkpoint_range` [0, 0] and verifies the range, instead of reporting the probe off. ([#1115](https://github.com/action-state-group/capsule-evidence/issues/1115))
