### Added (go/store): indexed journals, so that a write does not cost in proportion to the store's size

`OpenIndexedFileStore`, `OpenCLLIndexed`, `OpenOriginalsFileIndexed` and `artifact/jsonl.NewIndexed` keep a derived, deletable index beside each journal; the journals are unchanged. A book opened on them appends and looks up one record without reading its history, which it loads and checks the first time it answers from it. A normal open no longer re-checks old records; the new `Verify` checks them all and changes nothing. The first open of an existing store builds the indexes by reading it once: about 8 seconds for 17,000 records on a laptop, so it is not a hang. The `capsulectl` release that adopts this follows. ([#1105](https://github.com/action-state-group/capsule-evidence/issues/1105))

### Fixed (Go): doctor asks the checkpoint form the node advertises

When a disclosure pack answers `checkpoint_range` to a stranger and not `checkpoints`, `Book.Doctor`'s probe now asks `checkpoint_range` [0, 0] and verifies the range, instead of reporting the probe off. ([#1115](https://github.com/action-state-group/capsule-evidence/issues/1115))

### Changed (Go): history cards and checkpoint lists take two checkpoints of one size

A producer with no new entries signs another checkpoint of the same size and root (CLL -02, Required Constraints 1). `go/store` builders now list both, the second with the consistency proof from that size to itself, and never list one signed checkpoint twice; readers accept the step when the second names the first's size and root as the ones before it and signs other content, with no time order required. The readers of history_card/1, checkpoint ranges and plain lists refuse one signed checkpoint listed twice. The `history_card/2` reader refuses a repeat only when it directly follows the same checkpoint (agent-action-capsule#1089). ([#1111](https://github.com/action-state-group/capsule-evidence/issues/1111))

### Fixed (Go): a shelf keeps both of two checkpoints of one size

The file, indexed and SQLite stores kept one checkpoint per `root:size`, so the second was lost. They now deduplicate by what the checkpoint signs. A SQLite shelf keeps its schema and rows; a further checkpoint of a `root:size` is filed as `root:size:<sha256 of its signed content>`. ([#1119](https://github.com/action-state-group/capsule-evidence/issues/1119))
