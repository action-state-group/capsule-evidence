### Added

- `capsulectl/cli`: `Bundle` and `BundleOf`, an Evidence Bundle with
  `AttachCountersignatures` and `VerifyCountersignatures` methods, beside the
  functions that take a map.

### Changed

- `capsulectl/cli`: `countersign request` reads record headers as Go types.
  Verdicts and sent bytes are unchanged, and no exported signature changed.
