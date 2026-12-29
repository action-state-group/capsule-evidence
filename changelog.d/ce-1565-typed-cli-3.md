### Added

- `capsulectl/cli`: typed forms beside the bundle check's map forms. `Bundle`
  has `PageGate`, `PageGateWith`, `PageGateWithKeys`, `ReportRowsShown`,
  `CheckpointClaim`, `Verdict` and `OlderReaderNotice`; `Verdict` returns a
  `BundleReport`, which marshals as the map `BundleVerdict` returns and has `UnmetClaims`.
  The map forms keep their signatures. (#1565)

### Changed

- `capsulectl/cli`: the check answer's and claim's payloads and the store
  verify result are Go types; their JSON bytes are unchanged. (#1565)
