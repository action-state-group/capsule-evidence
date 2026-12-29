### Added

- `capsulectl/cli`: typed forms beside the functions that take or return a map:
  `Bundle` (`BundleOf`) with methods, `Capsule` (`CapsuleOf`),
  `DisclosureView` (`DisclosureViewOf`, `DisclosureViewOfLeaves`),
  `DisclosedRecord`, and `PageOf` for `BundleExtension.Page`.

### Changed

- `capsulectl/cli`: `countersign request`, bundling and `disclose` read
  record headers, capsules and disclosure records as Go types. Verdicts and
  written, sealed and sent bytes are unchanged, and no exported signature changed.
