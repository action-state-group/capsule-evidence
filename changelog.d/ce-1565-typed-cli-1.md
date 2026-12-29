### Added

- `capsulectl/cli`: `FailureOf` returns a command failure as the typed
  `Failure`, the members of `FailureResult`'s map.
- `capsulectl/cli`: `PresentationModule.Document` is the module's manifest as a
  typed `PresentationManifest`.

### Changed

- `capsulectl/cli`: ATIF import, hook records, doctor, profile retire and
  presentation loading build and read their JSON as Go types. Printed and
  recorded bytes are unchanged, and no exported signature changed.
