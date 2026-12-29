### Added

- `capsulectl/cli`: `FailureOf` returns a command failure as the typed
  `Failure` and its member types, the members of `FailureResult`'s map.
- `capsulectl/cli`: `PresentationModule.Document` is the module's manifest as a
  typed `PresentationManifest` and its member types.

### Changed

- `capsulectl/cli`: ATIF import, hook records, doctor, profile retire,
  presentation loading, failure results and the HTTP ask manifest build and read their JSON as Go types. Printed and
  recorded bytes are unchanged, and no exported signature changed.
