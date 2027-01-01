### Added

- `go/store`: `BundleRequest.DiscloseRootOnly` carries the cited records with
  their proofs and keeps their headers and payloads closed, opening the root
  alone. What travels inside a record's capsule still travels (its `Members`,
  and a caller-sealed record's header, listed in `InlineHeaders`, or refused
  with `RefuseInlineHeaders`), as does a payload the root also commits to.
