### Fixed

- Store (Go, Python, Rust): a request whose `profile` is the empty string is no
  longer told that it names no profile. It gets the detail any unsupported
  identifier gets; on a book on an older log, only the older-log detail. Only the
  unsigned `detail` text changes. (#1313)

### Changed

- `go/` and `capsulectl/` require `agent-action-capsule/go` v0.37.0. With it, an
  empty `profile` is refused like any unsupported identifier wherever a request
  is read, and an Evidence Result whose reconcile claim states a sufficiency its
  own tallies do not give fails validation. The release binaries of
  `capsulectl` still answer through the `go/` release they pin.
