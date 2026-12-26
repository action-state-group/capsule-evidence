### Fixed

- Store (Go, Python, Rust): a request whose `profile` is the empty string is no
  longer told that it names no profile. It gets the detail any unsupported
  identifier gets; on a book on an older log, only the older-log detail. Only the
  unsigned `detail` text changes. (#1313)

### Changed

- `go/` and `capsulectl/` require `agent-action-capsule/go` v0.37.0.
