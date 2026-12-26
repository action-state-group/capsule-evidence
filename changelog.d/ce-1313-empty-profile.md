### Fixed

- Store (Python, Rust; Go for a book on an older log): a request whose `profile`
  is the empty string is no longer told that it names no profile. It gets the
  detail any unsupported identifier gets. Only the unsigned `detail` text
  changes. (#1313)
