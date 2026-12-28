### Fixed (go): a mismatched `key_id` is kept, and lone surrogates are refused at the boundaries

- `sqlledger.RecordFromLine` no longer drops a `key_id` that is not the envelope's: the line is held as an
  `entry`, as written, as the Python writer holds it, when its Ed25519 envelope verifies, and is refused
  otherwise (#1243).
- The store refuses a lone surrogate escape, which it read as U+FFFD, in a bundle it builds or verifies, a
  record header received, a witness receipt and a field opening. A book that already holds such a record
  still opens (#1185).
