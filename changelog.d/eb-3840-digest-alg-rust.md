### Changed: records that declare `digest_alg` (Rust)
- Breaking: `capsule-evidence` and `capsule-evidence-store` now refuse a record that declares `digest_alg`; a SHA-256 record leaves the member out. Each crate's `JcsError` gains the variant `UnsupportedDigestAlg`.
