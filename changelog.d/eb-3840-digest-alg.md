### Changed: records that declare `digest_alg`
- Breaking: verification and id computation now refuse a record that declares `digest_alg`, also when it says `SHA-256`; earlier releases computed an id for it. A SHA-256 record leaves the member out.
