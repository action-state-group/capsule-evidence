### Changed: records that declare `digest_alg`
- Breaking: in Python, verification and id computation now refuse a record that declares `digest_alg`, also when it says `SHA-256`; earlier releases computed a SHA-256 id for it. A SHA-256 record leaves the member out. TypeScript already refused such a record. A record with a SHA-384 id is accepted by the Go verifier only.
