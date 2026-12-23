### Added (go): `httpsig`, the HTTP Message Signature that authenticates an evidence requester

`github.com/action-state-group/capsule-evidence/go/httpsig` signs and verifies a request under Evidence Request -04's requester authentication (RFC 9421 label `sig1`, Ed25519, `@method`, `@target-uri` and a SHA-256 `Content-Digest`), with the Structured Field parser the UCP adapter already used, now exported from here. `Verify` checks the signature and the digest; the time window and replay are the caller's. ([#1087](https://github.com/action-state-group/capsule-evidence/issues/1087))
