# Extension seam vectors

Vectors for the two extension points in [docs/EXTENSION-SEAM.md](../../docs/EXTENSION-SEAM.md). `cli/extension_seam_test.go` reads every file here and refuses a file with an unknown prefix.

| Prefix | Meaning |
|---|---|
| `before-answer-` | the sealed `check-answer/v0` payload of a conforming check plugin's answer: a real run's payload with the run's digests replaced by `sha256:` placeholders. The test compares member names, not values. |
| `after-request-` | a `capsule-seal-request/v1` file an after-work plugin hands to `capsulectl publish`. It must parse and seal; its `chain.parent_capsule_id` names the record it is about. |
| `invalid-after-request-` | a request `publish` refuses: wrong `spec_version`, a member the format does not have, a floating-point number in the payload, or a chain with no parent. |
