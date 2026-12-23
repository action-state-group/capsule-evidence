### Fixed: TypeScript refuses a byte order mark, as Go, Python and Rust do

`decodePayload`, `verifyCapsule` and a record's bound content no longer read JSON bytes that start with a byte order mark. The new [JSON reading rules](docs/json-rules.md) page states this and the nesting limit. ([#1031](https://github.com/action-state-group/capsule-evidence/issues/1031))

### Changed: Python no longer seals `1.0` read from JSON text

A number that `decode_payload` or `decode_strict_json` read with a fraction or an exponent (`1.0`, `1e0`) is now refused by `digest_json` and `produce.seal`, as Go, Rust and TypeScript refuse it; before, a whole one digested as the integer. A native `1.0` value still digests as `1`, and records already sealed keep verifying. ([#1031](https://github.com/action-state-group/capsule-evidence/issues/1031))

### Fixed: the Rust artifact crate reads JSON nested 128 levels

`decode_strict_json` of `capsule-evidence-artifact`, which reads a record and its bound content, refused the 128th level, one short of the other packages. ([#1031](https://github.com/action-state-group/capsule-evidence/issues/1031))
