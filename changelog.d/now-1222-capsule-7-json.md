### Fixed: TypeScript refuses a byte order mark, as Go, Python and Rust do

`decodePayload`, `verifyCapsule` and a record's bound content no longer read JSON bytes that start with a byte order mark. The new [JSON reading rules](docs/json-rules.md) page states this and the nesting limit. ([#1031](https://github.com/action-state-group/capsule-evidence/issues/1031))
