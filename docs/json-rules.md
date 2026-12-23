# JSON reading rules

How the Python, TypeScript, Go and Rust packages read the JSON text of a
Capsule, a payload and a record's bound content. The strict decoders and RFC
8785 canonicalization are
[agent-action-capsule](https://github.com/action-state-group/agent-action-capsule)'s.

## Encoding

JSON text is UTF-8 with no byte order mark. All four refuse text that starts
with the bytes `EF BB BF`.

## Nesting

Sealing, digesting and verifying accept objects and arrays nested up to 128
levels (`[]` is one level, `[[]]` two) and refuse anything deeper. A verifier
refuses a deeper Capsule before any other check.

The bare decoders differ, and that is allowed: Rust's and TypeScript's refuse
level 129 while decoding; Go's `DecodePayload` and Python's `decode_payload`
decode up to 1000 levels and leave the refusal to the seal or verify step.
