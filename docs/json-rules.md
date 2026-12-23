# JSON reading rules

How the Python, TypeScript, Go and Rust packages read the JSON text of a
Capsule, a payload and a record's bound content. The strict decoders and RFC
8785 canonicalization are
[agent-action-capsule](https://github.com/action-state-group/agent-action-capsule)'s.

## Encoding

JSON text is UTF-8 with no byte order mark. All four refuse text that starts
with the bytes `EF BB BF`.

## Numbers

A number written with a fraction or an exponent (`1.0`, `1e0`) is not sealed or
digested from JSON text, in any of the four, even when its value is whole. Read
text with the package's decoder (`decodePayload`, `decode_payload`,
`DecodePayload`): a general-purpose parser such as Python's `json.loads` can
lose how the number was written.

A native value is not JSON text. A whole Go, Rust or Python floating-point
value digests as that integer (`1.0` as `1`), as does a TypeScript number that
is a safe integer. Python's top-level `seal()` refuses every float; the
functions of `capsule_evidence.produce` take a whole one.

## Nesting

Sealing, digesting and verifying accept objects and arrays nested up to 128
levels (`[]` is one level, `[[]]` two) and refuse anything deeper.

The bare decoders differ, and that is allowed: Rust's and TypeScript's refuse
level 129 while decoding; Go's `DecodePayload` and Python's `decode_payload`
decode more than 128 levels and leave the refusal to the seal or verify step.
