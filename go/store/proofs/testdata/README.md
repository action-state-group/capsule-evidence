# Test data

`aac/` holds files copied byte for byte from agent-action-capsule at main
`9964193cd73773c709a6353ee01f4d5cf8ba7e37`:

| Here | There |
|---|---|
| `aac/proofs/*.proofs.json`, `aac/witness-policy.json`, `aac/capsules/*.json` | `vectors/ucp-extension/` (the same paths) |
| `aac/business-profile.json` | `schemas/examples/ucp-extension/business-profile.json` |

`aac/SHA256SUMS` lists them; `TestVectorsPinned` checks it. They are kept apart
from `go/store/adapter/ucp/testdata/ucp-extension` on purpose: that set is
pinned to an older agent-action-capsule commit that predates the neutral record
names, and moving it is another change.
