# Test data

`aac/` holds files copied byte for byte from agent-action-capsule at main
`723245d1dd0735b9ca927d7e9e6fa1e1a60abace`:

| Here | There |
|---|---|
| `aac/proofs/*.proofs.json`, `aac/witness-policy.json`, `aac/capsules/*.json` | `vectors/ucp-extension/` (the same paths) |
| `aac/business-profile.json` | `schemas/examples/ucp-extension/business-profile.json` |

`aac/SHA256SUMS` lists them; `TestVectorsPinned` checks it. They are kept apart
from `go/store/adapter/ucp/testdata/ucp-extension` on purpose: that set is
pinned to an older agent-action-capsule commit that predates the neutral record
names, and moving it is another change.
