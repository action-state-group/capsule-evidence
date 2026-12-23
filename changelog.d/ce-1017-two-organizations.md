### Added (examples): two organizations record, ask, verify and show with capsulectl alone

`examples/two-organizations/` runs a booking between two organizations, each with its own keys: each records it, asks the other for its record over HTTP, verifies the answer and checks that both recorded the same booking. No payment, wallet or plugin. It moves here from [cross-org-agents-hello-world](https://github.com/action-state-group/cross-org-agents-hello-world) without its x402 hops. ([#1017](https://github.com/action-state-group/capsule-evidence/issues/1017))
