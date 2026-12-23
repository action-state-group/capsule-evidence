### Changed (adapters): the Dapr and Buzz adapters carry capsule-evidence names

The Buzz adapter's distribution is `capsule-evidence-buzz`, imported as `capsule_evidence_buzz`, with the commands `capsule-evidence-buzz-export` and `capsule-evidence-buzz-log`. The Dapr adapter's command is `cmd/capsule-evidence-dapr`. Both were named `capsule-emit-*` before, and no release was made under those names. ([#926](https://github.com/action-state-group/capsule-evidence/issues/926))
