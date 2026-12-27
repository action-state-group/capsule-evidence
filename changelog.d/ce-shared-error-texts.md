### Changed: four error messages start in lower case

The Go, Python and Rust producers now say `producer envelope signer must use …`, `producer envelope signer does not match public key`, `producer envelope verification failed: …` and `capsule ID must be 64 lowercase hexadecimal characters` (each where that port has the message); the OpenTelemetry Collector exporter's copy changes with them. No record, vector or signed value changes. `staticcheck` now runs with its default checks in `go/` and `go/otelcollector/`. ([#1354](https://github.com/action-state-group/capsule-evidence/issues/1354))
