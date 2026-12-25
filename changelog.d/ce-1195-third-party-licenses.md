### Added (capsulectl): releases publish a third-party license file

A capsulectl release now also publishes `THIRD_PARTY_LICENSES.txt`, listed in `SHA256SUMS`: the license and notice texts of the Go standard library, every linked module and vendored schema. The release fails when a linked module has no license text. ([#1195](https://github.com/action-state-group/capsule-evidence/issues/1195))
