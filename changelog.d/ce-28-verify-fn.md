### Changed (python, breaking): `BilateralHandshake` requires `verify_fn`

It defaulted to `no_op_verifier`, which accepts every signature, so code that forgot to pass a verifier recorded bilateral handshakes whose signatures nothing had checked. Pass your verifier; tests can pass `no_op_verifier` explicitly. Reported by thisjody. ([#28](https://github.com/action-state-group/capsule-evidence/issues/28))
