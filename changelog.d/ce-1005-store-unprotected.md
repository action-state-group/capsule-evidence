### Fixed (python-store): `read_checkpoint` reads the unsigned unprotected header as sent, as checkpointed-local-log Go v0.10.0 does

A `crit`, a repeated `kid` or a text `iv` in the unprotected header no longer refuses a checkpoint: nothing in that header is signed or read, and only the map key rule (integer or text keys at any depth) applies there. A protected `iv` or `partial iv` on its own is now refused, as Go does. ([#1005](https://github.com/action-state-group/capsule-evidence/issues/1005))
