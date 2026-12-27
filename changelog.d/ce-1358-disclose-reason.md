### Fixed (capsulectl): `bundle` and `disclose` say why an unlisted ML-DSA signature stops them

For a record signed under an ML-DSA key the profile does not list, both printed only "operation failed". They now say the signature's key was not resolved and name the command that adds it, and exit 3 (not checked) instead of 1. Nothing is written or recorded, as before. ([#1358](https://github.com/action-state-group/capsule-evidence/issues/1358))
