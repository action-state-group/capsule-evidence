### Fixed (capsulectl): `verify --profile` does not call a record changed when its ML-DSA signature was not checked

A record signed under an ML-DSA key the profile does not list read "Changed". The line now says the record was not checked. Findings and the exit code are unchanged. ([#1340](https://github.com/action-state-group/capsule-evidence/issues/1340))
