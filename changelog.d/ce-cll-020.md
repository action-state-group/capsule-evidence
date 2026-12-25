### Changed (python, python-store, buzz adapter): `checkpointed-local-log` 0.20 is allowed

`capsule-evidence` and `capsule-evidence-store` require `checkpointed-local-log>=0.19.1,<0.21` (was `>=0.18.0,<0.20`). 0.20.0 writes a new SHA-256 log with the `mmr-profile-01` leaf unless the writer names one, so the witness log and the Buzz manifest log now name `cll-02`, the leaf they already wrote and read. An evidence book names its own: a log that has entries keeps its leaf, and a new one starts with `mmr-profile-01`.
