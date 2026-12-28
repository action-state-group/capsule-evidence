### Changed (capsulectl, breaking): `verify --profile` exits 3, not 1, for a record it could not check

A record signed under an ML-DSA key the profile does not list was reported in `failed` with exit 1, like a changed record. It is now in `could_not_check`, and the command exits 3 when nothing failed. The `check`, `reason` and the "Not checked: …" line are the same. Any real failure beside it still exits 1 under its own line.

Who sees a change: a script that reads exit 1, or `failed`, for such a record now gets exit 3 and `could_not_check`. Logs without ML-DSA signatures are not affected. ([#1349](https://github.com/action-state-group/capsule-evidence/issues/1349))
