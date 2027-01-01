### Changed (capsulectl): `verify --bundle` says in its `say` line when a log's key is missing

- When no key named for the log checks a file's ML-DSA checkpoint, `say` was "I couldn't check this file here. Not checked here: record-keys/v1, …", which named a part that was not the reason. It now says that no key it was given checks the log, and to get that log's key from the sender, not from the file. If a record's signature needs its signer's key too, it says so. The verdict, the exit code and the `error` are as before. ([#1707](https://github.com/action-state-group/capsule-evidence/issues/1707))
- `say` no longer lists `record-keys/v1` or `parent-log-witness/v1` as not checked: capsulectl reads both itself. `extensions` in the report lists them as before.
