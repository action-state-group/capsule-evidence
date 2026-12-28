### Changed (python, go/store, python-store, rust/capsule-emit-store, rust/capsule-emit): checkpoints are signed in the draft -04 claims form

**Read first.** A checkpoint written by this release reads `malformed` in `capsule-evidence` 0.24.0 and older, and in anything on a `checkpointed-local-log` older than Python 0.18, Go 0.10, Rust 0.12 or TypeScript 0.11. That is not a sign of tampering and the log is intact: the reader is older than the checkpoint. Update it to `capsule-evidence` 0.25.0 or newer. `pip show capsule-evidence checkpointed-local-log` says which versions a Python reader has.

Every checkpoint these writers cut is now in the claims form of `draft-mih-scitt-checkpointed-local-log-04`, also on a log in the older format, whose leaves stay as they are. On such a file, a current verifier shows coverage and each record's place in the log as plain passes instead of `EARLIER FORM`. Checkpoints already signed in the draft -01 form stay readable. ([#1356](https://github.com/action-state-group/capsule-evidence/issues/1356))

**Behaviour change for Evidence Requests.** A requester now accepts a checkpoint-history answer from a log in the older format when every checkpoint in it is in the -04 form. A history that still holds a -01 checkpoint fails as before, an answer about one record of such a log fails as before, and these stores still refuse to answer from such a log.

**Do not go back past the previous release** (Python 0.28.0, python-store 0.0.13, crates `capsule-evidence` 0.0.22 and `capsule-evidence-store` 0.0.8). An older writer goes back to the -01 form, and the file store of `capsule-evidence-store` 0.0.7 refuses to open an older-format log whose latest checkpoint is in the -04 form.

`capsulectl --log cll` still signs the -01 form.
