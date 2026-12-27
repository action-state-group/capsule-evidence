### Changed (python, go/store, python-store, rust/capsule-emit-store, rust/capsule-emit): checkpoints are signed in the draft -04 claims form

Every checkpoint these writers cut is now in the claims form of `draft-mih-scitt-checkpointed-local-log-04`, also on a log in the older format, whose leaves stay as they are. On such a file, a current verifier shows coverage and each record's place in the log as plain passes instead of `EARLIER FORM`. Checkpoints already signed in the draft -01 form stay readable. ([#1356](https://github.com/action-state-group/capsule-evidence/issues/1356))

**Behaviour change for Evidence Requests.** A request for the checkpoint history of a log in the older format, answered under `evidence-interop/3`, now verifies, because its checkpoints are in the -04 form. A request for one record of such a log still fails.

**Do not go back past the previous release.** An older writer goes back to the -01 form, and the released Rust store refuses to open an older-format log whose latest checkpoint is in the -04 form.

`capsulectl --log cll` still signs the -01 form.
