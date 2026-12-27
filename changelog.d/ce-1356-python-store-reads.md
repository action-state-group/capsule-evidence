<!-- changelog: python-store/CHANGELOG.md -->
### Fixed

- A checkpoint in the draft -01 claims form, which a log in the older format writes, is read by
  checkpointed-local-log's named read where the installed release has one. A release that refuses
  that form by default no longer makes the store refuse its own older-format checkpoints
  ([#1356](https://github.com/action-state-group/capsule-evidence/issues/1356)).
