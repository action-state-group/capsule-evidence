### Fixed (python-store): older-format checkpoints are read, and an older-version answer is not recorded as failed

- A checkpoint in the draft -01 claims form, which a log in the older format writes, is read by
  checkpointed-local-log's named read where the installed release has one. A release that refuses
  that form by default no longer makes the store refuse its own older-format checkpoints
  ([#1356](https://github.com/action-state-group/capsule-evidence/issues/1356)).
- `record_response` refuses, before the reply is read, an answer to a request recorded under a
  version other than `evidence-interop/3` (a request naming none is `evidence-interop/0`) and
  writes nothing, so a valid older answer is no longer recorded as failed
  ([#1245](https://github.com/action-state-group/capsule-evidence/issues/1245)). Answers already
  recorded as failed stay; the record keeps the reply's octets. A refused call keeps no copy, so
  keep the file.
