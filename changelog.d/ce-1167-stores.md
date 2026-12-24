### Changed (go/store, python-store, rust/capsule-evidence-store): Evidence Requests are answered under `evidence-interop/3`; a book on an older log refuses them

The stores ask, answer and verify under `evidence-interop/3` alone (agent-action-capsule#1023). Its checkpoint and inclusion proof are those of `draft-mih-scitt-checkpointed-local-log-04`, and the answer no longer carries a separate consistency proof item (`cll-consistency-proof`).

**An existing book stops answering.** A log keeps the format it was started in, so a book whose log was started before this release refuses every Evidence Request until its owner starts a new log. The refusal's `detail` says why and what to do: "this book cannot answer evidence-interop/3: its log uses the older log format. Its owner can start a new, empty log (with capsulectl: `capsulectl profile retire NAME --new-log LOG_ID`), and the old log stays readable". Without capsulectl, open a book with a new log id on a new store. The old log can still be read, verified and written to.

**Update the verifiers first.** Whoever checks a book's answers and files must update before that book starts a new log: an earlier verifier reports a file from a new log as changed after it was locked, which is wrong. With capsulectl, v0.1.27 is the first version that checks such files.

**An earlier version cannot write to a new log.** It would add entries in the older format and damage the log, so it is made to refuse: a new log in SQLite or in a JSONL journal carries checkpointed-local-log's mark for its format (checkpointed-local-log#401), and the node store of a new log on Rust's `CllSubstrate` is a directory, which an earlier version cannot open as the file it expects. Its errors are `log is in the mmr-profile-01 leaf format: this checkpointed-local-log release cannot write it` (SQLite), `unsupported JSONL schema version` and `Is a directory`. An entry an earlier version put into a new SQLite log before it was refused stays pending, and the next checkpoint of a current version takes it in. Older logs are written as before, by every version.

A cadence log started with this release is in the newer format too, so its chain (`Cadence.Chain`) names the leaf format in `cadence.leaf` (`parent.leaf` in a `parent-log-witness/v1` extension). A chain on an older cadence log has no such member, as before.

Requests recorded under an earlier profile still load, so their outcomes can be recorded and their nonces stay used. In Go, `ErrOlderLog` is returned for a manifest or a history card on an older log, and `ProfileIDv1` and `KindCLLConsistencyProof` are gone. In Python `PROFILE_V1` and `KIND_CLL_CONSISTENCY_PROOF` are gone and `refusal_conforming` takes no profile. In Rust `PROFILE_V1` and `Refusal::reason_is_registered_under` are gone, `LogFormat` and `OLDER_LOG_DETAIL` are new, and `answer::answer` and `answer::build` return `AnswerError::OlderLog` on an older log. ([#1167](https://github.com/action-state-group/capsule-evidence/issues/1167))

### Changed (go): `judged_from` is a known citation purpose

The Go module requires agent-action-capsule `go/v0.35.0` and checkpointed-local-log `go/v0.13.0`. With them the emitter knows the registered `citation_purpose` value `judged_from` and no longer reports it as unregistered.
