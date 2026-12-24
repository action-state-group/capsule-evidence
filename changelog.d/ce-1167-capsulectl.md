### Changed (capsulectl): Evidence Requests use `evidence-interop/3`; `profile retire NAME --new-log LOG_ID` starts a new log

capsulectl asks, answers and verifies under `evidence-interop/3` alone. **A profile you already have stops answering Evidence Requests** when you update, because its log uses the older log format; `respond` prints the refusal's `detail`, which names the command below. The asker's `request --response` prints that text as `unsigned_detail`, because the refusal's signature does not cover it. Its records stay readable and can be verified.

**Update the verifiers first.** Whoever checks your files must update capsulectl before you start a new log: an earlier capsulectl reports a file from a new log as changed after it was locked.

`capsulectl profile retire NAME --new-log LOG_ID` retires the profile and continues NAME on a new, empty log under the same keys. The old log stays readable under the retired name. It refuses a log id already used and a read-only profile, and does not go with `--move-data`. The new store is created before anything else changes. When a plugin keeps the log, the plugin creates it last; if that fails, the error names the `store init` command that finishes the job.

A history file, a staple or a `history_card/2` in a commitment made under an earlier profile is refused by that profile's name, never as a changed file or a missing history; a plugin tells it from other input errors with `cli.ErrOlderProfile`. A personal history outcome file with an unknown member is refused. ([#1167](https://github.com/action-state-group/capsule-evidence/issues/1167))
