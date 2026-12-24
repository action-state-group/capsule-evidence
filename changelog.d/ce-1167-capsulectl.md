### Changed (capsulectl): Evidence Requests use `evidence-interop/3`; `profile retire NAME --new-log LOG_ID` starts a new log

capsulectl asks, answers and verifies under `evidence-interop/3` alone. **A profile you already have stops answering Evidence Requests** when you update, because its log uses the older log format; `respond` and `request` print the refusal's `detail`, which names the command below. Its records stay readable and can be verified.

**Update the verifiers first.** Whoever checks your files must update capsulectl before you start a new log: an earlier capsulectl reports a file from a new log as changed after it was locked.

`capsulectl profile retire NAME --new-log LOG_ID` retires the profile and continues NAME on a new, empty log under the same keys. The old log stays readable under the retired name. It refuses a log id already used, a read-only store and a store it cannot start a log in.

A history file, a staple or a history card in a commitment made under an earlier profile is refused by that profile's name, never as a changed file or a missing history. A personal history outcome file with an unknown member is refused. ([#1167](https://github.com/action-state-group/capsule-evidence/issues/1167))
