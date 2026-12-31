### Changed (capsulectl): four small things in every run

- `profile show` without a name prints the profile `--profile` selects, or the only one there is; with several and none selected it names them. ([#1646](https://github.com/action-state-group/capsule-evidence/issues/1646))
- `cli.PlainFormCovering` lets a plugin's plain form name the failure fields it already says in words, so they are not printed twice. ([#1643](https://github.com/action-state-group/capsule-evidence/issues/1643))
- A pinned wording pack that lacks a key now speaks every sentence it holds, with the built-in sentence for each key it lacks; before, the whole built-in pack was used. `doctor` no longer warns about missing keys. ([#1637](https://github.com/action-state-group/capsule-evidence/issues/1637))
- `bundle` and `disclose` no longer print that older readers will call the file invalid, and the `reader_notice` member is gone. A release older than capsulectl v0.1.27 or actionstate v0.47.0 still calls a file from a log in the newer `mmr-profile-01` format invalid although it is not: update it. `cli.OlderReaderNotice` is deprecated. ([#1586](https://github.com/action-state-group/capsule-evidence/issues/1586))
