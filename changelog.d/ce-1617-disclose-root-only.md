### Changed (capsulectl): disclose and permalink open only the named record

- **Change in behaviour.** `capsulectl disclose` and `permalink` open the contents of the record named
  only. The records it cites travel closed; `--closure-depth N` opens them too.
  A plugin built on an earlier capsulectl is not handed either command without
  `--closure-depth`.

`capsulectl` now builds on `capsule-evidence/go` v0.23.0.
