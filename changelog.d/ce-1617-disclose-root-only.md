### Changed (capsulectl): disclose and permalink open only the named record

- **Change in behaviour.** `capsulectl disclose` and `permalink` open the contents of the record named
  only. The records it cites travel closed; `--closure-depth N` opens them too.
  A plugin built on an earlier capsulectl is not handed a plain `disclose` or
  `permalink` without `--closure-depth`. A line with a flag of the plugin's own
  (such as one that names a whole deal) runs, after a sentence that says the
  older plugin may also open cited records.

`capsulectl` now builds on `capsule-evidence/go` v0.23.0.
