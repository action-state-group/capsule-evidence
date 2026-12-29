### Changed: `bundle` and `disclose` say which files they wrote

Each file written with `--out` or `--html` is named by one line on stderr, `Wrote PATH.`, at a terminal and captured alike. Stdout and exit codes are unchanged; the plain form at a terminal keeps only its next step.
