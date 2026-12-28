### Fixed (python-store): the checkpoint of an empty log is read, as the Go store does

`read_checkpoint` refused a signed checkpoint with `log_size` 0 and a zero-length commitment. It now reads it, in either claims form. Neither store signs one before its first record, so only a checkpoint of another program's log was affected. ([#1433](https://github.com/action-state-group/capsule-evidence/issues/1433))
