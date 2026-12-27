### Changed (python-store, breaking): some checkpoints accepted before are now refused

`capsule-evidence-store` now checks each checkpoint with checkpointed-local-log's verifier beside its own reader. Some checkpoints another program wrote, accepted before, are now refused, and the error names the fault; the README lists them under "Checkpoints the store refuses". Checkpoints written by these packages and by `capsulectl` still read, in both log formats.
