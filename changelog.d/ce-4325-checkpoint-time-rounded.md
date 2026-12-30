### Changed: `capsule-evidence verify --bundle` says a checkpoint's signing time can be rounded

The line that names the time now reads "under a checkpoint signed TIME (can be rounded down to the minute)": a cadence stamp is coarsened to the minute, so the time can be earlier than the last record the checkpoint covers. ([actionstate#4325](https://github.com/action-state-group/actionstate/issues/4325))
