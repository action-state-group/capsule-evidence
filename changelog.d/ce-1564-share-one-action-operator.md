### Changed (share-one-action): the recorded line can name the operator

- The recorded line takes an optional `operator=`, the organisation accountable for the app; the setup text says the name goes into the record and to whoever receives it. Nothing is derived when it is left out, and `python -m one_action check` then says `operator: not given` ([#1564](https://github.com/action-state-group/capsule-evidence/issues/1564)).
