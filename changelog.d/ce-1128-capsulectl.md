### Fixed (capsulectl): `verify --history` refuses a history_card/2 that lists one checkpoint twice

capsulectl now requires agent-action-capsule go 0.33.0, so a served or stapled `history_card/2` with a repeated signed checkpoint fails checkpoint consistency (`checkpoint_not_successor`), as the store readers do. ([#1128](https://github.com/action-state-group/capsule-evidence/issues/1128))
