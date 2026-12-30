### Added (capsulectl): a loosened plugin folder is closed once the person has agreed

When a host makes the folders above the per-user plugins writable by others again, an ordinary plugin command now closes them and runs, once the person has agreed for each of those folders: `capsulectl plugin folders --allow DIR` saves the answer, `--deny DIR` a no, which also stops `doctor`, `plugin install` and the checkpoint cadence from changing them. With no saved answer nothing changes and the refusal asks the question. ([#1631](https://github.com/action-state-group/capsule-evidence/issues/1631))
