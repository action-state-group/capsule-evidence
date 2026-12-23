### Added (capsulectl): `verify --history` checks a `standard_history/6` answer

A served `standard_history/6` answer is checked as a `/5` one is: the core verifies its envelope and hands the card to the checker a plugin declares for `standard_history/6`. With no such checker the card is not checked (exit 3), never accepted. ([actionstate#2748](https://github.com/action-state-group/actionstate/issues/2748))
