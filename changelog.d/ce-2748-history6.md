### Added (capsulectl): `verify --history` checks a `standard_history/6` answer

A served `standard_history/6` answer is checked as a `/5` one is: the core verifies its envelope and hands the card to the checker a plugin declares for `standard_history/6`. Before this, a `/6` answer was `not_evaluable` (exit 1). Now, with no such checker, an answer whose envelope passes is `NOT_ACCEPTED` with the card not checked (exit 3), never accepted; a failed envelope check still exits 1. ([actionstate#2748](https://github.com/action-state-group/actionstate/issues/2748))
