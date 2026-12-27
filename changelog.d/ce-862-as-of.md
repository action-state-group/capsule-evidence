### Changed (capsulectl): an empty-history file says "as of", not "since"

`verify` of an empty-history file with a signed checkpoint now says `This file shows no history as of <date>.`: a checkpoint cannot show that nothing happened after that time. ([#862](https://github.com/action-state-group/capsule-evidence/issues/862))
