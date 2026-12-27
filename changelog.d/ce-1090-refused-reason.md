### Changed (capsulectl): a refusal by a rule says so, not "Something went wrong on this device"

A step the rules refused now gives `The rules did not allow it.` as its reason, and `verify` gives `This file was changed after it was locked.` as the reason when content no longer matches. A pinned wording pack without the new `say.error.cause.refused` key keeps its own sentence for `other`. ([#1090](https://github.com/action-state-group/capsule-evidence/issues/1090))
