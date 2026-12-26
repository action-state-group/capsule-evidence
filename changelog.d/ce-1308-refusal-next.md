### Changed (capsulectl): a refusal for the profile version says who has to update

`respond` and `request --for … --response …` named only the versions that the refusing side supports. When the versions differ, both now also print `next`: which side has to update capsulectl and its plugins before asking again. The signed answer and the exit code are unchanged. ([#1308](https://github.com/action-state-group/capsule-evidence/issues/1308))
