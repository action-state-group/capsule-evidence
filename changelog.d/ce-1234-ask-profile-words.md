### Changed (capsulectl): a request or a History of another profile version is refused with what to do

`capsulectl http ask` and the mailbox commands said only "profile is not supported". They now name the request's profile and the ones supported, and say to update capsulectl for a later version or to write the request again for an earlier one. `capsulectl request` says to leave `profile` out. For a History, a stapled card or a commitment made under an older version, `verify --history` and `commitment find` now also name the last release that reads it, capsulectl v0.1.27. ([#1234](https://github.com/action-state-group/capsule-evidence/issues/1234))

`capsulectl` requires capsule-evidence/go v0.14.0, a release in place of a commit, and its release check refuses a tag while `go.mod` requires a commit.
