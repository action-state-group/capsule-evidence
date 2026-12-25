### Changed: an unsupported request profile is refused with what to do

`capsulectl http ask` and the mailbox commands said only "profile is not supported". They now name the request's profile and the ones supported, and say to update capsulectl for a later version or to write the request again for an earlier one. `capsulectl request` says to leave `profile` out. ([#1234](https://github.com/action-state-group/capsule-evidence/issues/1234))
