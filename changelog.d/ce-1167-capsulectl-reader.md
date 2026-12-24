### Added (capsulectl): `verify --bundle` reads a file from a new log

`capsulectl verify --bundle` now also checks a file whose log uses the newer log format (`mmr-profile-01`), which a later capsulectl will write. For such a file, or one whose parent log uses that format, `checked_against.bundle_draft` names `draft-mih-zhang-agent-disclosure-bundle-05`, the draft that defines the format. capsulectl v0.1.26 and earlier report such a file as changed after it was locked, so update every machine that checks files you receive.

What stays: a log this version starts is in the older format, `cll verify --proof` checks a proof from an older log only, and Evidence Requests are asked and answered under `evidence-interop/0` to `/2`. Use a log that a later capsulectl started with that later version only. ([#1167](https://github.com/action-state-group/capsule-evidence/issues/1167))
