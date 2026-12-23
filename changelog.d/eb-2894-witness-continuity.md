### Added (go/store): `WitnessCheck.Continuity`

What a verified receipt asserts about the checkpoint (`cll-continuity`): checked, first checkpoint, or nothing. It is nothing for a receipt that does not verify, for one without the signed label, and through a host, where the witness never checked the holder's log. No verdict changes. It reads the assertion only; whether the witness applies a Consistency Registration Policy stays with the caller. Needs agent-action-capsule `go/witness` at ceeb4412453b.
