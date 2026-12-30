### Changed (breaking): holds
- Holds are reserved and closed under one lock on the ledger, also across programs that share it.
- A new approval on a hold that has ended, or is past its `expires_at`, is refused: "the hold expired at <time>; make a new one".
- A hold past its time keeps counting against the limit until its result is recorded or someone releases it, so for some users the limit is tighter than before. A refused reserve names each such hold and how to release it.
- A result recorded on a hold already recorded as expired is accepted, marked as arriving after the expiry, and counted.
- A hold's recorded result is zero or more; a negative amount is refused.
- A refused reserve leaves no hold behind, so there is nothing to release, expire or reconcile.
- `release` takes `released_by`, recorded on the release.
- A signer must not write to the same ledger while it signs; such a call is refused.
