### Fixed (`go/store`): a tick number above 2^63-1 is a tick that was never cut, not a database error

- The `Cadence` calls that take a tick number (`BookEvidence`, `Handover`, `Get`, `StandardHistoryAnchor` and the others) return `ErrNotFound` for it. `Shelf.StampTime` and `StampTimeByKey` give no time and no error, and `StampHost.MemberProofs` no proofs for an `afterTick` like it. All of them returned `uint64 values with high bit set are not supported`. (#1688)
