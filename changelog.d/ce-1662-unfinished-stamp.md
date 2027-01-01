### Fixed (`go/store`): a number that is no finished stamp is no longer answered as one

- `Shelf.StampTime` and `StampTimeByKey` give no time for a tree tick, which a status time `{"stamp": n}` can name by mistake. They gave the witnessed time of its checkpoint.
- `Cadence.BookEvidence` refuses a named tick that is not a finished stamp, as `Handover` does: `ErrInvalid`, or `ErrNotFound` for a tick not cut. It returned empty evidence for a tree tick, and every fact for a number past the newest tick. `n` of 0 is unchanged. (#1662)
