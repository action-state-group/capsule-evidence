### Docs: `pad_bucket` does not pad a log of book facts

The descriptions of `cadence.pad_bucket` (`PadBucket`) now say that it pads only the ticks of a shelf that is not yet a log of book facts. A stamp is never padded, so on a shelf whose cadence log records book facts the setting does nothing. No behaviour changes.
