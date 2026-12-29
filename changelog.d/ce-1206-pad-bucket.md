### Docs: `pad_bucket` pads only stores from before the migration

The descriptions of `cadence.pad_bucket` (`PadBucket`) now say that it pads only the ticks of a shelf that is not yet a log of book facts. A stamp is never padded, so on a current store the setting does nothing. No behaviour changes.
