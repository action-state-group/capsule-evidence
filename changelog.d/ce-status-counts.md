### Changed (Python): `status` counts a record that fails `verify` apart

`receipts sealed` counts the records held as capsule that pass `verify`'s checks. The others are reported on their own line, and as `failed_verify` in `--json`.
