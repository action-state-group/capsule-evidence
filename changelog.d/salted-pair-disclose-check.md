### Fixed (python): the disclosure file check reads the commitment mark

`verify_disclosure` and `capsule-evidence verify` on a disclosure file compared a disclosed input or output with its digest whatever the record's commitment mark said. A field marked `salted-pair/1` now matches only as its `{"salt", "value"}` pair, and a field under a mark this release does not know is not compared and fails with `disclosure_unchecked`.
