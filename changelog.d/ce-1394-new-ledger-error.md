### Fixed (python): a server ledger that was never created is no longer called corrupt

Sealing to, or reading, a PostgreSQL or MySQL ledger name nobody had created failed with `cannot open the … ledger: CorruptError`. The `OpenError` now says that the database has no ledger of that name that this user can see, and to check the URL and the name or create the ledger once with `SqlLedger.open(url, name)`. A write still creates no ledger. A ledger that lost its tables, metadata or entries still says `CorruptError`. ([#1394](https://github.com/action-state-group/capsule-evidence/issues/1394))
