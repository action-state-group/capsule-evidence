### Fixed (go/store): a recovered panic no longer leaves a transaction open

A panic inside an index or stamp-host transaction, for example in the `RecordSource` given to `SQLiteIndex.Rebuild`, left the transaction open and holding its database connection when the caller recovered; later queries on the index then waited until their context ended. The transaction is now rolled back. ([#1296](https://github.com/action-state-group/capsule-evidence/issues/1296))
