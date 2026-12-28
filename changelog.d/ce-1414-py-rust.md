### Fixed (Python, Rust): the SQL artifact stores no longer hide errors or lose index records

- SQLite `put` read any constraint violation, a trigger's or a `CHECK`'s included, as an existing record and answered not found. The error now reaches the caller.
- A constraint on `capsule_store_index_records` that refused a record was ignored: `reindex` succeeded and left the record out. Only the (namespace, capsule_id) conflict is skipped now.
- On MySQL under `READ COMMITTED`, concurrent `init_index` or `reindex` could fail with error 1062, or succeed and leave a record unfindable. The declaration row is now created and locked before the index changes.
- `purge` retries a deadlock, as `put` does.
- SQLite's index backfill skips a row whose `record_class` is not text, which `get` reports as corrupt.

([#1414](https://github.com/action-state-group/capsule-evidence/issues/1414))
