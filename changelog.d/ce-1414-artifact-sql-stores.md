### Fixed (go): SQL artifact store duplicate detection, purge retries, READ COMMITTED index races, and SQLite backfill

Fixed four bugs across the Go SQL artifact stores (`go/artifact/sqlite`, `go/artifact/mysql`, `go/artifact/postgres`, and `go/artifact/internal/index`):

- **SQLite constraint classification:** `Put` now treats only `SQLITE_CONSTRAINT_PRIMARYKEY` (1555) and `SQLITE_CONSTRAINT_UNIQUE` (2067) as duplicate capsule rows; trigger aborts, `CHECK`, `NOT NULL`, and `FOREIGN KEY` constraint failures are returned as the database reported them instead of falling into the duplicate-read path (`artifact.ErrNotFound` or a false `nil`).
- **Purge transaction options and retry:** `Purge` now runs with the backend's `WriteTxOpts` and `Retry` loop, matching `Put`. PostgreSQL `Purge` explicitly opens at `READ COMMITTED` regardless of the connection pool's default isolation level, and MySQL (`1213`) and PostgreSQL (`40001`, `40P01`) `Purge` retry transient deadlocks and serialization failures.
- **MySQL concurrent `InitIndex` and `Reindex` under `READ COMMITTED`:** concurrent `InitIndex` and `Reindex` calls on an undeclared namespace now retry duplicate-key (`1062`) races on `capsule_store_index_paths` instead of returning the raw driver error; same-path `InitIndex` callers all succeed, different-path `InitIndex` callers see `artifact.ErrConflict`, and concurrent `Reindex` calls serialize cleanly.
- **SQLite index backfill with non-text `record_class`:** `backfill` now inspects `record_class` dynamically on SQLite and leaves out rows whose stored `record_class` is not text, matching how it skips rows with unreadable Capsule bytes while `Get` continues to fail closed with `artifact.ErrCorrupt`.

([#1414](https://github.com/action-state-group/capsule-evidence/issues/1414))
