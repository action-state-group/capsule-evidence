### Changed (python): a new ledger is a SQL ledger; older ledgers take no new records and move with `ledger import --sql` (#637)

A ledger that does not exist yet is created as a SQL ledger (a log and an artifact store in one SQLite database, written in one transaction). A flat `ledger.jsonl` or a CLL ledger store is still read, but takes no new record of any kind (capsule, checkpoint stamp, witness backfill, disclosure); the error names `capsule-evidence ledger import --sql SOURCE DEST`. The import is one transaction, leaves the source unchanged, and a rerun with the same content is a no-op.

The SQL ledger starts a new checkpoint chain: no old checkpoint is continued and no old stamp is sent to a witness again. A SQL ledger sends a checkpoint only to a witness whose key is in the `CAPSULE_WITNESS_DIRECTORY` `witnesses.json` file, and sends nothing to a witness URL with no key there.

### Added (rust): the SQL ledger on SQLite, PostgreSQL and MySQL (#639)

`capsule-emit`'s `sql_ledger` module appends a record and its log entry in one transaction on SQLite, PostgreSQL and MySQL, passes the shared `test-vectors/ledger/cases.json` cases on each, continues a ledger Python wrote with identical roots, and opens a ledger holding unsigned capsules and bookkeeping entries. `verify-capsule` reads a SQL ledger's `ledger.db`.

### Changed (python): a SQL ledger's checkpoints, proofs, pending approvals and holds sum read only the records they need (#646)

A new SQL ledger declares the index paths `chain.parent_capsule_id`, `developer`, `disposition.verdict_class` and `effect.status`. For a SQL ledger the checkpoint and witness readers and a record proof's leaf read take the `checkpoint_stamp` and `checkpoint_witness_backfill` entries from a class-filtered read; `list_pending` reads the open-item and planned capsules, their closers and the records up the `supersedes` path; the holds engine's exposure sum reads the subject's records and the reserves they name. The index only narrows: the log still decides membership, order and the upper bound, every `entry` record is still read, and a ledger without the declared paths (another writer's) is read in full. Results equal the full scan's (differential tests) and read-count tests pin the saving. `status` still reads every capsule, because its counts by mode and provenance depend on each capsule's body.
