### Changed (python): a new ledger is a SQL ledger; older ledgers take no new records and move with `ledger import --sql` (#637)

**After upgrading, `seal()` to an existing `./capsule-ledger` or `ledger.jsonl` raises `FlatLedgerWriteRefused` until you move that ledger.** Stop anything writing to it first, then:

- a ledger store (`./capsule-ledger`) that holds no checkpoint stamp: `capsule-evidence ledger import --sql capsule-ledger capsule-ledger` converts it in place (the old files move to `capsule-ledger.pre-sql/`), and `seal()` carries on with the same default;
- a flat `ledger.jsonl`, or a store that holds a checkpoint stamp (its chain would fork under the same log id): `capsule-evidence ledger import --sql ledger.jsonl capsule-ledger` (a flat file leaves `ledger.jsonl` as it is), then seal with `ledger="./capsule-ledger"` or set `CAPSULE_LEDGER`; a new `capsule-ledger` is the default again.

A ledger that does not exist yet is created as a SQL ledger (a log and an artifact store in one SQLite database, written in one transaction). A flat `ledger.jsonl` or a CLL ledger store is still read by every reader, but takes no new record of any kind. `ledger import` always writes a SQL ledger (`--cll-store` keeps the old copy into an older store); it is one transaction, a rerun with the same content is a no-op, and a copy to a new directory leaves the source as it is.

The SQL ledger starts a new checkpoint chain: no old checkpoint is continued and no old stamp is sent to a witness again. A SQL ledger sends nothing to a witness URL with no key in CAPSULE_WITNESS_DIRECTORY: it sends a checkpoint only to a witness whose key is in the `witnesses.json` file that `CAPSULE_WITNESS_DIRECTORY` names.

### Added (rust): the SQL ledger on SQLite, PostgreSQL and MySQL (#639)

`capsule-emit`'s `sql_ledger` module appends a record and its log entry in one transaction on SQLite, PostgreSQL and MySQL, passes the shared `test-vectors/ledger/cases.json` cases on each, continues a ledger Python wrote with identical roots, and opens a ledger holding unsigned capsules and bookkeeping entries. `verify-capsule` reads a SQL ledger's `ledger.db`.

### Changed (python): a SQL ledger's checkpoints, proofs, pending approvals and holds sum read only the records they need (#646)

A new SQL ledger declares the index paths `chain.parent_capsule_id`, `developer`, `disposition.verdict_class` and `effect.status`. For a SQL ledger the checkpoint and witness readers and a record proof's leaf read take the `checkpoint_stamp` and `checkpoint_witness_backfill` entries from a class-filtered read; `list_pending` reads the open-item and planned capsules, their closers and the records up the `supersedes` path; the holds engine's exposure sum reads the subject's records and the reserves they name. The index only narrows: the log still decides membership, order and the upper bound, every `entry` record is still read, and a ledger without the declared paths (another writer's) is read in full. Results equal the full scan's (differential tests) and read-count tests pin the saving. `status` still reads every capsule, because its counts by mode and provenance depend on each capsule's body.
