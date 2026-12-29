# Changelog

All notable changes to the `capsule-emit-artifact` crate are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this crate uses [Semantic Versioning](https://semver.org/) once it reaches 1.0.

## Unreleased

## 0.0.11 — 2026-12-29

- **Breaking:** takes `agent-action-capsule` 0.26.0 ([#1420](https://github.com/action-state-group/capsule-evidence/issues/1420)). A program that passes its types to this crate needs the same version.
- **Breaking:** the Class 1 verification of a stored record follows it: a record that declares `digest_alg` has no valid signature, and a backfilled record is refused when `source_asserted_at` is not a date-time (one without a UTC offset is still accepted) or `imported_at` is not an RFC 3339 date-time.
- `decode_strict_json` reports a duplicate key as `repeated object member name`; a program that matches the old text changes with it.
- **Breaking:** `init` refuses a SQLite or MySQL store that lost a table, naming the missing tables, instead of making it again, empty ([#1415](https://github.com/action-state-group/capsule-evidence/issues/1415)). A store with no artifact table, all of them, or only the two record tables of the older layout is still accepted. `init_index` and `reindex` refuse the same incomplete stores as `init`, as does a Python or Rust ledger opened to provision. The order `find` returns records put inside one transaction is now said to be undefined.

## 0.0.10 — 2026-12-28

[#1421](https://github.com/action-state-group/capsule-evidence/pull/1421), the SQL stores ([#1414](https://github.com/action-state-group/capsule-evidence/issues/1414)):

- A constraint on `capsule_store_index_records` that refuses a record is now an error. It was ignored: `reindex` succeeded and left the record out. Only a record that is already indexed is skipped.
- On MySQL under `READ COMMITTED`, concurrent `init_index` or `reindex` could fail with error 1062, or succeed and leave a record unfindable. The declaration row is now created and locked before the index changes.
- SQLite `put` read any constraint violation, a trigger's or a `CHECK`'s included, as an existing record. The error now reaches the caller.
- On MySQL and PostgreSQL, `purge` retries a deadlock, as `put` does.
- SQLite's index backfill skips a row whose `record_class` is not text, which `get` reports as corrupt.

## 0.0.9 — 2026-12-25

Every pull request merged since 0.0.8 that changed the crate:

- [#1207](https://github.com/action-state-group/capsule-evidence/pull/1207): the JSONL store's `put` and `purge` are durable when they return. `put` syncs the file, also when it already holds the record, and its directory if this store has not yet done so; `init` syncs the directory; `purge` syncs the rewritten file before the rename and the directory after it. Windows has no directory sync: a power loss there can still undo a new file or a purge's rename.
  - A call that succeeded before can now fail. On Unix, `init`, `init_index`, `reindex`, `purge` and the first `put` of an opened store need permission to open the file's directory for reading; on Windows, a `put` of a record already held needs permission to append to the file. A sync the device refuses is an error too.
  - An error does not mean that nothing changed. `purge` may have replaced the file, and `put` may have kept the record, when only a later sync failed. Call it again with the same arguments: `put` syncs the record it finds, `purge` rewrites and syncs the file again, and each returns success once that works.
- [#1294](https://github.com/action-state-group/capsule-evidence/pull/1294): requires `agent-action-capsule` 0.23.0. A program that passes its types to this crate needs the same version.

## 0.0.8 — 2026-12-23

Every pull request merged since 0.0.7 that changed the crate:

- [#1064](https://github.com/action-state-group/capsule-evidence/pull/1064), [#1068](https://github.com/action-state-group/capsule-evidence/pull/1068): trusted key lists take raw ML-DSA-65 and ML-DSA-87 keys, with `verify_with_keys` and `check_config_with_keys`; a `producer_public_key` on an `unsigned_capsule` record is `invalid`.
- [#1071](https://github.com/action-state-group/capsule-evidence/pull/1071): `checkpointed-local-log` 0.13.0 and `agent-action-capsule` 0.22.0.
- [#1124](https://github.com/action-state-group/capsule-evidence/pull/1124): `decode_strict_json` reads JSON nested 128 levels; it refused the 128th.

## 0.0.7 — 2026-12-20

Every pull request merged since 0.0.6 that changed the crate:

- [#920](https://github.com/action-state-group/capsule-evidence/pull/920): `checkpointed-local-log` is declared by its package name (build metadata only; the library name stays `cll`).
- [#931](https://github.com/action-state-group/capsule-evidence/pull/931): the Rust SQL ledger's support: `SqliteStore` gains `put_on_connection` and `get_on_connection` for a connection already inside the caller's transaction, and a stored ML-DSA record resolves its producer key from the `producer_public_key` it keeps (#639).
- [#1032](https://github.com/action-state-group/capsule-evidence/pull/1032): the crate depends on agent-action-capsule 0.18.0 (#1030).

## 0.0.6 — 2026-12-14

### Changed: the crate becomes `capsule-evidence-artifact`

The last release under the `capsule-emit-artifact` name. The library `capsule_emit_artifact` becomes `capsule_evidence_artifact`; the first release under the new name follows this one, and `capsule-emit-artifact` gets no releases after it. ([#538](https://github.com/action-state-group/capsule-evidence/issues/538))

Dependencies: `agent-action-capsule` 0.11.0 to 0.17.0.


## 0.0.5

### Fixed

- Concurrent identical `MysqlStore::put`s could return MySQL deadlock error 1213: each held a shared lock from its failed `INSERT` and then read the record `FOR UPDATE`. The duplicate check now reads `FOR SHARE`, so a duplicate `put_tx` takes a shared, not exclusive, lock on the record in the caller's transaction (a lock the transaction already holds stays) ([#670](https://github.com/action-state-group/capsule-evidence/issues/670)).

### Added

- `postgres::PostgresStore` (feature `postgres`): the PostgreSQL backend, with the transaction and index extensions, over the same tables as the Go, TypeScript and Python stores; its `init` creates nothing that would hide a table in a later `search_path` schema ([#694](https://github.com/action-state-group/capsule-evidence/issues/694)) ([#645](https://github.com/action-state-group/capsule-evidence/issues/645)).
- Record classes (`docs/artifact-store.md`, "Record classes"): `RecordClass` (`capsule`, `unsigned_capsule`, `entry`), checked by `check_class`; `StoreOptions` (`admit`, `any_signer`, `max_record_bytes`, 8 MiB by default and 256 MiB at most) through a `with_options` constructor on every backend; and `verify_with`, `prepare_with` and `check_config_with` for a backend of your own. Nothing authenticates an `entry`, an `unsigned_capsule` names no signer, and with `any_signer` the envelope is verified but trusting its signer is the consumer's decision ([#644](https://github.com/action-state-group/capsule-emit/issues/644)).
- `SqliteStore::migrate`, `MysqlStore::migrate` and `PostgresStore::migrate` add the `record_class` column to a database provisioned before it existed. Until then such a database keeps reading and writing `capsule` records, and writing another class is a storage error.
- `conformance::run_record_classes` runs the record class vectors, with `conformance::OpenWithOptions` to pass the construction options. `run`, `run_limited` and `run_with` skip them.

### Changed

- **Breaking:** `Record` gains a `class` field, so a struct literal needs `class: RecordClass::CAPSULE`. A `capsule` record's checksum and JSONL line are unchanged.
- `conformance::diff` compares the class.
- `init_index` and `reindex` in 0.0.4 do not know classes: over a namespace that holds `entry` records, they add the entries' values to the shared index. Upgrade index writers to 0.0.5 before admitting those records, and if an older writer has rebuilt the index, `reindex` with 0.0.5 (`docs/artifact-store.md`, "Libraries that predate record classes").
- A new SQLite, MySQL or PostgreSQL database gets a `record_class` column (default `capsule`) on `capsule_store_capsules`.

## 0.0.4

### Changed

- Requires `agent-action-capsule` 0.11.0 (was 0.10.0). No source change in this crate.

## 0.0.3

### Changed

- Requires `agent-action-capsule` 0.10.0 (was 0.8.0). No source change in this crate.

## 0.0.2

### Changed

- Requires `agent-action-capsule` 0.8.0 (was 0.4.1). No source change in this crate.

### Added

- The optional index extension (`docs/artifact-store.md`, "Optional index
  extension"): the `index` module's `IndexStore` trait (`init_index`,
  `reindex`, `find`), `Query`, `Page` and limits, implemented by every
  backend. `Store::as_index_store` detects it on a `dyn Store`; it defaults
  to `None`. The SQLite and MySQL `SCHEMA` gains three tables
  (`capsule_store_index_paths`, `capsule_store_index_records`,
  `capsule_store_index`); a database provisioned without them keeps
  working and gains them on `init_index`.
- `conformance::run_with` with `conformance::Extensions` declares
  `durable_index`; cases that need `index` run when the store reports it.

## 0.0.1

The first version: the artifact store contract (`docs/artifact-store.md` in
the capsule-emit repository) as the `Store` and `TxStore` traits, with `jsonl`
and `memory` backends and `sqlite` and `mysql` backends behind Cargo features,
and `conformance::run`, the shared conformance suite. It requires
`agent-action-capsule` 0.4.1.

`ArtifactError::Unsupported` reports a store's capability limits, which only
the legacy ledgers have (`docs/legacy-ledger.md`). capsule-emit's legacy
ledger backend is `capsule_emit::legacy_ledger::LegacyLedger` in the
`capsule-emit` crate, which depends on this one. `check_config` and
`decode_strict_json` are public, for a backend of your own. `conformance::run_limited`
with `conformance::Limits` runs the suite for a store with limits, deriving
the `originals` and `purge` capabilities from each case's steps.

Stores admit padding records (`PADDING_RECORD_TYPE`, `is_padding`): checked by
their closed shape instead of AAC Class 1, with a trusted envelope and only
unbound artifacts. `LegacyLedger` stores a padding record through `put` and returns
it from `get`.
