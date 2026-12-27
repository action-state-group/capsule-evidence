# Store core notes

These notes came with the store core (`go/store`, `rust/capsule-emit-store`, `python-store`).

- Source comments cite design notes as `docs/design/<n>-*.md` and the SDK guide as
  `docs/GUIDE.md`. Those documents stay in the [actionstate](https://github.com/action-state-group/actionstate) repository (formerly evidencebook)
  (`docs/design/` and `docs/GUIDE.md` there), where they are still maintained. The
  imported history is the moved code's and may hold older copies of some of them.
- `PORT-PARITY.md` and `PORT-PARITY.tsv` list where each exported Go name of the store
  package stands in the Rust and Python ports; `go/store/port_parity_test.go` checks the table.
- `ADAPTERS.md` describes the foreign-evidence adapters in `go/store/adapter`.
- `PROOFS.md` describes the proof-file builder and reader in `go/store/proofs`.

## Time markers

The book's sealer writes `evidence_time_marker` on every Capsule it seals:
`"rule":1`, plus the markers the record's header carries (a stated placement
time, a Close's count of placed records, a caller-timed reproduction). The
member is part of the capsule id. A capsule without it (sealed before this, by
the caller, or by another producer) tells nothing about its record's time: the
readers report it as not known.

A bundle that suppresses the record header still carries the header of a record
the caller sealed itself, inside that capsule. Set `RefuseInlineHeaders` when
such a header must not leave; otherwise the bundle lists the records in
`InlineHeaders`.

## Cadence pruning

A tree tick holds a copy of each live log's checkpoint statement. A copy is
removed once a newer tick carrying the same checkpoint holds the verified
receipt for it. Every tick's checkpoint and receipt, every stamp tick's leaves
and the receipt and entry tables are kept, so no proof is lost. The rule is
stated in `go/store/cadence_prune.go`.

## Indexed journals

`OpenIndexedFileStore`, `OpenCLLIndexed` and `OpenOriginalsFileIndexed` read
and write the same journals as `OpenFileStore`, `OpenCLL` and
`OpenOriginalsFile`, and keep a derived index beside each, so that opening a
book, appending to it and reading one record by id do not cost in proportion
to the store's size. A book opened on them with the default indexes loads its
whole history the first time it makes something from it (a checkpoint, a
bundle, a reply, a report), and checks all of it then.

**A normal open does not re-check old records.** It checks that each journal
still ends where its index does, and checks each record it reads. Damage to a
record nothing has read is found when something reads it, or by `Verify`.

`Verify(ctx, dir, cfg)` checks every record and log position and changes
nothing. It fails on the first bad one, naming it, and on a torn final line in
the records, checkpoints or log, or a stored record the log does not yet hold. Run
it after restoring a store, after a disk fault, and whenever a read reports
corruption.

The indexes are not authenticated and have the directory's trust. With nothing
open on the store, they may be deleted: the next open rebuilds them by reading
everything once, which takes seconds on a store of some tens of thousands of
records.
