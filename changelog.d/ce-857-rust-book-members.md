### Added (rust): book entries carry Capsule members

- **Breaking:** book entries carry further Capsule members, as Go's `Entry.Members` does ([actionstate#857](https://github.com/action-state-group/actionstate/issues/857)). `BookEntry` gains `members`, so a struct literal must name it (or end with `..BookEntry::new(..)`). The Capsule's id and signature cover the members, the header does not; `seal::seal_record_with_members` seals them and `SealedRecord::verify` reads them back. `Shelf::seal_sent` refuses an entry that sets them.
