### Changed (examples): the tax audit example reads a record by its id

`examples/nanda-tax-audit`'s auditor looked each transaction up by reading the whole ledger again, so an audit took longer with every record. It now reads and verifies the one record with `SqlLedger.get`; a run of the demo that took minutes takes seconds. The example needs `capsule-evidence` 0.24.0 or newer. ([#1408](https://github.com/action-state-group/capsule-evidence/issues/1408))
