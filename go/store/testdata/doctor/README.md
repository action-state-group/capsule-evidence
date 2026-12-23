# Shared doctor cases

`cases.json` holds books as scenarios and the findings `Book.Doctor` (Go) and
`capsule_evidence_store::doctor` (Rust) both give for them: check, state,
detail and records, in order. A scenario is, in this order: `observations`
records, a checkpoint covering `checkpoint_covers` records when set (a Go
checkpoint commits records of its own), then one received answer per
`unchecked` list, carrying those properties. `bindings` are the controller
binding records as delivered, `witnesses` the deliveries (`older` names a tree
size before the latest), `probe` asks the book's own responder, under
the specific refusal policy, as a stranger.

`probe_cases` hold only the probe's findings, on a book with `checkpoints`
checkpoints (one record before each) that advertises `stranger_answers` to a
stranger; the checkpoints ask takes the form those name.

`{signer}`, `{anchor}` (the latest checkpoint), `{binding}` (the digest of the
delivered record naming the signer) and `{answer N}` (the Nth received answer's
record id) stand for what differs between books.

Readers: `../../doctor_test.go` and
`rust/capsule-emit-store/src/doctor/tests.rs`. Rewrite the findings from Go with
`EB_WRITE_DOCTOR_VECTORS=1 go test ./store -run TestDoctorSharedCases`.

Not in these cases, because only one side has it:

- Go only: disclosure-pack rows and `off` probe states, `setting_*` rows from a
  disclosure policy record, and the `standard_history/1` compare summary.
- Rust only, from host facts Go has no input for: a verified or refused
  controller binding (`bound`), a checked commitment, and a fact that was not
  supplied (`NOT_CHECKED`).
