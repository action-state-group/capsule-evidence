# Test fixtures

- `evidencebook_parity.json`, `evidencebook_parity_inputs.json`: legacy
  byte-parity data. The inputs are the header strings and
  `compute_attestation` extension members an earlier producer committed; the
  field names in them (`x-mesh-poc-v1`, `tee_attestation`, a
  `mesh-poc/...` action id, a `capsule-producer/...` developer string) are
  historical and are kept byte for byte, because the pinned capsule ids are
  computed over them. This crate does not interpret them. The `padded` member
  of `evidencebook_parity.json` pins the same records cut with padding on
  (fixed store nonces), and `mmr_nodes_sha256` pins each scenario's node
  file; both were written over the `evidencebook` substrate.
- `rust_mldsa65_record.json`: a capsule this crate sealed and signed with
  ML-DSA-65 from the seed SHA-256(`aac-pq-vectors/rust/interop`), with the
  public key. `tests/mldsa.rs` writes it (with
  `CAPSULE_EMIT_WRITE_MLDSA_FIXTURE` set) and checks it; Go's
  `go/rust_mldsa_interop_test.go` verifies it.
- `rust_unsigned_producer_key_record.jsonl`: two artifact store lines this
  crate encoded: a Rust-sealed capsule as an `unsigned_capsule` record
  carrying `producer_public_key`, then the same record without it.
  `tests/mldsa.rs` writes it (with `CAPSULE_EMIT_WRITE_MLDSA_FIXTURE` set) and
  checks that Rust refuses the first and admits the second; Go's
  `go/artifact/rust_mldsa_interop_test.go` checks the same (#1063).
- `python_produced_noncanonical_envelope.hex`: a COSE_Sign1 producer envelope
  from the Python reference whose protected header is in non-canonical label
  order (3, 4, 1). `cross_language_conformance.rs` checks that it verifies as
  received.
