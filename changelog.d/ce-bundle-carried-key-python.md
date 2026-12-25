- `verify --bundle` never trusts an ML-DSA public key the bundle itself carries
  (`record-keys/v1`, read by agent-action-capsule's main). A record whose
  signature verifies only under it counts as not checked: INCOMPLETE, or a
  failure under `--require-signature`. `permalink --check` and `bundle` never
  call such a file VALID, and `capsule_evidence_store.subject_bundle.read_bundle`
  names the record in its findings (`record_signer_untrusted:`).
