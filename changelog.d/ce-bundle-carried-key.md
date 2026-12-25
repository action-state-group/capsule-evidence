- Go and `capsulectl` require agent-action-capsule `go/v0.36.0`, which checks an
  ML-DSA record signature under a public key the bundle carries
  (`record-keys/v1`). Such a key is never trusted. `capsulectl verify --bundle`
  with no trusted key, or only others, is INCOMPLETE: `producer_trust` is
  withheld and `untrusted_signers` names each record (signature passed, key
  source `bundle`). `go/store` `VerifyBundle` and `VerifyBundleWithKeys` accept
  as before and name the record in `Findings` (`record_signer_untrusted:`).
