### Fixed (python): `permalink --public-key-file` puts the ML-DSA key in the bundle

- `capsule-evidence permalink FILE.json --public-key-file KEY.pem` now puts the ML-DSA public key in the
  bundle and its link, so the signature can be checked from the file. Without the key it says so in one
  line (#1388).
