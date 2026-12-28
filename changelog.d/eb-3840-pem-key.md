### Added (capsulectl): signing keys from a PEM file (#1486)

- `--signing-key-file`, `--checkpoint-signing-key-file` and `key show-public` also read an unencrypted PKCS#8 Ed25519 PEM key, so an existing key is used where it is. An encrypted or non-Ed25519 key is refused with the reason.
