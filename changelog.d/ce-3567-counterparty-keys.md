### Added (Go): keys for a store per counterparty

Go store: `DeriveCounterpartyKeys` derives a record key (Ed25519, and the seed of an ML-DSA one), a checkpoint key, a log id and an operator name for one counterparty from a kept 32-byte secret and a random 16-byte index, with HKDF-SHA256, so that a store per counterparty shares no value with the others; the one secret to back up is the root, and each store's index must be kept too (actionstate#3567). Vectors: `go/store/testdata/counterparty-keys/`. No record format changes.
