### Added (python, go, ts): a withheld field is committed as a salted pair, marked in the record

- A digest-committed field can be withheld safely: `emit.SealInput.SaltInput`/`SaltOutput` (Go) and `salt_digests=True` or `produce.SealInput.salt_input`/`salt_output` (Python) commit the digest of a `{"salt", "value"}` pair under a new salt per field, mark it `agent_input_commitment`/`agent_output_commitment: "salted-pair/1"`, and return the pair, which the capsule does not hold. `verify_input_digest` takes the pair for a marked field and nothing else.
- A retained original of a marked digest must be the salted pair (Go, Python and TypeScript artifact readers); a mark a reader does not know is not reported verified. `salt_digests` refuses a composition that would mint its own members: seal each member first and keep its pair.
- `seal()`, `log()` and `received()` (Python) refuse an `extra_compute` or `model` member named for a digest or commitment the builder writes, instead of letting it replace what was sealed ([#1457](https://github.com/action-state-group/capsule-evidence/issues/1457)).

Records written with `salt_digests=True` before this release are a third form of their own: the salt is inside the record as `digest_salt`, there is no mark, and the digest is not the JSON-DIGEST of the value, so no verifier checks a shown value against it.
