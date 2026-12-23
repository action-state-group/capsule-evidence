# Disclosure pack profile v0 vectors

Written by `generate.py` from [the profile](https://github.com/action-state-group/evidencebook/blob/main/docs/disclosure-pack-profile-v0.md),
which evidencebook keeps with its own copy of these vectors. From the repository
root:
`python3 go/store/testdata/disclosure-pack/generate.py go/store/testdata/disclosure-pack`
(needs `cryptography` and `rfc8785`). Expected results are written by hand; only
digests and signatures are computed.

| File | Contents |
|---|---|
| `members.json` | `valid` members (`adoptable: false` marks one a signer refuses although the schema admits it) and `refused` members the schema refuses, `at` naming where |
| `digests.json`, `digests/` | signed `disclosure-policy/0` files with their file and policy digests: one, the same member signed by another key, and one with a member changed |
| `shapes.json` | each earlier `policy` shape, its digest, and what the profile's migration table reads from it (`reads` states only what the table does); the two Service History shapes also carry `service_history_served`, the definitions the book's key serves (a key serves one revision: `/1` serves `service_history/3` and `/4`, `/3` serves `/5` and `/6`), which the earlier member does not say. A shape's `counterparty` is what the table reads, not the full signed tier: a member also lists in `counterparty` the Service History its key serves (profile section 3), which an earlier policy does not say, so the Mesh plugin's shapes test adds those digests itself |
| `check-cases.json` | `policy_mismatch` cases: what the asker retained, its request, the refusal reason, the evidence it holds (for `policy_declined`, `retained.log_id` and `evidence.checkpoints`; `may_be_unservable` on a record the responder may never serve, which makes its `no_such_subject` NOT_CHECKED; `carriage_authenticated` where the verdict depends on a signed tier, with `included` for a counterparty-only answer refused by `policy_declined` or `not_authorized`), and the expected result |

Three `may_be_unservable` check cases and the `standard_history/6` cases exist only here (evidencebook has 188, this copy 198); `generate.py` keeps them, so a recopy of the other files must keep them too.

Here `go/store/disclosure_pack_vectors_test.go` runs all of them, and
`rust/capsule-emit-store/tests/disclosure_pack_vectors.rs` reads the members,
digests and check cases from this directory; Rust has no migration reader, so it
does not read `shapes.json`.
