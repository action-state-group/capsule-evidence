# capsule-evidence-store


An evidence book over a Checkpointed Local Log, and the evidence request
interaction (`draft-mih-agent-evidence-request`, profile `evidence-interop/3`) on both
sides of it, in Python. Import it as `capsule_evidence_store`.

It builds no Evidence Bundles; the Go package `go/store` does (see [Scope](#scope)).

A log keeps the format it was started in. A book whose log was started by version 0.0.8 or
earlier of this package stays readable and can be written to, and refuses every evidence
request: `evidence-interop/3` needs the newer log format. To answer again, start a new log: a
`Book` with a new `log_id` on a new store. Keep the old store for its records.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install capsule-evidence-store
```

It implements the same semantics as the Go module in this repository: for
the same calls it seals the same records, issues the same checkpoints and
answers with the same reply octets.

## Asking, receiving and responding

```python
import secrets

import capsule_evidence_store as eb

# Each side is a book: a signer for its records, a key for its log, and a store.
# Keep the seeds: they are the book's identity (here fresh ones, for the example).
responder = eb.Book("responder", "responder-operator", signer=eb.Ed25519Signer(secrets.token_bytes(32)),
                    log_id="responder-log", log_key=eb.Ed25519Signer(secrets.token_bytes(32)),
                    store=eb.FileStore("responder-book"))
requester = eb.Book("requester", "requester-operator", signer=eb.Ed25519Signer(secrets.token_bytes(32)),
                    log_id="requester-log", log_key=eb.Ed25519Signer(secrets.token_bytes(32)),
                    store=eb.FileStore("requester-book"))

# The responder holds a record about "alice" and has issued a checkpoint over it.
record = responder.append(eb.Entry("observation", eb.OBSERVED_EVENT,
                                   subject_ref="order-1", counterparty_ref="alice"))
responder.checkpoint()
digest = record.record_id                              # what the request asks for
anchor = responder.checkpoints()[-1].anchor_digest     # the checkpoint the requester pins

# As a requester: record that you asked, before sending. Coverage says how current
# the answer must be: pin the checkpoint (expected_pin), or accept a freshness
# bound (min_freshness=1); give exactly one of the two.
sent = requester.request(eb.EvidenceRequest(eb.Subject("record", digest),
                                            eb.Coverage(expected_pin=anchor)), "responder-1")
request_octets = sent.octets  # transmit these

# As a responder: answer a request. authenticated_requester is the identity
# your transport authenticated, or "" for a caller it did not.
reply, answered = responder.respond(eb.Message(request_octets, eb.MEDIA_TYPE_JSON),
                                    eb.RespondOptions(authenticated_requester="alice",
                                                      policy=eb.SharePolicy(history_segments="peers")))
reply_octets = reply.message.octets  # transmit these back

# Then record what came back, verified under the keys you pinned for the
# responder, or, once your waiting window closed with nothing, the absence
# (requester.record_absence(sent.record_id, window_end)).
keys = eb.ResponderKeys(signer=responder.key_id, checkpoint=responder.checkpoints()[-1].key_id)
requester.record_response(sent.record_id, eb.Message(reply_octets), keys)
```

A book answers `standard_history/1` (the standard card over `full_history`) to any
authenticated requester when it is opened with
`card_derivations={eb.DERIVATION_STANDARD_HISTORY: eb.CardDerivation(derive)}`, where
`derive(input)` returns the card's JCS bytes as of `input.anchor` from the servable
`input.records`. The host that owns the card's meaning derives and checks it; the store
keeps the gate, the anchor, the reply envelope and the seal, and checks only that the bytes
are one JCS object. A requester gets it by asking (`book.respond`). No `standard_history/1`
staple is built any more (`eb.staple` builds only `history_card/2`);
`eb.check_staple(staple, holder, checker)` passes an issued `standard_history/1` or `/3`
one only when the host's `checker` accepts it. Without a registration the derivation is
`derivation_unsupported`; without a checker such a staple is never accepted.

The records it seals:

| Record type | Sealed by | Statement |
|---|---|---|
| `evidence_request` | `Book.request`, before sending | the request as sent, and the responder asked |
| `evidence_response` | `Book.record_response` | the outcome (`artifact`, `refusal`, or a verified reply that failed a check), with the reply's octets as its payload |
| `recorded_absence` | `Book.record_absence` | the profile's absence record (§6.4) |
| `unverified_reply` | `Book.record_response`, once per open request | a reply arrived and did not verify: the request's digest, the reply's digest when it was read, the sender unknown |
| `reply_failed_verification` | `Book.record_absence`, for a request with that note | the close of its window, in place of an absence |
| `evidence_request_answered` | `Book.respond`, for an authenticated requester | what was answered, naming no requester; never served |

A reply not signed under the pinned responder key for the request is
refused and is not an outcome: the request stays open for the genuine answer.
It is noted when it decodes cleanly to an object with `artifact_digest` or
`reason`, or is over a carrier limit; anything else, such as an HTML error page,
leaves no note. Malformed and unauthenticated requests are
answered but never grow the log.

## The shelf

A shelf is one subject key's books in one SQLite file (evidencebook#254 §2),
the same file Go's `OpenSQLiteShelf` and Rust's `Shelf::open_sqlite` write: Go,
Python and Rust each open, continue and verify the others' shelves.

```python
import sqlite3
from capsule_evidence.artifact.sqlite import SqliteArtifactStore

db = sqlite3.connect("profile.db", isolation_level=None, check_same_thread=False)
db.execute("PRAGMA foreign_keys=ON")
originals = SqliteArtifactStore(db, "my-namespace", [signer.public_key()])
originals.init()

with eb.Shelf.open_sqlite("profile.db", operator="my-operator", signer=signer,
                          checkpoint_key=log_key, originals=originals) as shelf:
    book = shelf.open("deal/1")            # one CLL log per book
    book.append(eb.Entry("observation", eb.OBSERVED_EVENT, payloads=(b"...",)))
    cadence = shelf.cadence(eb.CadenceConfig(log_id="deal-cadence/0123456789abcdef",
                                             ended=is_closed, witness_ids=["w"],
                                             witnesses=directory))
    result = cadence.tick(now)             # due on time alone
    cadence.witnessed(result.tick.n, receipt)
```

- Each book is its own Checkpointed Local Log in the file (`cll.log.sqlite`),
  checkpointed by CLL's checkpoint runner; its records and checkpoints are the
  shelf's `book_records` and `book_checkpoints`, and its payloads go to the
  one artifact store (`capsule_evidence.artifact`). A book's open appends a record
  stored but not yet in its log (a crash between the two writes).
- The shelf takes an exclusive `flock` on `<file>.lock` (unix only), or the
  host passes a lock it already holds (`held_lock`).
- `Shelf.host_log` opens a log whose records the host seals itself, in the
  cadence or outside it; `Shelf.legacy` opens a pre-shelf log in the cadence.
- `Cadence` cuts ticks, verifies witness receipts with AAC's verifier, and
  gives a log checkpoint's witnessed chain (`chain`) and a tick's
  `standard_history/1` anchor (`standard_history_anchor`).
  `import_legacy` carries a pre-shelf cadence in.

## What it reuses

The request map, the reply envelope, the signed refusal, RFC 8785 and
capsule ids come from `agent-action-capsule`. The MMR, its proofs, the
checkpoint claims map, the SQLite log and the checkpoint runner come from
`checkpointed-local-log`, and a shelf's artifact store from `capsule-evidence`.
The package adds
the book, its record capsules, the responder's decision steps (as Go's
`evidencerequest.Decide` orders them) and the canonical Artifact.

## Checkpoints the store refuses

Some checkpoints another program wrote, accepted before, are now refused, and the error names the fault: a consistency proof that is missing, wrong or present where the log did not grow; a `leaf_count` that does not match `log_size`; claims that are indefinite-length, out of deterministic order, keyed by something other than integers or texts, nested deeper than 16 levels or over 10000 items; a non-deterministic envelope encoding; and an `issued_at` with a lower-case `t` or `z` or a leap second.

## Scope

It answers over the native binding (JSON or CBOR octets in, octets out);
carrying them over A2A or MCP is the caller's. It keeps the three
authenticated indexes whose roots a checkpoint commits (record_id,
subject_ref and subject_id; subject_id's root only once it holds a leaf),
but serves no proofs over them, builds no Evidence Bundles and seals no
field commitments (it reads and keeps those a Go book sealed). It writes
and admits the subject convention v0 (`subject_root`, `subject_close`) and
verifies subject bundles (`evidencebook.subject_bundle`), but does not
build them.

Every record the book seals carries a time marker, and the shelf prunes superseded
checkpoint copies: see the [store notes](https://github.com/action-state-group/capsule-evidence/blob/main/docs/store/README.md).

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e ".[test]"
.venv/bin/python -m pytest -q
```

The interoperability scripts in `interop/` reproduce the Go runs byte for byte;
CI runs them (`store-interlock.yml` and the `store` job of `python.yml`).

The deal record profiles are not part of this package: it neither imports nor ships them.
