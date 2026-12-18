# History `anchor_witnessed` and the public cll-binding witness

Issue: [#993](https://github.com/action-state-group/capsule-evidence/issues/993). Status: Codex converged; Sherlock confirmed the what (2026-12-18).

## The question

`capsulectl verify --history … --receipt R --anchor-witness-policy P` reports `anchor_witnessed`
FAIL for every Receipt the public witness (`witness.agentactioncapsule.org`, capsule-anchor, a
cll-binding witness) issues for a History's checkpoint. Which side changes: the check, the witness,
or the producer?

## The three layers

All citations are `origin/main` of each repository on 2026-12-18.

**Spec (owner).** agent-action-capsule `spec/interop-profile-v1.md`:

- §6.2.2, "The entry" (line 669): "The Receipt's leaf entry E is the 32 raw octets of the anchor's
  digest: SHA-256 over the `cll-checkpoint` octets in the one form of §6.2.1, which is
  `anchor.digest` [P-31]. The leaf hash is SHA-256(0x00 || E) … A witness that registered the
  checkpoint in any other form registered other octets, and its Receipt does not cover this anchor."
- §6.2.2 check procedure, steps 3 and 4 (lines 697 to 706): rebuild the root from E; "If no listed key
  and proof verify: `FAIL`. The Receipt is not by an accepted witness, or not over this anchor."
- §6.2.2 `anchor_witnessed` (lines 712 to 716): `PASS` when one or more Receipts pass, `FAIL` when
  none passes and one or more fail.
- §6.2.1 (lines 497, 501-504): the checkpoint is a tagged COSE_Sign1 with an attached payload, so the anchor is
  SHA-256 of those whole octets.

**Producer.** A History's anchor is `sha256(checkpoint statement)`:
capsule-evidence `capsulectl/cli/witness_scrapi.go:120` (`anchor := sha256.Sum256(statement)`) and
`capsulectl/cli/witness_scrapi_test.go:107`. The witness side of the public cll witness is
capsule-anchor: for a COSE_Sign1 with an embedded payload it derives the entry as SHA-256 of the
RFC 9052 Sig_structure (`entry_hash_scheme: "sig_structure"`, `packages/capsule_anchor/anchoring/router.py:391-397`);
`POST /checkpoints` registers "the 32-byte checkpoint digest, not the submitted COSE or JSON"
(`anchoring/service.py:980-982`); `POST /register` registers the 32 raw submitted bytes under the
legacy rule, entry = SHA-256 of them (`service.py:973-983`). The CT leaf preimage is that entry's
raw 32 bytes (`service.py:915-916`). So no route yields E equal to the anchor for a fresh registration: `/checkpoints` gives
SHA-256 of a digest of the nine-field record, `/register` of an anchor gives SHA-256(anchor), and
`/transparency/register-statement` of the checkpoint gives SHA-256 of its Sig_structure. One
exception: on a cache miss under the new scheme `register-statement` also looks up the legacy
full-envelope hash and returns an earlier Receipt (`service.py:390-405,1813-1817,1867-1881`); that hash equals the
anchor only for the same checkpoint bytes registered earlier under the legacy rule, so it is a replay
of old entries, not a way to witness a new checkpoint.

The client side already exists: capsule-evidence's SCRAPI submitter posts the checkpoint statement bytes,
exactly as signed, to `POST /entries` (`capsulectl/cli/witness_scrapi.go:20-24,46-76`; the test server
`witness_scrapi_test.go:35-48` returns 201 and a Receipt over `SHA-256(body)`). capsule-anchor's
README lists only `GET /entries/{id}` (`README.md:545`), no `POST /entries`, so the hosted witness is
not a `scrapi+https://` witness.

**Reader.** `capsulectl/cli/verify_history.go:316-324` (`addAnchorWitnessed`) takes the History's
anchor from the first exchange's `anchor.digest` (`:270-271`) and calls `anchorWitnessed`
(`capsulectl/cli/verify_history_frame.go:119-125`), which calls agent-action-capsule's
`CheckAnchorWitnessed` (`go/witness/anchor.go:355`, `CheckAnchorReceipt` at `:309-314` takes the
anchor's raw octets as the leaf). The reader is faithful to §6.2.2. The test
`witness_scrapi_test.go:107-109` (SCRAPI-binding Receipt over the anchor: `PASS`) and `:129-135`
(cll Receipt for the same checkpoint: `FAIL`) already pin the result.

evidencebook already handles this from the other side: a cll witness's Receipt travels beside a
card in `x-standard-history-anchor-witness/v0` and is tied to the card's signed anchor by its own
check, `reader_witnesses` (evidencebook `capsulectl/internal/deal/deal_standard_history.go:770-786`, ruling u220 cited there;
the check is `deal_verify_card_witness.go:44`, called from `deal_verify_reader.go:98`). That check is not `anchor_witnessed`.

## Options

1. **The check accepts a cll Receipt by a stated rule.** Rejected. The spec's "The entry" text says
   a Receipt over any other octets does not cover this anchor. A leaf of SHA-256 of a Sig_structure
   or of a record digest is not evidence that the anchor was registered; accepting it would make
   `anchor_witnessed` PASS on something the profile defines as not witnessing the anchor, and would
   diverge from the Go, Python, Rust and TypeScript implementations and their vectors
   (`vectors/anchor-witness-v1`). It also needs a spec change in agent-action-capsule.
2. **The witness issues a Receipt whose leaf is the anchor.** Recommended. The witness registers the
   anchor itself as a leaf: a registration whose entry E is the raw anchor digest (for the checkpoint
   statement, SHA-256 of its exact octets, which is what a SCRAPI-binding witness already does).
   Concretely: a SCRAPI `POST /entries` on capsule-anchor (content type `witness.SCRAPIContentType`,
   201 and a COSE Receipt) that registers the posted statement bytes under the legacy rule, so that
   capsule-evidence's existing client works unchanged once the profile's witness endpoint is configured
   as `scrapi+https://witness.agentactioncapsule.org`. capsule-anchor today derives Sig_structure
   entries for a COSE_Sign1, so this is a new route there.
   Algorithm compatibility: capsule-anchor signs Receipts with `alg` -19 (`README.md:400-406`).
   v1 allows only -8 and -7 (`interop-profile-v1.md:646-649`); `interop-profile-v2.md:651-653,687,705`
   accepts -19 and keeps the same entry rule, and the Go checker implements v2. The contract for a
   verifier is therefore v2, and the leaf rule is unchanged. Nothing in the
   check, the spec or the producer changes, and every verifier passes it.
3. **The producer anchors what the witness logs.** Rejected. The anchor is fixed by §6.2.1 as
   SHA-256 over the checkpoint octets and is signed into the answer; no producer-side choice makes it
   equal to SHA-256(Sig_structure) or SHA-256(record digest) without changing the spec's anchor.
4. **Documentation only.** Needed beside option 2, and the whole fix until option 2 ships: the
   History docs say a Receipt from a cll-binding witness (such as the hosted witness today) does not
   witness a History anchor, so `anchor_witnessed` FAIL for it is correct; a scrapi+https witness's
   Receipt passes; a cll Receipt may travel in evidencebook's extension and be checked by
   `reader_witnesses`.

## Recommendation

Keep `anchor_witnessed` as it is (no verifier change). Fix the public witness (option 2) and
document the interim (option 4). The verifier text and docs are a small change here in
capsule-evidence (`capsulectl/cli`); the route that makes PASS possible is in capsule-anchor. The
hand-off:

- capsule-anchor: a SCRAPI `POST /entries` registering the posted statement bytes under the legacy
  rule, with a test that delivery through capsule-evidence's SCRAPI client yields a Receipt that passes
  `CheckAnchorReceipt` for `sha256(statement)`. Files: `packages/capsule_anchor/anchoring/service.py`,
  `router.py`.
- capsule-evidence: a doc line in the `verify --history` documentation stating the cll rule above.
- agent-action-capsule: no spec edit (v2 already covers alg -19).
- capsule-anchor route policy (Sherlock, 2026-12-18): a public `POST /entries` that registers any
  posted bytes is an open append, so the hand-off states what it accepts: at minimum a well-formed
  COSE_Sign1 within a size cap and a rate limit, whose signature verifies under the issuer's
  resolved key, resolved as `POST /checkpoints` does (the pinned key of an enrolled log, which keeps
  its issuer binding, else the key the header names: `checkpoint_cose.py:409-447`; a signature that
  does not verify is refused with 401, `README.md`); further restrictions are the service's. SCRAPI leaves that policy to the service.
- capsule-evidence, `capsulectl` text only: a FAIL for a Receipt whose leaf is not the anchor names that
  case in the detail without asserting a cause the verifier cannot tell apart (a wrong key, a bad
  signature and a different leaf all fail the same way), for example "No accepted witness key verifies
  this Receipt over the anchor. A cll-binding witness may have registered a different leaf.", so a
  reader does not take an honest witness for tampering. The result stays `FAIL`.
- Verifier versions for -19: v2 P-73 (`interop-profile-v2.md:3586-3591`) says a verifier on the v1
  Receipt form reports `FAIL` for `alg` -19 and a witness SHOULD NOT issue -19 until the verifiers its
  relying parties use accept it, and the previous v2 Receipt form also reports `FAIL` for -19. The
  hand-off lists the exact deployed versions of the verifiers the hosted witness's relying parties
  run (the capsulectl pin, the Python and TypeScript packages) with -19 support shown for each.

What a verifier reports does not change (cll Receipt: FAIL, SCRAPI-binding Receipt over the anchor:
PASS), so Sherlock's confirmation is of the what: that FAIL for a cll-binding Receipt stays correct.

## Acceptance for #993

- Documentation-only part: `capsulectl verify --history` against the live witness with a pinned
  policy (the witness's key) and only its cll Receipt for the same checkpoint reports the documented
  `anchor_witnessed` FAIL.
- Option 2 part (capsule-anchor): the same run with a Receipt from the new route reports PASS.
- capsule-anchor test: `POST /entries` refuses a body that is not a COSE_Sign1 and one over the size cap,
  and refuses (401) a statement whose signature does not verify, including one signed with a different
  key for an enrolled issuer.
- capsule-evidence test: `verify --history` with a cll Receipt shows the new FAIL detail text.
