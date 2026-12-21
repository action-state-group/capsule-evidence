# Personal-Agent History Profile v0, Basic level: conformance vectors

These vectors exercise the Basic level of `spec/personal-agent-history-profile-v0.md`
(`personal_history_basic/1`), an informational host profile written against
`spec/interop-profile-v0.md` (`evidence-interop/0`, cited as IP). They publish the acceptance run
of its §6.4 (open point PA-11). Every case cites the sections its expected values come from.

## Derivation

**The positive run comes from an IP responder.** `responder-run.json` holds every request and
reply of the run as the octets carried. The responder is evidencebook's `Book.Respond`, unmodified,
from <https://github.com/action-state-group/evidencebook> at commit
`14049a70ddb19d7010624e740d97b5e62ddad17b`. `producer/main.go` drives it. It seeds a holder stream
of four deals, registers the Basic level definition for one recipient, and asks for each deal as
that recipient. It uses a fixed clock and test keys, so every run gives the same bytes. To
reproduce the file, set up that repository as its `docs/THIRD-PARTY-VERIFIER.md` §2 describes,
then run:

```bash
git checkout 14049a70ddb19d7010624e740d97b5e62ddad17b
mkdir -p test/interop/personal-history
cp <this directory>/producer/main.go test/interop/personal-history/main.go
go run ./test/interop/personal-history > responder-run.json
```

The output's SHA-256 is `run_sha256` in `manifest.json`.

**Regenerated for the sealer's time marker (evidencebook#1336).** The responder's book now seals
the signed Capsule member `evidence_time_marker` (`{"rule":1}`) on every record, so every record id,
checkpoint and signature in the run changed. The previous `run_sha256`,
`8cbf6272ab8f42c534e45e0b1f90358cbb88b5e3cf0263bf79bd92d53d606684` (evidencebook
`b2605f7f243c295d21a6ef1376f09bf4fbe5b87e`), is gone; the current one is in `manifest.json`. The
Basic level, the cases and their expected statuses are unchanged; only the octets they quote moved.

That page's own test responder (`test/interop/answer`) seeds seven `observation` records and
registers no derivation, so it refuses a Basic level request. `producer/main.go` calls the same
`Respond` over a book seeded for this profile.

**Everything else is written by
`python/scripts/generate_personal_history_basic_v0_vectors.py`**, except this README and
`producer/`. The script reads `responder-run.json`, uses no repository implementation, and states
every expected status by hand from the profile text. Each case's `source` says where its octets
come from:

- `responder`: the run's requests and replies, unchanged;
- `derived: …`: replies taken from the run and then changed in a way no conforming responder
  would. Where the case says so, they are re-signed with the holder key or the second holder key.

`python/tests/test_personal_history_basic_v0_vectors.py` checks the corpus from the case inputs
alone:

- It runs every exchange through the IP reference verifier (`agent_action_capsule.interop_profile`)
  and applies §6.1 to the result.
- It derives the seven History properties of §6.2 and the deal states of §5 with its own
  evaluator, written from the profile.
- It runs the §8.3 tick path check over each tick path, with the IP reference verifier's checkpoint
  and consistency-proof steps.
- It compares all three with the case's whole `expected` block.
- It checks that each row of the §6.4 mutant table has a case that fails the property the row
  names.
- It runs twelve defective History evaluators, each of which must disagree with at least one
  case, and one evaluator that counts envelopes §6.1 rejected, which must also disagree.
- It runs two defective tick path checks: one that skips the consistency proof must disagree with
  `mutant-tick-path-consistency-changed`, and one that skips step 1 must pass a path the correct
  check fails, at another anchor or for a stream no accepted Artifact names.
- It regenerates the directory twice and requires both runs to be byte-identical to the committed
  files.

## What each case pins

| Pin | Where |
|---|---|
| Trust roots | `pins.trust_policy`: the holder key as the accepted responder key (and the second holder key in `mutant-second-trusted-key`), the holder stream's two checkpoint log keys (`iss`, `sub`, `kid`) |
| Verification policy | `pins.verification_policy`: offline, `evidence-interop/0`, the three CLL kinds |
| Contract version | `pins.contract_ref` and `pins.contract_digest`. The document is `contract.document`: one requirement, `r-deal-steps`, for which a Basic level answer is the only evidence (§6.1). Its shape is that of the IP corpus contract. The Evidence Contract v0 schema it names (`contract.schema`) is not in this repository, so the contract is not validated against it here |
| Evaluation time | `pins.evaluation_time` |
| Inputs | `inputs`: §8.2's one-file History (`history`, `definition`, `exchanges`), holding the requests the recipient itself made and the replies it received (`mode` `asked`, §8.1). Requests and replies are JSON octets, given as text |

**All keys are test keys.** Each private key is the Ed25519 seed SHA-256 of the label in
`test_keys`. Never use one for anything else.

The holder stream is in `holder_stream`. It lists the four deal references, the three selected,
every record with its deal and kind, and the two checkpoints. The History is answered at the
second checkpoint.

## Cases

| Case | §6.4 mutant | Source | Fails |
|---|---|---|---|
| `history-basic` | (the positive run) | responder | nothing: every History property `PASS`, every envelope accepted, each requirement row `envelope-4` |
| `mutant-step-kind-in-transit` | one step's kind changed in an artifact in transit | derived | IP `artifact_digest` |
| `mutant-deal-added-to-definition` | a deal added to the definition the recipient holds | derived | `definition_binding` |
| `mutant-envelope-for-deal-not-selected` | an envelope, signed by the holder key, for a deal not selected | responder | `selection_coverage` |
| `mutant-selected-deal-not-answered` | a selected deal not answered | derived | `selection_coverage` |
| `mutant-second-trusted-key` | one deal answered under a second key the relying party also trusts | derived | `single_signer` |
| `mutant-deal-at-another-anchor` | one deal answered at another anchor | responder | `single_anchor` |
| `mutant-deal-at-another-anchor-request-at-history-anchor` | the same, read as the table's parenthesis reads it | derived | IP `anchor_match` |
| `mutant-record-kind-outside-list` | a record kind outside §3, re-signed by the holder key | derived | `record_kinds` |
| `mutant-member-outside-reads` | a record carrying a member outside `reads`, re-signed by the holder key | derived | `artifact_form` |
| `mutant-definition-reads-widened` | a definition whose `reads` adds `statement` and `counterparty_ref` | responder | `definition_form` |
| `multi-stream-one-tick` | (§2: the positive deals, each in its own stream, at one witnessed checkpoint tick) | derived | nothing: every History property `PASS`, every envelope accepted, each requirement row `envelope-4` |
| `mutant-multi-stream-mixed-anchor` | (§2: the same, one deal at its own stream's checkpoint) | derived | `single_anchor` |
| `mutant-artifact-not-jcs` | an Artifact that is not exactly JCS (a space added), re-signed by the holder key | derived | `artifact_form` (and `record_kinds`) |
| `mutant-entry-digest-not-digest` | an entry `digest` that is not a digest, re-signed by the holder key | derived | `artifact_form` |
| `mutant-entry-leaf-index-text` | an entry `leaf_index` given as text, re-signed by the holder key | derived | `artifact_form` |
| `mutant-read-member-object` | a read member holding an object, re-signed by the holder key | derived | `artifact_form` |
| `mutant-committed-at-fraction` | a `committed_at` with fractional seconds, re-signed by the holder key | derived | `artifact_form` |
| `mutant-event-time-claim-offset` | an `event_time_claim` with a UTC offset in place of `Z`, re-signed by the holder key | derived | `artifact_form` |
| `mutant-epistemic-type-outside-el` | an `epistemic_type` outside EL §4.1, re-signed by the holder key | derived | `artifact_form` |
| `multi-stream-earlier-tick` | (§2, §8.3: three streams at one anchor tick, one committed through an earlier tick, with its tick path) | derived | nothing: every History property `PASS`, the tick path check `PASS` |
| `mutant-tick-path-consistency-changed` | (§8.3: the same, with the tick path's consistency proof changed) | derived | nothing: every History property `PASS`, the tick path check `FAIL`, still accepted |
| `refused-other-requester` | a request under the definition from another requester | responder | refused `not_authorized`: refusal properties `PASS`, row `refusal-withheld` |

## Reading the expected values

- `exchanges[]` gives each reply's IP §7.1 statuses (`properties`), whether §6.1 accepts it
  (`accepted`), its IP §8.1 row for `r-deal-steps`, and its claim.
- `history_properties` gives the seven §6.2 statuses. `accepted` is true when every envelope is
  accepted and every History property is `PASS`. `deal_states` (accepted Histories only) gives the
  number of selected deals and each deal's §5 state.
- `tick_paths` (the two tick path cases only) gives each tick path's §8.3 check status, beside the
  History properties and never among them: it does not change `accepted` (§6.2).
- `fails` names the property the §6.4 table names. A case may fail other properties too. Each of
  those is a consequence that the case states and the test derives.
- Every accepted envelope has `anchor_inclusion` `NOT_CHECKED`, `verification_binding`
  `NOT_PRESENT` (not required), and row `envelope-4`: `UNKNOWN`, `UNKNOWN`, `not_evaluable`. No
  case yields `met` or `not_met` (§6.1).

The profile leaves some readings open. This corpus fixes them as follows:

- **History properties count only envelopes §6.1 accepted** (§6.2). An envelope that fails an IP
  property is not counted, so the deal it answers counts as unanswered. That is why
  `mutant-step-kind-in-transit` also fails `selection_coverage`.
- **The other-anchor mutant has two readings.** §4.3 has every request name the History's
  anchor, and §6.4 says the mutant fails "`single_anchor` (and IP `anchor_match`)". The two
  failures cannot happen together:
  - If the request names the History's anchor, IP `anchor_match` fails, §6.1 rejects the envelope,
    and §6.2 never sees it. So `single_anchor` passes, and `selection_coverage` fails.
  - If the request names the other anchor, which is what the responder answers when asked,
    `anchor_match` passes and `single_anchor` fails.

  The corpus holds one case for each reading.
- **`artifact_form` reads `reads` from the definition the recipient holds.** In
  `mutant-definition-reads-widened` the records carry neither added member, so `artifact_form`
  passes under either reading.
- **The multi-stream cases are derived.** The responder of the run serves one stream. In
  `multi-stream-one-tick` each selected deal's records move to a stream of their own,
  `deal/<deal reference>`, in their order, with `leaf_index` counted from 0 in that stream; each
  request names the tick in `expected_pin`; each reply is re-signed by the holder key over that
  request. The tick and the one stream's checkpoint in `mutant-multi-stream-mixed-anchor` are label
  digests, not real checkpoints: at the Basic level a verifier checks only that every envelope
  names the same anchor (§2, PA-14). The definition, and so the derivation, is the positive run's.
- **The tick log is real; the ticks' trees are not.** In the two tick path cases the earlier tick and
  the anchor tick are checkpoints of one tick log (`holder-tick-log`), in IP §6.2.1's one form,
  signed by the holder log key, and the consistency proof between them is real. Each entry of the
  tick log is a label digest standing for a tick's root: how a tick commits to each stream's
  checkpoint is not checked at the Basic level (PA-14). Each checkpoint's `sub` is the bare log id, as CLL 0.9 writes it (the same for
  every checkpoint of the log).
- **An Artifact that is not exactly JCS has no records to read**, so `mutant-artifact-not-jcs`
  fails `record_kinds` as well as `artifact_form`. The other entry-form mutants keep a readable
  Artifact and fail `artifact_form` only.
- **A definition with one more deal still has a valid form.** In `mutant-deal-added-to-definition`
  the selection stays sorted and free of duplicates, so `definition_form` passes. Only the binding
  and the coverage fail.
