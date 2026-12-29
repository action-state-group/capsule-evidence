# PR capsule profile

This profile says what a capsule sealed for a pull request records, how a verifier checks it, and how
a report cites it. The scripts `capsulectl/scripts/pr-capsule-request.sh` and `capsulectl/scripts/pr-capsule-seal.sh` produce it (a CI job may run them). Any producer that follows
this page produces the same capsules: same input, same `capsule_id`.

A PR yields two capsules:

| Capsule | Event | `action_type` | Records |
|---|---|---|---|
| Head capsule | `pull_request` opened / synchronize / reopened | `fyi` | the PR at one head commit: diff, CI |
| Decision capsule | `pull_request` closed | `decide` | the merge decision for that head, the reviews it was decided on, chained to the head capsule |

Each is an ordinary Agent Action Capsule, sealed from a `capsule-seal-request/v1` request by
`capsulectl/scripts/pr-capsule-request.sh` and anchored by `capsulectl/scripts/pr-capsule-seal.sh`. The profile adds no
wire fields: everything below is a field the capsule format already has.

The scripts post no comment. Where this page says "the PR comment", it means one the workflow posts with the `capsule_id`, as capsule-cli's `Seal PR Capsule` action does.

## Purpose label

Proposed: `code_change_review`. **Unregistered.** The capsule-registry "Cross-Profile Purpose
Labels" section has no entries yet; this label is proposed there and is not carried in the capsule
until it is registered. Until then the profile is identified by the shape below, not by a label.

## What a PR capsule records

Free text never enters a capsule. The diff, CI output, reviews and any prompt are reduced to sha256
digests on the runner; only the digests are written to the request, the capsule, the witness or the
PR comment.

| Field | Head capsule | Decision capsule |
|---|---|---|
| `action_id` | `pr-<owner>-<repo>-<number>-<head sha, 12 hex>` | the same, plus `-merged` or `-closed` |
| `operator` | `owner/repo` | `owner/repo` |
| `developer` | the PR author's login, as GitHub reports it | the same |
| `timestamp` | the head commit's committer date | GitHub's `merged_at` (merged) or `closed_at` (closed) |
| `domain` / `provenance` | `action` / `gate` | `action` / `gate` |
| `disposition` | absent | see [The merge decision](#the-merge-decision) |
| `chain` | absent | `{parent_capsule_id: <head capsule id>, relation: confirms}`, when the head capsule id is known |
| `model_attestation` | only if the PR body declares one (self-attested) | absent |
| `review_digest` reference | absent: a head capsule is sealed before most reviews exist | the reviews submitted at or before the decision, when recorded |

References, each `{type, digest_alg: sha256, digest, citation_purpose: acted_on}`. Every entry
carries the registered purpose `acted_on`: the PR's action was performed against that content.
Which digest an entry is, its **role**, is this profile's own field. It is not carried as a capsule
member. It is fixed by the entry's position in `references`, which follows the order below with
the absent entries left out, and by its `type`:

| Role | Type | Digest of | Present |
|---|---|---|---|
| `diff_digest` | `text/x-diff` | `git diff --no-color <base>...<head>` | always, first |
| `ci_result_digest` | `application/json` | the CI job name → conclusion object | always, second |
| `review_digest` | `application/json` | the PR's reviews submitted at or before the decision | decision capsule only, when reviews are recorded (`CAPSULE_PR_REVIEWS_JSON` is set) |
| `prompt_digest` | `text/plain` | a prompt the PR author declared and digested themselves | only if declared, last |

The two `application/json` entries are told apart by position: the CI result is always the second
entry, and a review digest, when present, is the third.

A references list that does not decode this way has no defined roles, and the profile rejects it:
the diff is not first, the CI result is not second, there are more than four entries, a review
entry is on a head capsule, or anything else follows the CI result out of the order above.
`capsulectl/scripts/pr-capsule-check.sh` is that check. It reads a sealed `capsule.json` or the request
`pr-capsule-request.sh` writes, and the producer runs it on every request it writes.

Earlier PR capsules carry the role in `citation_purpose` itself (`diff_digest`,
`ci_result_digest`, `review_digest`, `prompt_digest`), in the same order. Those values are not
registered, and producers no longer write them. Position and type find the role in either form.

Timestamps come from git and GitHub, never the wall clock. A re-run over the same head, CI outcome
and reviews is the same request and the same `capsule_id`, so it is a retry, not a new capsule.

### The merge decision

| Closed event | `decision` | `verdict_class` | Decided by | `approver` | `human_disposed` |
|---|---|---|---|---|---|
| merged | `accept` | `executed` | a `User` account | `human` | `true` |
| merged | `accept` | `executed` | a `Bot` account (merge queue, auto-merge app) | `policy` | `false` |
| closed without merge | `reject` | `denied` | a `User` account | `human` | `true` |
| closed without merge | `reject` | `denied` | a `Bot` account | `policy` | `false` |

"Decided by" is `merged_by.type` for a merge and `sender.type` for a close.

### Digest canonical forms

`ci_result_digest` and `review_digest` are sha256 over the compact JSON that `jq -S -c` prints,
**including its trailing newline**. Keys are sorted and there is no whitespace.

- CI: the object as given, e.g. `{"quality":"success","test":"success"}`.
- Reviews: an array of `{commit_id, reviewer, state, submitted_at}`, one entry per review the
  reviews API returns with `submitted_at` at or before the decision capsule's `timestamp` (every
  such review, not only the latest per reviewer, on any commit; a pending review has no
  `submitted_at` and is left out). Sorted by `submitted_at`, then `reviewer`, `commit_id` and
  `state`. `reviewer` is the review's `user.login`.

## How a verifier checks it

You need the capsule (`capsule.json`, or the artifact record) and read access to the repository.

0. **Shape.** `capsulectl/scripts/pr-capsule-check.sh capsule.json` checks that the references decode into
   roles ([What a PR capsule records](#what-a-pr-capsule-records)). If it exits non-zero, stop:
   without roles there is nothing to recompute against.
1. **Identity and signature.** `agent-action-capsule verify capsule.json` recomputes `capsule_id`
   from the payload. `capsulectl verify --profile <profile pinning the producer key> --capsule
   artifact.json` also checks the producer signature and trust.
2. **Anchor.** `capsulectl cll checkpoint status` re-verifies the witness receipt against the pinned
   witness key.
3. **Recompute the digests from the repository.**
   ```bash
   git diff --no-color "$BASE...$HEAD" | sha256sum                                          # diff_digest
   jq -S -c . <<<'{"quality":"success","test":"success"}' | sha256sum                        # ci_result_digest
   # review_digest (decision capsule): DECIDED_AT is the capsule's timestamp
   gh api --paginate "repos/$REPO/pulls/$PR/reviews" \
     --jq '.[] | {reviewer: .user.login, state, commit_id, submitted_at}' | jq -s -c . \
     | jq -S -c --arg decided "$DECIDED_AT" 'map(select(.submitted_at != null and
         (.submitted_at | fromdateiso8601) <= ($decided | fromdateiso8601)))
         | sort_by(.submitted_at, .reviewer, .commit_id, .state)' | sha256sum
   ```
   Compare each with the reference in that role (by position and type, as in
   [What a PR capsule records](#what-a-pr-capsule-records)). For the CI digest, take the
   conclusions from the head commit's check runs, under the job names the producer recorded.

   The time filter makes reviews left after the decision irrelevant. One change still breaks the
   recompute: **dismissing a review rewrites its `state` to `DISMISSED`**, after the fact and under
   the same `submitted_at`. A `review_digest` that no longer matches, where the reviews API shows a
   dismissed review, is that case: the digest records the state the review had when the PR was
   decided.
4. **Decision capsule.** Check these against GitHub's own record of the PR:
   - its `disposition` matches the PR's state and who decided it;
   - its `timestamp` equals `merged_at` / `closed_at`;
   - its `chain.parent_capsule_id` names a head capsule whose `action_id` carries the same head SHA.

   A decision capsule chained to an older head's capsule is a finding: the merged head was not the
   one the head capsule records. So is one chained to another decision capsule.

   The two capsules sit in different ephemeral logs (see [Limits](#limits)). They are one producer
   stream because they are signed under the same producer key, and that key, not the log, is what
   the `chain` link joins.

## In a report

A PR capsule is ordinary evidence. `capsule_id` commits the payload, not the signing key, so
publishing the request (the file `pr-capsule-request.sh` writes) on a plain profile gives the same id
that the PR comment names. An evidence book (a book profile, kept by the book plugin) seals the request as
its own capsule, which also carries its record header and so has an id of its own. `publish`
reports both: `capsule_id` (the record's id) and `sealed_id` (the id the PR comment names, kept as
the record's `subject_ref`). On a book profile, claims cite the `capsule_id`:

```bash
export CAPSULECTL_JSON=1   # JSON at a terminal too
capsulectl publish --profile <book> --request pr-capsule-request.json   # head capsule
capsulectl publish --profile <book> --request pr-decision-request.json  # decision capsule
```

An Evidence Result v0 **requirement** claim, under a `process` requirement of the Evidence Contract,
cites both capsule ids in `evidence[]` (on a book profile, the ids `publish` reported as
`capsule_id`), e.g. "merged only after review and green CI" (abridged):

```json
{
  "id": "pr-45-merge-review",
  "contract_ref": "ec:example-repo-merge-policy:2026-10-01@1",
  "requirement_ref": "r-merge-after-review",
  "tier": "recomputed",
  "grade": "...",
  "sufficiency": "SATISFIED",
  "verdict": "met",
  "evidence": [
    { "digest_alg": "SHA-256", "digest": "<head capsule id>" },
    { "digest_alg": "SHA-256", "digest": "<decision capsule id>" }
  ],
  "proofs": [],
  "presentation": { "...": "..." }
}
```

`capsulectl book result build` resolves each cited id to the book record that carries that capsule; a
`sealed_id` is refused with the record id to cite instead.
`capsulectl book report build --card process` then renders the claim and its evidence the same way it
renders any other evidence; the PR profile needs no card of its own.

## Limits

- **Same-repository PRs only.** A fork PR's `pull_request` events, `closed` included, carry no
  repository secrets, so there is no signing key to seal with. Do not use `pull_request_target`
  to reach forks: it runs with the base repository's secrets. The gap is documented, not silent.
- **Self-attested.** The author login, the reviews and the CI conclusions are what GitHub reports
  to the runner, recorded under the producer's key. The capsule shows they were recorded and not
  changed since. It does not show that GitHub reported them correctly.
- **A digest of public data commits; it does not hide.** Logins and review states come from a small
  space. Anyone who can guess them can confirm a guess against `review_digest`. The digest keeps
  the logins out of the capsule's text; it is not confidentiality.
- **The decision capsule's parent is found, not given.** A workflow that runs these scripts reads it from the
  head-capsule comment for the merged head SHA. The decision capsule's own comment starts
  differently ("Sealed the merge decision …"), so re-running the closed job finds the same parent
  and reproduces the same capsule. A verifier checks the parent as in step 4 and does not trust the
  comment.
- **Auto-merge reads as a human decision.** When a user enables auto-merge, `merged_by` is that
  user, so the decision capsule records `approver: human`, `human_disposed: true`: a person enabled
  the merge, though GitHub performed it.
- **One ephemeral log per run.** Each capsule is anchored in its own size-one log. A durable,
  continuously appended record is the book you publish the requests into ([In a report](#in-a-report)).
