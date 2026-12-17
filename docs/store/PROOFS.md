# Proof files (`go/store/proofs`)

`go/store/proofs` builds and reads the proof file of agent-action-capsule's
`docs/interop/ucp-extension.md` section 13 (`record-proofs/1`). A record links
one proof file that collects what other parties say about it after it was
written: witness stamps (13.2) and countersignatures (13.3). The file is outside
the record and the order, so adding to it changes neither. The format names no
commerce protocol.

A witness stamp says the record existed by a time. A countersignature says that
another party saw the record and holds it; it is the interop-profile-v2 section
11.1.4 acceptance receipt form, not the disclosure bundle's `countersign/v1`,
and it records receipt, never agreement and never that the party checked
anything.

## Building

```go
b, _ := proofs.NewBuilder(capsuleID)            // an empty file for one record
_ = b.AddStamp(proofs.Stamp{Checkpoint: cp, InclusionProof: inc, Receipts: receipts})
c, _ := proofs.Countersign(privateKey, capsuleID, time.Now())
_ = b.AddCountersignature(c)
data, _ := b.Marshal()

b2, _ := proofs.Continue(data, capsuleID)       // add an entry later
```

`Continue` keeps each earlier entry exactly as it was, so adding a stamp or a
countersignature later does not change what an earlier one shows. The builder
refuses an entry that could not verify for the record: a stamp whose checkpoint
breaks the public-file restrictions, whose inclusion proof does not reach the
checkpoint's commitment from this `capsule_id`, or that has no Receipt; a
countersignature that names another record or whose signature does not verify.
It does not verify the Receipts' signatures, which needs the reader's witness
policy; it refuses a Receipt that breaks the public-file restrictions or is not
in the Receipt form.

## Reading

```go
v := proofs.Verifier{
    Witnesses:  policy,                  // witness.AnchorWitnessPolicy
    RecordKeys: merchantEd25519KeysHex,  // the profile's record keys, raw, hex
    Directory:  map[string]string{keyHex: "name"},
}
result := v.Check(proofs.Fetched(bytes), capsuleID)
```

The package fetches nothing. The caller says what it has for the record's proof
link: `NoLink()` (the reference carries no `proofs`), `FetchFailed(reason)`, or
`Fetched(bytes)`. `Check` reports one of the section 13.4 outcomes:

- `NoProofFile`, `CouldNotFetch`;
- `NotUsable` with the reason: not JSON, a repeated member name at any level,
  not of the section 13.1 form (a member beyond the form's at the top level or
  in `record`, a list that is not a list), or about another record. An entry
  that is not of its own form (a stamp or countersignature with another member,
  or the wrong type) does not make the file unusable: that entry alone does not
  verify. This is this package's reading, not stated by section 13: AAC's
  reference checker (`schemas/check_ucp_extension_examples.py`, `stamp_result`
  and `countersignature_result`) reports such an entry as "does not verify"
  and keeps the file's other entries;
- `Entries`: each stamp and countersignature, `Verified`, `DoesNotVerify` or
  `NotChecked`. A file with no entry is `Entries` with none.

A stamp is verified when one or more Receipts pass the reader's witness policy
and the checkpoint and inclusion proof show this record; one Receipt that fails
(one that is not base64url, not a string, or breaks the public-file restrictions
included) takes nothing from one that passes. The stamp reports the
earliest passing Receipt's witness and registration time (interop-profile-v2
6.2.2); each Receipt's own result and time stay in `Receipts`; a passing Receipt with no time is "witnessed, no
time", and the checkpoint's own `issued_at` is never reported as a witnessed
time. The checkpoint's log signature is reported beside the stamp
(`LogSignatureAttributed`), true when it is signed under one of `RecordKeys`.
What a stamp shows does not depend on it.

A verified countersignature is shown as "saw this record", never as "checked".
`Attribution` is `Merchant` when the receiver is one of `RecordKeys` (not
independent) and `IndependenceNotShown` otherwise; one operator can hold several
keys, so a key alone never shows independence.

None of these results blocks, delays or fails a purchase.

## Vectors

The tests read agent-action-capsule's `vectors/ucp-extension/proofs/` and its
witness policy, copied into `go/store/proofs/testdata/aac` with their own pin
(`SHA256SUMS`, `go/store/proofs/testdata/README.md`).
