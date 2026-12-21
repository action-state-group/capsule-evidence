# Inference-Service History: `inference-service-history/3` vectors

These vectors exercise `inference-service-history/3` of
`spec/inference-service-history-profile-v0.md`: `/2` with the artifact member `witness_named`
(§8.2), the node's signed statement of whether its witness configuration, when it cut the anchor's
checkpoint, named a witness. A History that carries no receipt is shown "witness named, no receipt
yet" where it is `true` and "no witness named" where it is `false` (§5.2, §8.5 item 3). Under `/3`
a reply may also carry receipts beside the envelope, in its unsigned `witness_receipts` member; a case carries them in
`inputs.witness_receipts`, beside `reply`, in the card's receipt shape.

They are built on the Standard History of `testdata/inference-service-history-v2/`
(`evidence-interop/1`): the same node stream, card, period policy (floor 5) and envelopes, with the
definitions `service_history_example/3` and `service_history_detail_example/3` naming
`inference-service-history/3`. Each case's `shows.witness` adds, under `/3`, `witness_named` as the
artifact carries it and `no_receipt`: the wording pack key shown where the History carries no
receipt (`card.witness_pending` or `card.no_witness`), or `null` where it carries one. The `/0`,
`/1` and `/2` sets are unchanged.

## Cases

Twelve positives:

- the served-only History, witness named, with its receipts: two counted, one not counted, and
  neither line;
- a witness named and no receipt in the card: "witness named, no receipt yet";
- no witness named and no receipt: "no witness named";
- one receipt, under a key the relying party has not configured: shown not counted, and neither
  line, though none is counted;
- the reply of the second case, the same signed bytes, with one receipt carried beside it: counted,
  and neither line;
- receipts repeated: one carried twice beside the envelope and a card receipt carried again beside
  it; each counts once (§5.2);
- a receipt beside the envelope over a checkpoint the card does not hold, or whose signature does
  not verify: shown not counted, with its reason, and the History still passes, since the node
  signed none of the carriage (§5.2, §12); one over no checkpoint of the card is not one the
  History carries, so "witness named, no receipt yet" still shows;
- a Detailed History, witness named, no receipt yet;
- models 1, 5 and 9 under `/3`, the total withheld (§6.2 item 6, as under `/2`);
- a `/2` definition's own member named `witness_named`, declared: `/2` reserves no such name;
- one pair: the History at 4 October's anchor with `witness_named` `false`, the same History asked
  again after the next boundary, byte for byte the same artifact, and the History at that boundary
  with `true` after witnessing was turned on; `period_fixed` holds.

Six negatives:

- models 1, 5 and 9 with the total of 15 published: `period_floor`;
- a `/3` artifact without `witness_named`, with `"yes"` for it, or listing it in `declared`:
  `artifact_form`;
- a `/2` artifact carrying a `witness_named` its definition does not list: `artifact_form`;
- a `/3` definition with a member named `witness_named`: `definition_form`.

A `/3` definition's `reads` ends with `"node: witness configuration when each checkpoint was cut"`,
what `witness_named` reads (§4.1).

One refusal: a `/3` History at an anchor whose `witness_named` value the node does not hold is
refused `policy_declined` (§8.4).

`python/scripts/generate_inference_service_history_v3_vectors.py` writes `vectors.json`,
`manifest.json` and `SHA256SUMS`; `python/tests/test_inference_service_history_v3_vectors.py` checks
them. Every key is a test key derived from a public seed; never use one for anything else.
