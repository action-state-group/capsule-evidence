# Our check of the block/buzz#4179 workflow-step fixture

The fixture is [`examples/buzz-workflow-step-v0`](https://github.com/babyblueviper1/preaction-governance-conformance/tree/f942b19acbc11d3e4eea1034e63502a81f2e97d8/examples/buzz-workflow-step-v0)
at commit `f942b19acbc11d3e4eea1034e63502a81f2e97d8`. The checker is
[`scripts/workflow_step_check.py`](scripts/workflow_step_check.py), added in
commit `f4370634` of the pull request that closes capsule-evidence#1203. It uses this adapter's NIP-01 verification and its own hashing,
and none of the fixture's code.

## Run it

From `adapters/buzz`, with the package installed (`pip install .`):

```sh
base=https://raw.githubusercontent.com/babyblueviper1/preaction-governance-conformance/f942b19acbc11d3e4eea1034e63502a81f2e97d8/examples/buzz-workflow-step-v0
curl -fsSO "$base/positive.json"
curl -fsSO "$base/negative_release_not_approved.json"
python scripts/workflow_step_check.py \
  --checker-key 6786e18a864893a900bd9858e650f67ccc3513f248fed374b591e2ff6922fbb7 \
  positive.json negative_release_not_approved.json
```

The checker key is the one the fixture's README names.

## Result

| file | our result | stopped at | their result |
|---|---|---|---|
| `positive.json` | RELEASE | step 4, the last | RELEASE |
| `negative_release_not_approved.json` | HOLD: the approval names another release | step 2 | HOLD |

No disagreement.

## Not checked

- Who holds the approver key: the file carries it and nothing pins it.
- Who holds the checker key: the one their README names is taken as theirs.
- The receipt's `pq_companion_signature` (ML-DSA-65).
- The receipt's `proof_payload` beyond the signed event content.
