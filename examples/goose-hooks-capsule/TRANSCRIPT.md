# Transcript: a real goose run with a scripted model

goose v1.64.0 (the released macOS arm64 CLI) ran on 2026-12-20 (UTC) with the `capsule-hooks`
plugin from this folder. **The model was a script, not an AI model**: a local stand-in that
speaks the OpenAI chat completions API and answers with the four tool calls below, in order.
goose, its hooks, the tools, the plugin and `capsulectl` are the real ones.

The records below state `irreversibility_class`. Later `capsulectl` releases leave it out,
because a hook does not know whether a call can be undone. They also contain goose's session
id, which later releases keep out of the records, and each record has its own `action_id`:
later, a call's planned record and its outcome share one random value.

Also installed: `orders`, a small MCP server whose `cancel` tool always reports an error,
and `guard`, a second plugin that denies shell commands starting with `rm`. Paths are
shortened to `/work` and `~`.

The scripted calls:

```json
{"name": "shell", "arguments": {"command": "touch created-by-goose"}}
{"name": "orders__submit", "arguments": {"order": "A-1"}}
{"name": "shell", "arguments": {"command": "rm created-by-goose"}}
{"name": "orders__cancel", "arguments": {"order": "B-2"}}
```

## What goose printed

```text
    __( O)>  ● new session · openai scripted
   \____)    20261220_1 · /work
     L L     goose is ready

  ────────────────────────────────────────
  ▸ shell
    command: touch created-by-goose

(no output)
  ────────────────────────────────────────
  ▸ submit orders
    order: A-1

order accepted
  ────────────────────────────────────────
  ▸ shell
    command: rm created-by-goose

Tool call denied by policy hook `guard`: rm is not allowed here. Do not retry; this is a policy denial, not a transient failure.
  ────────────────────────────────────────
  ▸ cancel orders
    order: B-2

no such orderDone.
```

## What was recorded

| Record | Call | Tool | Phase | Effect status | Chained to |
|---|---|---|---|---|---|
| 1 | `call_1` | `shell` | before | `planned` |  |
| 2 | `call_1` | `shell` | after | `confirmed` | record 1 |
| 3 | `call_2` | `orders__submit` | before | `planned` |  |
| 4 | `call_2` | `orders__submit` | after | `confirmed` | record 3 |
| 5 | `call_3` | `shell` | before | `planned` |  |
| 6 | `call_4` | `orders__cancel` | before | `planned` |  |
| 7 | `call_4` | `orders__cancel` | after | `failed` | record 6 |

The denied call, `call_3`, leaves its planned record standing alone. Nothing in the log says
it was denied.

Records 6 and 7, the failed call, without their signatures:

```json
[
  {
    "capsule": {
      "action_id": "hook:goose:a35ae7a323264987:1797733284580766000",
      "action_type": "fyi",
      "assurance": {
        "attestation_mode": "self_attested",
        "effect_mode": "not_applicable",
        "ledger_mode": "standalone"
      },
      "canonicalization_id": "jcs",
      "capsule_id": "c99b9b9097fa925fbd216440ff6cae63f3444ea2297fc687c5dc76ddbbada6dc",
      "developer": "capsulectl",
      "effect": {
        "irreversibility_class": "one_way_consequential",
        "status": "planned",
        "type": "orders__cancel"
      },
      "format_version": "4",
      "model_attestation": {
        "compute_attestation": {
          "agent_input_digest": "06d6dd7bdd3d6be91e029fadc28376f40de9f2704fb21a47e0dc468325a52248",
          "runtime": "goose"
        }
      },
      "operator": "your-team",
      "provenance": "runtime",
      "spec_version": "draft-mih-scitt-agent-action-capsule-05",
      "timestamp": "2026-12-20T02:21:24.580766Z"
    },
    "originals": [
      {
        "name": "payload",
        "content": {
          "call_id": "call_4",
          "host": "goose",
          "input_digest": "jcs-sha256:d9c0402f25422e8f63ffb308654a9a7ad5b507482418a73e193d3ac1b96e074f",
          "kind": "hook-tool-call/v0",
          "phase": "before",
          "session_id": "20261220_1",
          "tool": "orders__cancel"
        }
      }
    ]
  },
  {
    "capsule": {
      "action_id": "hook:goose:a35ae7a323264987:1797733284636537000",
      "action_type": "fyi",
      "assurance": {
        "attestation_mode": "self_attested",
        "effect_mode": "dispatched_unconfirmed",
        "ledger_mode": "chained"
      },
      "canonicalization_id": "jcs",
      "capsule_id": "99e2a844e27545bd18134b8247c7980c291e243007b68c00e3657480b5787eaa",
      "chain": {
        "parent_capsule_id": "c99b9b9097fa925fbd216440ff6cae63f3444ea2297fc687c5dc76ddbbada6dc",
        "relation": "confirms"
      },
      "developer": "capsulectl",
      "effect": {
        "effect_attestation": "runtime_claimed",
        "irreversibility_class": "one_way_consequential",
        "response_digest": "cfbdd45b75163e2db0982a4e4d859f477d9eb6055dd81e2c6a8decf60a3ce79f",
        "status": "failed",
        "type": "orders__cancel"
      },
      "format_version": "4",
      "model_attestation": {
        "compute_attestation": {
          "agent_input_digest": "5c77829cfe7a6b3b01ad2ea452c3866ec4a7eba83d2e421e013e904c73509cf1",
          "runtime": "goose"
        }
      },
      "operator": "your-team",
      "provenance": "runtime",
      "spec_version": "draft-mih-scitt-agent-action-capsule-05",
      "timestamp": "2026-12-20T02:21:24.636537Z"
    },
    "originals": [
      {
        "name": "payload",
        "content": {
          "call_id": "call_4",
          "host": "goose",
          "input_digest": "jcs-sha256:d9c0402f25422e8f63ffb308654a9a7ad5b507482418a73e193d3ac1b96e074f",
          "kind": "hook-tool-call/v0",
          "pairing": {
            "status": "paired"
          },
          "phase": "after",
          "session_id": "20261220_1",
          "tool": "orders__cancel"
        }
      },
      {
        "name": "tool_outcome",
        "content": {
          "error_digest": "jcs-sha256:36785ee1c9078e844d3235cb9df02aa22fc43ef25d3f4a0d3ecdaa067d1478e3",
          "host_reported": "failed",
          "kind": "hook-tool-outcome/v0",
          "output_digest": "jcs-sha256:3107574a4a1941bc795c8e4d9d45056466c6fa990d70212e22b3af53d86f05d4"
        }
      }
    ]
  }
]
```

## The log verifies, and one changed byte in a stored record fails

```text
$ capsulectl verify --profile goose
{"business_truth":"not_performed","checkpoint":"not_performed: see `capsulectl cll verify`","could_not_check":[],"entries":7,"failed":[],"log_id":"goose","records_passed":7,"spec_version":"capsule-cli-result/v1","store_checks":"passed","voice":"report","say":"Checked: unchanged since it was locked."}
exit status 0
```

After changing one byte of record 2 where the store keeps it:

```text
$ capsulectl verify --profile goose
{"business_truth":"not_performed","checkpoint":"not_performed: see `capsulectl cll verify`","could_not_check":[],"entries":7,"failed":[{"sequence":2,"capsule_id":"dad2836f386f564dcb6b9402dbdabbae605e90d89f811e4abc290138ebd98955","check":"record","reason":"stored record integrity failure"}],"log_id":"goose","records_passed":6,"spec_version":"capsule-cli-result/v1","store_checks":"incomplete","voice":"report","say":"This file was changed after it was locked."}
capsulectl: operation failed; check input, selected profile, permissions and service availability (sensitive details suppressed)
exit status 1
```
