# One MCP tool call, in Go: record, request, refusal, retention

This example follows one MCP `tools/call` from the caller's record to what the other side sends back. It is the runnable counterpart of the worked example in agent-action-capsule, [`docs/examples/mcp-tool-call-worked-example.md`](https://github.com/action-state-group/agent-action-capsule/blob/main/docs/examples/mcp-tool-call-worked-example.md), and it uses the same call. It uses only Go code that exists in this repository: `capsulectl hook` on the caller's side, and `go/store` with its MCP carriage (`go/store/interop_mcp.go`) on the other.

```
./run.sh
```

The script builds `capsulectl` from this checkout and runs `main.go`. It needs Go and nothing else: no Python, no network, no server. `GOPROXY=off` turns any module missing from the local Go module cache into an error, so nothing is downloaded during the run. On a machine that has never built this repository, fill the cache once with `go mod download` in `capsulectl/` and in this directory.

Every value quoted below is printed by the run. The two evidence books run on a fixed simulated clock with fixed test keys, so the exchange (sections 3 to 7 of the output) is byte for byte the same on every run. `capsulectl hook` seals at the real time, so the caller's two record ids change from run to run; the members quoted from them do not.

## What the run does

| Output section | What happens |
|---|---|
| 1. The call | The agent calls `set_load_limit` with `{"facility":"site-west-04.example","target_delta_kw":"12.0"}`, JSON-RPC `id` 7. |
| 2. The caller records the call | The agent host's hook runs `capsulectl hook` twice: before the call (a `planned` record) and after it (a `confirmed` record chained to the planned one, `pairing.status` `paired`). `capsulectl verify` passes on both. |
| 3. The tool host's record | The tool host keeps its own record of the call in an evidence book: the payload is the call's name and arguments as received, in JCS. It commits to keep the record until `2026-12-01T11:00:00Z`. |
| 4. Ask 1 | The requester asks for that record's payload (`record_payload/1`) through the MCP tool `evidence_request`. The answer is the payload, and it joins to the caller's record (below). |
| 5. Ask 2 | The same ask, a minute later. The tool host's policy lets each requester ask once a day, so it answers with a signed refusal, `policy_declined`. |
| 6. Ask 3 | Two days later the commitment has lapsed and the tool host has erased the payload. The same ask gets a signed refusal, `retention_expired`. |
| 7. Ask 4 | A fourth request is built and recorded, not delivered (a simulated loss). The requester records that nothing arrived in its waiting window (`recorded_absence`, window `2026-12-03T10:02:00Z to 2026-12-03T10:04:00Z`). |

The requester verifies every reply offline, against its own record of the request and the tool host's keys it pinned beforehand (signer `f7b32713fbd445693a410260663d2bf896bbe08586cb04afe820f36ac88af058`, checkpoint `1101f0f83480d9f041829bb071eccf7a6e442529a76f6ad669a05719c4bf0c7b`, pinned checkpoint `889bfcca175c1f75c40a3ea8ff48920c8802c41de223f771285b9339a1ad17a7`). It then records the outcome in its own book: `artifact`, then `refusal` with `policy_declined`, then `refusal` with `retention_expired`, then the absence. Nothing is fetched to verify.

The run ends `every answer verified as expected`. It exits non-zero if any of these does not hold:

- both hook records pass `capsulectl verify`, the confirmed record's `chain.parent_capsule_id` is the planned record's id, and its `pairing.status` is `paired`;
- no hook record carries `subject_digest`;
- the application call's result and each `evidence_request` result have `isError` false;
- ask 1 is answered with the payload, ask 2 with a verified refusal `policy_declined`, and ask 3 with a verified refusal `retention_expired`, each verified offline under the pinned keys;
- the tool name and the arguments digest are the same on both sides (`joined: yes`);
- ask 4 is recorded as `recorded_absence`.

The run does not compare the other values this README quotes (ids, digests, signatures, times) with its output. A change such as a different operator name changes them and the run still exits 0. To re-check the quotes, compare this README with the output of `./run.sh`.

## The refusals

Each refusal signs the JCS of `issued_at`, `reason` and `request_digest`, as in the worked example:

```
{"issued_at":"2026-12-01T10:06:00Z","reason":"policy_declined","request_digest":"990816d5a31f352ffada061ef1be1c18bc6803932302db4f9bbb01b36feb2cdd"}
sig a974e883c64e3c51510bd8bbf03349c58be8452a80508ae713e347912680d999e149ecbe5a1c28e30af0e4a5953953108a15a5e0dc838443668924d91bd8f906

{"issued_at":"2026-12-03T10:01:00Z","reason":"retention_expired","request_digest":"225525f71db299bf65266f97defa1ffb9669eb8f224beeca8fa85bb54546f341"}
sig cefcc2cabaf68ce87056dd2fd0523934dfc023d159758780fbcef930b8b6af8c694b0009f89a8fb1f03dab52e3b2d238491cc63e372ce20a47dad3afb222bf0b
```

Each one comes back as a complete MCP result with `isError` false, and its `structuredContent.reply` is the base64url of the reply octets (profile §11.4.5). A request digest is over the request octets alone: the JSON-RPC `id` (8, 9, 10, 11) and the `_meta` members are carriage, not in it.

## What the two sides join on

They join on **the tool name and the digest of the arguments**. Nothing else in the two records is shared.

- The caller's hook record names the tool (`set_load_limit`). Its payload carries `input_digest`, the SHA-256 of the JCS of the arguments: `jcs-sha256:ba130ec454da763aa003aa89fe62cc94d99f98ee7017176d891f9eb4bf0a8f1d`. The capsule binds that payload by its SHA-256 in `model_attestation.compute_attestation.agent_input_digest`.
- The tool host's record holds the name and arguments it received: `{"arguments":{"facility":"site-west-04.example","target_delta_kw":"12.0"},"name":"set_load_limit"}`. The requester gets those bytes in ask 1 (`artifact_digest` `3f50137ff041db018ab7ff606bd18a55b0be6a17dafa2df44c4a95e1e09fa672`), digests the arguments the same way, and gets the same `jcs-sha256:ba130ec454da763aa003aa89fe62cc94d99f98ee7017176d891f9eb4bf0a8f1d`. The run prints `joined: yes`.

Neither record carries the JSON-RPC `id`. The hook records the host's own call id (`call-0007`), which the tool host never sees.

**The hook record carries no `subject_digest`.** In the worked example both capsules carry `model_attestation.compute_attestation.subject_digest`, the SHA-256 of the JCS of `{action_type, tool, arguments, requested_at}` (the value is in that file and its vectors; this run does not compute it). That digest covers the caller's `requested_at`, and the tool side of an MCP call does not receive that time: if each side filled in its own time, the two digests would differ. So `subject_digest` is to be written only when the caller's `requested_at` reached the other side, and here it does not. The record that `capsulectl hook` writes has none; the run prints `hook record carries subject_digest: no`.

The join that works today is the tool name plus the arguments digest. That digest covers the arguments alone, so two calls of the same tool with the same arguments share it. **A caller has no sure way to match its own call to the record.**

Here the tool host records the message as it arrived. A tool host that records the arguments after its server filled in, converted or dropped some has another digest. The Python MCP adapter does ([docs/adapters/mcp.md](../../docs/adapters/mcp.md)).

**What a host would have to hand over.** `subject_digest` needs the action type and a `requested_at` that the tool side also received with the call. `tools/call` has no member for that time, and no draft says how to carry it. `capsulectl hook` reads neither value from a host's message today, so a host that sends them still gets a record without the digest: the hook would have to change too.

**A host may rename the tool.** This run hands the hook the name from the `tools/call`. goose puts the name of the extension in front: in the [recorded goose run](../goose-hooks-capsule/TRANSCRIPT.md), the tool `cancel` of the MCP server `orders` is `orders__cancel` in the hook record. The tool side knows only `cancel`, so comparing the two names as this run does would fail. Whoever joins such a record has to know the host's naming and compare the name that was sent. The arguments digest does not depend on the name.

## What this does not show

- **No real MCP server of another party, and no network.** The tool host is in the same process. Its MCP server (`store.MCPServer`) is called on the JSON-RPC bytes directly, with no transport. The host authenticates the caller as `site-agent.example` by fiat: here that is a function argument. MCP carries no identity.
- **Who can read the payload: every requester.** The tool host opens the record's payload to every requester, authenticated or not, under a budget of one ask a day. A requester its transport authenticated has a budget of its own; all requesters without a name share one. Anyone who can reach the tool host can read the call's arguments once a day. A host that should not publish them would not open the payload, or would open it only to named requesters.
- **No real agent host.** The hook messages are written by this example from the `tools/call`, in a format of its own that `host.json` describes. A real host such as goose has its own (`examples/goose-hooks-capsule`).
- **Test keys only.** The evidence books' keys come from fixed seeds in `main.go`. The caller's capsulectl keys are generated fresh on each run.
- **Handed over, not discovered.** The requester is given the tool host's record id, its pinned checkpoint and its two public keys directly. How a caller would learn them (a published key, the tool's own result) is not shown.
- **Two logs on the caller's side.** `capsulectl hook` needs a plain log (a profile whose log capsulectl keeps). Requests and their outcomes are recorded in an evidence book, a second log, opened here with `go/store` directly so that it runs on the simulated clock; `capsulectl request` records the same outcomes on a `--log store` profile. No id links the hook records to the request records: the id the requester asks with is the tool host's record id, which is in neither hook record. What links them is the join in ask 1.
- **The tool host's record does not name the caller.** A record whose capsule names a counterparty that the book holds is never released: the book's disclosure scan refuses it. So the tool host records the call without a `counterparty_ref`, and the caller asks as an authenticated requester the record does not name.
- **One refusal policy.** The tool host answers under the specific refusal policy. Under the uniform policy, which is the store's default, ask 3 would also be answered `policy_declined`. `policy_declined` here comes from a once-a-day budget. A responder may decline for other reasons; this run shows one.
- **No grant, no revocation.** Scenario 4 of the worked example, the revoked grant, is not part of this run.

## Files

| File | What it is |
|---|---|
| `run.sh` | the one command: builds capsulectl and runs the example |
| `main.go` | the caller, the tool host and the requester, in that order |
| `host.json` | what the members and events of this example's hook messages mean, for `capsulectl hook` |
| `go.mod`, `go.sum` | the example's module; it uses `../../go` from this checkout |
