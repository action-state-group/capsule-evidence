# Dapr workflow history (Go)

`adapters/dapr` is a Go adapter that turns a **Dapr 1.18 signed workflow history**
into a format-4 capsule built with `emit.Build`. It is a reader of history after the fact, not a hook in a running
agent: it verifies the history's hash chain and Ed25519 signatures first, refuses to
export a capsule if the chain does not verify, and otherwise projects the history into
one capsule per workflow instance. A workflow that completed with its result in the
history is `confirmed`, with `effect.response_digest` a JSON digest of that result;
one that completed with no result in the history stays `dispatched`.

The command does not check that the signing certificates chain to a trusted root, so it does not
prove who signed the history. Go callers can check that by setting `VerifyOptions.TrustRoots`.

It is a different thing from the [Python Dapr Agents adapter](dapr_agents.md), which
records live tool calls and approvals as they happen. Use that one to seal while an
agent runs, and this one to read a signed Dapr Workflow history afterwards.

| | |
|---|---|
| Folder | [`adapters/dapr/`](../../adapters/dapr/) (its own Go module, `github.com/action-state-group/capsule-evidence/adapters/dapr`) |
| Entry point | `go run ./cmd/capsule-emit-dapr -dir <fixture-dir>` prints the capsule as JSON (the command keeps the name it carried as a standalone repository; no release has been made from the folder) |
| Packages | `daprhistory` (verify the chain), `aacexport` (map to a capsule), `anchor` (optional anchoring) |
| Check | `adapters/dapr/scripts/check.sh`: gofmt, `go mod tidy` clean, `go vet`, `go test -race`, the two example runs |
| CI | `.github/workflows/adapter-dapr.yml`, only when the folder changes |

Try it without a Dapr cluster; the fixtures and their keys are generated in the folder:

```bash
cd adapters/dapr
go test ./...
go run ./cmd/capsule-emit-dapr -dir examples/happy-path
```

The folder's [README](../../adapters/dapr/README.md) holds the field mapping and the
limitations. Read its LIMITATIONS section first: the adapter has not been run against a
live Dapr cluster. It was folded in from the standalone `capsule-emit-dapr` repository
with its history (`git log -- adapters/dapr`).
