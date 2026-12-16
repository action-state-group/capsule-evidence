# Buzz events

`adapters/buzz` turns an observed Buzz event (a signed Nostr event) into an
EvidenceRecord. It is an independent connector: it reads Buzz's public event format and
changes nothing in Buzz, and it is not made, endorsed or supported by the Buzz project.

It has the members of capsule-evidence's `ConnectorPort`, except that `capture()` returns a
`produce.Result` instead of the `EmitResult` the port declares. It builds on the `produce` and
`artifact` modules. A Buzz event is already signed by its author, so
it is **carried** (`produce.received()`), never sealed. The event's `id` and BIP-340
signature are verified before anything is written; an unsigned or altered event raises a
reason code and writes nothing.

| | |
|---|---|
| Folder | [`adapters/buzz/`](../../adapters/buzz/) (Python package `capsule-emit-buzz`, the name it carried as a standalone repository; no release has been made from the folder) |
| Class | `BuzzConnector` |
| Classification | effect or observation, by event kind. The effect kinds (30078 and 30079) are placeholders, not the kinds Buzz uses for moderation, so don't rely on this for real Buzz events yet. It does not affect what `capture()` writes |
| Check | `adapters/buzz/scripts/check.sh`: the Python tests, the same connector tests against this checkout's `python/` package, and the Go parity harness over `fixtures/REGISTRY.md` |
| CI | `.github/workflows/adapter-buzz.yml`, only when the folder changes |

```bash
cd adapters/buzz
uv run --isolated --no-project --python 3.12 --with '.[dev]' python -m pytest -q
( cd parity/go && go test ./... )
```

The folder's [README](../../adapters/buzz/README.md) describes the connector, its
stores and its parity fixtures. It was folded in from the standalone `capsule-emit-buzz`
repository with its history (`git log -- adapters/buzz`).
