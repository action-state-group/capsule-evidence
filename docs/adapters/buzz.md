# Buzz events

`adapters/buzz` turns an observed Buzz event (a signed Nostr event) into an
EvidenceRecord. It is an independent connector: it reads Buzz's public event format and
changes nothing in Buzz, and it is not made, endorsed or supported by the Buzz project.

It implements capsule-evidence's `ConnectorPort` and builds on its `produce` and
`artifact` modules. A Buzz event is already signed by its author, so
it is **carried** (`produce.received()`), never sealed. The event's `id` and BIP-340
signature are verified before anything is written; an unsigned or altered event raises a
reason code and writes nothing.

| | |
|---|---|
| Folder | [`adapters/buzz/`](../../adapters/buzz/) (Python package `capsule-emit-buzz`, the name it carried as a standalone repository; nothing is published from the folder) |
| Class | `BuzzConnector` |
| Classification | moderation decisions and releases going live are effects; agent-job progress is an observation |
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
