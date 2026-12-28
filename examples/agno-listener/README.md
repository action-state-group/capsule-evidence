# Agno Tool-Hook Listener Quickstart

Register once on the agent, every tool call seals a capsule — no per-tool code.

```
examples/agno-listener/
├── demo.py     # standalone run — real Agno tool calls, hermetic stub anchor, verify() all
└── README.md   # this file
```

## Run it

```bash
pip install "capsule-evidence[agno]"
python examples/agno-listener/demo.py
```

No LLM key and no external service needed: the demo starts a hermetic local
stub SCITT Transparency Service (the same pattern the test suite uses), drives
real Agno tool calls through the hook chain — a success, a failure, and a cache
hit — then verifies every sealed capsule offline.

Expected tail of the output:

```
| # | tool           | type | verdict  | effect    | capsule_id |
| 1 | `get_price`    | fyi  | executed | planned   | 67922a49   |
| 2 | `get_price`    | fyi  | executed | confirmed | 95fb7c40   |
| 3 | `submit_order` | fyi  | executed | planned   | 6380fd2b   |
| 4 | `submit_order` | fyi  | errored  | dispatched | af316e48  |
| 5 | `get_price`    | fyi  | executed | planned   | 83923457   |
| 6 | `get_price`    | fyi  | executed | confirmed | 7c5efab0   |

all capsules verify offline; evidence renders clean. done.
```

Each tool call seals a `planned` commitment and chains its outcome to it —
`confirmed` when the tool returned, `dispatched` with verdict `errored` when it raised (the call went
out; whether it took effect is not known). The pairing is what
makes a refusal or a crash visible rather than simply absent.

One nuance worth knowing: Agno's MCP entrypoints are coroutines, so wire
`listener.async_hook` (not the sync `listener.hook`) for tool calls driven
through `arun`/`aexecute`. Both kinds of `Function` run the same hook chain —
there is no MCP-specific bypass.

Registering, in full:

```python
from capsule_evidence.adapters.agno_listener import AgnoCapsuleListener

listener = AgnoCapsuleListener(operator="acme-co", developer="my-agent@v1")
agent = Agent(model=..., tools=[...], tool_hooks=[listener.hook])
```

See [`docs/adapters/agno.md`](../../docs/adapters/agno.md) for what the record
does and does not prove.
