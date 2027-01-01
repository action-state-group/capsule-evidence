# Adapters — sealing capsules per framework

The Python adapters below do one thing: **seal one capsule per tool call**, so you don't
write `seal(...)` by hand at every call site.  Same capsule, same witness,
same verify — adapters differ only in *where they hook in*, because each
framework gives you a different seam.

**Since 0.5.0:** the top-level producer verb is `seal()` (the former `emit()` was
renamed to `seal()` / `received()`). Adapters are thin shells over one shared base
(`CapsuleEmitterBase`) that call the same primitive internally; their class names and
methods are unchanged.

| Your stack | Adapter | Class | Where it hooks |
|---|---|---|---|
| MCP / any callable | [mcp.md](mcp.md) | `MCPCapsuleEmitter` | decorator on tool function |
| LangChain / LangGraph | [langchain.md](langchain.md) | `LangChainCapsuleEmitter` | callback handler on run |
| CrewAI | [crewai.md](crewai.md) | `CrewAICapsuleEmitter` | wraps tool object |
| Hermes / custom loop | [hermes.md](hermes.md) | `HermesCapsuleEmitter` | call at tool boundary |
| Google ADK | [adk.md](adk.md) | `ADKCapsuleEmitter` | tool callback / event tap |
| Dapr Agents | [dapr_agents.md](dapr_agents.md) | `DaprAgentsCapsuleEmitter` | tool decorator + HITL gate |
| Strands Agents | [strands.md](strands.md) | `StrandsCapsuleListener` | hook provider on `Agent(hooks=[...])` |
| LlamaIndex | [llamaindex.md](llamaindex.md) | `LlamaIndexCapsuleListener` | span handler on the instrumentation dispatcher |
| Agno | [agno.md](agno.md) | `AgnoCapsuleListener` | `tool_hooks` on `Agent` / `Team` / `@tool` |
| OpenAI Agents SDK | [openai-agents.md](openai-agents.md) | `OpenAIAgentsCapsuleProcessor` / `OpenAIAgentsCapsuleHooks` | trace processor + `RunHooks` |
| Microsoft Agent Framework | [msft-agent-framework.md](msft-agent-framework.md) | `CapsuleRunMiddleware` / `CapsuleFunctionMiddleware` | `Agent(middleware=[...])` |
| Goose | [goose.md](goose.md) | `MCPCapsuleEmitter` | `@emitter.tool()` inside your Goose MCP extension |
| agentgateway | [agentgateway.md](agentgateway.md) | `CapsuleEmitServicer` | ExtMcp processor on `mcpGuardrails` |
| LiteLLM proxy | [litellm.md](litellm.md) | `LiteLLMCapsuleListener` | `config.yaml` callback (out of tree) |
| OpenTelemetry | [../extensions/otel-correlation.md](../extensions/otel-correlation.md) | `CapsuleOTelSpanExporter` | `SpanExporter` on your `TracerProvider` |

## Host hooks

| Agent host | Page | What it does |
|---|---|---|
| goose | [goose-hooks.md](goose-hooks.md) | a goose plugin that runs `capsulectl hook`, which records the tool calls goose sends to its hooks, skipping plain reads, in a `capsulectl` profile's log |

## Finished runs

| Source | Page | What it does |
|---|---|---|
| ATIF v2 files (Claude Code, Codex and others, through ATIF's converters) | [atif.md](atif.md) | `capsulectl import atif` records the consequential actions in a finished run's file, after the run |

## Standalone adapters

These two live in their own folders at the top of the repository, each with its own
check and CI workflow. They read what another system already recorded, rather than
wrapping a tool call, so they do not extend `CapsuleEmitterBase`.

| Source | Page | Folder | What it does |
|---|---|---|---|
| Dapr workflow history (Go) | [dapr-go.md](dapr-go.md) | [`adapters/dapr/`](../../adapters/dapr/) | verifies a signed Dapr 1.18 workflow history and exports a capsule |
| Buzz events (Python) | [buzz.md](buzz.md) | [`adapters/buzz/`](../../adapters/buzz/) | carries a signed Buzz event as an EvidenceRecord |

**Quickstarts** (copy-paste, framework-specific, five minutes): **[CrewAI](../quickstart-crewai.md)** · **[LangGraph](../quickstart-langgraph.md)**.

**Don't see your framework?**  The adapters in the first table, except OpenTelemetry, build on one ~30-line base
(`CapsuleEmitterBase`) — the [Hermes page](hermes.md) shows the "any loop"
pattern: one `after_tool(...)` call wherever your code runs a tool, and it's
the adapter to copy wholesale if nothing else fits. Or call the top-level
`seal()` directly at your own call site (see the [README quickstart](../../README.md)).

Every page covers three things: **where to put the call** (and why there may
be more than one place), **add it yourself** (the literal lines), and **tell
your coding agent** (a prompt you paste into Claude Code to do the wiring).

All adapters share the same constructor:

```python
Emitter(
    operator="acme-co",        # accountable tenant
    developer="my-agent@v1",   # agent identity + version
    anchor=False,              # legacy per-capsule anchor — off by default since 0.5.0
    ledger="capsule-ledger",   # local append-only trail
)
```

Say which tools can be undone, and each tool's records state it as the effect's
`irreversibility_class`:

```python
Emitter(
    operator="acme-co", developer="my-agent@v1",
    irreversibility_classes={
        "update_draft": "two_way",
        "send_payment": "one_way_consequential",
    },
)
```

The classes are `two_way`, `one_way_recoverable`, `one_way_consequential` and
`one_way_terminal`. The names are the records' effect types. That is the tool's name in
most adapters, or the `effect_type` you give the tool; LiteLLM's is `llm_call`, NeMo
Guardrails' are `guardrail_input` and the like, and Inspect AI uses one,
`inspect_tool_call`, for all tools. A tool you leave out is not guessed: its records do
not state a class.

A class that an effect already states is kept, such as one in the ADK adapter's
`effects`. Some adapters write no effect for a finished call: `LangChainCapsuleEmitter`,
CrewAI's `wrap`, MCP's `capture`, and the ADK adapter for a tool missing from `effects`.
For a tool you name here they write one, with status `dispatched`. The agentgateway
adapter takes the same argument in `serve(...)`. The OpenTelemetry exporter does not take
it, because its records never have an effect.

Sealing writes a signed local ledger. Once you name a witness with
`CAPSULE_WITNESS_URL` (a public one is `witness.agentactioncapsule.org`,
`POST /checkpoints`), checkpoints of that ledger are built and registered with
it; there is no default witness — see
[`docs/checkpoint.md`](../checkpoint.md). The legacy `anchor` channel is off by
default as of 0.5.0 — `anchor=True` (or `CAPSULE_ANCHOR=legacy-on`) opts back into
the older, non-default per-capsule anchor channel.
