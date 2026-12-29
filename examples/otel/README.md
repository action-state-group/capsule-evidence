# OpenTelemetry quickstarts

**Presenting this?** Start with the [demo and its runbook](DEMO.md): one command,
one trace in Jaeger, and both lookups between a span and its capsule.

Six ways to produce Agent Action Capsules from an agent that already uses
OpenTelemetry, all on the same scenario so they compare side by side: a claims
agent decides claim C-1042 from the [claims dataset](../claims-dataset/)
(approve, payout 1250.00) and then calls a payments tool.

| Option | Run | What you add | What gets sealed |
|---|---|---|---|
| [N: native `seal()`](N-native/) | `sh examples/otel/run.sh N` | `seal()` calls at the decision and the payment | the decision and the payment, each tied to its span, and a who/can/did/audit composition that cites the decision |
| [1: span exporter](1-span-exporter/) | `sh examples/otel/run.sh 1` | `CapsuleOTelSpanExporter` on the `TracerProvider` | one record per effect span, live |
| [2: OTLP backfill](2-otlp-backfill/) | `sh examples/otel/run.sh 2` | `seal_otlp_file` over a Collector `file` export | one backfilled record per effect span, after the fact |
| [3: export digest](3-export-digest/) | `sh examples/otel/run.sh 3` | one `seal()` of the export file's SHA-256 | the file's digest only |
| [4: Collector exporter](4-collector/) | `sh examples/otel/run.sh 4` | the `capsule` exporter in your Collector's traces pipeline | one record per effect span, sealed in the pipeline |
| [5: gateway trace-id join](5-agentgateway-join/) | `sh examples/otel/run.sh 5` | capsule-evidence's ExtMcp service on agentgateway, and the join over its records and your trace export | a planned and an outcome record per tool call, joined to earlier model calls in the same trace |

Each run uses a fresh virtual environment, ends by verifying what it sealed,
and exits non-zero if any check fails. Each README says what its records
prove and what they do not. N, 1, 2, 3 and 5 install the latest capsule-evidence
release. 4 builds the Collector from this checkout and installs the checkout's
Python package with it, so it needs Go; set `CAPSULE_EVIDENCE_SPEC` to run the
others against the checkout instead (see `run.sh`). Each run needs Python 3.10 or later; if
`python3` is older (as on a Mac's built-in Python), name a newer one, for
example `PYTHON=python3.12 sh examples/otel/run.sh N`.

Records sealed by the Python package are signed with ML-DSA by default and name
their signing key without carrying it. For a ledger folder `ledger`, the public
key is in `ledger.signing_key.pub.pem` beside it. To let someone else check the
records, give them that file with the ledger, and they pass it with
`capsule-evidence verify --public-key-file`. Never share
`ledger.signing_key.pem`, the private key.

## Seeing spans in a trace backend

Quickstarts N, 1, 2, 3 and 5 do not send their spans to a trace backend: they
install no OTLP exporter, and `run.sh` ignores the OTel settings in your shell,
so `OTEL_EXPORTER_OTLP_*` has no effect. To see a run in a trace viewer, use
the demo flow, `sh examples/otel/demo.sh` ([DEMO.md](DEMO.md)), which starts
Jaeger and exports to it.

Files shared by the quickstarts:

- [`agent.py`](agent.py): the claims agent, its Pydantic decision model and the
  payments stub. `sh examples/otel/run.sh agent` checks it against every claim in the
  dataset.
- [`otlp_file.py`](otlp_file.py): writes the agent's spans as a Collector
  `file` exporter writes them (OTLP/JSON Lines), for options 2, 3 and 5.
- [`checks.py`](checks.py): the record checks every quickstart ends with.
- [`demo.sh`](demo.sh), [`demo.py`](demo.py) and [`demo_check.py`](demo_check.py):
  the demo flow that [DEMO.md](DEMO.md) walks through.
- [`run.sh`](run.sh): the one command each quickstart runs with. It turns
  witnessing off for the examples (`CAPSULE_WITNESS=off`) and ignores OTel
  settings in your shell that would change what they show.
