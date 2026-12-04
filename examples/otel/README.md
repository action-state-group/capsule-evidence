# OpenTelemetry quickstarts

Four ways to produce Agent Action Capsules from an agent that already uses
OpenTelemetry, all on the same scenario so they compare side by side: a claims
agent decides claim C-1042 from the [claims dataset](../claims-dataset/)
(approve, payout 1250.00) and then calls a payments tool.

| Option | Run | What you add | What gets sealed |
|---|---|---|---|
| [N: native `seal()`](N-native/) | `sh otel/run.sh N` | `seal()` calls at the decision and the payment | the decision and the payment, each tied to its span, and a who/can/did/audit composition that cites the decision |
| [1: span exporter](1-span-exporter/) | `sh otel/run.sh 1` | `CapsuleOTelSpanExporter` on the `TracerProvider` | one record per effect span, live |
| [2: OTLP backfill](2-otlp-backfill/) | `sh otel/run.sh 2` | `seal_otlp_file` over a Collector `file` export | one backfilled record per effect span, after the fact |
| [3: export digest](3-export-digest/) | `sh otel/run.sh 3` | one `seal()` of the export file's SHA-256 | the file's digest only |

Each run uses a fresh virtual environment with the latest capsule-emit
release, ends by verifying what it sealed, and exits non-zero if any check
fails. Each README says what its records prove and what they do not.

Files shared by the quickstarts:

- [`agent.py`](agent.py): the claims agent, its Pydantic decision model and the
  payments stub. `sh otel/run.sh agent` checks it against every claim in the
  dataset.
- [`otlp_file.py`](otlp_file.py): writes the agent's spans as a Collector
  `file` exporter writes them (OTLP/JSON Lines), for options 2 and 3.
- [`checks.py`](checks.py): the record checks every quickstart ends with.
- [`run.sh`](run.sh): the one command each quickstart runs with. It turns
  witnessing off for the examples (`CAPSULE_WITNESS=off`) and ignores OTel
  settings in your shell that would change what they show.

Two more options, a Collector processor and a gateway trace-id join, are added
when capsule-emit ships them.
