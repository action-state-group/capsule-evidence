# Option 4: seal in the tracing pipeline, with the Collector's `capsule` exporter

The same claims agent decides claim C-1042 from the
[claims dataset](../../claims-dataset/) and pays it. The agent code does not
change: it sends its spans over OTLP/HTTP to an OpenTelemetry Collector, as it
would to any Collector. The Collector runs capsule-evidence's `capsule` exporter,
which writes one signed record per effect span to a records file. An operator
with one tracing pipeline can seal without changing applications.

**Built from this checkout.** The exporter is Go code under `go/otelcollector`,
whose first release under the capsule-evidence module path is not published
yet ([the Collector guide](../../../docs/extensions/otel-collector.md) says how
to build it). This quickstart builds it from the repository checkout it runs in.

## Run

```sh
sh examples/otel/run.sh 4
```

From the repository root, with Python 3.10 or later, Go 1.27.0 or later
(or Go 1.21 or later with Go's automatic toolchain download on, its default),
and network access to PyPI and the Go module proxy. `run.sh` installs
capsule-evidence from this checkout in a fresh virtual environment, builds the
Collector from it, and removes the environment afterwards. The code is [`quickstart.py`](quickstart.py); the Collector's
configuration is [`config.yaml`](config.yaml).

## What the run does

1. Builds `otelcol-capsule` (a minimal Collector: an OTLP receiver and the
   `capsule` exporter) and the records verifier `capsule-verify-records` from
   capsule-evidence's `go/otelcollector`, creates an Ed25519 signing key for the
   Collector, and starts the Collector on a free loopback port. The signing
   key is removed after the run; its public key stays with the records. OTLP
   exporter settings from your shell (endpoints, headers, certificates) and
   proxy settings are not used, so nothing of yours goes to this example's
   Collector.
2. Runs the agent with an OTLP/HTTP span exporter pointed at the Collector,
   then stops the Collector, which writes what it has queued and logs its
   totals. The run requires 1 sealed, 2 observed, and none invalid, failed or
   dropped: the exporter classifies each span by its own attributes.
   `payments.pay` is a write (`rpc.method = CreatePayment`), an effect.
   `claims.decide` is a model call (`gen_ai.operation.name = chat`) and
   `policy.lookup` a read (`db.operation.name = SELECT`): both are
   observations, and observations are not sealed.
3. Runs `capsule-verify-records` with the public key of the Collector's key:
   it checks AAC Class 1, the signature over the recomputed `capsule_id`, and
   that the signing key is both the record's `key_id` and the key you trust.
4. Checks the one record: it matches `payments.pay` by trace and span id
   digest, says it was sealed in the telemetry pipeline
   (`provenance: "collector"`, `runtime: "otel-collector"`), and has no
   `effect` member.

## Your own Collector

capsule-evidence's [Collector guide](../../../docs/extensions/otel-collector.md)
says how to build the exporter into your own distribution and configure it.
Put `capsule` in a traces pipeline beside your other exporters: it observes
only, and never changes what they receive. Keep the signing key private and
give verifiers its public key through a channel they already trust.

## What the record proves

Once a reader has run `capsule-verify-records` with the key they trust:

- The record is unchanged since it was signed, and the key you trust signed
  it. Which person or system holds that key is outside the record.
- It was sealed from the telemetry pipeline, not by the application at the
  action: it carries the Collector's report of one ended span of this trace,
  with only allow-listed attributes and with trace, span and parent ids as
  SHA-256 digests. Prompt and completion content, tool arguments and results,
  baggage and end-user ids never enter a record.
- Its `agent_output_digest` commits only whether the span reported an error:
  OTLP status `ERROR` as `"ERROR"`, `OK` and `UNSET` both as `"OK"`.

## What it does not prove

- **Not that the payment happened.** The record has no `effect` member,
  because a tap sees that a span ended and its status, never the effect's
  response.
- **Not what was decided.** `claims.decide` is a model call, an observation,
  and is not sealed. Option N seals the decision.
- **Not that the span is what the application sent.** Sampling, and any
  processor that runs before the `capsule` exporter in your pipeline, can
  drop spans or change their attributes before the exporter sees them; the
  record seals what the Collector had.
- **Not that every span was sealed.** Spans that never reach the Collector
  are never sealed. A record that does not fit the exporter's queue is dropped
  and only counted, and there is no retry; this run checks the totals for
  that. A span delivered twice (a client or Collector retry) is sealed twice,
  as two records.
- **Not that the ids are secret.** The digests are unsalted SHA-256, so they
  hide only values that cannot be guessed: anyone can test a guess such as a
  span name against the record.
- **Not when.** The record's timestamp is the Collector's own clock, and no
  witness vouches for it.
