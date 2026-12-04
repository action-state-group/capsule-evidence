# Option 2: seal an OTLP export after the fact, with `seal_otlp_file`

The same claims agent decides claim C-1042 from the
[claims dataset](../../claims-dataset/) and pays it, with no capsule code at
all. Its spans land in an OTLP/JSON Lines file, the format an OpenTelemetry
Collector's `file` exporter writes. Later, `seal_otlp_file` reads the file and
seals what it holds.

## Run

```sh
sh otel/run.sh 2
```

From the repository root, with Python 3.10 or later and network access to PyPI
(a fresh virtual environment with the latest capsule-emit release, removed
afterwards). The code is [`quickstart.py`](quickstart.py).

The example writes the file itself (see [`otlp_file.py`](../otlp_file.py)), one
export request per line, so it runs without a Collector.

## Your own Collector's file

Add a `file` exporter, with the default JSON encoding and no compression, to
your traces pipeline:

```yaml
exporters:
  file:
    path: ./traces.jsonl
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [file]
```

Then seal the file. This one call is all it takes; the quickstart's other
checks are specific to its three spans. Save it as `seal_traces.py`:

```python
from capsule_emit.otel import seal_otlp_file

report = seal_otlp_file("traces.jsonl", operator="your-org", developer="your-agent@v1", ledger="./ledger")
print(report.sealed, report.skipped_observation, report.failed)
```

`run.sh` removes its virtual environment when it finishes, so install
capsule-emit in one of your own to run this. Outside `run.sh`, capsule-emit
follows your shell's witness settings: when witnessing is on and
`CAPSULE_WITNESS_URL` names a witness, it can send that witness signed
checkpoints of the ledger (sizes and hashes, never record content). To keep
everything local while you try it:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install "capsule-emit[otel]"
CAPSULE_WITNESS=off .venv/bin/python seal_traces.py
```

## What the run does

1. Runs the agent and writes its three spans to `claims-agent-traces.jsonl`.
2. `seal_otlp_file` classifies each span exactly as option 1's exporter does
   and seals the effect spans: `payments.pay` always, and `claims.decide`
   only on the latest release, 0.18.0, by its fail-safe default; capsule-emit
   `main` skips it as a model call, an observation (see option 1). The read
   `policy.lookup` is skipped.
3. Reads the records back and checks that each is well formed, unchanged
   since sealing and signed by the key it names; that each matches its span in
   the file by trace and span id digest; and that each is marked `backfilled`
   with `time_rung: "self_attested"` and an `import_batch` equal to the
   SHA-256 of the file's bytes.
4. Runs `seal_otlp_file` again over the same file: it seals nothing new and
   leaves the ledger as it was.

## What the record proves

Once a reader has run the same checks on a record:

- The record is unchanged since it was signed, by the holder of the key it
  names. Which person or system holds that key is outside the record.
- It says which file it came from: `import_batch` is the file's SHA-256, so
  anyone holding the file can recompute it and compare, the same check option
  3 makes, and can find the span it describes by its trace and span id digests.

## What it does not prove

- **Not when the span ran.** The span's start and end times are the file's own
  claim (`asserted_by: "source"`, `self_attested`), and the record's own
  timestamp is the signer's clock; no witness vouches for either here
  (`CAPSULE_WITNESS=off`).
- **Not that the file is true.** The record says the signer read this span from
  this file. It cannot say the span describes what really happened.
- **Not what was decided, and not that the payment happened**, for the reasons
  option 1 gives: the records carry span facts, not the decision, and their
  `effect.status` is `confirmed` for any span that did not end in `ERROR`,
  from the span status alone.
- **Not a live record.** A backfilled record never claims capture time. Do not
  also export the same spans live with option 1: a span the live exporter
  sealed is not recognised as a duplicate.
