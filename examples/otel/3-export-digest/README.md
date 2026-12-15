# Option 3: seal the trace export file's digest

The same claims agent decides claim C-1042 from the
[claims dataset](../../claims-dataset/) and pays it, with no capsule code. Its
spans land in an OTLP/JSON Lines export file, as in option 2. One `seal()`
records the file's name and SHA-256.

## Run

```sh
sh examples/otel/run.sh 3
```

From the repository root, with Python 3.10 or later and network access to PyPI
(a fresh virtual environment with the latest capsule-evidence release, removed
afterwards). The code is [`quickstart.py`](quickstart.py). The run prints where
it left the export file and the ledger.

## What the run does

1. Runs the agent and writes its spans to `claims-agent-traces.jsonl`.
2. Seals `{"export": "claims-agent-traces.jsonl", "sha256": "<hex>"}`.
3. Checks the file later, from what is on disk: reads the record back from the
   ledger, checks that it is well formed, unchanged since sealing and signed by
   the key it names, then recomputes the file's SHA-256 and checks it against
   the sealed digest (`verified`).
4. Writes a copy of the file with one byte changed: the same check fails
   (`digest_mismatch`).

The file name is part of what is sealed. To check a renamed copy, pass the
original name with the copy's bytes, as step 4 does.

## What the record proves

Once a reader has run the same checks:

- The record is unchanged since it was signed, by the holder of the key it
  names. Which person or system holds that key is outside the record.
- The file's bytes are the ones sealed: anyone holding the file and the record
  can recompute the SHA-256 and compare. This covers every span in the file,
  including the reads that options 1 and 2 skip.

## What it does not prove

- **Nothing about what is in the file.** The record holds one digest. It says
  nothing about which spans, decisions or effects the file holds, or whether
  they are true.
- **Not when.** The record's timestamp is the signer's own clock, and the
  spans' times are the file's claim; no witness vouches for either here
  (`CAPSULE_WITNESS=off`).
- **Not that the file is complete.** Spans that never reached the export, for
  example unsampled ones, are not covered.
