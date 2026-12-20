# Speed of seal, verify and disclose

`run.py` times the Go, Python, Rust and TypeScript implementations on the same
books, one process at a time, and prints one table for each book. It is not a CI
check: a shared runner is too noisy to pass or fail on speed.

| Operation | What is timed, over the whole book |
|---|---|
| `seal` | seal and sign one Capsule for each decoded payload (Ed25519) |
| `verify_records` | decode each Capsule and verify its ID and structure (Class 1); no signature is checked |
| `verify_bundle` | decode the Evidence Bundle and verify it strictly, with agent-action-capsule |
| `verify_store_bundle` | the store's verification of the same Bundle. Go, Python and Rust |
| `disclose` | build a Disclosure Envelope for each record, from decoded values |
| `verify_disclosures` | decode and verify each Disclosure Envelope |

Each process first gives its answer for every record, which is also the warm-up:
the sealed Capsule's ID, the verdict with the ID and each disclosure's finding, or
the digest of the envelope it built. `run.py` stops unless at least two languages
answered, for every record, every verdict is `VALID`, and all answers are the same.
The operation then runs at least ten times, and for at least `--seconds`. Making an
answer's text or digest is not timed, nor are the copies Rust makes of inputs its
functions take by value. Peak memory is the process's, reading the book included.

The agent-action-capsule operations use the release each package depends on,
except in TypeScript: this package pins 0.14.0 and uses only its `core`, and
that release refuses a current checkpoint, so `aac-current` below stands in.

## Run it

On an otherwise idle machine, from the repository root. `run.py` waits for a low
load average before each operation, and stops when it does not come.

```bash
pip install -e ./python -e ./python-store
(cd go && GOWORK=off go build -o /tmp/ce-bench ./store/interop/bench)
(cd rust && cargo build --release --locked -p capsule-evidence-store-interop --bin bench)
(cd ts && npm ci && npm run build && npm install --no-save --legacy-peer-deps \
  aac-current@npm:@action-state-group/agent-action-capsule@0.23.1 @action-state-group/cll@0.11.0)
/tmp/ce-bench make /tmp/small 100
/tmp/ce-bench make /tmp/large 10000
python3 bench/run.py --book /tmp/small --book /tmp/large --out /tmp/bench.json \
  --program go=/tmp/ce-bench \
  --program python="python3 bench/bench.py" \
  --program rust=rust/target/release/bench \
  --program ts="node ts/scripts/bench.mjs"
```

A book is made by the Go store with fixed keys and times, and its files' hashes
are in the JSON file beside every sample, the commit and the machine. 10,000
records, two of them the checkpoint's time markers, is the most a Bundle may
carry.
