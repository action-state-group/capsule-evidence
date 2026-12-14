"""Writes ledger.db with capsule-emit's Python SqlLedger, for the ledger
profile's cross-language test. Run from a checkout of capsule-emit:

    uv run --project <capsule-emit>/python python generate.py <empty-dir>

It holds one unsigned log() capsule, one opaque entry and the stamp of one
checkpoint signed by a throwaway key, which is not kept.
"""

import json
import sys
import tempfile
from pathlib import Path

from capsule_evidence.artifact.record import Record
from capsule_evidence.signing import LocalKeypairSigner
from capsule_evidence.sql_ledger import SqlLedger

directory = Path(sys.argv[1])
body = (Path(__file__).parent / "logonly.jsonl").read_bytes().splitlines()[0]
capsule = json.loads(body)
with SqlLedger.open(directory) as ledger, tempfile.TemporaryDirectory() as keys:
    ledger.append(Record(capsule["capsule_id"], body, b"", record_class="unsigned_capsule"))
    ledger.append(Record("ab" * 32, b"opaque bytes", b"", record_class="entry"))
    assert ledger.publish_checkpoint(LocalKeypairSigner(Path(keys) / "key.pem"), force=True)
