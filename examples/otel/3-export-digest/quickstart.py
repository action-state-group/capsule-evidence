# SPDX-License-Identifier: Apache-2.0
"""Option 3: seal the trace export file's digest.

The same claims agent runs on claim C-1042 with no capsule code; its spans land
in an OTLP/JSON Lines export file. One seal() records the file's name and
SHA-256. To check the file later, recompute its SHA-256 and test it against
the sealed digest: a match means the file's bytes are the ones sealed.

Run: sh examples/otel/run.sh 3
"""
from __future__ import annotations

import hashlib
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent import DEVELOPER, OPERATOR  # noqa: E402
from checks import check_record, require  # noqa: E402
from otlp_file import run_and_export  # noqa: E402

from capsule_evidence import seal  # noqa: E402
from capsule_evidence.ledger import read_ledger  # noqa: E402
from capsule_evidence.verify import VerifyReason, verify_input_digest  # noqa: E402


def export_statement(name: str, data: bytes) -> dict[str, str]:
    """What is sealed: the export's file name and the SHA-256 of its bytes.
    The name is part of the sealed statement, so a check of a renamed copy
    passes the original name."""
    return {"export": name, "sha256": hashlib.sha256(data).hexdigest()}


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="capsule-3-"))
    run, export = run_and_export(work)
    print(f"1. agent ran: {run.decision.decision} {run.decision.claim_id} payout {run.decision.payout}; "
          f"spans written to {export}")

    statement = export_statement(export.name, export.read_bytes())
    ledger = work / "ledger"
    capsule = seal(statement, action="seal_trace_export", operator=OPERATOR, developer=DEVELOPER, ledger=ledger)
    print(f"2. sealed {export.name} sha256 {statement['sha256'][:16]}... -> capsule {capsule.capsule_id[:16]}...")

    # Check later, from what is on disk: the record as the ledger holds it, and the file.
    record = next((r for r in read_ledger(ledger) if r["capsule_id"] == capsule.capsule_id), None)
    require(record is not None, "the ledger holds the record")
    check_record(record, "export record", ledger)
    check = verify_input_digest(record, export_statement(export.name, export.read_bytes()))
    require(check.reason is VerifyReason.VERIFIED, f"the file matches the sealed digest: {check}")
    print("3. checked: the record is well formed, unchanged since sealing and signed by the key it names; "
          f"the file's recomputed SHA-256 matches the sealed one ({check.reason.value})")

    tampered = work / "tampered.jsonl"
    data = bytearray(export.read_bytes())
    data[len(data) // 2] ^= 0x01
    tampered.write_bytes(bytes(data))
    mismatch = verify_input_digest(record, export_statement(export.name, tampered.read_bytes()))
    require(mismatch.reason is VerifyReason.DIGEST_MISMATCH, f"a changed copy fails the check: {mismatch}")
    print(f"4. a copy with one byte changed ({tampered.name}) fails the same check ({mismatch.reason.value})")
    print(f"export: {export}")
    print(f"ledger: {ledger}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
