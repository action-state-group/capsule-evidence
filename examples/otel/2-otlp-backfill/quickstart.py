# SPDX-License-Identifier: Apache-2.0
"""Option 2: seal an OTLP export after the fact, with seal_otlp_file.

The same claims agent runs on claim C-1042 with no capsule code at all; its
spans land in an OTLP/JSON Lines file, the form an OpenTelemetry Collector's
``file`` exporter writes. seal_otlp_file then reads the file and seals one
record per span that classifies as an effect. Each record is marked
``backfilled`` and ``self_attested`` and names the file's digest as its
import batch: it never claims the span's time as capture time.

Run: sh examples/otel/run.sh 2
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent import DEVELOPER, OPERATOR  # noqa: E402
from checks import check_record, expected_effect_spans, require, sha256_hex  # noqa: E402
from otlp_file import run_and_export  # noqa: E402

from capsule_evidence.ledger import read_ledger  # noqa: E402
from capsule_evidence.otel import OTEL_BLOCK_KEY, seal_otlp_file  # noqa: E402


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="capsule-2-"))
    ledger = work / "ledger"
    run, export = run_and_export(work)
    print(f"1. agent ran: {run.decision.decision} {run.decision.claim_id} payout {run.decision.payout}; "
          f"spans written to {export}")

    # This one call is all a reader needs for their own Collector file.
    report = seal_otlp_file(export, operator=OPERATOR, developer=DEVELOPER, ledger=ledger)
    print(f"2. seal_otlp_file: sealed {len(report.sealed)}, skipped as observations {report.skipped_observation}, "
          f"failed {report.failed}, invalid {report.skipped_invalid}")

    # The checks below are specific to this example's three spans.
    expected, why = expected_effect_spans()
    print(f"   policy.lookup is a read, not sealed; {why}")
    observations = 3 - len(expected)
    require(len(report.sealed) == len(expected) and report.skipped_observation == observations,
            f"{len(expected)} sealed, {observations} skipped as observations: {report}")
    require(report.failed == 0 and report.skipped_invalid == 0, f"nothing failed or invalid: {report}")
    batch = hashlib.sha256(export.read_bytes()).hexdigest()
    require(report.import_batch == batch, "the import batch is the file's SHA-256")

    spans = {}
    for line in export.read_text(encoding="utf-8").splitlines():
        for resource_spans in json.loads(line)["resourceSpans"]:
            for scope_spans in resource_spans["scopeSpans"]:
                for span in scope_spans["spans"]:
                    spans[sha256_hex(span["spanId"])] = span
    records = read_ledger(ledger)
    require(sorted(r["capsule_id"] for r in records) == sorted(report.sealed), "the ledger holds what was sealed")
    sealed_spans = []
    for record in records:
        check_record(record, record["capsule_id"][:16], ledger)
        require("effect" not in record, f"{record['capsule_id'][:16]}: the record carries no effect member")
        block = record["model_attestation"]["compute_attestation"][OTEL_BLOCK_KEY]
        span = spans.get(block["span_id"])
        require(span is not None, "the record's span id digest names a span in the file")
        require(block["trace_id"] == sha256_hex(span["traceId"]), f"{span['name']}: trace id digest")
        sealed_spans.append(span["name"])
        mode = record["provenance_mode"]
        require(mode["mode"] == "backfilled", f"backfilled: {mode}")
        require(mode["time_rung"] == "self_attested", f"self_attested: {mode}")
        require(mode["import_batch"] == batch, f"import batch: {mode}")
        require(mode["imported_at"] != mode["source_asserted_at"], f"import time is not the span time: {mode}")
    require(sorted(sealed_spans) == expected, f"sealed spans {sealed_spans}, expected {expected}")
    print(f"3. checked {len(records)} record(s): each is well formed, unchanged since sealing and signed by "
          f"the key it names; each matches its span ({', '.join(expected)}) by trace and span id digest; each "
          f"is marked backfilled and self_attested, with import batch = the file's SHA-256 ({batch[:16]}...)")

    again = seal_otlp_file(export, operator=OPERATOR, developer=DEVELOPER, ledger=ledger)
    require(again.sealed == () and again.skipped_duplicate == len(expected), f"nothing new on a re-run: {again}")
    require(read_ledger(ledger) == records, "the re-run left the ledger's records unchanged")
    print("4. a second run over the same file seals nothing new and leaves the ledger unchanged")
    print(f"ledger: {ledger}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
