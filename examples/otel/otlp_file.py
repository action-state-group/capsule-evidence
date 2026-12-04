# SPDX-License-Identifier: Apache-2.0
"""Write finished spans as an OpenTelemetry Collector ``file`` exporter writes them.

The Collector's ``file`` exporter writes OTLP/JSON, one export request per
line (JSON Lines): ``{"resourceSpans": [...]}`` with hex trace and span ids
and Unix-nanosecond times as strings. This module writes the claims agent's
spans in that form, one span per line as a span-at-a-time exporter sends
them, so options 2 and 3 run without a Collector binary. With a Collector,
the same format comes from its ``file`` exporter with the default JSON
encoding and no compression:

    exporters:
      file:
        path: ./claims-agent-traces.jsonl
"""
from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_KIND = {"INTERNAL": 1, "SERVER": 2, "CLIENT": 3, "PRODUCER": 4, "CONSUMER": 5}
_STATUS = {"UNSET": 0, "OK": 1, "ERROR": 2}


def _value(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, (list, tuple)):
        return {"arrayValue": {"values": [_value(v) for v in value]}}
    return {"stringValue": str(value)}


def _attributes(attributes: Any) -> list[dict[str, Any]]:
    return [{"key": key, "value": _value(value)} for key, value in (attributes or {}).items()]


def _span(span: Any) -> dict[str, Any]:
    ctx = span.get_span_context()
    out: dict[str, Any] = {
        "traceId": f"{ctx.trace_id:032x}",
        "spanId": f"{ctx.span_id:016x}",
        "flags": int(ctx.trace_flags),
        "name": span.name,
        "kind": _KIND[span.kind.name],
        "startTimeUnixNano": str(span.start_time),
        "endTimeUnixNano": str(span.end_time),
        "attributes": _attributes(span.attributes),
        "status": {"code": _STATUS[span.status.status_code.name]},
    }
    if span.parent is not None:
        out["parentSpanId"] = f"{span.parent.span_id:016x}"
    return out


def write_otlp_jsonl(spans: Sequence[Any], path: Path) -> Path:
    """Write *spans* (ended SDK spans) to *path*, one OTLP/JSON export request
    per line."""
    lines = []
    for span in spans:
        resource = span.resource.attributes if span.resource is not None else {}
        document = {
            "resourceSpans": [
                {
                    "resource": {"attributes": _attributes(resource)},
                    "scopeSpans": [{"scope": {"name": "claims-agent"}, "spans": [_span(span)]}],
                }
            ]
        }
        lines.append(json.dumps(document, separators=(",", ":")))
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return path


def run_and_export(directory: Path) -> tuple[Any, Path]:
    """Run the claims agent on claim C-1042 with an in-memory span exporter and
    write its spans to ``<directory>/claims-agent-traces.jsonl``."""
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from agent import CLAIM_ID, make_provider, run_agent
    from checks import require

    memory = InMemorySpanExporter()
    provider = make_provider(SimpleSpanProcessor(memory))
    run = run_agent(provider.get_tracer("claims-agent"), CLAIM_ID)
    provider.shutdown()
    spans = memory.get_finished_spans()
    names = sorted(s.name for s in spans)
    require(names == ["claims.decide", "payments.pay", "policy.lookup"], f"the run made the three spans: {names}")
    return run, write_otlp_jsonl(spans, directory / "claims-agent-traces.jsonl")
