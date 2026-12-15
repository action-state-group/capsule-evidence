# SPDX-License-Identifier: Apache-2.0
"""Option 4: seal in the tracing pipeline, with the Collector's capsule exporter.

The same claims agent runs on claim C-1042, unchanged, and sends its spans over
OTLP/HTTP to an OpenTelemetry Collector, as it would to any Collector. The
Collector here is ``otelcol-capsule``: an OTLP receiver and capsule-evidence's
``capsule`` exporter, built from capsule-evidence's source. The exporter
classifies each span by its own attributes and writes one signed record per
effect span to a records file. Then ``capsule-verify-records`` checks every
record against the public key you trust.

``run.sh`` passes the capsule-evidence checkout in ``CAPSULE_EVIDENCE_SOURCE``.

Run: sh examples/otel/run.sh 4
"""
from __future__ import annotations

import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import requests  # noqa: E402
from agent import CLAIM_ID, make_provider, run_agent  # noqa: E402
from checks import require, sha256_hex  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter  # noqa: E402
from opentelemetry.sdk.trace.export import SimpleSpanProcessor  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter  # noqa: E402

HERE = Path(__file__).resolve().parent
OTEL_BLOCK_KEY = "org.agentactioncapsule.otel"


def build(source: Path, out: Path) -> tuple[Path, Path]:
    """Build the Collector and the records verifier from the capsule-evidence
    checkout. The module builds only from a checkout: its go.mod replaces the
    producer module with the directory above it."""
    module = source / "go" / "otelcollector"
    binaries = []
    for name in ("otelcol-capsule", "capsule-verify-records"):
        target = out / name
        subprocess.run(["go", "build", "-o", str(target), f"./cmd/{name}"], cwd=module, check=True)
        binaries.append(target)
    return binaries[0], binaries[1]


def write_keys(private_dir: Path, public_dir: Path) -> tuple[Path, Path]:
    """A fresh Ed25519 signing key for the Collector (PEM PKCS #8, mode 0600)
    and its public key (PEM SubjectPublicKeyInfo), the one the verifier is
    told to trust. The private key goes in *private_dir*, removed after the
    run, so the directory kept with the records never holds it."""
    key = Ed25519PrivateKey.generate()
    private = private_dir / "key.pem"
    public = public_dir / "pub.pem"
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    private.chmod(0o600)
    public.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return private, public


def direct_session() -> requests.Session:
    """A requests session that ignores proxy and netrc settings from your shell."""
    session = requests.Session()
    session.trust_env = False
    return session


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def local_only() -> None:
    """Keep the run on this machine and free of your own OTLP settings: drop
    OTLP exporter settings from your shell (endpoints, headers that may hold
    credentials, certificates), so nothing of yours is sent to the example's
    plaintext loopback Collector."""
    for name in list(os.environ):
        if name.startswith(("OTEL_EXPORTER_OTLP_", "OTEL_PYTHON_EXPORTER_OTLP_")):
            del os.environ[name]


#: Opens loopback URLs directly, never through a proxy from your shell.
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def wait_until_up(collector: subprocess.Popen, url: str) -> None:
    """Wait until the Collector's OTLP receiver answers, or fail if the
    Collector exits first (its port taken, say) or takes over a minute."""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and collector.poll() is None:
        try:
            DIRECT.open(url, timeout=1)
        except urllib.error.HTTPError:
            break  # the receiver answered (it accepts only POST)
        except OSError:
            time.sleep(0.2)
            continue
        break
    # Answered, but by our Collector only if it is still running.
    require(collector.poll() is None and time.monotonic() < deadline, "the Collector started")


def stop(collector: subprocess.Popen) -> int:
    """Stop the Collector: SIGTERM lets the exporter write what it has queued,
    close the records file and log its totals; after 60 seconds it is killed."""
    if collector.poll() is None:
        collector.send_signal(signal.SIGTERM)
    try:
        return collector.wait(timeout=60)
    except subprocess.TimeoutExpired:
        collector.kill()
        collector.wait()
        raise


def totals(log: str) -> dict[str, int]:
    for line in log.splitlines():
        if "capsule exporter totals" in line:
            return {k: int(v) for k, v in re.findall(r'"?(sealed|observed|invalid|failed|dropped)"?[:=]\s*(\d+)', line)}
    return {}


def main() -> int:
    local_only()
    source = Path(os.environ["CAPSULE_EVIDENCE_SOURCE"])
    work = Path(tempfile.mkdtemp(prefix="capsule-4-"))  # kept: the records and the public key
    # Removed at exit: the binaries (about 100 MB) and the private key.
    scratch = tempfile.TemporaryDirectory(prefix="capsule-4-scratch-")
    collector_bin, verifier_bin = build(source, Path(scratch.name))
    key, pub = write_keys(Path(scratch.name), work)
    records_file = work / "records.jsonl"
    log = work / "collector.log"
    endpoint = f"127.0.0.1:{free_port()}"
    env = {**os.environ, "OTLP_HTTP_ENDPOINT": endpoint,
           "CAPSULE_SIGNING_KEY_FILE": str(key), "CAPSULE_OUTPUT_PATH": str(records_file)}
    print(f"1. built otelcol-capsule and capsule-verify-records from {source}; Collector on {endpoint}")

    with log.open("w", encoding="utf-8") as log_out:
        collector = subprocess.Popen([str(collector_bin), "--config", str(HERE / "config.yaml")],
                                     env=env, stdout=log_out, stderr=subprocess.STDOUT)
        code = None
        try:
            wait_until_up(collector, f"http://{endpoint}/v1/traces")
            memory = InMemorySpanExporter()  # only to check the records against the spans
            provider = make_provider(
                SimpleSpanProcessor(OTLPSpanExporter(endpoint=f"http://{endpoint}/v1/traces", session=direct_session())),
                SimpleSpanProcessor(memory),
            )
            run = run_agent(provider.get_tracer("claims-agent"), CLAIM_ID)
            provider.shutdown()
            code = stop(collector)
        finally:
            if code is None:  # a failed check or Ctrl-C: stop it, then show its log
                stop(collector)
                print(log.read_text(encoding="utf-8"), file=sys.stderr)
    collector_log = log.read_text(encoding="utf-8")
    counts = totals(collector_log)
    if code != 0 or counts != {"sealed": 1, "observed": 2, "invalid": 0, "failed": 0, "dropped": 0}:
        print(collector_log, file=sys.stderr)
        raise SystemExit(f"check failed: the Collector stopped with exit {code} and totals {counts}; "
                         "expected sealed 1, observed 2, none invalid, failed or dropped")
    require(run.payment is not None, "the agent paid the claim")
    print(f"2. agent ran: {run.decision.decision} {run.decision.claim_id} payout {run.decision.payout}, "
          f"payment {run.payment['payment_id']}; its spans went to the Collector over OTLP/HTTP, "
          f"which then stopped. Its exporter's totals: {counts}")

    verified = subprocess.run([str(verifier_bin), "-public-key-file", str(pub), str(records_file)],
                              capture_output=True, text=True, check=False)
    print(verified.stdout.rstrip())
    require(verified.returncode == 0, f"capsule-verify-records: exit {verified.returncode}: {verified.stderr.strip()}")
    print("3. capsule-verify-records: every record is well formed (AAC Class 1), its signature covers its "
          "recomputed capsule_id, and it was signed with the key we trust (pub.pem)")

    spans = {sha256_hex(f"{s.get_span_context().span_id:016x}"): s for s in memory.get_finished_spans()}
    records = [json.loads(line) for line in records_file.read_text(encoding="utf-8").splitlines()]
    sealed = []
    for record in records:
        compute = record["model_attestation"]["compute_attestation"]
        block = compute[OTEL_BLOCK_KEY]
        span = spans.get(block["span_id"])
        require(span is not None, "the record's span id digest names a span of this run")
        require(block["trace_id"] == sha256_hex(run.trace_id), "the record carries this run's trace id digest")
        require(record.get("provenance") == "collector" and compute.get("runtime") == "otel-collector",
                "the record says it was sealed in the telemetry pipeline")
        require("effect" not in record, "the record claims no effect outcome")
        sealed.append(span.name)
    require(sealed == ["payments.pay"], f"only the payment span is sealed, got {sealed}")
    print("4. one record, for payments.pay (a write): claims.decide is a model call, an observation, and "
          "policy.lookup is a read, so neither is sealed. The record matches its span by trace and span id "
          "digest and says it came from the Collector (provenance \"collector\"), with no effect member")
    print(f"records: {records_file} (public key: {pub})")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:  # Ctrl-C, most likely during the Go build: no traceback
        raise SystemExit(130) from None
