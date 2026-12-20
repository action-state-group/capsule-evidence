#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Time seal, verify and disclose in every language on the same books.

One process per language, operation and book, one at a time. See
bench/README.md."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shlex
import statistics
import subprocess
import sys
import time
from pathlib import Path

OPS = ("seal", "verify_records", "verify_bundle", "verify_store_bundle", "disclose", "verify_disclosures")


def output(*command: str) -> str:
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout.strip()


def wait_until_idle(limit: float, patience: float) -> tuple[float, float]:
    """The one-minute load average, once it is at most ``limit``, and the
    seconds that took."""
    began = time.monotonic()
    while (load := os.getloadavg()[0]) > limit:
        if time.monotonic() - began > patience:
            raise SystemExit(f"the load average is {load:.1f}, over {limit}: the machine is not idle")
        time.sleep(5)
    return load, time.monotonic() - began


def measure(command: list[str], book: Path, op: str, seconds: float) -> dict | None:
    """One program's samples and its peak memory, or None for an operation
    its language does not have."""
    process = subprocess.Popen([*command, str(book), op, str(seconds)], stdout=subprocess.PIPE, text=True)
    out = process.stdout.read()
    _, status, usage = os.wait4(process.pid, 0)
    process.returncode = os.waitstatus_to_exitcode(status)
    if process.returncode:
        raise SystemExit(f"{shlex.join(command)} {book} {op} exited {process.returncode}")
    got = json.loads(out)
    if got.get("unsupported"):
        return None
    if len(got["samples_ns"]) < 10:
        raise SystemExit(f"{shlex.join(command)} {op}: {len(got['samples_ns'])} samples")
    # Bytes on macOS, KiB elsewhere.
    got["peak_bytes"] = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    return got


def wrong(op: str, answers: dict[str, list[str]], count: int) -> str | None:
    """Why the languages' answers to ``op`` do not show that each did the
    whole work, or None."""
    if len(answers) < 2:
        return f"{len(answers)} languages have it, so nothing is compared"
    for language, given in answers.items():
        if len(given) != count:
            return f"{language} gave {len(given)} answers, not {count}"
        if not all(given):
            return f"{language} gave an empty answer"
        if op.startswith("verify") and any(a.split()[0] != "VALID" for a in given):
            return f"{language} did not find everything valid"
    first, *others = answers
    for language in others:
        if answers[language] != answers[first]:
            return f"{first} and {language} do not agree"
    return None


def machine() -> dict:
    cpu = output("sysctl", "-n", "machdep.cpu.brand_string") if sys.platform == "darwin" else platform.processor()
    return {"cpu": cpu, "cores": os.cpu_count(), "system": platform.platform(),
            "memory_bytes": os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")}


def table(results: list[dict], languages: list[str], records: dict[str, int]) -> str:
    out = []
    for book, count in records.items():
        out += [f"### {count:,} records", "", "Median milliseconds for the whole book (middle half of the samples; peak memory).", "",
                "| Operation | " + " | ".join(languages) + " |", "|---" * (len(languages) + 1) + "|"]
        for op in OPS:
            cells = []
            for language in languages:
                found = [r for r in results if (r["book"], r["op"], r["language"]) == (book, op, language)]
                if not found:
                    cells.append("not in this language")
                    continue
                low, middle, high = (q / 1e6 for q in statistics.quantiles(found[0]["samples_ns"], n=4))
                cells.append(f"{middle:,.1f} ({low:,.1f} to {high:,.1f}; {found[0]['peak_bytes'] / 2**20:,.0f} MiB)")
            out.append(f"| `{op}` | " + " | ".join(cells) + " |")
        out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--program", action="append", required=True, metavar="LANGUAGE=COMMAND")
    parser.add_argument("--book", action="append", required=True, type=Path, help="a folder `bench make` wrote")
    parser.add_argument("--seconds", type=float, default=10, help="least time to sample each operation")
    parser.add_argument("--max-load", type=float, default=1.5, help="the load average to wait for before each one")
    parser.add_argument("--patience", type=float, default=300, help="seconds to wait for it")
    parser.add_argument("--out", type=Path, required=True, help="the JSON file for every sample")
    args = parser.parse_args(argv)

    programs = {}
    for spec in args.program:
        language, _, command = spec.partition("=")
        programs[language] = shlex.split(command)
    report = {"command": shlex.join(sys.argv), "commit": output("git", "rev-parse", "HEAD"),
              "changed_files": output("git", "status", "--porcelain").splitlines(), "machine": machine(),
              "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "books": {}, "results": []}
    records = {}
    for book in args.book:
        records[book.name] = (book / "records.jsonl").read_bytes().count(b"\n")
        report["books"][book.name] = {"records": records[book.name], "files": {
            f.name: {"bytes": f.stat().st_size, "sha256": hashlib.sha256(f.read_bytes()).hexdigest()}
            for f in sorted(book.iterdir())}}
    for book in args.book:
        disclosed = (book / "envelopes.jsonl").read_bytes().count(b"\n")
        counts = {"seal": records[book.name], "verify_records": records[book.name], "verify_bundle": 1,
                  "verify_store_bundle": 1, "disclose": disclosed, "verify_disclosures": disclosed}
        for op in OPS:
            answers = {}
            for language, command in programs.items():
                load, waited = wait_until_idle(args.max_load, args.patience)
                got = measure(command, book, op, args.seconds)
                if got is None:
                    continue
                answers[language] = got["answers"]
                got["answers"] = {"count": len(got["answers"]),
                                  "sha256": hashlib.sha256("\n".join(got["answers"]).encode()).hexdigest()}
                report["results"].append({"book": book.name, "op": op, "language": language, "waited_seconds": round(waited, 1), "load_before": load,
                                          "load_after": os.getloadavg()[0], **got})
                args.out.write_text(json.dumps(report, indent=1) + "\n", "utf-8")
            if why := wrong(op, answers, counts[op]):
                raise SystemExit(f"{book.name} {op}: {why}")
    print(table(report["results"], list(programs), records))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
