// The TypeScript side of bench/ (bench/README.md), over the built package:
// bench.mjs DIR OP SECONDS. aac-current is the agent-action-capsule release the
// README installs: the one this package pins refuses current checkpoints.
import {
  buildDisclosureEnvelope,
  decodeCapsuleJson,
  jsonDigest,
  verifyDisclosureEnvelope,
} from "aac-current/core";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  createEd25519Identity,
  decodePayload,
  seal,
  verifyCapsule,
} from "../dist/index.js";

const [book, op, seconds] = process.argv.slice(2);
const read = (name) => readFileSync(join(book, name));
const lines = (name) =>
  read(name)
    .toString()
    .trimEnd()
    .split("\n")
    .map((line) => Buffer.from(line));

const verdict = (ok) => (ok ? "VALID" : "INVALID");

function envelopeAnswer({ ok, capsuleResult, disclosureFindings }) {
  const findings = disclosureFindings.map((f) => `${f.member}=${f.code}`);
  return [
    verdict(ok),
    verdict(capsuleResult.ok),
    capsuleResult.capsuleId,
    ...findings.sort(),
  ].join(" ");
}

// The items of the book the operation takes, what is timed for one of them, and
// what describes its result. A verifier's answer starts with its verdict.
async function prepare() {
  if (op === "seal") {
    const identity = createEd25519Identity(new Uint8Array(32).fill(1));
    const capsule = {
      actionId: "bench/1",
      actionType: "fyi",
      operator: "bench-org",
      developer: "bench-agent@v1",
      timestamp: "2026-01-02T03:04:05Z",
    };
    return {
      items: lines("payloads.jsonl").map((line) => decodePayload(line)),
      one: (payload) => seal({ capsule, payload, identity }),
      answer: (sealed) => sealed.capsuleId,
    };
  }
  if (op === "verify_records") {
    return {
      items: lines("records.jsonl"),
      one: (line) => verifyCapsule(line),
      answer: (result) => `${verdict(result.ok)} ${result.capsuleId}`,
    };
  }
  if (op === "verify_bundle") {
    const { decodeFragment, verifyBundle } = await import("aac-current/bundle");
    return {
      items: [read("bundle.json")],
      one: (data) =>
        verifyBundle(decodeFragment(data.toString("base64url")), {
          strict: true,
        }),
      answer: (result) => result.strict.verdict,
    };
  }
  if (op === "disclose") {
    return {
      items: lines("envelopes.jsonl").map((line) => decodeCapsuleJson(line)),
      one: ({ capsule, disclosures }) =>
        buildDisclosureEnvelope(capsule, disclosures),
      answer: jsonDigest,
    };
  }
  if (op === "verify_disclosures") {
    return {
      items: lines("envelopes.jsonl"),
      one: (line) => verifyDisclosureEnvelope(decodeCapsuleJson(line)),
      answer: envelopeAnswer,
    };
  }
  return undefined;
}

const prepared = await prepare();
if (prepared === undefined) {
  console.log('{"unsupported":true}');
} else {
  const { items, one, answer } = prepared;
  const answers = []; // making them is also the warm-up
  for (const item of items) answers.push(await answer(await one(item)));
  const samples = [];
  const began = performance.now();
  while (
    samples.length < 10 ||
    performance.now() - began < Number(seconds) * 1000
  ) {
    const start = process.hrtime.bigint();
    for (const item of items) await one(item);
    samples.push(Number(process.hrtime.bigint() - start));
  }
  console.log(JSON.stringify({ samples_ns: samples, answers }));
}
