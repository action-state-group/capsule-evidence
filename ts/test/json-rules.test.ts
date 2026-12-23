import { describe, expect, it } from "vitest";
import { computeCapsuleId, decodeStrictJson, jcs } from "../src/aac/index.js";
import { digestJSON } from "../src/build.js";
import { ArtifactError, verify } from "../src/artifact/index.js";
import { decodePayload, verifyCapsule } from "../src/verify.js";
import { makeRecord, utf8 } from "./artifact/fixture.js";

const BOM = [0xef, 0xbb, 0xbf];
const marked = (bytes: Uint8Array) => Uint8Array.from([...BOM, ...bytes]);

describe("byte order mark (docs/json-rules.md)", () => {
  it("is refused in a Capsule, as bytes and as a string", async () => {
    const { record } = await makeRecord();
    const text = new TextDecoder().decode(record.capsule);
    expect(decodePayload(record.capsule)).toBeDefined();
    await expect(verifyCapsule(record.capsule)).resolves.toBeDefined();
    expect(() => decodePayload(marked(record.capsule))).toThrow(
      "byte order mark",
    );
    await expect(verifyCapsule(marked(record.capsule))).rejects.toThrow(
      "byte order mark",
    );
    expect(() => decodePayload("\ufeff" + text)).toThrow(SyntaxError);
    expect(() => decodeStrictJson(marked(utf8("{}")))).toThrow(
      "byte order mark",
    );
  });

  it("is refused in a record's bound content", async () => {
    const { record, trusted } = await makeRecord();
    const artifacts = record.artifacts.map((a) =>
      a.name === "payload" ? { ...a, content: marked(a.content!) } : a,
    );
    await expect(verify({ ...record, artifacts }, [trusted])).rejects.toThrow(
      ArtifactError,
    );
  });
});

/** JSON text of arrays nested `depth` levels deep. */
const nested = (depth: number) => "[".repeat(depth) + "]".repeat(depth);
const digestText = async (text: string) => digestJSON(decodeStrictJson(text));

describe("numbers and nesting (docs/json-rules.md)", () => {
  it.each(["1.0", "1e0", "1.00000000000000001"])(
    "does not seal the JSON text %s",
    async (text) => {
      await expect(digestText(`{"x":${text}}`)).rejects.toThrow();
    },
  );

  it("digests a native whole number as the integer", async () => {
    await expect(digestJSON({ x: 1.0 })).resolves.toBe(
      await digestText('{"x":1}'),
    );
  });

  it("reads, seals and verifies 128 levels and no more", async () => {
    // The object around the arrays is one level.
    await expect(digestText(`{"x":${nested(127)}}`)).resolves.toBeDefined();
    await expect(digestText(`{"x":${nested(128)}}`)).rejects.toThrow("128");

    const { record } = await makeRecord();
    const payload = decodePayload(record.capsule);
    payload.deep = decodeStrictJson(nested(127));
    payload.capsule_id = await computeCapsuleId(payload);
    const valid = new TextDecoder().decode(jcs(payload));
    await expect(verifyCapsule(valid)).resolves.toBeDefined();
    const tooDeep = valid.replace(nested(127), nested(128));
    await expect(verifyCapsule(tooDeep)).rejects.toThrow("128");
    expect(() => decodePayload(tooDeep)).toThrow("128");
  });
});
