import { describe, expect, it } from "vitest";
import { decodeStrictJson } from "../src/aac/index.js";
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
