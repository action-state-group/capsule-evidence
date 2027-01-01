import { describe, expect, it } from "vitest";
import { build } from "../src/build.js";
import type { Input } from "../src/types.js";
import { verifyCapsule } from "../src/verify.js";

const input = {
  actionId: "a",
  actionType: "fyi",
  operator: "o",
  developer: "d",
  timestamp: "2026-12-29T00:00:00Z",
} as const;
const effect = {
  type: "pay",
  status: "dispatched",
  irreversibilityClass: "one_way_consequential",
  effectAttestation: "runtime_claimed",
};

// What a JavaScript caller, or a cast, can pass.
const buildWith = (changed: Record<string, unknown>) =>
  build({ ...input, effect: { ...effect, ...changed } } as unknown as Input);

describe("an effect's class and status", () => {
  it.each([undefined, "", " ", 1])(
    "refuses the class %j",
    async (irreversibilityClass) => {
      await expect(buildWith({ irreversibilityClass })).rejects.toThrow(
        "effect irreversibility class (or null if you do not know it) is required",
      );
    },
  );

  it.each([undefined, null, "", "done", ["dispatched"]])(
    "refuses the status %j",
    async (status) => {
      await expect(buildWith({ status })).rejects.toThrow(
        "unsupported effect status",
      );
    },
  );

  it("writes the class the caller states", async () => {
    const built = await buildWith({});
    const record = JSON.parse(new TextDecoder().decode(built.json));
    expect(record.effect.irreversibility_class).toBe("one_way_consequential");
    expect((await verifyCapsule(built.json)).ok).toBe(true);
  });

  it("leaves the class out of the record when the caller states null", async () => {
    const built = await buildWith({ irreversibilityClass: null });
    const record = JSON.parse(new TextDecoder().decode(built.json));
    expect(record.effect).not.toHaveProperty("irreversibility_class");
    expect((await verifyCapsule(built.json)).ok).toBe(true);
  });

  it("leaves a record without an effect as it is", async () => {
    const built = await build(input);
    const record = JSON.parse(new TextDecoder().decode(built.json));
    expect(record).not.toHaveProperty("effect");
  });
});
