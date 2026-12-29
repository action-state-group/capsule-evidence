import { describe, expect, it } from "vitest";
import { build } from "../src/build.js";
import { verifyCapsule } from "../src/verify.js";

const input = {
  actionId: "a",
  actionType: "decide" as const,
  operator: "o",
  developer: "d",
  timestamp: "2026-12-29T00:00:00Z",
  disposition: {
    decision: "accept",
    approver: "policy" as const,
    humanDisposed: false,
    verdictClass: "errored",
  },
};

describe("an errored verdict", () => {
  it("is refused without an effect and built with one", async () => {
    await expect(build(input)).rejects.toThrow("needs an effect");
    const built = await build({
      ...input,
      effect: {
        type: "pay",
        status: "dispatched",
        irreversibilityClass: "reversible",
        effectAttestation: "runtime_claimed",
      },
    });
    const result = await verifyCapsule(built.json);
    expect(result.ok).toBe(true);
  });
});

// Draft -07 5.5.2: an errored record derives effect_mode
// dispatched_unconfirmed. "planned" and "confirmed" do not.
describe("an errored effect status", () => {
  const effect = { type: "pay", irreversibilityClass: "reversible" };

  it.each([
    { status: "planned" as const },
    {
      status: "confirmed" as const,
      effectAttestation: "runtime_claimed",
      responseDigest: "a".repeat(64),
    },
  ])("refuses $status", async (other) => {
    await expect(
      build({ ...input, effect: { ...effect, ...other } }),
    ).rejects.toThrow("needs an effect");
  });

  it.each(["dispatched", "failed", "reverted"] as const)(
    "builds and verifies %s",
    async (status) => {
      const built = await build({
        ...input,
        effect: { ...effect, status, effectAttestation: "runtime_claimed" },
      });
      expect((await verifyCapsule(built.json)).ok).toBe(true);
    },
  );
});
