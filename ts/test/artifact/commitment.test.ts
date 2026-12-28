// The artifact reader reads a commitment mark before it computes a digest.
import { generateKeyPairSync } from "node:crypto";

import { describe, expect, it } from "vitest";

import { computeCapsuleId, jcs } from "../../src/aac/index.js";
import { seal } from "../../src/build.js";
import { createEd25519Identity, sign } from "../../src/envelope.js";
import { PAYLOAD_DIGEST, verify } from "../../src/artifact/index.js";
import { utf8 } from "./fixture.js";

const PAIR = '{"salt":"000102030405060708090a0b0c0d0e0f","value":"yes"}';
const BARE = '"yes"';

// A capsule committing `committed` under `mark`, put together by hand so that a
// mark no builder writes can be tested.
async function record(mark: string, committed: string, content: string) {
  const identity = createEd25519Identity(
    generateKeyPairSync("ed25519").privateKey,
  );
  const sealed = await seal({
    capsule: {
      actionId: "a",
      actionType: "fyi",
      operator: "o",
      developer: "d",
      timestamp: new Date(Date.UTC(2026, 8, 8)),
    },
    payload: JSON.parse(committed) as unknown,
    identity,
  });
  const capsule = JSON.parse(new TextDecoder().decode(sealed.payload));
  delete capsule.capsule_id;
  if (mark !== "")
    capsule.model_attestation.compute_attestation.agent_input_commitment = mark;
  capsule.capsule_id = await computeCapsuleId(capsule);
  const json = jcs(capsule);
  return {
    trusted: identity.publicKey,
    record: {
      capsuleId: capsule.capsule_id as string,
      capsule: json,
      producerEnvelope: await sign(
        { capsuleId: capsule.capsule_id, value: capsule, json },
        identity,
      ),
      artifacts: [
        {
          name: "payload",
          binding: PAYLOAD_DIGEST,
          content: utf8(content),
          state: "present" as const,
        },
      ],
    },
  };
}

describe("the artifact reader follows the commitment mark", () => {
  it.each([
    ["salted-pair/1", PAIR, PAIR, true],
    ["", BARE, BARE, true],
    ["other/1", BARE, BARE, false],
    ["other/1", PAIR, BARE, false],
  ])("mark %j over %s holding %s", async (mark, committed, content, ok) => {
    const { record: stored, trusted } = await record(mark, committed, content);
    const results = await verify(stored, [trusted]);
    expect(results.get("payload")?.verified).toBe(ok);
  });

  it("refuses a bare value under the salted-pair mark", async () => {
    const { record: stored, trusted } = await record(
      "salted-pair/1",
      BARE,
      BARE,
    );
    await expect(verify(stored, [trusted])).rejects.toMatchObject({
      code: "digest_mismatch",
    });
  });
});
