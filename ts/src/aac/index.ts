// Compatibility entry: record verification and canonicalization remain owned by AAC.
import {
  decodeCapsuleJson as aacDecodeCapsuleJson,
  decodeStrictJson as aacDecodeStrictJson,
} from "@action-state-group/agent-action-capsule/core";
export {
  asJsonObject,
  computeCapsuleId,
  isHex64,
  jcs,
  JcsFloatError,
  JcsUnsafeIntegerError,
  JsonNumber,
  jsonDigest,
  sha256Hex,
  verifyClass1,
  verifyStore,
} from "@action-state-group/agent-action-capsule/core";
export type {
  Finding,
  VerificationResult,
  JsonValue,
  ParsedJson,
} from "@action-state-group/agent-action-capsule/core";
import { registries } from "@action-state-group/agent-action-capsule/core";

/** Report membership in AAC's irreversibility registry. */
export function isV4IrreversibilityClass(value: string): boolean {
  return registries.irreversibility_class.has(value);
}

// The pinned AAC release's decoders skip a leading byte order mark in bytes.
// Go, Python and Rust refuse one (docs/json-rules.md), as AAC does from
// agent-action-capsule#1045: drop these two wrappers at that version raise.
function refuseByteOrderMark(input: Uint8Array | string): void {
  // A string's U+FEFF is already refused: it is not JSON whitespace.
  if (
    typeof input !== "string" &&
    input[0] === 0xef &&
    input[1] === 0xbb &&
    input[2] === 0xbf
  )
    throw new SyntaxError("JSON starts with a byte order mark");
}

export const decodeStrictJson: typeof aacDecodeStrictJson = (
  input,
  options,
) => {
  refuseByteOrderMark(input);
  return aacDecodeStrictJson(input, options);
};

export const decodeCapsuleJson: typeof aacDecodeCapsuleJson = (data) => {
  refuseByteOrderMark(data);
  return aacDecodeCapsuleJson(data);
};
