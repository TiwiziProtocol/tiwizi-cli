import { gunzipSync } from "node:zlib";

/** Completion requires durable evidence of both sides of a correction. */
export function correctionCompleted(
  originalState: string | undefined,
  replacementState: string | undefined,
): boolean {
  return originalState === "revoked" && replacementState === "active";
}

/** A successful lifecycle demonstration requires each verification dimension. */
export function demoVerificationSucceeded(result: {
  proof: string;
  issuerAuthorization: string;
  status: string;
}): boolean {
  return (
    result.proof === "valid" &&
    result.issuerAuthorization === "valid" &&
    result.status === "active"
  );
}

/**
 * Reads one bit of a published Bitstring Status List credential
 * (leftmost bit is index 0). Returns undefined if the list cannot be read.
 * This is a readback of what was published, not a proof verification.
 */
export function publishedStatusBit(
  statusDocument: unknown,
  index: number,
): boolean | undefined {
  try {
    const encoded = (
      statusDocument as { credentialSubject?: { encodedList?: unknown } }
    )?.credentialSubject?.encodedList;
    if (typeof encoded !== "string" || !/^u[A-Za-z0-9_-]+$/.test(encoded))
      return undefined;
    const bytes = gunzipSync(Buffer.from(encoded.slice(1), "base64url"), {
      maxOutputLength: 1_048_576,
    });
    if (!Number.isInteger(index) || index < 0 || index >= bytes.length * 8)
      return undefined;
    return (((bytes[index >> 3] ?? 0) >> (7 - (index & 7))) & 1) === 1;
  } catch {
    return undefined;
  }
}
