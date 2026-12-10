import assert from "node:assert/strict";
import { test } from "node:test";
import {
  correctionCompleted,
  demoVerificationSucceeded,
} from "../packages/cli/dist/reporting.js";

test("correction completion requires a revoked original and active replacement", () => {
  assert.equal(correctionCompleted("revoked", "active"), true);
  for (const [original, replacement] of [
    ["correction_pending", "active"],
    ["revoked", "reserved"],
    ["revoked", undefined],
    [undefined, "active"],
  ]) {
    assert.equal(correctionCompleted(original, replacement), false);
  }
});

test("demo success requires valid proof and authorization and active status", () => {
  const valid = {
    proof: "valid",
    issuerAuthorization: "valid",
    status: "active",
  };
  assert.equal(demoVerificationSucceeded(valid), true);
  for (const change of [
    { proof: "unknown" },
    { issuerAuthorization: "unknown" },
    { status: "unknown" },
    { status: "revoked" },
  ]) {
    assert.equal(demoVerificationSucceeded({ ...valid, ...change }), false);
  }
});
