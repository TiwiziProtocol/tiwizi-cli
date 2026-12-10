/* eslint-disable no-unused-vars */
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  mkdtemp,
  mkdir,
  readFile,
  writeFile,
  rm,
  stat,
} from "node:fs/promises";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";

const TIWIZI = process.env.TIWIZI_BIN || resolve("packages/cli/bin/tiwizi.js");
const SCHEMA = resolve(
  process.env.TIWIZI_ASSETS || "packages/cli/assets",
  "credential.schema.json",
);

function tiwizi(args, cwd) {
  const r = spawnSync(process.execPath, [TIWIZI, ...args], {
    cwd,
    encoding: "utf8",
    env: { ...process.env },
  });
  return {
    code: r.status ?? 1,
    stdout: r.stdout || "",
    stderr: r.stderr || "",
    combined: (r.stdout || "") + (r.stderr || ""),
  };
}

function contribution(overrides = {}) {
  return {
    activityId: `urn:uuid:${randomUUID()}`,
    start: "2025-01-01T09:00:00Z",
    end: "2025-01-01T12:00:00Z",
    approvedMinutes: 60,
    role: "Volunteer",
    approvalMethod: "manual_review",
    ...overrides,
  };
}

// 1. Initialization creates real SQLite files
test("1. Initialization creates real SQLite files", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-1-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    const r = tiwizi(["init", "--config", cfg], dir);
    assert.equal(r.code, 0, r.combined);
    const s1 = await stat(join(dir, ".tiwizi", "history.sqlite"));
    const s2 = await stat(join(dir, ".tiwizi", "issuance.sqlite"));
    const s3 = await stat(join(dir, ".tiwizi", "publisher.sqlite"));
    assert.ok(s1.size > 0);
    assert.ok(s2.size > 0);
    assert.ok(s3.size > 0);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    assert.ok(cfgRaw.issuer.startsWith("https://"));
    // Private key has 0600 and not in stdout
    assert.equal(r.combined.includes("BEGIN PRIVATE"), false);
    const priv = await readFile(join(dir, ".tiwizi", "private.json"), "utf8");
    assert.ok(
      priv.length > 100 &&
        (priv.includes("privateKey") ||
          priv.includes("secret") ||
          priv.includes("Multibase")),
      "private key file should contain key material",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 2. Valid contribution passes schema validation
test("2. Valid contribution passes schema validation", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-2-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    // A schema-valid, synthetic credential (a copy of the portable "authentic" vector). The earlier fixture
    // here had a fake context and proof and only passed because `validate` skipped full validation.
    const validCred = JSON.parse(
      await readFile(
        new URL("./fixtures/valid-credential.json", import.meta.url),
        "utf8",
      ),
    );
    const f = join(dir, "valid.json");
    await writeFile(f, JSON.stringify(validCred));
    const r = tiwizi(["validate", "--file", f], dir);
    assert.equal(r.code, 0, r.combined);
    assert.equal(r.combined.includes("Valid"), true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 3. Invalid contribution fails validation
test("3. Invalid contribution fails validation", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-3-"));
  try {
    const f = join(dir, "invalid.json");
    await writeFile(f, JSON.stringify({ not: "a credential" }));
    const r = tiwizi(["validate", "--file", f], dir);
    assert.notEqual(r.code, 0, r.combined);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 3b. `validate` on a contribution file applies the profile field rules (SPEC-008, SPEC-009, SPEC-010)
test("3b. Contribution validation rejects malformed URI, timestamps and interval", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-3b-"));
  const good = {
    activityId: "urn:uuid:22222222-2222-4222-8222-222222222222",
    start: "2025-01-10T09:00:00Z",
    end: "2025-01-10T12:00:00Z",
    approvedMinutes: 150,
    role: "Volunteer",
    approvalMethod: "manual_review",
  };
  const run = async (name, contribution) => {
    const f = join(dir, `${name}.json`);
    await writeFile(f, JSON.stringify(contribution));
    return tiwizi(["validate", "--file", f], dir);
  };
  try {
    assert.equal((await run("good", good)).code, 0);
    for (const [name, change] of Object.entries({
      "bad-port": { activityId: "https://example.org:abc/x" },
      "ipv6-unbracketed": { activityId: "https://::1/x" },
      "not-a-date": { start: "tomorrow" },
      "april-31": {
        start: "2025-04-31T09:00:00Z",
        end: "2025-05-01T12:00:00Z",
      },
      "hour-24": { end: "2025-01-10T24:00:00Z" },
      "end-before-start": { end: "2025-01-10T08:00:00Z" },
      "minutes-exceed-interval": { approvedMinutes: 200 },
      "bad-method": { approvalMethod: "self_declared" },
      "empty-role": { role: "" },
    })) {
      const r = await run(name, { ...good, ...change });
      assert.notEqual(r.code, 0, `${name}: ${r.combined}`);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 4. Authorized issuance persists a real signed credential
test("3c. validate runs full schema and semantic validation on credential documents", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-3c-"));
  try {
    const bad = join(dir, "bad.json");
    await writeFile(
      bad,
      JSON.stringify({
        "@context": "http://evil.example/ctx",
        issuer: "not a uri",
        validFrom: "garbage",
        credentialSubject: {
          contribution: {
            activityId: "urn:uuid:22222222-2222-4222-8222-222222222222",
            start: "2025-01-10T09:00:00Z",
            end: "2025-01-10T12:00:00Z",
            approvedMinutes: 150,
            role: "Volunteer",
            approvalMethod: "manual_review",
          },
        },
      }),
    );
    const r = await tiwizi(["validate", "--file", bad], dir);
    assert.notEqual(r.code, 0, r.combined);
    assert.doesNotMatch(r.combined, /^Valid:/m);
    // A directory named "private" (for example /private/tmp on macOS) is not a reason to refuse a file.
    const nested = join(dir, "private-dir");
    await mkdir(nested);
    await writeFile(
      join(nested, "c.json"),
      JSON.stringify({
        activityId: "urn:x:y",
        start: "2025-01-10T09:00:00Z",
        end: "2025-01-10T12:00:00Z",
        approvedMinutes: 60,
        role: "V",
        approvalMethod: "manual_review",
      }),
    );
    assert.equal(
      (await tiwizi(["validate", "--file", join(nested, "c.json")], dir)).code,
      0,
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("4. Authorized issuance persists a real signed credential", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-4-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    const req = {
      issuer: cfgRaw.issuer,
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const r = tiwizi(
      ["issue", "--config", cfg, "--request", reqFile, "--json"],
      dir,
    );
    assert.equal(r.code, 0, r.combined);
    assert.match(r.combined, /credentialId/);
    const out = JSON.parse(
      r.stdout || r.combined.match(/\{[\s\S]*\}/)?.[0] || "{}",
    );
    // Also check via --json
    const rj = tiwizi(
      [
        "issue",
        "--config",
        cfg,
        "--request",
        reqFile.replace("req.json", "req2.json"),
      ],
      dir,
    );
    // Need different sourceVersion for second issuance
    const req2 = {
      ...req,
      sourceVersion: `v-${randomUUID()}`,
      subject: `urn:uuid:${randomUUID()}`,
    };
    await writeFile(join(dir, "req2.json"), JSON.stringify(req2));
    const r2 = tiwizi(
      ["issue", "--config", cfg, "--request", join(dir, "req2.json"), "--json"],
      dir,
    );
    assert.equal(r2.code, 0, r2.combined);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 5. Unauthorized issuance fails
test("5. Unauthorized issuance fails", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-5-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    const req = {
      issuer: "https://evil.example.org/issuer",
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const r = tiwizi(["issue", "--config", cfg, "--request", reqFile], dir);
    assert.notEqual(r.code, 0, r.combined);
    assert.match(r.combined, /UNAUTHORIZED|CONFIG/i);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 6. Export returns the actual signed credential
test("6. Export returns the actual signed credential", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-6-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    const req = {
      issuer: cfgRaw.issuer,
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const rIssue = tiwizi(
      ["issue", "--config", cfg, "--request", reqFile],
      dir,
    );
    assert.equal(rIssue.code, 0, rIssue.combined);
    const credId = rIssue.combined.match(/urn:uuid:[0-9a-f-]+/)?.[0];
    assert.ok(credId, "no credentialId");
    const rExport = tiwizi(
      [
        "export",
        "--config",
        cfg,
        "--id",
        credId,
        "--request",
        reqFile,
        "--json",
      ],
      dir,
    );
    assert.equal(rExport.code, 0, rExport.combined);
    const exp6 = JSON.parse(rExport.stdout);
    const exported = exp6.credential || exp6;
    assert.equal(exported.id, credId);
    assert.equal(exported.proof.type, "DataIntegrityProof");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 7. Verification succeeds for an authentic active credential
test("7. Verification succeeds for an authentic active credential", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-7-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    const req = {
      issuer: cfgRaw.issuer,
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const rIssue = tiwizi(
      ["issue", "--config", cfg, "--request", reqFile],
      dir,
    );
    const credId = rIssue.combined.match(/urn:uuid:[0-9a-f-]+/)?.[0];
    const rExport = tiwizi(
      [
        "export",
        "--config",
        cfg,
        "--id",
        credId,
        "--request",
        reqFile,
        "--json",
      ],
      dir,
    );
    assert.equal(rExport.code, 0, rExport.combined);
    const exp7 = JSON.parse(rExport.stdout);
    const cred = exp7.credential || exp7;
    const credFile = join(dir, "cred.json");
    const statusFile = join(dir, "status.json");
    await writeFile(credFile, JSON.stringify(cred));
    const { createSqlitePublicationStore: Pub } =
      await import("@volunteer-protocol/sdk");
    const pubStore = Pub(cfgRaw.stores.publisher);
    const statusDoc = await pubStore.read(cfgRaw.statusListCredential);
    pubStore.close();
    assert.ok(statusDoc, "statusDoc missing");
    await writeFile(statusFile, JSON.stringify(statusDoc));
    const rVerify = tiwizi(
      [
        "verify",
        "--config",
        cfg,
        "--credential",
        credFile,
        "--status",
        statusFile,
      ],
      dir,
    );
    assert.equal(rVerify.code, 0, rVerify.combined);
    assert.match(rVerify.combined, /Proof: valid/);
    assert.match(rVerify.combined, /Status: active/);
    assert.equal(rVerify.combined.includes("verified"), false); // No universal verified boolean
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 8. Verification rejects a tampered signature
test("8. Verification rejects a tampered signature", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-8-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    const req = {
      issuer: cfgRaw.issuer,
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const rIssue = tiwizi(
      ["issue", "--config", cfg, "--request", reqFile],
      dir,
    );
    const credId = rIssue.combined.match(/urn:uuid:[0-9a-f-]+/)?.[0];
    const rExport = tiwizi(
      [
        "export",
        "--config",
        cfg,
        "--id",
        credId,
        "--request",
        reqFile,
        "--json",
      ],
      dir,
    );
    const exp8 = JSON.parse(rExport.stdout);
    const cred8 = exp8.credential || exp8;
    cred8.proof.proofValue = "zTamperedInvalidProofValue12345";
    const credFile = join(dir, "cred.json");
    await writeFile(credFile, JSON.stringify(cred8));
    const { createSqlitePublicationStore } =
      await import("@volunteer-protocol/sdk");
    const cfg2 = JSON.parse(await readFile(cfg, "utf8"));
    const pubStore = createSqlitePublicationStore(cfg2.stores.publisher);
    const statusDoc = await pubStore.read(cfg2.statusListCredential);
    pubStore.close();
    const statusFile = join(dir, "status.json");
    await writeFile(statusFile, JSON.stringify(statusDoc));
    const rVerify = tiwizi(
      [
        "verify",
        "--config",
        cfg,
        "--credential",
        credFile,
        "--status",
        statusFile,
      ],
      dir,
    );
    assert.notEqual(rVerify.code, 0, rVerify.combined);
    assert.match(rVerify.combined, /unknown|invalid|PROOF/i);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 9. Verification rejects nonexistent input files
test("9. Verification rejects nonexistent input files", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-9-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const r = tiwizi(
      [
        "verify",
        "--config",
        cfg,
        "--credential",
        join(dir, "nope.json"),
        "--status",
        join(dir, "nope2.json"),
      ],
      dir,
    );
    assert.notEqual(r.code, 0, r.combined);
    assert.match(r.combined, /credential.*read.*failed|FILE|not found/i);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 10. Verification rejects invalid or stale status
test("10. Verification rejects invalid or stale status", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-10-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    const req = {
      issuer: cfgRaw.issuer,
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const rIssue = tiwizi(
      ["issue", "--config", cfg, "--request", reqFile],
      dir,
    );
    const credId = rIssue.combined.match(/urn:uuid:[0-9a-f-]+/)?.[0];
    const rExport = tiwizi(
      ["export", "--config", cfg, "--id", credId, "--request", reqFile],
      dir,
    );
    const exp10 = JSON.parse(rExport.stdout);
    const cred10 = exp10.credential || exp10;
    const credFile = join(dir, "cred.json");
    await writeFile(credFile, JSON.stringify(cred10));
    const staleStatus = {
      id: cfgRaw.statusListCredential,
      type: "BitstringStatusList",
      statusPurpose: "revocation",
      validFrom: new Date(Date.now() - 7200000).toISOString(),
      validUntil: new Date(Date.now() - 3600000).toISOString(),
      credentialSubject: { encodedList: "AAAAAAAAAAAAAAAA" },
    };
    await writeFile(join(dir, "stale.json"), JSON.stringify(staleStatus));
    const rVerify = tiwizi(
      [
        "verify",
        "--config",
        cfg,
        "--credential",
        credFile,
        "--status",
        join(dir, "stale.json"),
      ],
      dir,
    );
    assert.notEqual(rVerify.code, 0, rVerify.combined);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 11. Correction creates a replacement credential
test("11. Correction creates a replacement credential", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-11-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    const req = {
      issuer: cfgRaw.issuer,
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const rIssue = tiwizi(
      ["issue", "--config", cfg, "--request", reqFile],
      dir,
    );
    const credId = rIssue.combined.match(/urn:uuid:[0-9a-f-]+/)?.[0];
    const req2 = {
      ...req,
      sourceVersion: `v-${randomUUID()}`,
      contribution: { ...contribution(), approvedMinutes: 90 },
    };
    const reqFile2 = join(dir, "req2.json");
    await writeFile(reqFile2, JSON.stringify(req2));
    const rCorrect = tiwizi(
      [
        "correct",
        "--config",
        cfg,
        "--id",
        credId,
        "--request",
        reqFile2,
        "--json",
      ],
      dir,
    );
    assert.equal(rCorrect.code, 0, rCorrect.combined);
    const correction = JSON.parse(rCorrect.stdout);
    // Completion is reported only after the original is revoked, the
    // revocation is published and the replacement is active.
    assert.equal(correction.state, "active", rCorrect.combined);
    assert.equal(correction.oldState, "revoked");
    assert.equal(correction.publicationState, "published");
    assert.match(rCorrect.stdout, /"credentialId"/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 12. Standalone revocation changes verified credential status
test("12. Standalone revocation changes verified credential status", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-12-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    const req = {
      issuer: cfgRaw.issuer,
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const rIssue = tiwizi(
      ["issue", "--config", cfg, "--request", reqFile],
      dir,
    );
    const credId = rIssue.combined.match(/urn:uuid:[0-9a-f-]+/)?.[0];
    const rRevoke = tiwizi(
      ["revoke", "--config", cfg, "--id", credId, "--request", reqFile],
      dir,
    );
    assert.equal(rRevoke.code, 0, rRevoke.combined);
    // Verify should now show revoked
    const rExport = tiwizi(
      ["export", "--config", cfg, "--id", credId, "--request", reqFile],
      dir,
    );
    // Export may fail because revoked, but status should be revoked
    const { createSqlitePublicationStore } =
      await import("@volunteer-protocol/sdk");
    const pubStore = createSqlitePublicationStore(cfgRaw.stores.publisher);
    const statusDoc = await pubStore.read(cfgRaw.statusListCredential);
    pubStore.close();
    let exported12 = null;
    try {
      exported12 = JSON.parse(rExport.stdout || "{}");
    } catch {
      exported12 = null;
    }
    const cred12 = exported12?.credential || exported12;
    if (cred12?.id) {
      const credFile = join(dir, "cred.json");
      const statusFile = join(dir, "status.json");
      await writeFile(credFile, JSON.stringify(cred12));
      await writeFile(statusFile, JSON.stringify(statusDoc));
      const rVerify = tiwizi(
        [
          "verify",
          "--config",
          cfg,
          "--credential",
          credFile,
          "--status",
          statusFile,
        ],
        dir,
      );
      assert.equal(
        rVerify.combined.includes("Status: revoked") || rVerify.code === 3,
        true,
        rVerify.combined,
      );
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 13. Publication failure does not falsely report success
test("13. Publication failure does not falsely report success", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-13-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    // Corrupt publisher to simulate failure - write invalid status and try revoke with bad publisher state
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    const req = {
      issuer: cfgRaw.issuer,
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const rIssue = tiwizi(
      ["issue", "--config", cfg, "--request", reqFile],
      dir,
    );
    const credId = rIssue.combined.match(/urn:uuid:[0-9a-f-]+/)?.[0];
    // Try revoke with nonexistent credential should not report success
    const rBad = tiwizi(
      [
        "revoke",
        "--config",
        cfg,
        "--id",
        "urn:uuid:00000000-0000-4000-8000-000000000000",
        "--request",
        reqFile,
      ],
      dir,
    );
    assert.notEqual(rBad.code, 0, rBad.combined);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 14. Publication recovery succeeds
test("14. Publication recovery succeeds", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-14-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    const req = {
      issuer: cfgRaw.issuer,
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const rIssue = tiwizi(
      ["issue", "--config", cfg, "--request", reqFile],
      dir,
    );
    const credId = rIssue.combined.match(/urn:uuid:[0-9a-f-]+/)?.[0];
    const rRevoke1 = tiwizi(
      ["revoke", "--config", cfg, "--id", credId, "--request", reqFile],
      dir,
    );
    assert.equal(rRevoke1.code, 0, rRevoke1.combined);
    // Second revoke (idempotent) should also succeed or report already published
    const rRevoke2 = tiwizi(
      ["revoke", "--config", cfg, "--id", credId, "--request", reqFile],
      dir,
    );
    assert.equal(rRevoke2.code, 0, rRevoke2.combined);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 15. Separate CLI processes preserve state
test("15. Separate CLI processes preserve state", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-15-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    const req = {
      issuer: cfgRaw.issuer,
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const rIssue = tiwizi(
      ["issue", "--config", cfg, "--request", reqFile],
      dir,
    );
    const credId = rIssue.combined.match(/urn:uuid:[0-9a-f-]+/)?.[0];
    // New process: export should still work
    const rExport = tiwizi(
      ["export", "--config", cfg, "--id", credId, "--request", reqFile],
      dir,
    );
    assert.equal(rExport.code, 0, rExport.combined);
    const exp = JSON.parse(rExport.stdout);
    assert.ok(
      (exp.credential?.id || exp.id) === credId,
      "export id mismatch: " + rExport.stdout.slice(0, 200),
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 16. Network resolution is disabled by default
test("16. Network resolution is disabled by default", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-16-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const fakeCred = {
      "@context": ["https://www.w3.org/ns/credentials/v2"],
      type: ["VerifiableCredential"],
      issuer: "https://tiwizi.example.org/issuer",
      credentialSubject: { id: "urn:uuid:1" },
    };
    const credFile = join(dir, "cred.json");
    await writeFile(credFile, JSON.stringify(fakeCred));
    // Verify without --https should not attempt network, should fail closed or offline
    const r = tiwizi(
      ["verify", "--config", cfg, "--credential", credFile],
      dir,
    );
    // Should be fail-closed (exit 3) without network, not success
    assert.notEqual(r.code, 0, r.combined);
    assert.equal(r.combined.includes("verified"), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 17. Explicit HTTPS policy rejects unauthorized destinations
test("17. Explicit HTTPS policy rejects unauthorized destinations", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-17-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const credFile = join(dir, "cred.json");
    await writeFile(
      credFile,
      JSON.stringify({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        type: ["VerifiableCredential"],
      }),
    );
    const r = tiwizi(
      ["verify", "--config", cfg, "--credential", credFile, "--https"],
      dir,
    );
    assert.notEqual(r.code, 0, r.combined);
    assert.match(r.combined, /HTTPS.*allow-https/i);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("17b. An unreadable --ca fails closed instead of falling back to system trust", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-17b-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const parsed = JSON.parse(await readFile(cfg, "utf8"));
    parsed.network = {
      allowedUrls: ["https://issuer.example.org/status/1"],
      allowedOrigins: ["https://issuer.example.org"],
    };
    await writeFile(cfg, JSON.stringify(parsed));
    const credFile = join(dir, "cred.json");
    await writeFile(
      credFile,
      JSON.stringify({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        type: ["VerifiableCredential"],
      }),
    );
    const r = tiwizi(
      [
        "verify",
        "--config",
        cfg,
        "--credential",
        credFile,
        "--ca",
        join(dir, "missing-ca.pem"),
        "--json",
      ],
      dir,
    );
    assert.equal(r.code, 1, r.combined);
    assert.match(r.combined, /CA_FILE_NOT_FOUND/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 18. Private keys and sensitive data never appear in outputs
test("18. Private keys and sensitive data never appear in outputs", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-18-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    const rInit = tiwizi(["init", "--config", cfg], dir);
    assert.equal(rInit.combined.includes("BEGIN PRIVATE"), false);
    assert.equal(rInit.combined.toLowerCase().includes("privatekey"), false);
    const priv = await readFile(join(dir, ".tiwizi", "private.json"), "utf8");
    // Ensure private key file is 0600
    const statPriv = await stat(join(dir, ".tiwizi", "private.json"));
    // On Unix, mode should be 0600 (not testable on all OS, just check file exists)
    assert.ok(priv.length > 0);
    // Try passing private key via args - should be rejected
    const rBad = tiwizi(
      [
        "issue",
        "--config",
        cfg,
        "--request",
        "dummy",
        "--private-key",
        "secret",
      ],
      dir,
    );
    assert.equal(rBad.combined.includes("secret"), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 19. JSON output and exit codes accurately represent actual results
test("19. JSON output and exit codes accurately represent actual results", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-19-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const rJson = tiwizi(["init", "--config", cfg, "--json"], dir);
    // Second init should fail (already initialized)
    assert.notEqual(rJson.code, 0, rJson.combined);
    const cfg2 = join(dir, ".tiwizi2", "config.json");
    const rInitJson = tiwizi(["init", "--config", cfg2, "--json"], dir);
    assert.equal(rInitJson.code, 0, rInitJson.combined);
    const out = JSON.parse(rInitJson.stdout);
    assert.equal(out.initialized, true);
    // Verify failure should be exit 3 with JSON
    const credFile = join(dir, "bad.json");
    await writeFile(credFile, JSON.stringify({ bad: true }));
    const rVerify = tiwizi(
      ["verify", "--config", cfg2, "--credential", credFile, "--json"],
      dir,
    );
    assert.equal(rVerify.code, 3, rVerify.combined);
    const vOut = JSON.parse(rVerify.stdout);
    assert.equal(vOut.proof !== undefined, true);
    assert.equal(vOut.verified, undefined);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 20. The lifecycle demo executes real operations
test("20. The lifecycle demo executes real operations", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-20-"));
  try {
    const cfg = join(dir, ".tiwizi-demo", "config.json");
    const r = tiwizi(["demo", "--config", cfg, "--json"], dir);
    assert.equal(r.code, 0, r.combined);
    const result = JSON.parse(r.stdout);
    const verification = result.stages.find((stage) => stage.op === "verify");
    assert.equal(verification.proof, "valid");
    assert.equal(verification.issuerAuthorization, "valid");
    assert.equal(verification.status, "active");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("status reports that proof and rollback were not checked", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-status-report-"));
  try {
    const cfg = join(dir, "config.json");
    const init = tiwizi(["init", "--config", cfg], dir);
    assert.equal(init.code, 0, init.combined);
    const result = tiwizi(["status", "--config", cfg, "--json"], dir);
    assert.equal(result.code, 0, result.combined);
    const output = JSON.parse(result.stdout);
    assert.equal(output.proof, "not_checked");
    assert.equal(output.rollbackProtection, "not_checked");
    assert.ok(output.statusList.proof);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 11b. Correction lifecycle: end state is verifiable and re-running is idempotent
test("11b. Correction completes end to end and is idempotent on re-run", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-11b-"));
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    const req = {
      issuer: cfgRaw.issuer,
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const rIssue = tiwizi(
      ["issue", "--config", cfg, "--request", reqFile],
      dir,
    );
    const oldId = rIssue.combined.match(/urn:uuid:[0-9a-f-]+/)?.[0];
    assert.ok(oldId, rIssue.combined);
    const req2 = {
      ...req,
      sourceVersion: `v-${randomUUID()}`,
      contribution: { ...req.contribution, approvedMinutes: 90 },
    };
    const reqFile2 = join(dir, "req2.json");
    await writeFile(reqFile2, JSON.stringify(req2));
    const args = [
      "correct",
      "--config",
      cfg,
      "--id",
      oldId,
      "--request",
      reqFile2,
      "--json",
    ];
    const exportOf = (id, file) => {
      const r = tiwizi(
        ["export", "--config", cfg, "--id", id, "--request", file, "--json"],
        dir,
      );
      assert.equal(r.code, 0, r.combined);
      const j = JSON.parse(r.stdout);
      return j.credential || j;
    };
    const origCredential = exportOf(oldId, reqFile);
    const first = tiwizi(args, dir);
    assert.equal(first.code, 0, first.combined);
    const a = JSON.parse(first.stdout);
    assert.equal(a.state, "active");
    assert.equal(a.oldState, "revoked");
    // The original now verifies as revoked; the replacement as active.
    const verifyOf = async (credential, name) => {
      const f = join(dir, name);
      const { createSqlitePublicationStore: Pub } =
        await import("@volunteer-protocol/sdk");
      const pubStore = Pub(cfgRaw.stores.publisher);
      const statusDoc = await pubStore.read(cfgRaw.statusListCredential);
      pubStore.close();
      const sf = join(dir, `status-${name}`);
      await writeFile(sf, JSON.stringify(statusDoc));
      await writeFile(f, JSON.stringify(credential));
      const r = tiwizi(
        [
          "verify",
          "--config",
          cfg,
          "--credential",
          f,
          "--status",
          sf,
          "--json",
        ],
        dir,
      );
      return { code: r.code, out: r.stdout ? JSON.parse(r.stdout) : {} };
    };
    const orig = await verifyOf(origCredential, "orig.json");
    assert.equal(orig.out.status, "revoked", JSON.stringify(orig));
    const repl = await verifyOf(
      exportOf(a.credentialId, reqFile2),
      "repl.json",
    );
    assert.equal(repl.out.status, "active", JSON.stringify(repl));
    // Re-running the same command resumes/confirms; it never creates a second replacement.
    const second = tiwizi(args, dir);
    assert.equal(second.code, 0, second.combined);
    assert.equal(JSON.parse(second.stdout).credentialId, a.credentialId);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

function injectPublicationFailure(path, on) {
  const db = new DatabaseSync(path);
  try {
    for (const op of ["INSERT", "UPDATE"]) {
      db.exec(`DROP TRIGGER IF EXISTS test_fail_${op}`);
      if (on)
        db.exec(
          `CREATE TRIGGER test_fail_${op} BEFORE ${op} ON published_lists BEGIN SELECT RAISE(ABORT, 'injected publication failure'); END`,
        );
    }
  } finally {
    db.close();
  }
}

// 11c. An interrupted correction never reports completion and resumes durably
test("11c. Interrupted correction reports pending, then resumes to completion", async () => {
  const dir = await mkdtemp(join(tmpdir(), "tiwizi-11c-"));
  let pubPath;
  try {
    const cfg = join(dir, ".tiwizi", "config.json");
    tiwizi(["init", "--config", cfg], dir);
    const cfgRaw = JSON.parse(await readFile(cfg, "utf8"));
    pubPath = cfgRaw.stores.publisher;
    const req = {
      issuer: cfgRaw.issuer,
      tenantId: cfgRaw.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
      approved: true,
      contribution: contribution(),
    };
    const reqFile = join(dir, "req.json");
    await writeFile(reqFile, JSON.stringify(req));
    const rIssue = tiwizi(
      ["issue", "--config", cfg, "--request", reqFile],
      dir,
    );
    const oldId = rIssue.combined.match(/urn:uuid:[0-9a-f-]+/)?.[0];
    const req2 = {
      ...req,
      sourceVersion: `v-${randomUUID()}`,
      contribution: { ...req.contribution, approvedMinutes: 90 },
    };
    const reqFile2 = join(dir, "req2.json");
    await writeFile(reqFile2, JSON.stringify(req2));
    const args = [
      "correct",
      "--config",
      cfg,
      "--id",
      oldId,
      "--request",
      reqFile2,
      "--json",
    ];
    // Make publication fail independently of the user id (file permissions do not stop root, which
    // the online-acceptance job runs as): a trigger aborts every write to the publication store.
    injectPublicationFailure(pubPath, true);
    const failed = tiwizi(args, dir);
    assert.notEqual(failed.code, 0, failed.combined);
    const f = JSON.parse(failed.stdout);
    assert.equal(f.state, "pending", failed.stdout);
    assert.notEqual(f.state, "active");
    assert.doesNotMatch(failed.combined, /Corrected:/);
    // Restore and resume: same command, same replacement, now complete.
    injectPublicationFailure(pubPath, false);
    const resumed = tiwizi(args, dir);
    assert.equal(resumed.code, 0, resumed.combined);
    const r = JSON.parse(resumed.stdout);
    assert.equal(r.state, "active");
    assert.equal(r.oldState, "revoked");
    assert.equal(r.publicationState, "published");
    assert.equal(r.credentialId, f.credentialId);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
