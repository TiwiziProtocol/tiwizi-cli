import assert from "node:assert/strict";
import { test } from "node:test";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  mkdtemp,
  mkdir,
  readFile,
  writeFile,
  chmod,
  chown,
  rm,
  access,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  createKeyHistory,
  createSqlitePublicationStore,
} from "@volunteer-protocol/sdk";

const bin = process.env.TIWIZI_BIN || resolve("packages/cli/bin/tiwizi.js");
const fixtureScript =
  process.env.TIWIZI_FIXTURE_SCRIPT ||
  resolve("tests/fixtures/https-issuer.mjs");
const issuer = "https://tiwizi.example.org/issuer";
const statusUrl = "https://tiwizi.example.org/status";
const unprivileged = { uid: 65534, gid: 65534 };

function run(args, cwd, identity = {}) {
  return new Promise((resolveResult, reject) => {
    const child = spawn(process.execPath, [bin, ...args], {
      cwd,
      ...identity,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "",
      stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (code) =>
      resolveResult({ code, stdout, stderr, combined: stdout + stderr }),
    );
  });
}

async function setup(t) {
  assert.equal(
    process.platform,
    "linux",
    "real HTTPS acceptance requires Linux",
  );
  assert.equal(
    process.getuid?.(),
    0,
    "acceptance must run as root to isolate the verifier UID",
  );
  assert.ok(
    process.env.TIWIZI_TLS_CERT &&
      process.env.TIWIZI_TLS_KEY &&
      process.env.TIWIZI_CA_CERT &&
      process.env.TIWIZI_UNTRUSTED_CA,
    "test certificate and key are required",
  );
  const root = await mkdtemp(join(tmpdir(), "tiwizi-https-"));
  await chmod(root, 0o755);
  const issuerDir = join(root, "issuer"),
    verifierDir = join(root, "verifier"),
    webDir = join(root, "web");
  await mkdir(issuerDir, { mode: 0o700 });
  await mkdir(verifierDir, { mode: 0o700 });
  await mkdir(webDir, { mode: 0o755 });
  await chown(verifierDir, unprivileged.uid, unprivileged.gid);
  t.after(async () => {
    await rm(root, { recursive: true, force: true });
  });
  const cfgPath = join(issuerDir, "config.json");
  let result = await run(["init", "--config", cfgPath], issuerDir);
  assert.equal(result.code, 0, result.combined);
  const config = JSON.parse(await readFile(cfgPath, "utf8"));
  const request = {
    issuer,
    tenantId: config.tenantId,
    subject: `urn:uuid:${randomUUID()}`,
    sourceVersion: randomUUID(),
    approved: true,
    contribution: {
      activityId: `urn:uuid:${randomUUID()}`,
      start: "2025-01-01T09:00:00Z",
      end: "2025-01-01T12:00:00Z",
      approvedMinutes: 60,
      role: "Volunteer",
      approvalMethod: "manual_review",
    },
  };
  const requestPath = join(issuerDir, "request.json");
  await writeFile(requestPath, JSON.stringify(request));
  result = await run(
    ["issue", "--config", cfgPath, "--request", requestPath],
    issuerDir,
  );
  assert.equal(result.code, 0, result.combined);
  const credentialId = result.stdout.match(/urn:uuid:[0-9a-f-]+/)?.[0];
  assert.ok(credentialId, result.combined);
  result = await run(
    [
      "export",
      "--config",
      cfgPath,
      "--id",
      credentialId,
      "--request",
      requestPath,
      "--json",
    ],
    issuerDir,
  );
  assert.equal(result.code, 0, result.combined);
  const credential = JSON.parse(result.stdout).credential;
  const credentialPath = join(verifierDir, "credential.json");
  await writeFile(credentialPath, JSON.stringify(credential));
  const key = JSON.parse(await readFile(config.key.publicKeyPath, "utf8"));
  assert.match(key.id, /^https:\/\/tiwizi\.example\.org\/issuer#/);
  const historyPath = join(verifierDir, "history.sqlite");
  const history = createKeyHistory({
    path: historyPath,
    issuer,
    tenantId: config.tenantId,
    authorize: () => true,
  });
  await history.register("verifier", "trust-key", key);
  history.activate("verifier", "activate-key", key.id);
  history.close();
  await chown(historyPath, unprivileged.uid, unprivileged.gid);
  const verifierPath = join(verifierDir, "verifier.json");
  const verifierConfig = {
    version: 1,
    network: {
      allowedUrls: [issuer, statusUrl],
      allowedOrigins: ["https://tiwizi.example.org"],
      ca: process.env.TIWIZI_CA_CERT,
    },
    issuer: { issuer, tenantId: config.tenantId, historyPath },
    rollback: { path: join(verifierDir, "rollback.sqlite") },
  };
  await writeFile(verifierPath, JSON.stringify(verifierConfig));
  const controller = {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/multikey/v1",
    ],
    id: issuer,
    assertionMethod: [key],
  };
  await writeFile(join(webDir, "controller.json"), JSON.stringify(controller));
  async function published() {
    const pub = createSqlitePublicationStore(config.stores.publisher);
    try {
      return await pub.read(statusUrl);
    } finally {
      pub.close();
    }
  }
  const oldStatus = await published();
  assert.ok(oldStatus?.proof);
  async function serve(document) {
    await writeFile(join(webDir, "status.json"), JSON.stringify(document));
  }
  await serve(oldStatus);
  const server = spawn(process.execPath, [fixtureScript], {
    env: { ...process.env, TIWIZI_FIXTURE_DIR: webDir },
    stdio: ["ignore", "pipe", "pipe"],
  });
  t.after(async () => {
    if (server.exitCode === null) {
      await new Promise((done) => {
        server.once("exit", done);
        server.kill();
      });
    }
  });
  await new Promise((resolveReady, reject) => {
    server.stdout.once("data", (data) =>
      data.toString().includes("HTTPS_FIXTURE_READY")
        ? resolveReady()
        : reject(new Error(data.toString())),
    );
    server.once("error", reject);
    server.once("exit", (code) =>
      reject(new Error(`HTTPS fixture exited: ${code}`)),
    );
  });
  async function verify(path = credentialPath, configFile = verifierPath) {
    return run(
      ["verify", path, "--config", configFile, "--json"],
      verifierDir,
      unprivileged,
    );
  }
  async function revoke() {
    const r = await run(
      [
        "revoke",
        "--config",
        cfgPath,
        "--id",
        credentialId,
        "--request",
        requestPath,
      ],
      issuerDir,
    );
    assert.equal(r.code, 0, r.combined);
    const next = await published();
    assert.ok(next?.proof);
    return next;
  }
  async function requests() {
    return (await readFile(join(webDir, "requests.jsonl"), "utf8"))
      .trim()
      .split("\n")
      .map(JSON.parse);
  }
  return {
    root,
    issuerDir,
    verifierDir,
    webDir,
    config,
    request,
    credential,
    credentialPath,
    verifierPath,
    verifierConfig,
    oldStatus,
    serve,
    verify,
    revoke,
    requests,
  };
}

function outcome(result, code, proof, authorization, status) {
  assert.equal(result.code, code, result.combined);
  const value = JSON.parse(result.stdout);
  assert.equal(value.proof, proof, result.combined);
  assert.equal(value.issuerAuthorization, authorization, result.combined);
  assert.equal(value.status, status, result.combined);
  return value;
}

test("1. Active verification uses public HTTPS without access to private keys", async (t) => {
  const f = await setup(t);
  const r = await f.verify();
  outcome(r, 0, "valid", "valid", "active");
  const denied = await new Promise((resolveCheck, reject) => {
    const code = `const fs = require("node:fs"); for (const path of process.argv.slice(1)) { try { fs.readFileSync(path); process.exitCode = 1; } catch (error) { if (error.code !== "EACCES") process.exitCode = 2; } }`;
    const child = spawn(
      process.execPath,
      [
        "-e",
        code,
        f.config.key.privateKeyPath,
        f.config.stores.issuance,
        f.config.stores.publisher,
      ],
      { cwd: f.verifierDir, ...unprivileged, stdio: "ignore" },
    );
    child.on("error", reject);
    child.on("close", resolveCheck);
  });
  assert.equal(
    denied,
    0,
    "verifier UID must receive EACCES for each issuer secret and database",
  );
  const requests = await f.requests();
  assert.ok(requests.some((entry) => entry.url === "/issuer"));
  assert.ok(requests.some((entry) => entry.url === "/status"));
  assert.ok(
    requests.every(
      (entry) =>
        entry.method === "GET" && entry.body === "" && !entry.url.includes("#"),
    ),
  );
  assert.ok(
    !JSON.stringify(requests).includes(f.credential.credentialSubject.id),
  );
  for (const entry of requests) {
    assert.deepEqual(Object.keys(entry.headers).sort(), [
      "accept",
      "accept-encoding",
      "connection",
      "host",
    ]);
    assert.ok(["/issuer", "/status"].includes(entry.url));
  }
  const traffic = JSON.stringify(requests);
  assert.ok(!traffic.includes(f.credential.proof.proofValue));
  const privateKey = await readFile(f.config.key.privateKeyPath, "utf8");
  const secretKey = JSON.parse(privateKey).secretKeyMultibase;
  assert.equal(typeof secretKey, "string");
  assert.ok(!traffic.includes(secretKey));
  t.diagnostic(
    `active CLI exit=${r.code}; proof=valid authorization=valid status=active; requests=${JSON.stringify(requests.map(({ method, url, body }) => ({ method, url, body })))}`,
  );
});

test("2. Online verification does not require issuer databases", async (t) => {
  const f = await setup(t);
  await rm(f.config.stores.issuance, { force: true });
  await rm(f.config.stores.publisher, { force: true });
  outcome(await f.verify(), 0, "valid", "valid", "active");
});

test("3. Revoked credential is detected from the remote signed status list", async (t) => {
  const f = await setup(t);
  await f.serve(await f.revoke());
  const r = await f.verify();
  outcome(r, 3, "valid", "valid", "revoked");
  t.diagnostic(
    `revoked CLI exit=${r.code}; proof=valid authorization=valid status=revoked`,
  );
});

test("4. Tampered credential fails through the real CLI", async (t) => {
  const f = await setup(t);
  const tampered = structuredClone(f.credential);
  tampered.credentialSubject.contribution.approvedMinutes++;
  const path = join(f.verifierDir, "tampered.json");
  await writeFile(path, JSON.stringify(tampered));
  const r = await f.verify(path);
  assert.deepEqual(outcome(r, 3, "unknown", "unknown", "unknown").issues, [
    "PROOF_INVALID",
  ]);
  t.diagnostic(`rejected CLI exit=${r.code}; ${r.stdout.trim()}`);
});

test("5. Persistent rollback rejects an older signed list after restart", async (t) => {
  const f = await setup(t);
  const newer = await f.revoke();
  await f.serve(newer);
  outcome(await f.verify(), 3, "valid", "valid", "revoked");
  await f.serve(f.oldStatus);
  const result = outcome(await f.verify(), 3, "valid", "valid", "unknown");
  assert.ok(JSON.stringify(result).includes("STATUS_ROLLBACK"));
  t.diagnostic(
    "separate CLI processes: newer status=revoked; older signed status=unknown reason=STATUS_ROLLBACK",
  );
});

test("6. Invalid verifier configuration and unauthorized URL fail closed", async (t) => {
  const f = await setup(t);
  const path = join(f.verifierDir, "bad-config.json");
  await writeFile(
    path,
    JSON.stringify({
      ...f.verifierConfig,
      network: { ...f.verifierConfig.network, allowedUrls: [statusUrl] },
    }),
  );
  const r = await f.verify(f.credentialPath, path);
  assert.deepEqual(outcome(r, 3, "unknown", "unknown", "unknown").issues, [
    "RESOLUTION_DENIED",
  ]);
  t.diagnostic(`rejected CLI exit=${r.code}; ${r.stdout.trim()}`);
  await writeFile(
    path,
    JSON.stringify({ ...f.verifierConfig, privateKey: "synthetic-secret" }),
  );
  const privateConfig = await f.verify(f.credentialPath, path);
  assert.equal(privateConfig.code, 3, privateConfig.combined);
  const bad = await run(
    [
      "verify",
      f.credentialPath,
      "--config",
      join(f.verifierDir, "missing.json"),
      "--json",
    ],
    f.verifierDir,
    unprivileged,
  );
  assert.notEqual(bad.code, 0);
});

test("7. TLS and unreachable endpoints fail closed through the installed executable", async (t) => {
  const f = await setup(t);
  const path = join(f.verifierDir, "bad-ca.json");
  await writeFile(
    path,
    JSON.stringify({
      ...f.verifierConfig,
      network: {
        ...f.verifierConfig.network,
        ca: process.env.TIWIZI_UNTRUSTED_CA,
      },
    }),
  );
  const tls = await f.verify(f.credentialPath, path);
  const tlsResult = outcome(tls, 3, "unknown", "unknown", "unknown");
  assert.match(tlsResult.issues.join(" "), /certificate/i);
  t.diagnostic(`untrusted TLS CLI exit=${tls.code}; ${tls.stdout.trim()}`);
  await rm(join(f.webDir, "status.json"));
  const unavailable = await f.verify();
  assert.deepEqual(
    outcome(unavailable, 3, "valid", "valid", "unknown").issues,
    ["LIST_UNAVAILABLE_OR_MISMATCHED"],
  );
  t.diagnostic(
    `disconnected status CLI exit=${unavailable.code}; ${unavailable.stdout.trim()}`,
  );
  await rm(join(f.webDir, "controller.json"));
  const issuerUnavailable = await f.verify();
  assert.match(
    outcome(issuerUnavailable, 3, "unknown", "unknown", "unknown").issues.join(
      " ",
    ),
    /socket hang up/i,
  );
  t.diagnostic(
    `disconnected issuer CLI exit=${issuerUnavailable.code}; ${issuerUnavailable.stdout.trim()}`,
  );
  await access(f.config.key.privateKeyPath);
});
