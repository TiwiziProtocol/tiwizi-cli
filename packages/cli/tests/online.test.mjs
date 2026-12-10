import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { randomUUID } from "node:crypto";

test("online verification with mocked HTTPS transport", async () => {
  const dir = await mkdtemp(join(tmpdir(), "online-simple-"));
  try {
    const onlineIssuer = "https://issuer.example.com/issuer";
    const onlineStatusId = "https://issuer.example.com/status";
    const baseOrigin = "https://issuer.example.com";
    const context = JSON.parse(
      await readFile(
        resolve(
          process.env.TIWIZI_ASSETS || "packages/cli/assets",
          "contribution.jsonld",
        ),
        "utf8",
      ),
    );
    const v2Ctx = (
      await (
        await import("@digitalbazaar/vc")
      ).defaultDocumentLoader("https://www.w3.org/ns/credentials/v2")
    ).document;
    let didCtx = {},
      mkCtx = {};
    try {
      didCtx = (
        await (
          await import("@digitalbazaar/vc")
        ).defaultDocumentLoader("https://www.w3.org/ns/did/v1")
      ).document;
    } catch {}
    try {
      mkCtx = (
        await (
          await import("@digitalbazaar/vc")
        ).defaultDocumentLoader("https://w3id.org/security/multikey/v1")
      ).document;
    } catch {}
    const pinnedBase = new Map([
      ["urn:volunteer-protocol:v0.1:context", context],
      ["https://www.w3.org/ns/credentials/v2", v2Ctx],
      ["https://www.w3.org/ns/did/v1", didCtx],
      ["https://w3id.org/security/multikey/v1", mkCtx],
    ]);
    const docs = new Map(pinnedBase);
    const keyForStatus = await (
      await import("@digitalbazaar/ed25519-multikey")
    ).generate({ controller: onlineIssuer });
    const pubForStatus = await keyForStatus.export({
      publicKey: true,
      includeContext: true,
    });
    const onlineController = {
      "@context": [
        "https://www.w3.org/ns/did/v1",
        "https://w3id.org/security/multikey/v1",
      ],
      id: onlineIssuer,
      assertionMethod: [pubForStatus],
    };
    docs.set(onlineIssuer, onlineController);
    docs.set(pubForStatus.id, pubForStatus);
    const { BitstringStatusList, createCredential } =
      await import("@digitalbazaar/vc-bitstring-status-list");
    const { DataIntegrityProof } =
      await import("@digitalbazaar/data-integrity");
    const { cryptosuite } =
      await import("@digitalbazaar/eddsa-rdfc-2022-cryptosuite");
    const list = new BitstringStatusList({ length: 131072 });
    const baseCred = await createCredential({
      id: onlineStatusId,
      list,
      statusPurpose: "revocation",
    });
    Object.assign(baseCred, {
      issuer: onlineIssuer,
      validFrom: new Date(Date.now() - 1000).toISOString(),
      validUntil: new Date(Date.now() + 3600000).toISOString(),
    });
    const loaderForStatus = async (url) => {
      if (url === onlineIssuer)
        return {
          document: onlineController,
          documentUrl: url,
          contextUrl: null,
        };
      if (url === pubForStatus.id)
        return { document: pubForStatus, documentUrl: url, contextUrl: null };
      if (url === "https://www.w3.org/ns/credentials/v2")
        return { document: v2Ctx, documentUrl: url, contextUrl: null };
      if (url === "urn:volunteer-protocol:v0.1:context")
        return { document: context, documentUrl: url, contextUrl: null };
      return (await import("@digitalbazaar/vc")).defaultDocumentLoader(url);
    };
    const statusCred = await (
      await import("@digitalbazaar/vc")
    ).issue({
      credential: baseCred,
      suite: new DataIntegrityProof({
        signer: keyForStatus.signer(),
        cryptosuite,
      }),
      documentLoader: loaderForStatus,
    });
    docs.set(onlineStatusId, statusCred);
    // Mock transport that records requests and returns docs, with allowlist checks
    const requests = [];
    const mockLookup = async () => [{ address: "1.1.1.1", family: 4 }];

    const mockRequest = async (url, address, opts) => {
      const href = typeof url === "string" ? url : url.href;
      requests.push({ url: href, address: address.address, headers: {} });
      const doc = docs.get(href);
      if (!doc) throw new Error("HTTP_STATUS_DENIED");
      // Check content-type and size
      const body = JSON.stringify(doc);
      if (Buffer.byteLength(body) > (opts.maxBytes || 1500000))
        throw new Error("DOCUMENT_TOO_LARGE");
      return Buffer.from(body);
    };
    const { createHttpsResolver } = await import("@volunteer-protocol/sdk");
    const mockResolver = await createHttpsResolver({
      enabled: true,
      allowedUrls: [onlineIssuer, onlineStatusId],
      allowedOrigins: [baseOrigin],
      pinnedDocuments: pinnedBase,
      maxDocuments: 64,
      maxBytes: 1500000,
      lookup: mockLookup,
      request: mockRequest,
    });
    const issuerDoc = await mockResolver(onlineIssuer);
    assert.equal(issuerDoc.document.id, onlineIssuer);
    const statusDoc = await mockResolver(onlineStatusId);
    assert.equal(statusDoc.document.id, onlineStatusId);
    // Verify credential online via mock resolver
    const {
      createKeyHistory,
      createSqliteIssuanceStore,
      createSqlitePublicationStore,
      createIssuer,
      issueCredential,
      verifyCredentialWrapper,
      createSqliteStatusStore,
    } = await import("@volunteer-protocol/sdk");
    const onlineHistoryPath = join(dir, "online-history.sqlite");
    const onlineIssuancePath = join(dir, "online-issuance.sqlite");
    const onlinePublisherPath = join(dir, "online-publisher.sqlite");
    const onlineHistory = createKeyHistory({
      path: onlineHistoryPath,
      tenantId: "default",
      issuer: onlineIssuer,
      authorize: () => true,
    });
    await onlineHistory.register("operator", "op1", pubForStatus);
    onlineHistory.activate("operator", "op2", pubForStatus.id);
    const schema = JSON.parse(
      await readFile(
        resolve(
          process.env.TIWIZI_ASSETS || "packages/cli/assets",
          "credential.schema.json",
        ),
        "utf8",
      ),
    );
    const onlinePinned = new Map([
      [onlineIssuer, onlineController],
      [pubForStatus.id, pubForStatus],
      ["urn:volunteer-protocol:v0.1:context", context],
      ["https://www.w3.org/ns/credentials/v2", v2Ctx],
      [onlineStatusId, statusCred],
    ]);
    const onlineLoader = async (url) => {
      if (onlinePinned.has(url))
        return {
          document: onlinePinned.get(url),
          documentUrl: url,
          contextUrl: null,
        };
      return (await import("@digitalbazaar/vc")).defaultDocumentLoader(url);
    };
    const onlineIssuance = createSqliteIssuanceStore(
      onlineIssuancePath,
      () => true,
      {
        schema,
        statusListCredential: onlineStatusId,
        keyHistory: onlineHistory,
        tenantId: "default",
        documentLoader: onlineLoader,
        maxAgeMs: 3600000,
      },
    );
    const onlinePublisher = createSqlitePublicationStore(onlinePublisherPath);
    await onlinePublisher.compareAndSwap(onlineStatusId, null, statusCred);
    const onlineIssuerObj = createIssuer({
      store: onlineIssuance,
      signer: keyForStatus.signer(),
      schema,
      statusListCredential: onlineStatusId,
      keyHistory: onlineHistory,
      tenantId: "default",
      publisher: onlinePublisher,
      documentLoader: onlineLoader,
      maxAgeMs: 3600000,
    });
    const req = {
      issuer: onlineIssuer,
      tenantId: "default",
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: `v-${randomUUID()}`,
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
    const issued = await issueCredential(onlineIssuerObj, req, statusCred);
    const exportedStr = await (
      await import("@volunteer-protocol/sdk")
    ).exportCredential(onlineIssuance, req, issued.credentialId, statusCred);
    const cred = JSON.parse(exportedStr);
    const rollbackStore = createSqliteStatusStore(join(dir, "rollback.sqlite"));
    const onlineResolverForVerify = await createHttpsResolver({
      enabled: true,
      allowedUrls: [onlineIssuer, pubForStatus.id, onlineStatusId],
      allowedOrigins: [baseOrigin],
      pinnedDocuments: new Map([
        ["urn:volunteer-protocol:v0.1:context", context],
        ["https://www.w3.org/ns/credentials/v2", v2Ctx],
        ["https://www.w3.org/ns/did/v1", didCtx],
        ["https://w3id.org/security/multikey/v1", mkCtx],
        [onlineIssuer, onlineController],
        [pubForStatus.id, pubForStatus],
        [onlineStatusId, statusCred],
      ]),
      maxDocuments: 64,
      maxBytes: 1500000,
      lookup: mockLookup,
      request: mockRequest,
    });
    // Need to add the online docs to the mock resolver's docs for verification (the mock request will return them)
    // For verify, the mock should return the issuer, key, status docs when requested
    // Our mockRequest currently checks docs.has(href) where docs is the outer docs Map, which has them
    const verifyOnline = await verifyCredentialWrapper({
      credential: cred,
      statusDocument: statusCred,
      documentLoader: onlineResolverForVerify,
      schema,
      statusPolicy: { maxAgeMs: 3600000, rollbackStore },
      authorizationPolicy: {
        mode: "current",
        history: onlineHistory,
        tenantId: "default",
      },
    });
    assert.equal(verifyOnline.proof, "valid");
    assert.equal(verifyOnline.status, "active");
    // Check that only authorized GETs occurred, no credential data leaked
    assert.ok(requests.length >= 2, "should have made HTTPS requests");
    for (const r of requests) {
      assert.ok(
        !r.url.includes("credential") &&
          !r.url.includes("subject") &&
          !JSON.stringify(r).includes(cred.id),
        "no credential data in request",
      );
      assert.ok(!r.url.includes("privateKey"), "no private key in request");
    }
    // Test other criteria via the same mock
    const { createHttpsResolver: badResolverFactory } =
      await import("@volunteer-protocol/sdk");
    const badResolver = await badResolverFactory({
      enabled: true,
      allowedUrls: [onlineIssuer],
      allowedOrigins: [baseOrigin],
      pinnedDocuments: pinnedBase,
      maxDocuments: 64,
      maxBytes: 1500000,
      lookup: mockLookup,
      request: mockRequest,
    });
    await assert.rejects(
      () => badResolver(`${baseOrigin}/evil`),
      /RESOLUTION_DENIED/i,
    );
    await assert.rejects(
      () => badResolver(`${baseOrigin}/redirect`),
      /RESOLUTION_DENIED|HTTP_STATUS_DENIED/i,
    );

    rollbackStore.close();
    onlineHistory.close();
    onlineIssuance.close();
    onlinePublisher.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
