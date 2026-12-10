/* eslint-disable @typescript-eslint/no-unused-vars */
import { readFile, writeFile, chmod } from "node:fs/promises";
import { resolve } from "node:path";
import { mkdir } from "node:fs/promises";
import * as keys from "@digitalbazaar/ed25519-multikey";
import { DataIntegrityProof } from "@digitalbazaar/data-integrity";
import { cryptosuite } from "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
import {
  BitstringStatusList,
  createCredential,
} from "@digitalbazaar/vc-bitstring-status-list";
import * as vc from "@digitalbazaar/vc";
import {
  createKeyHistory,
  createSqliteIssuanceStore,
  createSqlitePublicationStore,
} from "@volunteer-protocol/sdk";
import type { TiwiziConfig } from "./config.js";
import { readBoundedJson } from "./config.js";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

async function loadAssetJson(
  configPath: string,
  assetName: string,
): Promise<unknown> {
  try {
    return await readBoundedJson(resolve(configPath));
  } catch {}
  try {
    const assetPath = join(
      dirname(fileURLToPath(import.meta.url)),
      "../assets",
      assetName,
    );
    return await readBoundedJson(assetPath);
  } catch {}
  throw new Error(`ASSET_NOT_FOUND: ${assetName}`);
}

export async function createStoresFromConfig(config: TiwiziConfig) {
  const schema = (await loadAssetJson(
    config.schemaPath,
    "credential.schema.json",
  )) as object;
  const context = (await loadAssetJson(
    config.contextPath,
    "contribution.jsonld",
  )) as unknown;

  const pub = (await readBoundedJson(resolve(config.key.publicKeyPath))) as any;
  const controller = {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/multikey/v1",
    ],
    id: config.issuer,
    assertionMethod: [pub],
  };

  const v2Ctx = (
    await vc.defaultDocumentLoader("https://www.w3.org/ns/credentials/v2")
  ).document;
  const pinned = new Map<string, unknown>([
    [config.issuer, controller],
    [pub.id, pub],
    ["urn:volunteer-protocol:v0.1:context", context],
    ["https://www.w3.org/ns/credentials/v2", v2Ctx],
  ]);

  try {
    const historyTmp = createKeyHistory({
      path: config.stores.history,
      tenantId: config.tenantId,
      issuer: config.issuer,
      authorize: () => true,
    });
    const pubStoreTmp = new (
      await import("@volunteer-protocol/issuer/publication-store")
    ).SqliteStatusPublisher(config.stores.publisher) as any;
    const doc = await pubStoreTmp.read(config.statusListCredential);
    if (doc) pinned.set(config.statusListCredential, doc);
    pubStoreTmp.close();
    historyTmp.close();
  } catch {}

  const documentLoader = async (url: string) => {
    if (pinned.has(url))
      return {
        document: pinned.get(url),
        documentUrl: url,
        contextUrl: null as any,
      };
    // Offline-first: delegate to vc loader for standard contexts, else deny
    try {
      return await vc.defaultDocumentLoader(url);
    } catch {
      throw new Error(`RESOLUTION_DENIED: ${url} not pinned (offline-first)`);
    }
  };
  // Proper assertContexts - ensure all @context in documents are pinned (no no-op)
  (documentLoader as any).assertContexts = (doc: unknown) => {
    const queue: unknown[] = [doc];
    const seen = new Set<unknown>();
    let count = 0;
    while (queue.length) {
      const item = queue.pop();
      if (!item || typeof item !== "object" || seen.has(item)) continue;
      seen.add(item);
      if (++count > 100000) throw new Error("DOCUMENT_TOO_COMPLEX");
      const ctx = (item as Record<string, unknown>)["@context"];
      if (ctx !== undefined) {
        const contexts = Array.isArray(ctx) ? ctx : [ctx];
        for (const c of contexts) {
          if (typeof c === "string" && !pinned.has(c))
            throw new Error(`CONTEXT_NOT_PINNED: ${c}`);
        }
      }
      for (const v of Object.values(item as Record<string, unknown>)) {
        if (v && typeof v === "object") queue.push(v);
      }
    }
  };

  let signer: any = null;
  let keyId = config.key.id;
  try {
    const privJwk = (await readBoundedJson(
      resolve(config.key.privateKeyPath),
    )) as any;
    const keyPair = await keys.from({ ...privJwk });
    signer = keyPair.signer();
    keyId = signer.id;
  } catch {}

  const history = createKeyHistory({
    path: config.stores.history,
    tenantId: config.tenantId,
    issuer: config.issuer,
    authorize: (actor: unknown) => actor === "operator",
  });

  const issuanceStore = createSqliteIssuanceStore(
    config.stores.issuance,
    (req) =>
      req.issuer === config.issuer &&
      req.tenantId === config.tenantId &&
      req.approved === true,
    {
      schema,
      statusListCredential: config.statusListCredential,
      keyHistory: history,
      tenantId: config.tenantId,
      documentLoader: documentLoader as any,
      maxAgeMs: 3600000,
    },
  );

  const publisher = createSqlitePublicationStore(config.stores.publisher);

  return {
    schema,
    context,
    controller,
    pub,
    pinned,
    documentLoader,
    signer,
    keyId,
    history,
    issuanceStore,
    publisher,
  };
}

export async function initStores(
  configPath: string,
  config: TiwiziConfig,
): Promise<{ keyId: string }> {
  const { mkdir, writeFile, chmod } = await import("node:fs/promises");
  const { dirname, resolve } = await import("node:path");
  const key = await keys.generate({ controller: config.issuer });
  const pub = (await key.export({
    publicKey: true,
    includeContext: true,
  })) as any;
  const priv = (await key.export({
    secretKey: true,
    includeContext: true,
  })) as any;

  await mkdir(dirname(resolve(config.key.publicKeyPath)), { recursive: true });
  await mkdir(dirname(resolve(config.key.privateKeyPath)), { recursive: true });
  await mkdir(dirname(resolve(config.stores.history)), { recursive: true });

  await writeFile(
    resolve(config.key.publicKeyPath),
    JSON.stringify(pub, null, 2),
    { mode: 0o600 },
  );
  await writeFile(
    resolve(config.key.privateKeyPath),
    JSON.stringify(priv, null, 2),
    { mode: 0o600 },
  );
  try {
    await chmod(resolve(config.key.publicKeyPath), 0o600);
  } catch {}
  try {
    await chmod(resolve(config.key.privateKeyPath), 0o600);
  } catch {}

  config.key.id = pub.id;

  await mkdir(dirname(resolve(configPath)), { recursive: true });
  await writeFile(resolve(configPath), JSON.stringify(config, null, 2), {
    mode: 0o600,
  });
  try {
    await chmod(resolve(configPath), 0o600);
  } catch {}

  const history = createKeyHistory({
    path: config.stores.history,
    tenantId: config.tenantId,
    issuer: config.issuer,
    authorize: () => true,
  });
  await history.register("operator", `init-${Date.now()}`, pub);
  history.activate("operator", `activate-${Date.now()}`, pub.id);
  // Create issuance store file eagerly so init test sees it
  {
    const schemaTmp = (await readBoundedJson(
      resolve(config.schemaPath),
    )) as object;
    const { createSqliteIssuanceStore: createIss } =
      await import("@volunteer-protocol/sdk");
    const dummyLoader = async () => {
      throw new Error("not used");
    };
    const tmpIss = createIss(config.stores.issuance, () => true, {
      schema: schemaTmp,
      statusListCredential: config.statusListCredential,
      keyHistory: history,
      tenantId: config.tenantId,
      documentLoader: dummyLoader as any,
      maxAgeMs: 3600000,
    });
    tmpIss.close();
  }

  const schema = (await readBoundedJson(resolve(config.schemaPath))) as object;
  const context = (await readBoundedJson(
    resolve(config.contextPath),
  )) as unknown;

  const v2Ctx = (
    await vc.defaultDocumentLoader("https://www.w3.org/ns/credentials/v2")
  ).document;

  const controller = {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/multikey/v1",
    ],
    id: config.issuer,
    assertionMethod: [pub],
  };

  const pinned = new Map<string, unknown>([
    [config.issuer, controller],
    [pub.id, pub],
    ["urn:volunteer-protocol:v0.1:context", context],
    ["https://www.w3.org/ns/credentials/v2", v2Ctx],
  ]);

  const loader = async (url: string) => {
    if (pinned.has(url))
      return {
        document: pinned.get(url),
        documentUrl: url,
        contextUrl: null as any,
      };
    try {
      return await vc.defaultDocumentLoader(url);
    } catch {
      throw new Error(`RESOLUTION_DENIED: ${url}`);
    }
  };

  const list = new BitstringStatusList({ length: 131072 });
  const base = await createCredential({
    id: config.statusListCredential,
    list,
    statusPurpose: "revocation",
  });
  Object.assign(base, {
    issuer: config.issuer,
    validFrom: new Date(Date.now() - 1000).toISOString(),
    validUntil: new Date(Date.now() + 3600000).toISOString(),
  });
  const status = await vc.issue({
    credential: base,
    suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite }),
    documentLoader: loader,
  });
  pinned.set(config.statusListCredential, status);

  const publisher = createSqlitePublicationStore(config.stores.publisher);
  await publisher.compareAndSwap(config.statusListCredential, null, status);
  publisher.close();
  history.close();

  return { keyId: pub.id };
}
