import { readFile, stat } from "node:fs/promises";
import { resolve, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  verifyCredentialOnline,
  createHttpsResolver,
  createSqliteStatusStore,
  createKeyHistory,
} from "@volunteer-protocol/sdk";
import { loadVerifierConfig } from "./verifier-config.js";

const MAX_FILE_BYTES = 65536;

async function loadAssetJson(assetName: string): Promise<unknown> {
  const assetPath = join(
    dirname(fileURLToPath(import.meta.url)),
    "../assets",
    assetName,
  );
  const data = await readFile(assetPath, "utf8");
  return JSON.parse(data);
}

async function readBoundedFile(path: string): Promise<string> {
  const st = await stat(path);
  if (st.size > MAX_FILE_BYTES) throw new Error("DOCUMENT_TOO_LARGE");
  const data = await readFile(path, "utf8");
  if (Buffer.byteLength(data, "utf8") > MAX_FILE_BYTES)
    throw new Error("DOCUMENT_TOO_LARGE");
  return data;
}

export interface VerifyResult {
  proof: string;
  issuerAuthorization: string;
  status: string;
  issues: string[];
  raw: unknown;
}

export async function verifyOnlineCredential(options: {
  credentialPath: string;
  verifierConfigPath: string;
  caPath?: string;
}): Promise<{
  result: VerifyResult;
  rollbackStorePath: string;
  historyPath: string;
}> {
  const { credentialPath, verifierConfigPath, caPath } = options;
  // Load verifier config - no private keys, no signing DB
  const verifierConfig = await loadVerifierConfig(resolve(verifierConfigPath));
  // Load credential bounded
  const credRaw = await readBoundedFile(resolve(credentialPath));
  const credential = JSON.parse(credRaw);
  // Immutable protocol resources - bundled assets, pinned
  const schema = (await loadAssetJson("credential.schema.json")) as object;
  const context = await loadAssetJson("contribution.jsonld");
  const pinnedBase = new Map<string, unknown>([
    ["urn:volunteer-protocol:v0.1:context", context],
    [
      "https://www.w3.org/ns/credentials/v2",
      (
        await (
          await import("@digitalbazaar/vc")
        ).defaultDocumentLoader("https://www.w3.org/ns/credentials/v2")
      ).document,
    ],
  ]);
  pinnedBase.set(
    "https://www.w3.org/ns/did/v1",
    await loadAssetJson("did.json"),
  );
  pinnedBase.set(
    "https://w3id.org/security/multikey/v1",
    await loadAssetJson("multikey.json"),
  );

  // Persistent rollback storage - mandatory, fail closed if cannot be opened
  let rollbackStore: ReturnType<typeof createSqliteStatusStore> | null = null;
  let history: ReturnType<typeof createKeyHistory> | null = null;
  try {
    rollbackStore = createSqliteStatusStore(
      resolve(verifierConfig.rollback.path),
    );
  } catch (e) {
    throw new Error(`ROLLBACK_STORE_UNAVAILABLE: ${(e as Error).message}`);
  }
  try {
    history = createKeyHistory({
      path: resolve(verifierConfig.issuer.historyPath),
      tenantId: verifierConfig.issuer.tenantId,
      issuer: verifierConfig.issuer.issuer,
      authorize: () => true,
    });
  } catch (e2) {
    try {
      rollbackStore.close();
    } catch {}
    throw new Error(`HISTORY_UNAVAILABLE: ${(e2 as Error).message}`);
  }

  let result: VerifyResult;
  try {
    // Build HTTPS resolver with explicit trusted network policy - no localhost exception in production
    // ca from verifier config network.ca or --ca flag
    let ca: string | undefined;
    if (caPath) {
      try {
        ca = await readFile(resolve(caPath), "utf8");
      } catch {
        throw new Error("CA_FILE_NOT_FOUND");
      }
    } else if (verifierConfig.network.ca) {
      const caVal = verifierConfig.network.ca;
      // If ca is a path, try to read it, otherwise treat as PEM string
      if (caVal.includes("BEGIN CERTIFICATE")) ca = caVal;
      else {
        try {
          ca = await readFile(resolve(caVal), "utf8");
        } catch {
          ca = caVal;
        }
      }
    }
    const resolver = await createHttpsResolver({
      enabled: true,
      allowedUrls: verifierConfig.network.allowedUrls,
      allowedOrigins: verifierConfig.network.allowedOrigins,
      pinnedDocuments: pinnedBase,
      maxDocuments: 64,
      maxBytes: 1500000,
      ...(ca ? { ca } : {}),
    } as any);

    // Shared online path: status lists are retrieved through the same restricted HTTPS resolver.
    const { result: raw } = await verifyCredentialOnline({
      credential,
      resolver,
      schema,
      keyHistory: history!,
      tenantId: verifierConfig.issuer.tenantId,
      rollbackStore,
      maxStatusAgeMs: verifierConfig.maxAgeMs ?? 3600000,
    });
    result = {
      proof: (raw as any).proof,
      issuerAuthorization: (raw as any).issuerAuthorization,
      status: (raw as any).status,
      issues: (raw as any).issues,
      raw,
    };
  } finally {
    try {
      rollbackStore.close();
    } catch {}
    try {
      history!.close();
    } catch {}
  }
  return {
    result,
    rollbackStorePath: resolve(verifierConfig.rollback.path),
    historyPath: resolve(verifierConfig.issuer.historyPath),
  };
}
