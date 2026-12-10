import { readFile, writeFile, mkdir, chmod } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { randomUUID } from "node:crypto";

export interface TiwiziConfig {
  version: 1;
  issuer: string;
  tenantId: string;
  statusListCredential: string;
  stores: {
    history: string;
    issuance: string;
    publisher: string;
  };
  key: {
    id: string;
    publicKeyPath: string;
    privateKeyPath: string;
  };
  schemaPath: string;
  contextPath: string;
  network?: {
    allowedUrls?: string[];
    allowedOrigins?: string[];
    ca?: string;
  };
}

export const MAX_FILE_BYTES = 65536;
export const DEFAULT_CONFIG_PATH = "./.tiwizi/config.json";

export async function readBoundedJson(path: string): Promise<unknown> {
  const { stat } = await import("node:fs/promises");
  const st = await stat(path);
  if (st.size > MAX_FILE_BYTES) throw new Error("DOCUMENT_TOO_LARGE");
  const data = await readFile(path, "utf8");
  if (Buffer.byteLength(data, "utf8") > MAX_FILE_BYTES)
    throw new Error("DOCUMENT_TOO_LARGE");
  return JSON.parse(data);
}

export async function loadConfig(configPath: string): Promise<TiwiziConfig> {
  const raw = (await readBoundedJson(configPath)) as TiwiziConfig;
  if (!raw.issuer || !raw.tenantId || !raw.stores?.history || !raw.key?.id) {
    throw new Error("CONFIG_INVALID: missing issuer/tenantId/stores/key");
  }
  if (typeof raw.issuer !== "string" || !raw.issuer.startsWith("https://"))
    throw new Error("CONFIG_INVALID: issuer must be https URL");
  return raw;
}

export async function writeConfigWithPermissions(
  path: string,
  config: TiwiziConfig,
): Promise<void> {
  await mkdir(dirname(resolve(path)), { recursive: true });
  await writeFile(path, JSON.stringify(config, null, 2), { mode: 0o600 });
  try {
    await chmod(path, 0o600);
  } catch {}
}

export function defaultContribution() {
  return {
    activityId: `urn:uuid:${randomUUID()}`,
    start: "2025-01-01T09:00:00Z",
    end: "2025-01-01T12:00:00Z",
    approvedMinutes: 120,
    role: "Volunteer",
    approvalMethod: "manual_review",
  };
}
