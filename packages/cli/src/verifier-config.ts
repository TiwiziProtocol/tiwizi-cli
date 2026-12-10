import { stat, readFile } from "node:fs/promises";
import { resolve } from "node:path";

export const VERIFIER_MAX_FILE_BYTES = 65536;

export interface VerifierNetworkPolicy {
  allowedUrls: string[];
  allowedOrigins: string[];
  ca?: string;
  maxBytes?: number;
  maxDocuments?: number;
}

export interface VerifierIssuerPolicy {
  issuer: string;
  tenantId: string;
  historyPath: string;
  // Trusted issuer public keys for current authorization (no private keys)
  trustedKeys?: Array<{ id: string; publicKeyMultibase?: string }>;
}

export interface VerifierConfig {
  version: 1;
  // Trusted network policy - explicit allowlists, no fallbacks
  network: VerifierNetworkPolicy;
  // Trusted issuer authorization - history path, no private keys
  issuer: VerifierIssuerPolicy;
  // Immutable protocol resources (bundled, pinned)
  // These are resolved via assets fallback, not via config paths
  // Persistent rollback storage - mandatory
  rollback: {
    path: string;
  };
  // Optional: explicit maxAge for status freshness (default 3600000)
  maxAgeMs?: number;
}

function isHttpsUrl(value: unknown): boolean {
  if (typeof value !== "string") return false;
  try {
    const u = new URL(value);
    return (
      u.protocol === "https:" &&
      !u.username &&
      !u.password &&
      !u.hash &&
      u.href === value
    );
  } catch {
    return false;
  }
}

export async function loadVerifierConfig(
  path: string,
): Promise<VerifierConfig> {
  const abs = resolve(path);
  let st;
  try {
    st = await stat(abs);
  } catch {
    throw new Error(`VERIFIER_CONFIG_NOT_FOUND: ${path}`);
  }
  if (st.size > VERIFIER_MAX_FILE_BYTES)
    throw new Error("VERIFIER_CONFIG_TOO_LARGE");
  const raw = await readFile(abs, "utf8");
  if (Buffer.byteLength(raw, "utf8") > VERIFIER_MAX_FILE_BYTES)
    throw new Error("VERIFIER_CONFIG_TOO_LARGE");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("VERIFIER_CONFIG_INVALID_JSON");
  }
  const cfg = parsed as Partial<VerifierConfig>;
  if (cfg.version !== 1)
    throw new Error("VERIFIER_CONFIG_INVALID: version must be 1");
  if (
    !cfg.network ||
    !Array.isArray(cfg.network.allowedUrls) ||
    cfg.network.allowedUrls.length === 0
  ) {
    throw new Error("VERIFIER_CONFIG_INVALID: network.allowedUrls required");
  }
  if (
    !Array.isArray(cfg.network.allowedOrigins) ||
    cfg.network.allowedOrigins.length === 0
  ) {
    throw new Error("VERIFIER_CONFIG_INVALID: network.allowedOrigins required");
  }
  for (const u of cfg.network.allowedUrls)
    if (!isHttpsUrl(u))
      throw new Error(
        `VERIFIER_CONFIG_INVALID: allowedUrls must be https URLs without hash: ${u}`,
      );
  for (const o of cfg.network.allowedOrigins) {
    try {
      const u = new URL(o);
      if (u.protocol !== "https:" || u.hash || u.username || u.password)
        throw new Error();
      if (u.href !== o && u.href !== o + "/") throw new Error();
    } catch {
      throw new Error(
        `VERIFIER_CONFIG_INVALID: allowedOrigins must be https origins: ${o}`,
      );
    }
  }
  if (cfg.network.ca !== undefined && typeof cfg.network.ca !== "string")
    throw new Error("VERIFIER_CONFIG_INVALID: network.ca must be string");
  if (
    !cfg.issuer ||
    typeof cfg.issuer.issuer !== "string" ||
    !isHttpsUrl(cfg.issuer.issuer)
  )
    throw new Error("VERIFIER_CONFIG_INVALID: issuer.issuer must be https URL");
  if (typeof cfg.issuer.tenantId !== "string" || !cfg.issuer.tenantId)
    throw new Error("VERIFIER_CONFIG_INVALID: issuer.tenantId required");
  if (typeof cfg.issuer.historyPath !== "string" || !cfg.issuer.historyPath)
    throw new Error("VERIFIER_CONFIG_INVALID: issuer.historyPath required");
  if (
    !cfg.rollback ||
    typeof cfg.rollback.path !== "string" ||
    !cfg.rollback.path
  )
    throw new Error("VERIFIER_CONFIG_INVALID: rollback.path required");
  // No private keys, no issuance DB, no publisher DB allowed in verifier config
  const rawObj = parsed as Record<string, unknown>;
  if ("privateKey" in rawObj || "privateKeyPath" in rawObj || "key" in rawObj)
    throw new Error(
      "VERIFIER_CONFIG_INVALID: private keys not allowed in verifier config",
    );
  if ("issuance" in rawObj || "publisher" in rawObj || "stores" in rawObj)
    throw new Error(
      "VERIFIER_CONFIG_INVALID: issuance/publisher stores not allowed in verifier config",
    );
  return cfg as VerifierConfig;
}

export function verifierConfigHelp(): string {
  return `Verifier config (verifier.json) v1:
{
  "version": 1,
  "network": {
    "allowedUrls": ["https://issuer.example.com/issuer", "https://issuer.example.com/status"],
    "allowedOrigins": ["https://issuer.example.com"],
    "ca": "-----BEGIN CERTIFICATE-----... (optional, for synthetic CA)"
  },
  "issuer": {
    "issuer": "https://issuer.example.org/issuer",
    "tenantId": "default",
    "historyPath": "./verifier-history.sqlite"
  },
  "rollback": { "path": "./verifier-rollback.sqlite" },
  "maxAgeMs": 3600000
}`;
}
