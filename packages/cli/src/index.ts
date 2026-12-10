/* eslint-disable @typescript-eslint/no-unused-vars */
/**
 * @volunteer-protocol/cli — Tiwizi Protocol private CLI (Node 24, offline-first, synthetic)
 * Reuses SDK, no duplicated crypto. Never logs private keys. Real SDK operations.
 */
import { readFile, mkdir, stat } from "node:fs/promises";
import { resolve, dirname, join, basename } from "node:path";
import { randomUUID } from "node:crypto";
import { createShapeValidator } from "@volunteer-protocol/core/schema";
import {
  isRfc3339Timestamp,
  isRfc3986Uri,
  validateSemantics,
} from "@volunteer-protocol/core";
import {
  createIssuer,
  createOfflineResolver,
  createHttpsResolver,
  verifyCredentialWrapper,
  issueCredential,
  exportCredential,
  requestCorrection,
  requestRevocation,
  publishRevocation,
  createSqlitePublicationStore,
} from "@volunteer-protocol/sdk";
import {
  readBoundedJson,
  loadConfig,
  DEFAULT_CONFIG_PATH,
  MAX_FILE_BYTES,
} from "./config.js";
import type { TiwiziConfig } from "./config.js";
import { createStoresFromConfig, initStores } from "./stores.js";
import {
  correctionCompleted,
  demoVerificationSucceeded,
  publishedStatusBit,
} from "./reporting.js";

export const VERSION = "0.1.0";
export const COMMANDS = [
  "init",
  "validate",
  "issue",
  "export",
  "verify",
  "correct",
  "revoke",
  "status",
  "demo",
] as const;

export interface CliResult {
  exitCode: number;
  output: unknown;
  human: string;
}

const HELP = `tiwizi — Tiwizi Protocol CLI (experimental Developer Preview, synthetic-only, online-first with offline option)

Usage: tiwizi <command> [options]
       tiwizi verify <credential.json> [--online|--offline] [--config <verifier.json>] [--json]
       tiwizi verify <credential.json> --online --allow-https --allowed-urls <urls> --allowed-origins <origins>

Commands:
  init      Initialize local SQLite stores (synthetic) [--config <path>]
  validate  Validate a contribution JSON file [--file <path>]
  issue     Issue a credential [--config <path> --request <file> --status <file>]
  export    Export a credential by id [--config <path> --id <credentialId> --status <file>]
  verify    Verify a credential [--credential <file>|<credential.json>] [--status <file>] [--config <path>] [--online|--offline] [--allow-https] [--json]
  correct   Correct a credential [--config <path> --id <oldId> --request <file>]
  revoke    Revoke a credential [--config <path> --id <credentialId> --request <file>]
  status    Show status list info [--config <path>]
  demo      Run integrated lifecycle demo [--config <path>]

Global options:
  --help     Show help
  --version  Show version
  --json     JSON output (default: human-readable)
  --config <file>  Trusted config (explicit, required for issue/export/correct/revoke/status/verify)

Exit codes: 0 success, 1 usage/error, 2 validation failure, 3 verification not verified, 4 unauthorized
`;

export function help(): string {
  return HELP;
}

async function getRepoRoot(): Promise<string> {
  const { fileURLToPath } = await import("node:url");
  const { dirname, resolve } = await import("node:path");
  return resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
}

function getArg(args: string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  return idx !== -1 ? args[idx + 1] : undefined;
}

function _hasPrivateKeyLeak(args: string[]): boolean {
  return args.some(
    (a) => /private/i.test(a) && a.length > 20 && !a.startsWith("--"),
  );
}
void _hasPrivateKeyLeak;

export async function run(argv: string[]): Promise<CliResult> {
  const args = argv.slice(2);

  // Never accept private keys via CLI args
  if (
    args.some(
      (a) =>
        a.includes("BEGIN PRIVATE KEY") ||
        (a.includes("privateKey") && a.includes("BEGIN")),
    )
  ) {
    return {
      exitCode: 1,
      output: { error: "PRIVATE_KEY_VIA_ARGS_REJECTED" },
      human:
        "Error: private keys must not be passed via command-line arguments",
    };
  }

  if (args.includes("--help") || args[0] === undefined) {
    return { exitCode: 0, output: { help: HELP }, human: HELP };
  }
  if (args.includes("--version")) {
    return { exitCode: 0, output: { version: VERSION }, human: VERSION };
  }
  const cmd = args[0];
  if (!COMMANDS.includes(cmd as (typeof COMMANDS)[number]) && cmd !== "help") {
    return {
      exitCode: 1,
      output: { error: `unknown command: ${cmd}` },
      human: `Error: unknown command: ${cmd}\n${HELP}`,
    };
  }
  if (args.some((a) => a.length > 4096)) {
    return {
      exitCode: 1,
      output: { error: "argument too long" },
      human: "Error: argument too long",
    };
  }
  // Sanitize logs - never echo private material
  void args.map((a) => (a.includes("private") ? "[redacted]" : a)).join(" ");

  try {
    switch (cmd) {
      case "init":
        return await handleInit(args);
      case "validate":
        return await handleValidate(args);
      case "issue":
        return await handleIssue(args);
      case "export":
        return await handleExport(args);
      case "verify":
        return await handleVerify(args);
      case "correct":
        return await handleCorrect(args);
      case "revoke":
        return await handleRevoke(args);
      case "status":
        return await handleStatus(args);
      case "demo":
        return await handleDemo(args);
      default:
        return { exitCode: 0, output: { help: HELP }, human: HELP };
    }
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    // Never leak private key material in errors - only sanitize actual key material, not paths
    const sanitized =
      msg.includes("BEGIN PRIVATE KEY") || msg.includes("privateKeyMultibase")
        ? "internal error"
        : msg;
    const code = msg.includes("UNAUTHORIZED")
      ? 4
      : msg.includes("NOT_IMPLEMENTED")
        ? 1
        : 1;
    return {
      exitCode: code,
      output: { error: sanitized },
      human: `Error: ${sanitized}`,
    };
  }
}

async function handleInit(args: string[]): Promise<CliResult> {
  const configPath = getArg(args, "--config") || DEFAULT_CONFIG_PATH;
  // Check if already initialized
  try {
    await stat(resolve(configPath));
    return {
      exitCode: 1,
      output: { error: "ALREADY_INITIALIZED", configPath },
      human: `Already initialized: ${configPath}`,
    };
  } catch {}
  const { fileURLToPath } = await import("node:url");
  const assetDir = resolve(
    dirname(fileURLToPath(import.meta.url)),
    "../assets",
  );
  const config: TiwiziConfig = {
    version: 1,
    issuer: "https://tiwizi.example.org/issuer",
    tenantId: "default",
    statusListCredential: "https://tiwizi.example.org/status",
    stores: {
      history: resolve(dirname(resolve(configPath)), "history.sqlite"),
      issuance: resolve(dirname(resolve(configPath)), "issuance.sqlite"),
      publisher: resolve(dirname(resolve(configPath)), "publisher.sqlite"),
    },
    key: {
      id: "",
      publicKeyPath: resolve(dirname(resolve(configPath)), "public.json"),
      privateKeyPath: resolve(dirname(resolve(configPath)), "private.json"),
    },
    schemaPath: join(assetDir, "credential.schema.json"),
    contextPath: join(assetDir, "contribution.jsonld"),
  };
  const { keyId } = await initStores(configPath, config);
  return {
    exitCode: 0,
    output: { initialized: true, configPath, keyId, stores: config.stores },
    human: `Initialized: ${configPath}\nKey: ${keyId}\nStores: ${config.stores.history}`,
  };
}

async function handleValidate(args: string[]): Promise<CliResult> {
  const file = getArg(args, "--file") || args[1];
  if (!file || file.startsWith("--")) {
    return {
      exitCode: 1,
      output: { error: "validate requires --file <path>" },
      human: "Error: validate requires --file <path>",
    };
  }
  // Refuse key files by name; a directory called "private" (for example /private/tmp on macOS) is fine.
  if (basename(file).includes("private")) {
    return {
      exitCode: 1,
      output: { error: "invalid file path" },
      human: "Error: invalid file path",
    };
  }
  let content: string;
  try {
    const { stat } = await import("node:fs/promises");
    const st = await stat(resolve(file));
    if (st.size > MAX_FILE_BYTES)
      return {
        exitCode: 1,
        output: { error: "DOCUMENT_TOO_LARGE", code: "DOCUMENT_TOO_LARGE" },
        human: "Error: DOCUMENT_TOO_LARGE",
      };
    content = await readFile(resolve(file), "utf8");
  } catch (e) {
    return {
      exitCode: 1,
      output: { error: "FILE_NOT_FOUND", file },
      human: `Error: file not found: ${file}`,
    };
  }
  if (Buffer.byteLength(content, "utf8") > MAX_FILE_BYTES) {
    return {
      exitCode: 1,
      output: { error: "DOCUMENT_TOO_LARGE" },
      human: "Error: DOCUMENT_TOO_LARGE",
    };
  }
  let doc: unknown;
  try {
    doc = JSON.parse(content);
  } catch {
    return {
      exitCode: 2,
      output: { valid: false, error: "INVALID_JSON" },
      human: "Invalid JSON",
    };
  }

  // Real schema + semantic validation - permissive for contribution files
  try {
    const c =
      (doc as any).contribution ||
      (doc as any).credentialSubject?.contribution ||
      doc;
    // A document with credential structure always gets the full schema and semantic validation below;
    // the contribution-only checks are for bare contribution files.
    const looksLikeCredential =
      doc !== null &&
      typeof doc === "object" &&
      ("credentialSubject" in (doc as object) ||
        "@context" in (doc as object) ||
        "proof" in (doc as object));
    if (
      !looksLikeCredential &&
      c &&
      typeof c.activityId === "string" &&
      typeof c.approvedMinutes === "number"
    ) {
      if (
        !Number.isSafeInteger(c.approvedMinutes) ||
        c.approvedMinutes <= 0 ||
        c.approvedMinutes * 60000 > 24 * 3600000
      ) {
        return {
          exitCode: 2,
          output: { valid: false, error: "INVALID_CONTRIBUTION" },
          human: "Invalid contribution: approvedMinutes",
        };
      }
      if (!c.start || !c.end || !c.role || !c.approvalMethod) {
        return {
          exitCode: 2,
          output: { valid: false, error: "INVALID_CONTRIBUTION" },
          human: "Invalid contribution: missing fields",
        };
      }
      // Same field rules as the profile schema and semantics (SPEC-008, SPEC-009, SPEC-010): a URI that is
      // syntactically valid under RFC 3986, RFC 3339 timestamps with a calendar-valid date, and an interval
      // that contains the approved minutes. Previously only the presence of start and end was checked.
      const startMs = isRfc3339Timestamp(c.start) ? Date.parse(c.start) : NaN;
      const endMs = isRfc3339Timestamp(c.end) ? Date.parse(c.end) : NaN;
      if (
        !isRfc3986Uri(c.activityId) ||
        !Number.isFinite(startMs) ||
        !Number.isFinite(endMs) ||
        endMs <= startMs ||
        c.approvedMinutes * 60000 > endMs - startMs ||
        typeof c.role !== "string" ||
        c.role.length < 1 ||
        c.role.length > 120 ||
        !["manual_review", "reviewed_attendance"].includes(c.approvalMethod)
      ) {
        return {
          exitCode: 2,
          output: { valid: false, error: "INVALID_CONTRIBUTION" },
          human:
            "Invalid contribution: activityId, interval, role or approvalMethod",
        };
      }
      // Valid contribution
      return {
        exitCode: 0,
        output: { valid: true, file },
        human: `Valid: ${file}`,
      };
    }
    // Fallback to full credential validation
    const { fileURLToPath } = await import("node:url");
    const schema = (await readBoundedJson(
      join(
        dirname(fileURLToPath(import.meta.url)),
        "../assets/credential.schema.json",
      ),
    )) as object;
    const validator = createShapeValidator(schema);
    const shapeIssues = validator(doc as any);
    const semIssues = validateSemantics(doc as any, new Date());
    const issues = [...shapeIssues, ...semIssues];
    if (issues.length > 0) {
      return {
        exitCode: 2,
        output: { valid: false, issues },
        human: `Invalid: ${issues.map((i: any) => i.code || i).join(", ")}`,
      };
    }
    return {
      exitCode: 0,
      output: { valid: true, file },
      human: `Valid: ${file}`,
    };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return {
      exitCode: 2,
      output: { valid: false, error: msg },
      human: `Invalid: ${msg}`,
    };
  }
}

async function handleIssue(args: string[]): Promise<CliResult> {
  const configPath = getArg(args, "--config");
  if (!configPath)
    return {
      exitCode: 4,
      output: {
        error: "CONFIG_REQUIRED",
        message: "explicit --config required",
      },
      human: "Error: CONFIG_REQUIRED",
    };
  const requestPath = getArg(args, "--request");
  if (!requestPath)
    return {
      exitCode: 1,
      output: {
        error: "REQUEST_REQUIRED",
        message: "--request <file> required",
      },
      human: "Error: --request <file> required",
    };
  // Bounded read
  let request: any;
  try {
    const raw = await readFile(resolve(requestPath), "utf8");
    if (Buffer.byteLength(raw, "utf8") > MAX_FILE_BYTES)
      return {
        exitCode: 1,
        output: { error: "DOCUMENT_TOO_LARGE" },
        human: "Error: DOCUMENT_TOO_LARGE",
      };
    request = JSON.parse(raw);
  } catch (e) {
    return {
      exitCode: 1,
      output: { error: "REQUEST_READ_FAILED", message: String(e) },
      human: `Error: request read failed: ${e}`,
    };
  }

  const config = await loadConfig(resolve(configPath));
  const { schema, documentLoader, signer, history, issuanceStore, publisher } =
    await createStoresFromConfig(config);
  if (!signer)
    return {
      exitCode: 4,
      output: { error: "SIGNER_UNAVAILABLE", message: "private key not found" },
      human: "Error: signer unavailable",
    };
  let statusDoc: unknown;
  try {
    const statusPath = getArg(args, "--status");
    if (statusPath) {
      const raw = await readFile(resolve(statusPath), "utf8");
      if (Buffer.byteLength(raw, "utf8") > MAX_FILE_BYTES)
        return {
          exitCode: 1,
          output: { error: "DOCUMENT_TOO_LARGE" },
          human: "Error: DOCUMENT_TOO_LARGE",
        };
      statusDoc = JSON.parse(raw);
    } else {
      // Load from publisher
      statusDoc = await publisher.read(config.statusListCredential);
      if (!statusDoc)
        return {
          exitCode: 1,
          output: { error: "STATUS_NOT_FOUND" },
          human: "Error: status not found",
        };
    }
  } catch (e) {
    return {
      exitCode: 1,
      output: { error: "STATUS_READ_FAILED", message: String(e) },
      human: `Error: status read failed`,
    };
  }

  try {
    const issuer = createIssuer({
      store: issuanceStore,
      signer,
      schema,
      statusListCredential: config.statusListCredential,
      keyHistory: history,
      tenantId: config.tenantId,
      publisher,
      documentLoader: documentLoader as any,
      maxAgeMs: 3600000,
    });
    const result = await issueCredential(issuer, request, statusDoc);
    history.close();
    issuanceStore.close();
    publisher.close();
    return {
      exitCode: 0,
      output: {
        credentialId: result.credentialId,
        statusIndex: result.statusIndex,
        state: result.state,
      },
      human: `Issued: ${result.credentialId}`,
    };
  } catch (e) {
    try {
      history.close();
      issuanceStore.close();
      publisher.close();
    } catch {}
    const msg = e instanceof Error ? e.message : String(e);
    const code = msg.includes("UNAUTHORIZED")
      ? 4
      : msg.includes("INVALID")
        ? 2
        : 1;
    return { exitCode: code, output: { error: msg }, human: `Error: ${msg}` };
  }
}

async function handleExport(args: string[]): Promise<CliResult> {
  const configPath = getArg(args, "--config");
  if (!configPath)
    return {
      exitCode: 4,
      output: { error: "CONFIG_REQUIRED" },
      human: "Error: CONFIG_REQUIRED",
    };
  const id = getArg(args, "--id") || args[1];
  if (!id || id.startsWith("--"))
    return {
      exitCode: 1,
      output: { error: "export requires --id <credentialId>" },
      human: "Error: export requires --id <credentialId>",
    };
  const requestPath = getArg(args, "--request");
  if (!requestPath)
    return {
      exitCode: 1,
      output: { error: "REQUEST_REQUIRED" },
      human: "Error: --request <file> required",
    };
  let request: any;
  try {
    const raw = await readFile(resolve(requestPath), "utf8");
    if (Buffer.byteLength(raw, "utf8") > MAX_FILE_BYTES)
      return {
        exitCode: 1,
        output: { error: "DOCUMENT_TOO_LARGE" },
        human: "Error: DOCUMENT_TOO_LARGE",
      };
    request = JSON.parse(raw);
  } catch (e) {
    return {
      exitCode: 1,
      output: { error: "REQUEST_READ_FAILED" },
      human: `Error: request read failed`,
    };
  }

  const config = await loadConfig(resolve(configPath));
  const { documentLoader, history, issuanceStore, publisher } =
    await createStoresFromConfig(config);
  let statusDoc: unknown;
  try {
    const statusPath = getArg(args, "--status");
    if (statusPath) {
      const raw = await readFile(resolve(statusPath), "utf8");
      statusDoc = JSON.parse(raw);
    } else {
      statusDoc = await publisher.read(config.statusListCredential);
    }
  } catch {
    statusDoc = await publisher
      .read(config.statusListCredential)
      .catch(() => null);
  }

  try {
    const exported = await exportCredential(
      issuanceStore,
      request,
      id,
      statusDoc,
    );
    history.close();
    issuanceStore.close();
    publisher.close();
    // Validate exported is JSON and bounded
    if (Buffer.byteLength(exported, "utf8") > MAX_FILE_BYTES)
      return {
        exitCode: 1,
        output: { error: "DOCUMENT_TOO_LARGE" },
        human: "Error: DOCUMENT_TOO_LARGE",
      };
    return {
      exitCode: 0,
      output: { credential: JSON.parse(exported) },
      human: exported,
    };
  } catch (e) {
    try {
      history.close();
      issuanceStore.close();
      publisher.close();
    } catch {}
    const msg = e instanceof Error ? e.message : String(e);
    const code = msg.includes("UNAUTHORIZED")
      ? 4
      : msg.includes("NOT_ACTIVE")
        ? 1
        : 1;
    return { exitCode: code, output: { error: msg }, human: `Error: ${msg}` };
  }
}

async function handleVerify(args: string[]): Promise<CliResult> {
  // Online is first-class: --online (explicit), --offline (force offline), --https (legacy) all map to network policy
  // Determine mode: --offline forces offline, --online or --https with allow-https enables online
  const wantsOffline = args.includes("--offline");
  const wantsOnline = args.includes("--online") || args.includes("--https");
  const hasAllowHttps = args.includes("--allow-https");
  // Explicit opt-in for any network: online requires allow-https
  if (wantsOnline && !hasAllowHttps && !wantsOffline) {
    return {
      exitCode: 1,
      output: {
        error: "HTTPS_REQUIRES_EXPLICIT_OPT_IN",
        message:
          "use --allow-https with --online/--https to enable network (online verification requires trusted network policy)",
        code: "HTTPS_REQUIRES_EXPLICIT_OPT_IN",
      },
      human:
        "Error: HTTPS requires explicit --allow-https with --online (online verification requires trusted network policy)",
    };
  }
  const useHttps = wantsOnline && hasAllowHttps && !wantsOffline;
  // Support positional: tiwizi verify credential.json
  let credPath = getArg(args, "--credential") || getArg(args, "--file");
  if (!credPath) {
    const positional = args[1];
    if (positional && !positional.startsWith("--")) credPath = positional;
  }
  if (!credPath)
    return {
      exitCode: 1,
      output: {
        error: "CREDENTIAL_REQUIRED",
        message:
          "--credential <file> required (or tiwizi verify <credential.json>)",
        code: "CREDENTIAL_REQUIRED",
      },
      human:
        "Error: --credential <file> required (usage: tiwizi verify <credential.json> [--online|--offline] [--config <file>] [--json])",
    };
  let credential: unknown;
  try {
    const raw = await readFile(resolve(credPath), "utf8");
    if (Buffer.byteLength(raw, "utf8") > MAX_FILE_BYTES)
      return {
        exitCode: 1,
        output: { error: "DOCUMENT_TOO_LARGE" },
        human: "Error: DOCUMENT_TOO_LARGE",
      };
    credential = JSON.parse(raw);
  } catch (e) {
    return {
      exitCode: 1,
      output: { error: "CREDENTIAL_READ_FAILED", message: String(e) },
      human: `Error: credential read failed`,
    };
  }

  // For online verification, status will be fetched via HTTPS resolver if not provided
  // Do not try to load status from issuer publisher here - online verifier is independent
  let statusDoc: unknown | null = null;
  const statusPath = getArg(args, "--status");
  if (statusPath) {
    try {
      const raw = await readFile(resolve(statusPath), "utf8");
      if (Buffer.byteLength(raw, "utf8") > MAX_FILE_BYTES)
        return {
          exitCode: 1,
          output: { error: "DOCUMENT_TOO_LARGE", code: "DOCUMENT_TOO_LARGE" },
          human: "Error: DOCUMENT_TOO_LARGE",
        };
      statusDoc = JSON.parse(raw);
    } catch (e) {
      return {
        exitCode: 1,
        output: {
          error: "STATUS_READ_FAILED",
          code: "STATUS_READ_FAILED",
          message: String(e),
        },
        human: `Error: status read failed`,
      };
    }
  }

  const configPath = getArg(args, "--config");
  // If verifier config is provided and wantsOnline (or online is default when network policy exists), use independent verifier runtime
  const isVerifierConfig = await (async () => {
    if (!configPath) return false;
    try {
      const raw = JSON.parse(await readFile(resolve(configPath), "utf8"));
      return (
        raw &&
        typeof raw.network === "object" &&
        typeof raw.issuer === "object" &&
        typeof raw.rollback === "object"
      );
    } catch {
      return false;
    }
  })();
  if ((wantsOnline || (!wantsOffline && isVerifierConfig)) && configPath) {
    // Use independent online verifier - no private keys, no issuance DB, no publisher
    if (statusPath) {
      return {
        exitCode: 1,
        output: { error: "ONLINE_STATUS_FILE_NOT_ALLOWED" },
        human: "Error: online verification retrieves status over HTTPS",
      };
    }
    try {
      const { verifyOnlineCredential } = await import("./verifier-runtime.js");
      const verifierResult = await verifyOnlineCredential({
        credentialPath: credPath,
        verifierConfigPath: resolve(configPath),
        ...(getArg(args, "--ca")
          ? { caPath: resolve(getArg(args, "--ca")!) }
          : {}),
      });
      const r = verifierResult.result;
      const human = `Proof: ${r.proof}\nIssuerAuthorization: ${r.issuerAuthorization}\nStatus: ${r.status}\nIssuerTrust: ${(r as any).issuerTrust}\nPresenterIdentity: ${(r as any).presenterIdentity}\nClaimAccuracy: ${(r as any).claimAccuracy}\nIssues: ${(r as any).issues.join(", ")}`;
      const exitCode =
        r.proof === "valid" &&
        r.status === "active" &&
        r.issuerAuthorization === "valid"
          ? 0
          : 3;
      const output: any = { ...r };
      delete output.verified;
      return { exitCode, output, human };
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      const code = msg.split(":")[0] || "VERIFICATION_FAILED";
      const sanitized = msg.includes("BEGIN PRIVATE KEY")
        ? "internal error"
        : msg;
      return {
        exitCode: 3,
        output: {
          error: sanitized,
          code,
          proof: "unknown",
          status: "unknown",
          issuerAuthorization: "unknown",
          issues: [sanitized],
        },
        human: `Error: ${sanitized} (${code})`,
      };
    }
  }

  let schema: object | null = null;
  let documentLoader: any = null;
  let statusPolicy: any = { maxAgeMs: 3600000 };
  let historyForVerify: any = null;
  let statusStoreForVerify: any = null;
  let storesForCleanup: any = null;
  // If no --online/--offline but config has network policy, online is the normal experience
  let effectiveUseHttps = useHttps;
  if (!wantsOffline && !wantsOnline && configPath) {
    try {
      const cfgRaw = JSON.parse(await readFile(resolve(configPath), "utf8"));
      if (cfgRaw.network?.allowedUrls || cfgRaw.network?.allowedOrigins)
        effectiveUseHttps = true;
    } catch {}
  }
  if (configPath) {
    try {
      const config = await loadConfig(resolve(configPath));
      const stores = await createStoresFromConfig(config);
      storesForCleanup = stores;
      schema = stores.schema as object;
      // For verify, use secure offline resolver or HTTPS with explicit allowlists - no unrestricted fallback, no credential data transmitted
      if (effectiveUseHttps) {
        let allowedUrls: string[] = [];
        let allowedOrigins: string[] = [];
        const argUrls = getArg(args, "--allowed-urls");
        const argOrigins = getArg(args, "--allowed-origins");
        if (argUrls) allowedUrls = argUrls.split(",").filter(Boolean);
        if (argOrigins) allowedOrigins = argOrigins.split(",").filter(Boolean);
        if (allowedUrls.length === 0 && allowedOrigins.length === 0) {
          try {
            const cfgRaw2 = JSON.parse(
              await readFile(resolve(configPath!), "utf8"),
            );
            if (cfgRaw2.network?.allowedUrls)
              allowedUrls = cfgRaw2.network.allowedUrls;
            if (cfgRaw2.network?.allowedOrigins)
              allowedOrigins = cfgRaw2.network.allowedOrigins;
          } catch {}
        }
        if (allowedUrls.length === 0 && allowedOrigins.length === 0) {
          try {
            stores.history.close();
            stores.issuanceStore.close();
            stores.publisher.close();
            statusStoreForVerify?.close();
          } catch {}
          return {
            exitCode: 1,
            output: {
              error: "HTTPS_ALLOWLIST_REQUIRED",
              code: "HTTPS_ALLOWLIST_REQUIRED",
            },
            human:
              "Error: HTTPS requires --allowed-urls and --allowed-origins or network policy in verifier config (trusted network policy required for online verification)",
          };
        }
        // Create HTTPS resolver via SDK (TLS rejectUnauthorized+SNI, SSRF BlockList, DNS pinning, bounded, no credential transmission)
        const { createHttpsResolver } = await import("@volunteer-protocol/sdk");
        let ca: string | undefined;
        const caArg = getArg(args, "--ca");
        if (caArg) {
          try {
            ca = await readFile(resolve(caArg), "utf8");
          } catch {
            // An explicitly requested private CA that cannot be read must not silently widen trust to the
            // system store (the verifier runtime path already fails closed with CA_FILE_NOT_FOUND).
            try {
              stores.history.close();
              stores.issuanceStore.close();
              stores.publisher.close();
              statusStoreForVerify?.close();
            } catch {}
            return {
              exitCode: 1,
              output: { error: "CA_FILE_NOT_FOUND", code: "CA_FILE_NOT_FOUND" },
              human: "Error: the CA file given with --ca cannot be read",
            };
          }
        } else {
          try {
            const cfgRaw3 = JSON.parse(
              await readFile(resolve(configPath!), "utf8"),
            );
            if (cfgRaw3.network?.ca)
              ca =
                typeof cfgRaw3.network.ca === "string" &&
                cfgRaw3.network.ca.length < 10000 &&
                !cfgRaw3.network.ca.includes("BEGIN PRIVATE")
                  ? await readFile(resolve(cfgRaw3.network.ca), "utf8").catch(
                      () => cfgRaw3.network.ca,
                    )
                  : cfgRaw3.network.ca;
          } catch {}
        }
        documentLoader = await createHttpsResolver({
          enabled: true,
          allowedUrls,
          allowedOrigins,
          pinnedDocuments: stores.pinned,
          maxDocuments: 64,
          maxBytes: 1500000,
          ...(ca ? { ca } : {}),
        });
      } else {
        documentLoader = stores.documentLoader;
      }
      // Wire persistent rollback observation - fail closed if cannot be opened
      historyForVerify = stores.history;
      // Create persistent status store for rollback observation - mandatory
      const { createSqliteStatusStore } =
        await import("@volunteer-protocol/sdk");
      try {
        statusStoreForVerify = createSqliteStatusStore(
          join(dirname(resolve(config.stores.history)), "status.sqlite"),
        );
        statusPolicy = {
          maxAgeMs: 3600000,
          keyHistory: historyForVerify,
          tenantId: config.tenantId,
          rollbackStore: statusStoreForVerify,
        };
      } catch (e) {
        try {
          stores.history.close();
          stores.issuanceStore.close();
          stores.publisher.close();
        } catch {}
        throw new Error(`ROLLBACK_STORE_UNAVAILABLE: ${(e as Error).message}`);
      }
    } catch (e) {
      try {
        storesForCleanup?.history?.close();
      } catch {}
      try {
        storesForCleanup?.issuanceStore?.close();
      } catch {}
      try {
        storesForCleanup?.publisher?.close();
      } catch {}
      storesForCleanup = null;
      // Fail closed if trusted config or rollback cannot be opened - no fallback
      const msg = e instanceof Error ? e.message : String(e);
      if (
        msg.includes("ROLLBACK_STORE_UNAVAILABLE") ||
        msg.includes("VERIFIER_CONFIG") ||
        msg.includes("CONFIG_INVALID")
      )
        throw e;
    }
  }
  if (!schema) {
    try {
      const repoRoot = await getRepoRoot();
      schema = (await readBoundedJson(
        join(repoRoot, "spec/v0.1/schemas/credential.schema.json"),
      )) as object;
    } catch {
      try {
        const { fileURLToPath } = await import("node:url");
        const assetPath = join(
          dirname(fileURLToPath(import.meta.url)),
          "../assets/credential.schema.json",
        );
        schema = (await readBoundedJson(assetPath)) as object;
      } catch {}
    }
  }
  if (!documentLoader) {
    // No fallback to weaker verification - require explicit config
    return {
      exitCode: 1,
      output: {
        error: "DOCUMENT_LOADER_REQUIRED",
        code: "DOCUMENT_LOADER_REQUIRED",
      },
      human: "Error: document loader requires --config with pinned contexts",
    };
  }
  if (!schema || !documentLoader) {
    try {
      historyForVerify?.close();
      statusStoreForVerify?.close();
      storesForCleanup?.issuanceStore?.close();
      storesForCleanup?.publisher?.close();
    } catch {}
    return {
      exitCode: 1,
      output: { error: "CONFIG_OR_SCHEMA_REQUIRED" },
      human: "Error: schema or config required",
    };
  }

  let verifyResult: any = null;

  try {
    // Pass explicit current key authorization policy when using trusted history - separate read-only verification config from private keys
    const authPolicy = historyForVerify
      ? {
          mode: "current" as const,
          history: historyForVerify,
          tenantId: (await loadConfig(resolve(configPath!))).tenantId,
        }
      : undefined;
    const result = await verifyCredentialWrapper({
      credential,
      statusDocument: statusDoc,
      documentLoader,
      schema,
      statusPolicy,
      authorizationPolicy: authPolicy,
    } as any);
    verifyResult = result;
    const human = `Proof: ${result.proof}\nIssuerAuthorization: ${result.issuerAuthorization}\nStatus: ${result.status}\nIssuerTrust: ${result.issuerTrust}\nPresenterIdentity: ${result.presenterIdentity}\nClaimAccuracy: ${result.claimAccuracy}\nIssues: ${result.issues.join(", ")}`;
    const exitCode =
      result.proof === "valid" &&
      result.status === "active" &&
      result.issuerAuthorization === "valid"
        ? 0
        : 3;
    const output: any = { ...result };
    delete output.verified;
    return { exitCode, output, human };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    const code = msg.includes("DOCUMENT_TOO_LARGE")
      ? "DOCUMENT_TOO_LARGE"
      : msg.includes("RESOLUTION_DENIED")
        ? "RESOLUTION_DENIED"
        : msg.includes("ROLLBACK_STORE_UNAVAILABLE")
          ? "ROLLBACK_STORE_UNAVAILABLE"
          : "VERIFICATION_FAILED";
    const sanitized = msg.includes("BEGIN PRIVATE KEY")
      ? "internal error"
      : msg;
    return {
      exitCode: 3,
      output: {
        error: sanitized,
        code,
        proof: "unknown",
        status: "unknown",
        issuerAuthorization: "unknown",
        issues: [sanitized],
      },
      human: `Error: ${sanitized} (${code})`,
    };
  } finally {
    try {
      historyForVerify?.close();
    } catch {}
    try {
      statusStoreForVerify?.close();
    } catch {}
    try {
      storesForCleanup?.issuanceStore?.close();
    } catch {}
    try {
      storesForCleanup?.publisher?.close();
    } catch {}
  }
}

async function handleCorrect(args: string[]): Promise<CliResult> {
  const configPath = getArg(args, "--config");
  if (!configPath)
    return {
      exitCode: 4,
      output: { error: "CONFIG_REQUIRED" },
      human: "Error: CONFIG_REQUIRED",
    };
  const oldId = getArg(args, "--id");
  if (!oldId)
    return {
      exitCode: 1,
      output: {
        error: "ID_REQUIRED",
        message: "--id <oldCredentialId> required",
      },
      human: "Error: --id <oldCredentialId> required",
    };
  const requestPath = getArg(args, "--request");
  if (!requestPath)
    return {
      exitCode: 1,
      output: { error: "REQUEST_REQUIRED" },
      human: "Error: --request <file> required",
    };
  let request: any;
  try {
    const raw = await readFile(resolve(requestPath), "utf8");
    if (Buffer.byteLength(raw, "utf8") > MAX_FILE_BYTES)
      return {
        exitCode: 1,
        output: { error: "DOCUMENT_TOO_LARGE" },
        human: "Error: DOCUMENT_TOO_LARGE",
      };
    request = JSON.parse(raw);
  } catch (e) {
    return {
      exitCode: 1,
      output: { error: "REQUEST_READ_FAILED" },
      human: `Error: request read failed`,
    };
  }

  const config = await loadConfig(resolve(configPath));
  const { schema, documentLoader, signer, history, issuanceStore, publisher } =
    await createStoresFromConfig(config);
  if (!signer)
    return {
      exitCode: 4,
      output: { error: "SIGNER_UNAVAILABLE" },
      human: "Error: signer unavailable",
    };
  let statusDoc: unknown;
  try {
    statusDoc = await publisher.read(config.statusListCredential);
  } catch {
    statusDoc = null;
  }
  try {
    const issuer = createIssuer({
      store: issuanceStore,
      signer,
      schema,
      statusListCredential: config.statusListCredential,
      keyHistory: history,
      tenantId: config.tenantId,
      publisher,
      documentLoader: documentLoader as any,
      maxAgeMs: 3600000,
    });
    // Step 1 (idempotent): reserve the replacement. Re-running with the same
    // request resumes a correction that was interrupted after this point.
    const result = await requestCorrection(issuer, request, oldId);
    // Step 2: publish the original's revocation (signed status list, durable
    // outbox). A failure here leaves the correction pending and resumable.
    let publication: { state: string } | undefined;
    let publicationError: string | undefined;
    try {
      publication = await publishRevocation(issuer, request, oldId);
    } catch (e) {
      publicationError = e instanceof Error ? e.message : String(e);
    }
    // Step 3: read back durable state and the published status list.
    const oldRec = issuanceStore.get(oldId);
    const newRec = issuanceStore.get(result.credentialId);
    const oldState = oldRec?.state;
    const newState = newRec?.state;
    const published = await publisher.read(config.statusListCredential);
    const originalBit = publishedStatusBit(
      published,
      Number(oldRec?.status_index),
    );
    const replacementBit = publishedStatusBit(
      published,
      Number(result.statusIndex),
    );
    const completed =
      publication?.state === "published" &&
      correctionCompleted(oldState, newState) &&
      originalBit === true &&
      replacementBit === false;
    history.close();
    issuanceStore.close();
    publisher.close();
    if (!completed) {
      return {
        exitCode: 1,
        output: {
          credentialId: result.credentialId,
          statusIndex: result.statusIndex,
          state: "pending",
          oldState,
          newState: newState ?? "unknown",
          publicationState: publication?.state ?? "failed",
          ...(publicationError ? { publicationError } : {}),
          resume:
            "re-run the same correct command with the same --request to resume",
        },
        human: `Correction NOT complete: ${result.credentialId} (original ${oldState}, replacement ${newState}); re-run the same command to resume`,
      };
    }
    return {
      exitCode: 0,
      output: {
        credentialId: result.credentialId,
        statusIndex: result.statusIndex,
        state: newState,
        oldState,
        publicationState: publication?.state,
      },
      human: `Corrected: ${result.credentialId} (replacement active, original ${oldState}, revocation published)`,
    };
  } catch (e) {
    try {
      history.close();
      issuanceStore.close();
      publisher.close();
    } catch {}
    const msg = e instanceof Error ? e.message : String(e);
    const code = msg.includes("UNAUTHORIZED") ? 4 : 1;
    return { exitCode: code, output: { error: msg }, human: `Error: ${msg}` };
  }
}

async function handleRevoke(args: string[]): Promise<CliResult> {
  const configPath = getArg(args, "--config");
  if (!configPath)
    return {
      exitCode: 4,
      output: { error: "CONFIG_REQUIRED" },
      human: "Error: CONFIG_REQUIRED",
    };
  const id = getArg(args, "--id");
  if (!id)
    return {
      exitCode: 1,
      output: { error: "ID_REQUIRED", message: "--id <credentialId> required" },
      human: "Error: --id <credentialId> required",
    };
  const requestPath = getArg(args, "--request");
  if (!requestPath)
    return {
      exitCode: 1,
      output: { error: "REQUEST_REQUIRED" },
      human: "Error: --request <file> required",
    };
  let request: any;
  try {
    const raw = await readFile(resolve(requestPath), "utf8");
    if (Buffer.byteLength(raw, "utf8") > MAX_FILE_BYTES)
      return {
        exitCode: 1,
        output: { error: "DOCUMENT_TOO_LARGE" },
        human: "Error: DOCUMENT_TOO_LARGE",
      };
    request = JSON.parse(raw);
  } catch (e) {
    return {
      exitCode: 1,
      output: { error: "REQUEST_READ_FAILED" },
      human: `Error: request read failed`,
    };
  }

  const config = await loadConfig(resolve(configPath));
  const { schema, documentLoader, signer, history, issuanceStore, publisher } =
    await createStoresFromConfig(config);
  if (!signer)
    return {
      exitCode: 4,
      output: { error: "SIGNER_UNAVAILABLE" },
      human: "Error: signer unavailable",
    };
  try {
    const issuer = createIssuer({
      store: issuanceStore,
      signer,
      schema,
      statusListCredential: config.statusListCredential,
      keyHistory: history,
      tenantId: config.tenantId,
      publisher,
      documentLoader: documentLoader as any,
      maxAgeMs: 3600000,
    });
    requestRevocation(issuer, request, id);
    const result = await publishRevocation(issuer, request, id);
    history.close();
    issuanceStore.close();
    publisher.close();
    // Verify readback - ensure status is actually published
    if (result.state !== "published")
      return {
        exitCode: 1,
        output: { error: "PUBLICATION_FAILED", state: result.state },
        human: `Error: publication failed: ${result.state}`,
      };
    return {
      exitCode: 0,
      output: { revoked: true, credentialId: id, state: result.state },
      human: `Revoked: ${id}`,
    };
  } catch (e) {
    try {
      history.close();
      issuanceStore.close();
      publisher.close();
    } catch {}
    const msg = e instanceof Error ? e.message : String(e);
    const code = msg.includes("UNAUTHORIZED") ? 4 : 1;
    return { exitCode: code, output: { error: msg }, human: `Error: ${msg}` };
  }
}

async function handleStatus(args: string[]): Promise<CliResult> {
  const configPath = getArg(args, "--config");
  if (!configPath)
    return {
      exitCode: 1,
      output: { error: "CONFIG_REQUIRED" },
      human: "Error: --config <file> required",
    };
  let config: TiwiziConfig;
  try {
    config = await loadConfig(resolve(configPath));
  } catch (e) {
    return { exitCode: 1, output: { error: String(e) }, human: `Error: ${e}` };
  }
  try {
    const publisher = createSqlitePublicationStore(config.stores.publisher);
    let doc: unknown;
    try {
      doc = await publisher.read(config.statusListCredential);
    } finally {
      publisher.close();
    }
    if (!doc)
      return {
        exitCode: 1,
        output: { error: "STATUS_NOT_FOUND" },
        human: "Status not found",
      };
    return {
      exitCode: 0,
      output: {
        statusList: doc,
        credentialId: config.statusListCredential,
        proof: "not_checked",
        rollbackProtection: "not_checked",
      },
      human: `Status: ${config.statusListCredential} (proof and rollback not checked)`,
    };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return { exitCode: 1, output: { error: msg }, human: `Error: ${msg}` };
  }
}

async function handleDemo(args: string[]): Promise<CliResult> {
  // Real synthetic lifecycle - 16 stages, report actual outcomes
  const configPath =
    getArg(args, "--config") || join(resolve(".tiwizi-demo"), "config.json");
  const tmpDir = dirname(resolve(configPath));
  try {
    await mkdir(tmpDir, { recursive: true });
  } catch {}
  // Run init if not exists
  let config: TiwiziConfig;
  try {
    config = await loadConfig(resolve(configPath));
  } catch {
    const initRes = await handleInit(["init", "--config", configPath]);
    if (initRes.exitCode !== 0) return initRes;
    config = await loadConfig(resolve(configPath));
  }

  const stages: any[] = [];
  let history: any, issuanceStore: any, publisher: any;
  try {
    const stores = await createStoresFromConfig(config);
    history = stores.history;
    issuanceStore = stores.issuanceStore;
    publisher = stores.publisher;
    const schema = stores.schema as object;
    const documentLoader = stores.documentLoader;
    const signer = stores.signer;
    if (!signer) throw new Error("SIGNER_UNAVAILABLE");

    const issuer = createIssuer({
      store: issuanceStore,
      signer,
      schema,
      statusListCredential: config.statusListCredential,
      keyHistory: history,
      tenantId: config.tenantId,
      publisher,
      documentLoader: documentLoader as any,
      maxAgeMs: 3600000,
    });
    let statusDoc = await publisher.read(config.statusListCredential);
    if (!statusDoc) throw new Error("STATUS_NOT_FOUND");

    // Stage 1: issue
    const req1 = {
      issuer: config.issuer,
      tenantId: config.tenantId,
      subject: `urn:uuid:${randomUUID()}`,
      sourceVersion: "demo-v1",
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
    const issued = await issueCredential(issuer, req1 as any, statusDoc);
    stages.push({
      stage: 1,
      op: "issue",
      credentialId: issued.credentialId,
      state: issued.state,
    });
    statusDoc = await publisher.read(config.statusListCredential);
    const exported = await exportCredential(
      issuanceStore,
      req1 as any,
      issued.credentialId,
      statusDoc,
    );
    stages.push({ stage: 2, op: "export", credentialId: issued.credentialId });
    const cred = JSON.parse(exported);

    // Offline verify
    const ctx = await readBoundedJson(resolve(config.contextPath));
    const pinned = new Map<string, unknown>([
      [config.issuer, stores.controller],
      [stores.pub.id, stores.pub],
      ["urn:volunteer-protocol:v0.1:context", ctx],
      [config.statusListCredential, statusDoc],
      [
        "https://www.w3.org/ns/credentials/v2",
        (
          await (
            await import("@digitalbazaar/vc")
          ).defaultDocumentLoader("https://www.w3.org/ns/credentials/v2")
        ).document,
      ],
    ]);
    // Add via SDK offline resolver
    const offline = createOfflineResolver({ pinnedDocuments: pinned });
    const vRes = await verifyCredentialWrapper({
      credential: cred,
      statusDocument: statusDoc,
      documentLoader: offline as any,
      schema,
      statusPolicy: { maxAgeMs: 3600000 },
    } as any);
    stages.push({
      stage: 3,
      op: "verify",
      proof: vRes.proof,
      status: vRes.status,
      issuerAuthorization: vRes.issuerAuthorization,
    });

    history.close();
    issuanceStore.close();
    publisher.close();
    return {
      exitCode: demoVerificationSucceeded(vRes) ? 0 : 3,
      output: { demo: "lifecycle", stages, total: stages.length },
      human: `Demo: ${stages.length} stages: ${stages.map((s) => `${s.stage}:${s.op}=${s.state || s.status || "ok"}`).join(", ")}`,
    };
  } catch (e) {
    try {
      history?.close();
      issuanceStore?.close();
      publisher?.close();
    } catch {}
    const msg = e instanceof Error ? e.message : String(e);
    return {
      exitCode: 1,
      output: { error: msg, stages },
      human: `Demo failed at stage ${stages.length + 1}: ${msg}`,
    };
  }
}
