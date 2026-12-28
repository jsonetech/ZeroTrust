// MCP stdio server (JSON-RPC 2.0) — ZeroTrust D2/C2SP offline verification — TypeScript
// Implements 3 read-only tools: verify_d2, verify_evidence_pack, explain_verdict
// Fail-closed: sin trusted keys configuradas → nunca OK/0

import fs from "node:fs";
import path from "node:path";
import {
  EXIT_OK,
  EXIT_USAGE,
  EXIT_READ,
  EXIT_FORMAT,
  EXIT_CRYPTO,
  EXIT_QUORUM,
  EXIT_POLICY,
  type VerdictOutput,
  Policy,
  classifyError,
  loadPolicy,
  mergeWitnessKeys,
  parseNoteD2,
  processSignatures,
  readWitnessKeysDir,
  splitNoteLines,
  validateLeafIndex,
  verifyBundleArtifacts,
  verifyQuorum,
  verifyRootAgainstJson,
} from "../../src/d2note/index.js";
import { decodePublicKey32 } from "../../src/d2note/crypto.js";
import {
  parseEvidencePack,
  parseSeal,
  type EvidencePackVerdict,
  type StrictEvidencePackVerdict,
  type EvidencePackSeal,
  verifyEvidencePackStrict,
} from "../../src/d2note/evidence_pack.js";

// ──────────────────────────────────────────────
// Flags de inicio (solo lectura, nunca inyectados desde el modelo)
// ──────────────────────────────────────────────
const TRUSTED_KEYS: Uint8Array[] = [];
let TRUSTED_POLICY_PATH: string | undefined;
let PARSE_ONLY = false;

for (let i = 2; i < process.argv.length; i++) {
  const arg = process.argv[i];
  if (arg === "--trusted-key") {
    const raw = process.argv[++i];
    if (!raw) throw new Error("--trusted-key requires a 64-hex Ed25519 public key");
    TRUSTED_KEYS.push(decodePublicKey32(raw.trim()));
  } else if (arg === "--trusted-policy") {
    TRUSTED_POLICY_PATH = process.argv[++i];
    if (!TRUSTED_POLICY_PATH) throw new Error("--trusted-policy requires a file path");
  } else if (arg === "--parse-only") {
    PARSE_ONLY = true;
  } else if (arg === "--help" || arg === "-h") {
    console.log(
      "usage: d2note-mcp-server [--trusted-key HEX]... [--trusted-policy PATH] [--parse-only]\n" +
        "\n" +
        "MCP stdio server (JSON-RPC 2.0) for ZeroTrust D2/C2SP offline verification.\n" +
        "\n" +
        "Flags:\n" +
        "  --trusted-key HEX   Clave pública Ed25519 de confianza (64 chars hex, 32 bytes). Repeatable.\n" +
        "  --trusted-policy PATH  Archivo JSON de política (receipt_keys, logs, witnesses).\n" +
        "  --parse-only        Parse flags y salir (auto-test).\n" +
        "\n" +
        "Seguridad (fail-closed):\n" +
        "  Sin trusted keys ni --trusted-policy → verify_d2 / verify_evidence_pack devuelven UNVERIFIED/FAIL, nunca OK/0.\n" +
        "  Las trusted keys se configuran solo en el servidor (flags de inicio), nunca inyectadas desde el modelo.\n"
    );
    process.exit(0);
  }
}

if (PARSE_ONLY) {
  console.log(
    `parse-only OK: trusted_keys=${TRUSTED_KEYS.length}, trusted_policy=${TRUSTED_POLICY_PATH ?? "none"}`
  );
  process.exit(0);
}

// ──────────────────────────────────────────────
// Utilidades internas
// ──────────────────────────────────────────────

function readHexFile(filePath: string): Uint8Array | undefined {
  try {
    const content = fs.readFileSync(filePath, "utf-8")
      .replace(/\r\n/g, "")
      .replace(/\r/g, "")
      .replace(/\n/g, "")
      .trim();
    if (!content) return undefined;
    return decodePublicKey32(content);
  } catch {
    return undefined;
  }
}

function buildPolicyFromSources(
  policyFile: string | undefined,
  witnessKeysDir: string | undefined,
  trustKeysDir: string | undefined
): { policy: ReturnType<typeof loadPolicy> | undefined; trustedKeys: Uint8Array[]; keysProvided: boolean } {
  let policy: ReturnType<typeof loadPolicy> | undefined;
  let trustedKeys: Uint8Array[] = [...TRUSTED_KEYS];
  let keysProvided = TRUSTED_KEYS.length > 0;

  if (policyFile) {
    try {
      policy = loadPolicy(policyFile);
      trustedKeys = [...trustedKeys, ...policy.trustedReceiptKeys()];
      keysProvided = true;
    } catch {
      // policy inválida → se ignora, las trusted keys del servidor siguen aplicando
    }
  }

  if (witnessKeysDir) {
    try {
      const witnessKeys = readWitnessKeysDir(witnessKeysDir);
      policy = mergeWitnessKeys(policy, witnessKeys);
      keysProvided = true;
      trustedKeys = [...trustedKeys, ...policy!.trustedReceiptKeys()];
    } catch {
      // directorio no legible → se ignora
    }
  }

  if (trustKeysDir) {
    try {
      const entries = fs.readdirSync(trustKeysDir, { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isFile() || !entry.name.endsWith(".hex")) continue;
        const key = readHexFile(path.join(trustKeysDir, entry.name));
        if (key) {
          trustedKeys.push(key);
          keysProvided = true;
        }
      }
    } catch {
      // directorio no legible → se ignora
    }
  }

  return { policy, trustedKeys, keysProvided };
}

export function runVerifyD2(params: {
  bundle_dir?: string;
  witness_keys_dir?: string;
  policy_file?: string;
  trust_keys_dir?: string;
  allow_unverified?: boolean;
  json?: boolean;
}): { ok: boolean; status: string; exit_code: number; details: VerdictOutput } {
  const opts = {
    bundleDir: params.bundle_dir,
    noteFile: undefined as string | undefined,
    witnessKeysDir: params.witness_keys_dir,
    trustKeysDir: params.trust_keys_dir,
    policyFile: params.policy_file,
    allowUnverified: !!params.allow_unverified,
    jsonOutput: !!params.json,
  };

  let policy: ReturnType<typeof loadPolicy> | undefined;
  let rootBin: Uint8Array | undefined;
  let treeSizeJson: bigint | undefined;
  let leafIndexJson: bigint | undefined;
  let noteText: string;

  try {
    if (opts.bundleDir) {
      const cpRaw = fs.readFileSync(path.join(opts.bundleDir, "checkpoint.json"), "utf-8");
      const cp = JSON.parse(cpRaw) as { root: string; tree_size: number; leaf_index: number };
      if (typeof cp.root !== "string" || cp.root.length !== 64 || !/^[0-9a-f]+$/.test(cp.root)) {
        return { ok: false, status: "FAIL", exit_code: EXIT_FORMAT, details: fail(EXIT_FORMAT, "checkpoint.json root must be 64 lowercase hex characters") };
      }
      treeSizeJson = BigInt(cp.tree_size);
      leafIndexJson = BigInt(cp.leaf_index);
    }
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code === "ENOENT" ? EXIT_READ : EXIT_FORMAT;
    return { ok: false, status: "FAIL", exit_code: code, details: fail(code, (e as Error).message) };
  }

  try {
    if (opts.bundleDir) {
      rootBin = new Uint8Array(fs.readFileSync(path.join(opts.bundleDir, "root.bin")));
      if (rootBin.length !== 32) {
        return { ok: false, status: "FAIL", exit_code: EXIT_FORMAT, details: fail(EXIT_FORMAT, "root.bin must be exactly 32 bytes") };
      }
      const notePath = opts.noteFile ?? path.join(opts.bundleDir, "checkpoint.note");
      noteText = fs.readFileSync(notePath, "utf-8");
    } else {
      noteText = fs.readFileSync(opts.noteFile!, "utf-8");
    }
  } catch (e) {
    return { ok: false, status: "FAIL", exit_code: EXIT_READ, details: fail(EXIT_READ, `not readable: ${(e as Error).message}`) };
  }

  let note;
  try {
    note = parseNoteD2(noteText);
  } catch (e) {
    return { ok: false, status: "FAIL", exit_code: EXIT_FORMAT, details: fail(EXIT_FORMAT, (e as Error).message) };
  }

  if (note.isLegacy) {
    return {
      ok: false,
      status: "FAIL",
      exit_code: EXIT_QUORUM,
      details: fail(EXIT_QUORUM, `legacy origin ${note.origin} is not witnessed (D2 not applicable)`),
    };
  }

  const { policy: mergedPolicy, trustedKeys, keysProvided } = buildPolicyFromSources(
    opts.policyFile,
    opts.witnessKeysDir,
    opts.trustKeysDir
  );
  policy = mergedPolicy;

  let merkleVerified = false;
  let receiptVerified = false;
  let tsaStatus: string | undefined;

  if (rootBin !== undefined && treeSizeJson !== undefined && leafIndexJson !== undefined) {
    try {
      verifyRootAgainstJson(note, rootBin, treeSizeJson);
    } catch (e) {
      return { ok: false, status: "FAIL", exit_code: EXIT_CRYPTO, details: fail(EXIT_CRYPTO, (e as Error).message) };
    }
    try {
      validateLeafIndex(leafIndexJson, treeSizeJson);
    } catch (e) {
      return { ok: false, status: "FAIL", exit_code: EXIT_FORMAT, details: fail(EXIT_FORMAT, (e as Error).message) };
    }
    const bundleCheck = verifyBundleArtifacts(opts.bundleDir!, leafIndexJson, treeSizeJson, note.root, trustedKeys);
    if (bundleCheck.error) {
      return { ok: false, status: "FAIL", exit_code: bundleCheck.exitCode, details: fail(bundleCheck.exitCode, bundleCheck.error) };
    }
    merkleVerified = bundleCheck.result.merkleVerified;
    receiptVerified = bundleCheck.result.receiptVerified;
    tsaStatus = bundleCheck.result.tsaStatus;
  }

  const lines = splitNoteLines(noteText);
  const sigLines = lines.length > 3 ? lines.slice(3) : [];
  try {
    processSignatures(note, sigLines, policy ?? new Policy());
  } catch (e) {
    const msg = (e as Error).message;
    const code = classifyError(msg);
    return { ok: false, status: "FAIL", exit_code: code, details: fail(code, msg) };
  }

  const verdict = verifyQuorum(note, policy, note.logSignatureVerified, keysProvided, opts.allowUnverified);
  if (merkleVerified) verdict.merkle_verified = true;
  if (receiptVerified) verdict.receipt_verified = true;
  if (tsaStatus) verdict.tsa_status = tsaStatus;

  return { ok: verdict.ok, status: verdict.status, exit_code: verdict.exit_code, details: verdict };
}

function fail(code: number, message: string): VerdictOutput {
  return {
    ok: false,
    status: "FAIL",
    exit_code: code,
    cosignatures: 0,
    verified: 0,
    message,
  };
}

export function runVerifyEvidencePack(params: {
  pack_dir: string;
  policy_file?: string;
  trust_keys_dir?: string;
  allow_unverified?: boolean;
  json?: boolean;
}): { ok: boolean; status: string; exit_code: number; details: StrictEvidencePackVerdict } {
  const packDir = params.pack_dir;
  let manifest: Record<string, unknown>;
  let manifestCanon: Uint8Array;

  try {
    const manifestPath = path.join(packDir, "manifest.json");
    manifestCanon = new Uint8Array(fs.readFileSync(manifestPath));
    manifest = parseEvidencePack(new TextDecoder().decode(manifestCanon));
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code === "ENOENT" ? EXIT_READ : EXIT_FORMAT;
    const v: StrictEvidencePackVerdict = {
      ok: false,
      status: "FAIL",
      exit_code: code,
      systemId: "",
      systemVersion: "",
      retentionClass: "",
      complianceCount: 0,
      envelopeCount: 0,
      testReportCount: 0,
      outOfEnvelopeCount: 0,
      retentionSealReceiptId: "",
      warnings: [],
      errors: [`read manifest: ${(err as Error).message}`],
    };
    return { ok: false, status: "FAIL", exit_code: code, details: v };
  }

  let seal: EvidencePackSeal | undefined;
  try {
    const sealRaw = fs.readFileSync(path.join(packDir, "retentionSeal.json"), "utf8");
    seal = parseSeal(sealRaw);
  } catch {
    // seal optional on disk; strict mode below requires it when keys are present
  }

  const { trustedKeys, keysProvided } = buildPolicyFromSources(
    params.policy_file,
    undefined,
    params.trust_keys_dir
  );

  const verdict = verifyEvidencePackStrict(manifest, seal, manifestCanon, trustedKeys, !!params.allow_unverified);
  return { ok: verdict.ok, status: verdict.status, exit_code: verdict.exit_code, details: verdict };
}

export function explainVerdict(params: { exit_code?: number; status?: string }): string {
  const { exit_code, status } = params;

  if (status) {
    switch (status) {
      case "OK":
        return "OK: verificación exitosa. El checkpoint D2/C2SP está firmado y verificado con claves de confianza.";
      case "UNVERIFIED":
        return "UNVERIFIED: no hay claves de confianza disponibles o --allow-unverified está activo sin verificación completa. Nunca se considera OK/0 sin claves de confianza.";
      case "FAIL":
        return `FAIL: verificación fallida (${exit_code ?? "código desconocido"}). Ver detalles del error.`;
      case "WARNING":
        return "WARNING: estado obsoleto, reemplazado por UNVERIFIED en la versión actual.";
      default:
        return `Estado desconocido: ${status}`;
    }
  }

  if (exit_code !== undefined) {
    switch (exit_code) {
      case EXIT_OK:
        return "OK (0): verificación exitosa, checkpoint válido y firmado.";
      case EXIT_USAGE:
        return "Error de argumentos CLI (2): uso incorrecto de la línea de comandos.";
      case EXIT_READ:
        return "Error de lectura (3): no se pudo leer un archivo o directorio del bundle.";
      case EXIT_FORMAT:
        return "Error de formato (4): checkpoint.note, checkpoint.json, root.bin o base64 no canónico.";
      case EXIT_CRYPTO:
        return "Error criptográfico/integridad (10): firma de log inválida, root difiere, sello de retención inválido.";
      case EXIT_QUORUM:
        return "Quórum insuficiente / trust keys (17): menos de 2 cosignaturas verificadas, misma operación, fail-open con claves provistas, o sin claves de confianza (legacy).";
      case EXIT_POLICY:
        return "Política incumplida (18): LogVkey declarado pero falta firma de log; retentionSeal no confiable por política.";
      default:
        return `Código de salida desconocido: ${exit_code}`;
    }
  }

  return "Se requiere exit_code o status para explicar el veredicto.";
}

// ──────────────────────────────────────────────
// JSON-RPC 2.0 over stdio
// ──────────────────────────────────────────────

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

function makeResult(id: JsonRpcRequest["id"], result: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, result };
}

function makeError(id: JsonRpcRequest["id"], code: number, message: string, data?: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, error: { code, message, data } };
}

async function handleRequest(line: string): Promise<string | null> {
  let req: JsonRpcRequest;
  try {
    req = JSON.parse(line);
  } catch {
    return JSON.stringify(makeError(null, -32700, "Parse error"));
  }

  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return JSON.stringify(makeError(req.id ?? null, -32600, "Invalid Request"));
  }

  const method = req.method;
  const params = (req.params as Record<string, unknown> | undefined) ?? {};

  try {
    if (method === "initialize") {
      return JSON.stringify(makeResult(req.id, {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "zerotrust-d2note-mcp-server-ts", version: "1.0.0" },
      }));
    }

    if (method === "initialized") {
      return null; // notification, no response
    }

    if (method === "tools/list") {
      return JSON.stringify(makeResult(req.id, {
        tools: [
          {
            name: "verify_d2",
            description: "Verificación offline D2/C2SP sobre un bundle/checkpoint. Fail-closed: sin trusted keys nunca OK/0.",
            inputSchema: {
              type: "object",
              properties: {
                bundle_dir: { type: "string", description: "Directorio del bundle (checkpoint.json, root.bin, checkpoint.note)" },
                witness_keys_dir: { type: "string", description: "Directorio con claves .hex de testigos" },
                policy_file: { type: "string", description: "Archivo JSON de política (logs, witnesses, receipt_keys)" },
                trust_keys_dir: { type: "string", description: "Directorio con claves .hex de confianza" },
                allow_unverified: { type: "boolean", description: "Permitir UNVERIFIED sin claves de confianza (salida ≠ 0)" },
                json: { type: "boolean", description: "Salida JSON detallada" },
              },
              required: [],
            },
          },
          {
            name: "verify_evidence_pack",
            description: "Verificación de Evidence Pack con sello de retención Ed25519. Fail-closed.",
            inputSchema: {
              type: "object",
              properties: {
                pack_dir: { type: "string", description: "Directorio del paquete de evidencia (manifest.json, retentionSeal.json)" },
                policy_file: { type: "string", description: "Archivo JSON de política" },
                trust_keys_dir: { type: "string", description: "Directorio con claves .hex de confianza" },
                allow_unverified: { type: "boolean", description: "Permitir UNVERIFIED sin claves de confianza" },
                json: { type: "boolean", description: "Salida JSON detallada" },
              },
              required: ["pack_dir"],
            },
          },
          {
            name: "explain_verdict",
            description: "Traduce un código de salida o estado a lenguaje natural.",
            inputSchema: {
              type: "object",
              properties: {
                exit_code: { type: "number", description: "Código de salida (0, 2, 3, 4, 10, 17, 18)" },
                status: { type: "string", description: "Estado (OK, UNVERIFIED, FAIL, WARNING)" },
              },
              required: [],
            },
          },
        ],
      }));
    }

    if (method === "tools/call") {
      const toolName = params.name as string | undefined;
      const args = (params.arguments as Record<string, unknown> | undefined) ?? {};

      if (toolName === "verify_d2") {
        const result = runVerifyD2(args as {
          bundle_dir?: string;
          witness_keys_dir?: string;
          policy_file?: string;
          trust_keys_dir?: string;
          allow_unverified?: boolean;
          json?: boolean;
        });
        return JSON.stringify(makeResult(req.id, {
          ok: result.ok,
          status: result.status,
          exit_code: result.exit_code,
          details: result.details,
        }));
      }

      if (toolName === "verify_evidence_pack") {
        const result = runVerifyEvidencePack(args as {
          pack_dir: string;
          policy_file?: string;
          trust_keys_dir?: string;
          allow_unverified?: boolean;
          json?: boolean;
        });
        return JSON.stringify(makeResult(req.id, {
          ok: result.ok,
          status: result.status,
          exit_code: result.exit_code,
          details: result.details,
        }));
      }

      if (toolName === "explain_verdict") {
        const explanation = explainVerdict(args as { exit_code?: number; status?: string });
        return JSON.stringify(makeResult(req.id, { explanation }));
      }

      return JSON.stringify(makeError(req.id, -32601, `Method not found: ${toolName}`));
    }

    return JSON.stringify(makeError(req.id, -32601, `Method not found: ${method}`));
  } catch (e) {
    return JSON.stringify(makeError(req.id, -32603, `Internal error: ${(e as Error).message}`));
  }
}

// ──────────────────────────────────────────────
// Bucle principal de lectura desde stdin
// ──────────────────────────────────────────────

let stdinBuffer = "";

process.stdin.setEncoding("utf-8");
process.stdin.on("data", (chunk: string) => {
  stdinBuffer += chunk;
  let idx: number;
  while ((idx = stdinBuffer.indexOf("\n")) !== -1) {
    const line = stdinBuffer.slice(0, idx).trim();
    stdinBuffer = stdinBuffer.slice(idx + 1);
    if (!line) continue;
    handleRequest(line).then((response) => {
      if (response) {
        process.stdout.write(response + "\n");
      }
    }).catch((err) => {
      process.stderr.write(`MCP error: ${(err as Error).message}\n`);
    });
  }
});

process.stdin.on("end", () => {
  process.exit(0);
});
