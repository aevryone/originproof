import { basename } from "node:path";
import { createPublicKey } from "node:crypto";
import type { UnsignedProof, ProofRecord } from "./types.js";

export function canonicalize(obj: unknown): unknown {
  if (obj === null || typeof obj !== "object") return obj;
  if (Array.isArray(obj)) return obj.map(canonicalize);
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj as Record<string, unknown>).sort()) {
    sorted[key] = canonicalize((obj as Record<string, unknown>)[key]);
  }
  return sorted;
}

export function getSigningPayload(proof: UnsignedProof): Buffer {
  return Buffer.from(JSON.stringify(canonicalize(proof)));
}

export function createUnsignedProof(
  filePath: string,
  fileSize: number,
  fileHash: string,
  keyId: string,
  publicKeyPem: string,
): UnsignedProof {
  return {
    version: "1.0.0",
    file: {
      name: basename(filePath),
      size: fileSize,
      algorithm: "sha256",
      hash: fileHash,
    },
    signer: {
      keyId,
      publicKey: publicKeyPem,
    },
    createdAt: new Date().toISOString(),
  };
}

const HEX_64 = /^[0-9a-fA-F]{64}$/;

export function parseProof(json: string): ProofRecord {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error("Invalid JSON in proof file");
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Proof must be a JSON object");
  }

  const p = parsed as Record<string, unknown>;

  // Version (fix #8)
  if (typeof p.version !== "string") {
    throw new Error("Missing or invalid field: version");
  }
  if (p.version !== "1.0.0") {
    throw new Error(`Unsupported proof version: ${p.version}`);
  }

  // File
  if (p.file === null || typeof p.file !== "object" || Array.isArray(p.file)) {
    throw new Error("Missing or invalid field: file");
  }
  const file = p.file as Record<string, unknown>;

  if (typeof file.name !== "string" || file.name.length === 0) {
    throw new Error("Missing or invalid field: file.name");
  }
  if (typeof file.size !== "number" || !Number.isInteger(file.size) || file.size < 0) {
    throw new Error("Missing or invalid field: file.size (must be non-negative integer)");
  }
  if (file.algorithm !== "sha256") {
    throw new Error("Missing or invalid field: file.algorithm (must be \"sha256\")");
  }
  if (typeof file.hash !== "string" || !HEX_64.test(file.hash)) {
    throw new Error("Missing or invalid field: file.hash (must be 64 hex characters)");
  }

  // Signer
  if (p.signer === null || typeof p.signer !== "object" || Array.isArray(p.signer)) {
    throw new Error("Missing or invalid field: signer");
  }
  const signer = p.signer as Record<string, unknown>;

  if (typeof signer.keyId !== "string" || signer.keyId.length === 0) {
    throw new Error("Missing or invalid field: signer.keyId");
  }
  if (typeof signer.publicKey !== "string" || !signer.publicKey.startsWith("-----BEGIN PUBLIC KEY-----")) {
    throw new Error("Missing or invalid field: signer.publicKey (must be PEM format)");
  }
  // Validate PEM is actually loadable
  try {
    createPublicKey(signer.publicKey as string);
  } catch {
    throw new Error("Malformed public key PEM in signer.publicKey");
  }

  // Timestamp
  if (typeof p.createdAt !== "string" || p.createdAt.length === 0) {
    throw new Error("Missing or invalid field: createdAt");
  }

  // Signature
  if (typeof p.signature !== "string" || p.signature.length === 0) {
    throw new Error("Missing or invalid field: signature");
  }
  // Validate Base64 round-trip
  const decoded = Buffer.from(p.signature as string, "base64");
  if (decoded.toString("base64") !== p.signature) {
    throw new Error("Invalid Base64 in field: signature");
  }

  // Reconstruct from validated fields only — extra JSON fields must not
  // leak into the object, or they'll pollute the canonical signing payload
  // during verification and cause false INVALID_SIGNATURE.
  return {
    version: p.version as "1.0.0",
    file: {
      name: file.name as string,
      size: file.size as number,
      algorithm: file.algorithm as "sha256",
      hash: file.hash as string,
    },
    signer: {
      keyId: signer.keyId as string,
      publicKey: signer.publicKey as string,
    },
    createdAt: p.createdAt as string,
    signature: p.signature as string,
  };
}
