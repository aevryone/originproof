import { verify, createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { hashFile, hashBuffer } from "./hash.js";
import { parseProof, getSigningPayload } from "./proof.js";
import { VerifyStatus } from "./types.js";
import type { VerifyResult, UnsignedProof } from "./types.js";

export async function verifyFile(
  filePath: string,
  proofPath?: string,
): Promise<VerifyResult> {
  const resolvedFile = resolve(filePath);
  const resolvedProof = proofPath ? resolve(proofPath) : resolvedFile + ".oproof";

  let proofJson: string;
  try {
    proofJson = readFileSync(resolvedProof, "utf8");
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return {
        status: VerifyStatus.MALFORMED_PROOF,
        message: `Proof file not found: ${resolvedProof}`,
      };
    }
    throw err;
  }

  return verifyAgainstFile(proofJson, resolvedFile);
}

async function verifyAgainstFile(
  proofJson: string,
  filePath: string,
): Promise<VerifyResult> {
  // Step 1: Parse
  let proof;
  try {
    proof = parseProof(proofJson);
  } catch (err: unknown) {
    return {
      status: VerifyStatus.MALFORMED_PROOF,
      message: (err as Error).message,
    };
  }

  // Step 2: Hash
  const computedHash = await hashFile(filePath);

  // Step 3: Compare
  if (computedHash !== proof.file.hash) {
    return {
      status: VerifyStatus.HASH_MISMATCH,
      message: `File has been modified. Expected ${proof.file.hash}, got ${computedHash}`,
      proof,
    };
  }

  // Step 4: Verify signature
  return verifySignature(proof);
}

export function verifyBuffer(
  fileBuffer: Buffer,
  proofJson: string,
): VerifyResult {
  // Step 1: Parse
  let proof;
  try {
    proof = parseProof(proofJson);
  } catch (err: unknown) {
    return {
      status: VerifyStatus.MALFORMED_PROOF,
      message: (err as Error).message,
    };
  }

  // Step 2: Hash
  const computedHash = hashBuffer(fileBuffer);

  // Step 3: Compare
  if (computedHash !== proof.file.hash) {
    return {
      status: VerifyStatus.HASH_MISMATCH,
      message: `File has been modified. Expected ${proof.file.hash}, got ${computedHash}`,
      proof,
    };
  }

  // Step 4: Verify signature
  return verifySignature(proof);
}

function verifySignature(proof: import("./types.js").ProofRecord): VerifyResult {
  const unsigned: UnsignedProof = {
    version: proof.version,
    file: proof.file,
    signer: proof.signer,
    createdAt: proof.createdAt,
  };
  const payload = getSigningPayload(unsigned);
  const publicKey = createPublicKey(proof.signer.publicKey);
  const signatureBuffer = Buffer.from(proof.signature, "base64");

  const valid = verify(null, payload, publicKey, signatureBuffer);

  if (!valid) {
    return {
      status: VerifyStatus.INVALID_SIGNATURE,
      message: "Signature verification failed",
      proof,
    };
  }

  return {
    status: VerifyStatus.VERIFIED,
    message: "File is authentic and unmodified",
    proof,
  };
}
