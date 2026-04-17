import { sign } from "node:crypto";
import { statSync, writeFileSync, renameSync } from "node:fs";
import { resolve } from "node:path";
import { hashFile, hashBuffer } from "./hash.js";
import { createUnsignedProof, getSigningPayload } from "./proof.js";
import { ensureKeyPair } from "./keystore.js";
import type { ProofRecord } from "./types.js";

export async function signFile(
  filePath: string,
): Promise<{ proof: ProofRecord; outputPath: string }> {
  const resolved = resolve(filePath);
  const stat = statSync(resolved);
  const fileHash = await hashFile(resolved);

  const { keyPair, identity } = ensureKeyPair();
  const publicKeyPem = keyPair.publicKey.export({ type: "spki", format: "pem" }) as string;

  const unsigned = createUnsignedProof(resolved, stat.size, fileHash, identity.keyId, publicKeyPem);
  const payload = getSigningPayload(unsigned);
  const signature = sign(null, payload, keyPair.privateKey);

  const proof: ProofRecord = {
    ...unsigned,
    signature: signature.toString("base64"),
  };

  const outputPath = resolved + ".oproof";
  const tmpPath = outputPath + ".tmp";
  try {
    writeFileSync(tmpPath, JSON.stringify(proof, null, 2));
    renameSync(tmpPath, outputPath);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOSPC") {
      throw new Error(`Failed to write proof file: disk full (${outputPath})`);
    }
    if (code === "EACCES") {
      throw new Error(`Failed to write proof file: permission denied (${outputPath})`);
    }
    throw err;
  }

  return { proof, outputPath };
}

export function signBuffer(
  fileName: string,
  buffer: Buffer,
): { proof: ProofRecord } {
  const fileHash = hashBuffer(buffer);

  const { keyPair, identity } = ensureKeyPair();
  const publicKeyPem = keyPair.publicKey.export({ type: "spki", format: "pem" }) as string;

  const unsigned = createUnsignedProof(fileName, buffer.length, fileHash, identity.keyId, publicKeyPem);
  const payload = getSigningPayload(unsigned);
  const signature = sign(null, payload, keyPair.privateKey);

  const proof: ProofRecord = {
    ...unsigned,
    signature: signature.toString("base64"),
  };

  return { proof };
}
