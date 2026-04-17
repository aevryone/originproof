import {
  generateKeyPairSync,
  createHash,
  createPrivateKey,
  createPublicKey,
} from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync, renameSync, chmodSync } from "node:fs";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { KeyPair, KeyIdentity } from "./types.js";

const DEFAULT_KEYSTORE_DIR = join(homedir(), ".originproof");

function keysDir(keystoreDir: string): string {
  return join(keystoreDir, "keys");
}
function privatePath(keystoreDir: string): string {
  return join(keysDir(keystoreDir), "private.pem");
}
function publicPath(keystoreDir: string): string {
  return join(keysDir(keystoreDir), "public.pem");
}
function identityPath(keystoreDir: string): string {
  return join(keystoreDir, "identity.json");
}

export function computeKeyId(publicKey: import("node:crypto").KeyObject): string {
  const der = publicKey.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex");
}

export function generateKeyPair(): { keyPair: KeyPair; identity: KeyIdentity } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const keyId = computeKeyId(publicKey);
  return {
    keyPair: { publicKey, privateKey },
    identity: {
      keyId,
      algorithm: "ed25519",
      createdAt: new Date().toISOString(),
    },
  };
}

// Atomic write: write to .tmp then rename to final path. mode is applied to
// the .tmp file at creation so the final file is never briefly world-readable.
function atomicWrite(filePath: string, data: string, mode?: number): void {
  const tmp = filePath + ".tmp";
  writeFileSync(tmp, data, mode !== undefined ? { encoding: "utf8", mode } : "utf8");
  renameSync(tmp, filePath);
}

export function saveKeyPair(
  keyPair: KeyPair,
  identity: KeyIdentity,
  keystoreDir: string = DEFAULT_KEYSTORE_DIR,
): void {
  mkdirSync(keysDir(keystoreDir), { recursive: true });

  const privPem = keyPair.privateKey.export({ type: "pkcs8", format: "pem" }) as string;
  atomicWrite(privatePath(keystoreDir), privPem, 0o600);
  chmodSync(privatePath(keystoreDir), 0o600);

  const pubPem = keyPair.publicKey.export({ type: "spki", format: "pem" }) as string;
  atomicWrite(publicPath(keystoreDir), pubPem);

  atomicWrite(identityPath(keystoreDir), JSON.stringify(identity, null, 2));
}

export function loadKeyPair(
  keystoreDir: string = DEFAULT_KEYSTORE_DIR,
): { keyPair: KeyPair; identity: KeyIdentity } {
  const privPath = privatePath(keystoreDir);
  const pubPath = publicPath(keystoreDir);
  const idPath = identityPath(keystoreDir);

  if (!existsSync(privPath) || !existsSync(pubPath) || !existsSync(idPath)) {
    throw new Error(
      `No keystore found at ${keystoreDir}. Run "originproof init" first.`,
    );
  }

  const privateKey = createPrivateKey(readFileSync(privPath, "utf8"));
  const publicKey = createPublicKey(readFileSync(pubPath, "utf8"));
  const raw = JSON.parse(readFileSync(idPath, "utf8"));

  if (typeof raw.keyId !== "string" || !raw.keyId) {
    throw new Error(`Corrupted identity file: missing keyId (${idPath})`);
  }
  if (raw.algorithm !== "ed25519") {
    throw new Error(`Corrupted identity file: invalid algorithm (${idPath})`);
  }
  if (typeof raw.createdAt !== "string" || !raw.createdAt) {
    throw new Error(`Corrupted identity file: missing createdAt (${idPath})`);
  }
  const identity: KeyIdentity = { keyId: raw.keyId, algorithm: raw.algorithm, createdAt: raw.createdAt };

  return { keyPair: { publicKey, privateKey }, identity };
}

export function ensureKeyPair(
  keystoreDir: string = DEFAULT_KEYSTORE_DIR,
): { keyPair: KeyPair; identity: KeyIdentity } {
  if (existsSync(privatePath(keystoreDir))) {
    return loadKeyPair(keystoreDir);
  }
  const result = generateKeyPair();
  saveKeyPair(result.keyPair, result.identity, keystoreDir);
  return result;
}
