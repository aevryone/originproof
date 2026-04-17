import type { KeyObject } from "node:crypto";

export enum VerifyStatus {
  VERIFIED = "VERIFIED",
  HASH_MISMATCH = "HASH_MISMATCH",
  INVALID_SIGNATURE = "INVALID_SIGNATURE",
  MALFORMED_PROOF = "MALFORMED_PROOF",
}

export interface FileInfo {
  name: string;
  size: number;
  algorithm: "sha256";
  hash: string;
}

export interface SignerInfo {
  keyId: string;
  publicKey: string;
}

export interface UnsignedProof {
  version: "1.0.0";
  file: FileInfo;
  signer: SignerInfo;
  createdAt: string;
}

// Intersection type so destructuring `{ signature, ...unsigned }` in verify.ts
// produces a type structurally assignable to UnsignedProof without a cast.
export type ProofRecord = UnsignedProof & { signature: string };

export interface KeyPair {
  publicKey: KeyObject;
  privateKey: KeyObject;
}

export interface KeyIdentity {
  keyId: string;
  algorithm: "ed25519";
  createdAt: string;
}

export interface VerifyResult {
  status: VerifyStatus;
  message: string;
  proof?: ProofRecord;
}
