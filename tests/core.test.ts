import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, statSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPairSync, createPublicKey } from "node:crypto";
import { hashFile, hashBuffer } from "../src/hash.js";
import { canonicalize, createUnsignedProof, getSigningPayload, parseProof } from "../src/proof.js";
import { computeKeyId, generateKeyPair, saveKeyPair, loadKeyPair, ensureKeyPair } from "../src/keystore.js";
import { signFile, signBuffer } from "../src/sign.js";
import { verifyFile, verifyBuffer } from "../src/verify.js";
import { VerifyStatus } from "../src/types.js";

const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

function makeTempDir(): string {
  return mkdtempSync(join(tmpdir(), "oproof-test-"));
}

// ─── hash ───

describe("hash module", () => {
  let tempDir: string;

  before(() => { tempDir = makeTempDir(); });
  after(() => { rmSync(tempDir, { recursive: true, force: true }); });

  it("hashBuffer of empty buffer returns known SHA-256", () => {
    assert.equal(hashBuffer(Buffer.alloc(0)), EMPTY_SHA256);
  });

  it("hashBuffer of known string returns correct digest", () => {
    const hash = hashBuffer(Buffer.from("hello"));
    assert.equal(hash, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
  });

  it("hashFile and hashBuffer agree on same content", async () => {
    const filePath = join(tempDir, "test.txt");
    const content = "deterministic content for hashing";
    writeFileSync(filePath, content);
    const fileHash = await hashFile(filePath);
    const bufferHash = hashBuffer(Buffer.from(content));
    assert.equal(fileHash, bufferHash);
  });

  it("hashFile rejects non-existent path", async () => {
    await assert.rejects(
      () => hashFile(join(tempDir, "nonexistent.txt")),
      (err: NodeJS.ErrnoException) => err.code === "ENOENT",
    );
  });
});

// ─── proof ───

describe("proof module", () => {
  it("canonicalize sorts keys alphabetically at all nesting levels", () => {
    const input = { z: 1, a: { c: 3, b: 2 } };
    const result = canonicalize(input) as Record<string, unknown>;
    const keys = Object.keys(result);
    assert.deepEqual(keys, ["a", "z"]);
    const nested = result.a as Record<string, unknown>;
    assert.deepEqual(Object.keys(nested), ["b", "c"]);
  });

  it("canonicalize is idempotent", () => {
    const input = { z: 1, a: [{ d: 4, c: 3 }], m: "hello" };
    const once = JSON.stringify(canonicalize(input));
    const twice = JSON.stringify(canonicalize(JSON.parse(once)));
    assert.equal(once, twice);
  });

  it("canonicalize produces identical output regardless of insertion order", () => {
    // Build two objects with same data, different insertion order
    const a: Record<string, unknown> = {};
    a.version = "1.0.0";
    a.file = { name: "test.txt", size: 100, algorithm: "sha256", hash: "a".repeat(64) };
    a.signer = { keyId: "b".repeat(64), publicKey: "-----BEGIN PUBLIC KEY-----\ntest" };
    a.createdAt = "2026-01-01T00:00:00.000Z";

    const b: Record<string, unknown> = {};
    b.createdAt = "2026-01-01T00:00:00.000Z";
    b.signer = { publicKey: "-----BEGIN PUBLIC KEY-----\ntest", keyId: "b".repeat(64) };
    b.file = { hash: "a".repeat(64), algorithm: "sha256", size: 100, name: "test.txt" };
    b.version = "1.0.0";

    assert.equal(JSON.stringify(canonicalize(a)), JSON.stringify(canonicalize(b)));
  });

  it("createUnsignedProof uses basename for file.name", () => {
    const proof = createUnsignedProof(
      "/full/path/to/photo.jpg", 1024, "a".repeat(64), "keyid", "pubkey",
    );
    assert.equal(proof.file.name, "photo.jpg");
  });

  it("createUnsignedProof populates all required fields", () => {
    const proof = createUnsignedProof("test.txt", 512, "b".repeat(64), "kid", "pk");
    assert.equal(proof.version, "1.0.0");
    assert.equal(proof.file.size, 512);
    assert.equal(proof.file.algorithm, "sha256");
    assert.equal(typeof proof.createdAt, "string");
    assert.ok(proof.createdAt.endsWith("Z"));
  });

  it("getSigningPayload is deterministic", () => {
    const proof = createUnsignedProof("x.txt", 10, "c".repeat(64), "k", "p");
    const a = getSigningPayload(proof);
    const b = getSigningPayload(proof);
    assert.ok(a.equals(b));
  });

  it("parseProof accepts valid proof JSON", () => {
    const { publicKey } = generateKeyPairSync("ed25519");
    const pem = publicKey.export({ type: "spki", format: "pem" }) as string;
    const der = publicKey.export({ type: "spki", format: "der" });
    const keyId = hashBuffer(der);

    const proof = {
      version: "1.0.0",
      file: { name: "test.txt", size: 100, algorithm: "sha256", hash: "a".repeat(64) },
      signer: { keyId, publicKey: pem },
      createdAt: new Date().toISOString(),
      signature: Buffer.from("test-sig-bytes-here-pad").toString("base64"),
    };

    const parsed = parseProof(JSON.stringify(proof));
    assert.equal(parsed.version, "1.0.0");
    assert.equal(parsed.file.name, "test.txt");
  });

  it("parseProof accepts uppercase hex hash for interop", () => {
    const { publicKey } = generateKeyPairSync("ed25519");
    const pem = publicKey.export({ type: "spki", format: "pem" }) as string;
    const der = publicKey.export({ type: "spki", format: "der" });
    const keyId = hashBuffer(der);

    const proof = {
      version: "1.0.0",
      file: { name: "test.txt", size: 100, algorithm: "sha256", hash: "A".repeat(64) },
      signer: { keyId, publicKey: pem },
      createdAt: new Date().toISOString(),
      signature: Buffer.from("test-sig-bytes-here-pad").toString("base64"),
    };

    const parsed = parseProof(JSON.stringify(proof));
    assert.equal(parsed.file.hash, "A".repeat(64));
  });

  it("parseProof rejects invalid JSON", () => {
    assert.throws(() => parseProof("not json"), /Invalid JSON/);
  });

  it("parseProof rejects unsupported version", () => {
    const { publicKey } = generateKeyPairSync("ed25519");
    const pem = publicKey.export({ type: "spki", format: "pem" }) as string;
    const proof = {
      version: "2.0.0",
      file: { name: "t.txt", size: 1, algorithm: "sha256", hash: "a".repeat(64) },
      signer: { keyId: "k", publicKey: pem },
      createdAt: "2026-01-01T00:00:00.000Z",
      signature: Buffer.from("sig").toString("base64"),
    };
    assert.throws(() => parseProof(JSON.stringify(proof)), /Unsupported proof version: 2\.0\.0/);
  });

  it("parseProof rejects missing fields", () => {
    assert.throws(() => parseProof(JSON.stringify({})), /version/);
  });

  it("parseProof rejects invalid hash format", () => {
    const { publicKey } = generateKeyPairSync("ed25519");
    const pem = publicKey.export({ type: "spki", format: "pem" }) as string;
    const proof = {
      version: "1.0.0",
      file: { name: "t.txt", size: 1, algorithm: "sha256", hash: "short" },
      signer: { keyId: "k", publicKey: pem },
      createdAt: "2026-01-01T00:00:00.000Z",
      signature: Buffer.from("s").toString("base64"),
    };
    assert.throws(() => parseProof(JSON.stringify(proof)), /file\.hash/);
  });

  it("parseProof rejects non-integer file size", () => {
    const { publicKey } = generateKeyPairSync("ed25519");
    const pem = publicKey.export({ type: "spki", format: "pem" }) as string;
    const proof = {
      version: "1.0.0",
      file: { name: "t.txt", size: 1.5, algorithm: "sha256", hash: "a".repeat(64) },
      signer: { keyId: "k", publicKey: pem },
      createdAt: "2026-01-01T00:00:00.000Z",
      signature: Buffer.from("s").toString("base64"),
    };
    assert.throws(() => parseProof(JSON.stringify(proof)), /file\.size/);
  });

  it("parseProof rejects invalid PEM", () => {
    const proof = {
      version: "1.0.0",
      file: { name: "t.txt", size: 1, algorithm: "sha256", hash: "a".repeat(64) },
      signer: { keyId: "k", publicKey: "-----BEGIN PUBLIC KEY-----\ngarbage\n-----END PUBLIC KEY-----" },
      createdAt: "2026-01-01T00:00:00.000Z",
      signature: Buffer.from("s").toString("base64"),
    };
    assert.throws(() => parseProof(JSON.stringify(proof)), /Malformed public key/);
  });
});

// ─── keystore ───

describe("keystore module", () => {
  let tempDir: string;

  before(() => { tempDir = makeTempDir(); });
  after(() => { rmSync(tempDir, { recursive: true, force: true }); });

  it("generateKeyPair returns valid Ed25519 keys", () => {
    const { keyPair } = generateKeyPair();
    assert.equal(keyPair.publicKey.asymmetricKeyType, "ed25519");
    assert.equal(keyPair.privateKey.asymmetricKeyType, "ed25519");
  });

  it("computeKeyId returns 64-char hex string", () => {
    const { keyPair } = generateKeyPair();
    const keyId = computeKeyId(keyPair.publicKey);
    assert.equal(keyId.length, 64);
    assert.match(keyId, /^[0-9a-f]{64}$/);
  });

  it("computeKeyId is deterministic for same key", () => {
    const { keyPair } = generateKeyPair();
    assert.equal(computeKeyId(keyPair.publicKey), computeKeyId(keyPair.publicKey));
  });

  it("saveKeyPair + loadKeyPair round-trips correctly", () => {
    const dir = makeTempDir();
    try {
      const { keyPair, identity } = generateKeyPair();
      saveKeyPair(keyPair, identity, dir);
      const loaded = loadKeyPair(dir);
      assert.equal(loaded.identity.keyId, identity.keyId);
      assert.equal(computeKeyId(loaded.keyPair.publicKey), identity.keyId);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("saveKeyPair sets private key mode to 0o600", () => {
    const dir = makeTempDir();
    try {
      const { keyPair, identity } = generateKeyPair();
      saveKeyPair(keyPair, identity, dir);
      const mode = statSync(join(dir, "keys", "private.pem")).mode & 0o777;
      assert.equal(mode, 0o600);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("ensureKeyPair is idempotent", () => {
    const dir = makeTempDir();
    try {
      const first = ensureKeyPair(dir);
      const second = ensureKeyPair(dir);
      assert.equal(first.identity.keyId, second.identity.keyId);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("no leftover .tmp files after saveKeyPair", () => {
    const dir = makeTempDir();
    try {
      const { keyPair, identity } = generateKeyPair();
      saveKeyPair(keyPair, identity, dir);
      assert.ok(!existsSync(join(dir, "keys", "private.pem.tmp")));
      assert.ok(!existsSync(join(dir, "keys", "public.pem.tmp")));
      assert.ok(!existsSync(join(dir, "identity.json.tmp")));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("loadKeyPair throws when keystore does not exist", () => {
    assert.throws(
      () => loadKeyPair(join(tempDir, "nonexistent")),
      /No keystore found/,
    );
  });

  it("loadKeyPair throws on corrupted identity.json", () => {
    const dir = makeTempDir();
    try {
      const { keyPair, identity } = generateKeyPair();
      saveKeyPair(keyPair, identity, dir);
      // Corrupt the identity file
      writeFileSync(join(dir, "identity.json"), JSON.stringify({}));
      assert.throws(() => loadKeyPair(dir), /Corrupted identity file/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ─── sign ───

describe("sign module", () => {
  let tempDir: string;
  let keystoreDir: string;
  let origHome: string | undefined;

  before(() => {
    tempDir = makeTempDir();
    keystoreDir = makeTempDir();
    origHome = process.env.HOME;
    ensureKeyPair(keystoreDir);
    process.env.HOME = keystoreDir;
  });

  after(() => {
    process.env.HOME = origHome;
    rmSync(tempDir, { recursive: true, force: true });
    rmSync(keystoreDir, { recursive: true, force: true });
  });

  it("signBuffer produces a valid ProofRecord with all fields", () => {
    // signBuffer calls ensureKeyPair() which uses default dir (HOME/.originproof)
    // We need a keystore at the default location for this test
    const defaultDir = join(keystoreDir, ".originproof");
    ensureKeyPair(defaultDir);
    const origHome = process.env.HOME;
    process.env.HOME = keystoreDir;
    try {
      const content = Buffer.from("test content for signing");
      const { proof } = signBuffer("test.txt", content);
      assert.equal(proof.version, "1.0.0");
      assert.equal(proof.file.name, "test.txt");
      assert.equal(proof.file.size, content.length);
      assert.equal(proof.file.algorithm, "sha256");
      assert.ok(proof.file.hash);
      assert.ok(proof.signer.keyId);
      assert.ok(proof.signer.publicKey);
      assert.ok(proof.signature);
      assert.ok(proof.createdAt);
    } finally {
      process.env.HOME = origHome;
    }
  });

  it("signFile creates .oproof sidecar at expected path", async () => {
    const defaultDir = join(keystoreDir, ".originproof");
    ensureKeyPair(defaultDir);
    const origHome = process.env.HOME;
    process.env.HOME = keystoreDir;
    try {
      const filePath = join(tempDir, "doc.txt");
      writeFileSync(filePath, "document contents");
      const { outputPath } = await signFile(filePath);
      assert.equal(outputPath, filePath + ".oproof");
      assert.ok(existsSync(outputPath));
      const proofJson = readFileSync(outputPath, "utf8");
      const proof = JSON.parse(proofJson);
      assert.equal(proof.file.name, "doc.txt");
    } finally {
      process.env.HOME = origHome;
    }
  });
});

// ─── verify ───

describe("verify module", () => {
  let tempDir: string;
  let keystoreDir: string;
  let origHome: string | undefined;

  before(() => {
    tempDir = makeTempDir();
    keystoreDir = makeTempDir();
    const defaultDir = join(keystoreDir, ".originproof");
    ensureKeyPair(defaultDir);
    origHome = process.env.HOME;
    process.env.HOME = keystoreDir;
  });

  after(() => {
    process.env.HOME = origHome;
    rmSync(tempDir, { recursive: true, force: true });
    rmSync(keystoreDir, { recursive: true, force: true });
  });

  it("full round-trip: signBuffer then verifyBuffer returns VERIFIED", () => {
    const content = Buffer.from("authentic content");
    const { proof } = signBuffer("file.txt", content);
    const result = verifyBuffer(content, JSON.stringify(proof));
    assert.equal(result.status, VerifyStatus.VERIFIED);
  });

  it("tampered file returns HASH_MISMATCH", () => {
    const original = Buffer.from("original");
    const { proof } = signBuffer("file.txt", original);
    const tampered = Buffer.from("tampered");
    const result = verifyBuffer(tampered, JSON.stringify(proof));
    assert.equal(result.status, VerifyStatus.HASH_MISMATCH);
  });

  it("corrupted signature returns INVALID_SIGNATURE", () => {
    const content = Buffer.from("content");
    const { proof } = signBuffer("file.txt", content);
    // Flip a byte in the signature
    const sigBytes = Buffer.from(proof.signature, "base64");
    sigBytes[0] = sigBytes[0] ^ 0xff;
    const corrupted = { ...proof, signature: sigBytes.toString("base64") };
    const result = verifyBuffer(content, JSON.stringify(corrupted));
    assert.equal(result.status, VerifyStatus.INVALID_SIGNATURE);
  });

  it("key substitution returns INVALID_SIGNATURE", () => {
    const content = Buffer.from("content");
    const { proof } = signBuffer("file.txt", content);
    // Replace public key with a different key
    const { publicKey } = generateKeyPairSync("ed25519");
    const otherPem = publicKey.export({ type: "spki", format: "pem" }) as string;
    const substituted = {
      ...proof,
      signer: { ...proof.signer, publicKey: otherPem },
    };
    const result = verifyBuffer(content, JSON.stringify(substituted));
    assert.equal(result.status, VerifyStatus.INVALID_SIGNATURE);
  });

  it("invalid JSON returns MALFORMED_PROOF", () => {
    const content = Buffer.from("content");
    const result = verifyBuffer(content, "not json");
    assert.equal(result.status, VerifyStatus.MALFORMED_PROOF);
  });

  it("valid JSON with missing fields returns MALFORMED_PROOF", () => {
    const content = Buffer.from("content");
    const result = verifyBuffer(content, JSON.stringify({ version: "1.0.0" }));
    assert.equal(result.status, VerifyStatus.MALFORMED_PROOF);
  });

  it("file round-trip: signFile then verifyFile returns VERIFIED", async () => {
    const filePath = join(tempDir, "roundtrip.txt");
    writeFileSync(filePath, "round-trip content");
    await signFile(filePath);
    const result = await verifyFile(filePath);
    assert.equal(result.status, VerifyStatus.VERIFIED);
  });

  it("verifyFile returns MALFORMED_PROOF when proof file is missing", async () => {
    const filePath = join(tempDir, "no-proof.txt");
    writeFileSync(filePath, "no proof here");
    const result = await verifyFile(filePath);
    assert.equal(result.status, VerifyStatus.MALFORMED_PROOF);
    assert.match(result.message, /not found/);
  });

  it("verifyFile returns HASH_MISMATCH when file is modified after signing", async () => {
    const filePath = join(tempDir, "will-change.txt");
    writeFileSync(filePath, "before");
    await signFile(filePath);
    writeFileSync(filePath, "after");
    const result = await verifyFile(filePath);
    assert.equal(result.status, VerifyStatus.HASH_MISMATCH);
  });

  it("insertion-order invariance: proof with reordered keys verifies same payload", () => {
    const content = Buffer.from("payload test");
    const { proof } = signBuffer("file.txt", content);

    // Reconstruct proof with reversed key order
    const reordered = JSON.parse(JSON.stringify(proof));
    const temp = reordered.file;
    delete reordered.file;
    const temp2 = reordered.version;
    delete reordered.version;
    reordered.file = temp;
    reordered.version = temp2;

    // Despite different insertion order, verification should still pass
    const result = verifyBuffer(content, JSON.stringify(reordered));
    assert.equal(result.status, VerifyStatus.VERIFIED);
  });

  it("extra fields in proof JSON do not cause false INVALID_SIGNATURE", () => {
    const content = Buffer.from("extra fields test");
    const { proof } = signBuffer("file.txt", content);

    // Add extra fields that weren't part of the original signing
    const augmented = JSON.parse(JSON.stringify(proof));
    augmented.note = "created by tool X";
    augmented.metadata = { tool: "test", version: 2 };

    const result = verifyBuffer(content, JSON.stringify(augmented));
    assert.equal(result.status, VerifyStatus.VERIFIED,
      "Extra fields in proof should be stripped, not pollute the signing payload");
  });
});
