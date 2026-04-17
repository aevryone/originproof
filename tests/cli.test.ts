import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ensureKeyPair } from "../src/keystore.js";

// When compiled, this file runs from dist/tests/ — CLI is at dist/src/cli.js
const CLI = join(import.meta.dirname, "..", "src", "cli.js");

function run(
  args: string[],
  env?: Record<string, string>,
): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  return new Promise((resolve) => {
    execFile("node", [CLI, ...args], { env: { ...process.env, ...env } }, (err, stdout, stderr) => {
      // execFile sets err.code to the numeric exit code when the process exits non-zero
      const exitCode = err ? (err as unknown as { code: number }).code : 0;
      resolve({
        stdout: stdout.toString(),
        stderr: stderr.toString(),
        exitCode: typeof exitCode === "number" ? exitCode : 1,
      });
    });
  });
}

describe("CLI", () => {
  let tempDir: string;
  let keystoreDir: string;
  let origHome: string | undefined;

  before(() => {
    tempDir = mkdtempSync(join(tmpdir(), "oproof-cli-test-"));
    keystoreDir = mkdtempSync(join(tmpdir(), "oproof-cli-keystore-"));
    origHome = process.env.HOME;
    const defaultDir = join(keystoreDir, ".originproof");
    ensureKeyPair(defaultDir);
  });

  after(() => {
    process.env.HOME = origHome;
    rmSync(tempDir, { recursive: true, force: true });
    rmSync(keystoreDir, { recursive: true, force: true });
  });

  it("init prints keyId and keystore path", async () => {
    const { stdout, exitCode } = await run(["init"], { HOME: keystoreDir });
    assert.equal(exitCode, 0);
    assert.match(stdout, /Key ID:/);
    assert.match(stdout, /Keystore:/);
    assert.match(stdout, /Algorithm:/);
  });

  it("init is idempotent — second run prints same keyId", async () => {
    const first = await run(["init"], { HOME: keystoreDir });
    const second = await run(["init"], { HOME: keystoreDir });
    const keyIdLine1 = first.stdout.split("\n").find((l: string) => l.startsWith("Key ID:"));
    const keyIdLine2 = second.stdout.split("\n").find((l: string) => l.startsWith("Key ID:"));
    assert.equal(keyIdLine1, keyIdLine2);
  });

  it("sign creates .oproof and prints proof path", async () => {
    const filePath = join(tempDir, "cli-test.txt");
    writeFileSync(filePath, "cli test content");
    const { stdout, exitCode } = await run(["sign", filePath], { HOME: keystoreDir });
    assert.equal(exitCode, 0);
    assert.match(stdout, /Signed:/);
    assert.match(stdout, /Proof:/);
    assert.match(stdout, /\.oproof/);
  });

  it("sign exits 1 for nonexistent file", async () => {
    const { stderr, exitCode } = await run(["sign", join(tempDir, "nonexistent.txt")], { HOME: keystoreDir });
    assert.equal(exitCode, 1);
    assert.match(stderr, /Error:/);
  });

  it("verify exits 0 for valid proof", async () => {
    const filePath = join(tempDir, "cli-verify.txt");
    writeFileSync(filePath, "verify me");
    await run(["sign", filePath], { HOME: keystoreDir });
    const { stdout, exitCode } = await run(["verify", filePath], { HOME: keystoreDir });
    assert.equal(exitCode, 0);
    assert.match(stdout, /VERIFIED/);
  });

  it("verify exits 2 for tampered file", async () => {
    const filePath = join(tempDir, "cli-tamper.txt");
    writeFileSync(filePath, "original");
    await run(["sign", filePath], { HOME: keystoreDir });
    writeFileSync(filePath, "tampered");
    const { stdout, exitCode } = await run(["verify", filePath], { HOME: keystoreDir });
    assert.equal(exitCode, 2);
    assert.match(stdout, /HASH_MISMATCH/);
  });

  it("verify exits 4 for missing proof file", async () => {
    const filePath = join(tempDir, "cli-no-proof.txt");
    writeFileSync(filePath, "no proof");
    const { stdout, exitCode } = await run(["verify", filePath], { HOME: keystoreDir });
    assert.equal(exitCode, 4);
    assert.match(stdout, /MALFORMED_PROOF/);
  });

  it("--version prints version string", async () => {
    const { stdout, exitCode } = await run(["--version"]);
    assert.equal(exitCode, 0);
    assert.match(stdout, /0\.1\.0/);
  });

  it("--help prints usage", async () => {
    const { stdout, exitCode } = await run(["--help"]);
    assert.equal(exitCode, 0);
    assert.match(stdout, /init/);
    assert.match(stdout, /sign/);
    assert.match(stdout, /verify/);
  });
});
