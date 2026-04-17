import { Command } from "commander";
import { resolve } from "node:path";
import { join } from "node:path";
import { homedir } from "node:os";
import { ensureKeyPair } from "./keystore.js";
import { signFile } from "./sign.js";
import { verifyFile } from "./verify.js";
import { VerifyStatus } from "./types.js";

const program = new Command();

program
  .name("originproof")
  .description("Cryptographic file provenance — sign and verify file origins")
  .version("0.1.0");

program
  .command("init")
  .description("Generate a signing keypair (idempotent)")
  .action(() => {
    try {
      const { identity } = ensureKeyPair();
      console.log(`Keystore: ${join(homedir(), ".originproof")}`);
      console.log(`Key ID:   ${identity.keyId}`);
      console.log(`Algorithm: ${identity.algorithm}`);
      console.log(`Created:  ${identity.createdAt}`);
    } catch (err: unknown) {
      console.error(`Error: ${(err as Error).message}`);
      process.exit(1);
    }
  });

program
  .command("sign")
  .description("Sign a file and create a .oproof sidecar")
  .argument("<file>", "path to the file to sign")
  .action(async (file: string) => {
    try {
      const { proof, outputPath } = await signFile(resolve(file));
      console.log(`Signed: ${proof.file.name}`);
      console.log(`Proof:  ${outputPath}`);
      console.log(`Hash:   ${proof.file.hash}`);
      console.log(`Key ID: ${proof.signer.keyId}`);
    } catch (err: unknown) {
      console.error(`Error: ${(err as Error).message}`);
      process.exit(1);
    }
  });

program
  .command("verify")
  .description("Verify a file against its .oproof sidecar")
  .argument("<file>", "path to the file to verify")
  .argument("[proof]", "path to the .oproof file (defaults to <file>.oproof)")
  .action(async (file: string, proof?: string) => {
    try {
      const result = await verifyFile(resolve(file), proof ? resolve(proof) : undefined);
      const isTTY = process.stdout.isTTY && !process.env.NO_COLOR;

      const colors: Record<VerifyStatus, string> = {
        [VerifyStatus.VERIFIED]: "\x1b[32m",
        [VerifyStatus.HASH_MISMATCH]: "\x1b[31m",
        [VerifyStatus.INVALID_SIGNATURE]: "\x1b[31m",
        [VerifyStatus.MALFORMED_PROOF]: "\x1b[33m",
      };
      const reset = "\x1b[0m";

      const prefix = isTTY ? colors[result.status] : "";
      const suffix = isTTY ? reset : "";

      console.log(`${prefix}${result.status}${suffix}: ${result.message}`);

      const exitCodes: Record<VerifyStatus, number> = {
        [VerifyStatus.VERIFIED]: 0,
        [VerifyStatus.HASH_MISMATCH]: 2,
        [VerifyStatus.INVALID_SIGNATURE]: 3,
        [VerifyStatus.MALFORMED_PROOF]: 4,
      };
      process.exit(exitCodes[result.status]);
    } catch (err: unknown) {
      console.error(`Error: ${(err as Error).message}`);
      process.exit(1);
    }
  });

program.parse();
