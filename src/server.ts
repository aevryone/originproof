import express from "express";
import multer, { MulterError } from "multer";
import rateLimit from "express-rate-limit";
import { resolve } from "node:path";
import { signBuffer } from "./sign.js";
import { verifyBuffer } from "./verify.js";
import { ensureKeyPair } from "./keystore.js";

const app = express();
const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;
const VERSION = "0.1.0";
const CORS_ORIGIN = process.env.CORS_ORIGIN || "";

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 100 * 1024 * 1024 },
});

// Origin check — reject browser requests from any origin other than our own.
// Same-origin policy does NOT block POST multipart from other tabs, so without
// this check, any page in the user's browser could trigger a sign-oracle hit.
// Requests without an Origin header (curl, fetch from Node) are allowed.
const ALLOWED_ORIGINS = new Set([
  `http://localhost:${PORT}`,
  `http://127.0.0.1:${PORT}`,
  ...(CORS_ORIGIN ? [CORS_ORIGIN] : []),
]);
app.use("/api/", (req, res, next) => {
  const origin = req.headers.origin;
  if (origin && !ALLOWED_ORIGINS.has(origin)) {
    res.status(403).json({ error: "Forbidden: origin not allowed" });
    return;
  }
  if (CORS_ORIGIN) {
    res.setHeader("Access-Control-Allow-Origin", CORS_ORIGIN);
    res.setHeader("Access-Control-Allow-Methods", "GET, POST");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    if (req.method === "OPTIONS") {
      res.status(204).end();
      return;
    }
  }
  next();
});

// Request logging
app.use((req, res, next) => {
  const start = Date.now();
  res.on("finish", () => {
    const ms = Date.now() - start;
    console.log(`${req.method} ${req.path} ${res.statusCode} ${ms}ms`);
  });
  next();
});

// Static files from web/ directory
const webDir = resolve(import.meta.dirname, "..", "..", "web");
app.use(express.static(webDir));

// Rate limiting on API routes (100 requests per 15 minutes per IP)
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many requests, try again later" },
});
app.use("/api/", apiLimiter);

// Health check
app.get("/api/health", (_req, res) => {
  res.json({ status: "ok", version: VERSION });
});

// Sign: upload a file, get back a proof
app.post("/api/sign", upload.single("file"), (req, res) => {
  if (!req.file) {
    res.status(400).json({ error: "No file uploaded. Use field name 'file'." });
    return;
  }

  try {
    const { proof } = signBuffer(req.file.originalname, req.file.buffer);
    res.json(proof);
  } catch (err: unknown) {
    res.status(500).json({ error: (err as Error).message });
  }
});

// Verify: upload a file + proof, get back verification result
app.post(
  "/api/verify",
  upload.fields([
    { name: "file", maxCount: 1 },
    { name: "proof", maxCount: 1 },
  ]),
  (req, res) => {
    const files = req.files as Record<string, Express.Multer.File[]> | undefined;

    if (!files?.file?.[0] || !files?.proof?.[0]) {
      res.status(400).json({
        error: "Both 'file' and 'proof' uploads required.",
      });
      return;
    }

    const fileBuffer = files.file[0].buffer;
    const proofJson = files.proof[0].buffer.toString("utf8");

    const result = verifyBuffer(fileBuffer, proofJson);
    res.json(result);
  },
);

// Identity: return current signer info
app.get("/api/identity", (_req, res) => {
  try {
    const { identity } = ensureKeyPair();
    res.json(identity);
  } catch (err: unknown) {
    res.status(500).json({ error: (err as Error).message });
  }
});

// Multer error handling (file too large → 413)
app.use(
  (
    err: Error,
    _req: express.Request,
    res: express.Response,
    next: express.NextFunction,
  ) => {
    if (err instanceof MulterError && err.code === "LIMIT_FILE_SIZE") {
      res.status(413).json({ error: "File exceeds 100 MB limit" });
      return;
    }
    if (err instanceof MulterError) {
      res.status(400).json({ error: err.message });
      return;
    }
    next(err);
  },
);

// Catch-all error handler — returns JSON instead of Express HTML stack trace
app.use(
  (
    err: Error,
    _req: express.Request,
    res: express.Response,
    _next: express.NextFunction,
  ) => {
    console.error(`Unhandled error: ${err.message}`);
    res.status(500).json({ error: "Internal server error" });
  },
);

export { app };

// Only start listening when run directly (not when imported for tests)
const isMain = process.argv[1] && new URL(process.argv[1], "file:").href === import.meta.url;
if (isMain) {
  const server = app.listen(PORT, () => {
    console.log(`ORIGINPROOF v${VERSION} running at http://localhost:${PORT}`);
  });

  server.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EADDRINUSE") {
      console.error(`Error: port ${PORT} is already in use. Set PORT env var to use a different port.`);
      process.exit(1);
    }
    throw err;
  });

  function shutdown() {
    console.log("\nShutting down...");
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 5000).unref();
  }

  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}
