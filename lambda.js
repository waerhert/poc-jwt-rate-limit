const express = require("express");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const cors = require("cors");

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = "poc-shared-secret-between-backend-and-lambda";
const BACKEND_URL = "http://localhost:3201";

// POST /queue/enter - forward to backend
app.post("/queue/enter", async (req, res) => {
  try {
    const response = await fetch(`${BACKEND_URL}/queue/enter`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(req.body),
    });
    const data = await response.json();
    console.log("[lambda] Forwarded /queue/enter to backend");
    res.status(response.status).json(data);
  } catch (err) {
    console.error("[lambda] Backend unreachable:", err.message);
    res.status(502).json({ error: "Backend unreachable" });
  }
});

// POST /queue/poll - verify at edge, then forward
app.post("/queue/poll", async (req, res) => {
  const { token, solution, signature } = req.body;

  if (!token || !solution || !signature) {
    return res.status(400).json({ error: "Missing token, solution, or signature" });
  }

  // --- STEP 1: Time window check (the hard wall) ---
  // Decode without verification first to check timing
  let payload;
  try {
    payload = jwt.decode(token);
  } catch {
    return res.status(400).json({ error: "Malformed token" });
  }

  if (!payload || !payload.earliest || !payload.latest) {
    return res.status(400).json({ error: "Token missing timing data" });
  }

  const now = Date.now();
  if (now < payload.earliest || now > payload.latest) {
    const delta = now < payload.earliest
      ? `${payload.earliest - now}ms too early`
      : `${now - payload.latest}ms too late`;
    console.log(`[lambda] BLOCKED: request outside timing window (${delta})`);
    return res.status(403).json({
      error: "Blocked at the edge: request outside timing window",
      detail: delta,
    });
  }

  // --- STEP 2: Verify JWT server signature ---
  try {
    payload = jwt.verify(token, JWT_SECRET);
  } catch (err) {
    console.log("[lambda] BLOCKED: invalid JWT signature");
    return res.status(401).json({ error: "Invalid JWT signature" });
  }

  // --- STEP 3: Verify client signature against public key from JWT ---
  try {
    const publicKeyObj = await crypto.subtle.importKey(
      "jwk",
      payload.publicKey,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );

    const signedData = JSON.stringify({
      solution,
      jwtHash: crypto.createHash("sha256").update(token).digest("hex"),
    });

    const signatureBuffer = Buffer.from(signature, "base64");
    const dataBuffer = Buffer.from(signedData);

    const valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKeyObj,
      signatureBuffer,
      dataBuffer
    );

    if (!valid) {
      console.log("[lambda] BLOCKED: invalid client signature");
      return res.status(403).json({ error: "Invalid client signature" });
    }
  } catch (err) {
    console.error("[lambda] Signature verification error:", err.message);
    return res.status(403).json({ error: "Signature verification failed" });
  }

  console.log("[lambda] All checks passed, forwarding to backend");

  // --- STEP 4: Forward to backend ---
  try {
    const response = await fetch(`${BACKEND_URL}/queue/poll`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token, solution, signature }),
    });
    const data = await response.json();
    res.status(response.status).json(data);
  } catch (err) {
    console.error("[lambda] Backend unreachable:", err.message);
    res.status(502).json({ error: "Backend unreachable" });
  }
});

const PORT = 3200;
app.listen(PORT, () => {
  console.log(`[lambda] Lambda@Edge proxy running on http://localhost:${PORT}`);
});
