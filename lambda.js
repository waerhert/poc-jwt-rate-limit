const express = require("express");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const cors = require("cors");

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = "poc-shared-secret-between-backend-and-lambda";
const BACKEND_URL = "http://localhost:3201";

const POW_CHALLENGE_SECRET = "poc-challenge-signing-secret";
const POW_DIFFICULTY = 18; // leading zero bits
const POW_CHALLENGE_TTL_MS = 60000; // 60 seconds to solve

// GET /queue/challenge - edge generates a signed challenge
app.get("/queue/challenge", (req, res) => {
  const nonce = crypto.randomBytes(16).toString("hex");
  const now = Date.now();

  const challenge = {
    nonce,
    difficulty: POW_DIFFICULTY,
    validFrom: now,
    validUntil: now + POW_CHALLENGE_TTL_MS,
  };

  // Sign the challenge so we can verify it wasn't tampered with
  const signature = crypto
    .createHmac("sha256", POW_CHALLENGE_SECRET)
    .update(JSON.stringify(challenge))
    .digest("hex");

  console.log(`[lambda] Issued challenge nonce=${nonce.slice(0, 8)}... difficulty=${POW_DIFFICULTY}`);
  res.json({ ...challenge, signature });
});

// POST /queue/enter - validate PoW at edge, then forward to backend
app.post("/queue/enter", async (req, res) => {
  const { challenge, proof, publicKey, t_now } = req.body;

  if (!challenge || !proof || !publicKey || !t_now) {
    return res.status(400).json({ error: "Missing commitment fields" });
  }

  // Step 1: Verify challenge signature (was it issued by us?)
  const { signature: challengeSig, ...challengeData } = challenge;
  const expectedSig = crypto
    .createHmac("sha256", POW_CHALLENGE_SECRET)
    .update(JSON.stringify(challengeData))
    .digest("hex");

  if (challengeSig !== expectedSig) {
    console.log("[lambda] BLOCKED: challenge signature mismatch (tampered)");
    return res.status(403).json({ error: "Invalid challenge signature" });
  }

  // Step 2: Check time window
  if (t_now < challenge.validFrom) {
    console.log("[lambda] BLOCKED: t_now before challenge validFrom");
    return res.status(403).json({ error: "Commitment timestamp before challenge window" });
  }
  if (Date.now() > challenge.validUntil) {
    console.log("[lambda] BLOCKED: challenge expired");
    return res.status(403).json({ error: "Challenge expired" });
  }

  // Step 3: Recompute hash and verify
  const pubKeyStr = JSON.stringify(publicKey);
  const preimage = `${challenge.nonce}|${pubKeyStr}|${t_now}|${proof.clientNonce}`;
  const computedHash = crypto.createHash("sha256").update(preimage).digest("hex");

  if (computedHash !== proof.hash) {
    console.log("[lambda] BLOCKED: proof hash mismatch");
    return res.status(403).json({ error: "Proof hash does not match" });
  }

  // Step 4: Check difficulty (leading zero bits)
  const hashBits = BigInt("0x" + computedHash);
  const leadingZeros = 256 - hashBits.toString(2).length;
  if (leadingZeros < challenge.difficulty) {
    console.log(`[lambda] BLOCKED: insufficient difficulty (${leadingZeros} < ${challenge.difficulty})`);
    return res.status(403).json({ error: "Insufficient proof of work difficulty" });
  }

  console.log(`[lambda] PoW valid! ${leadingZeros} leading zero bits, nonce=${proof.clientNonce}, forwarding to backend`);

  // Step 5: Forward to backend
  try {
    const response = await fetch(`${BACKEND_URL}/queue/enter`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(req.body),
    });
    const data = await response.json();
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
