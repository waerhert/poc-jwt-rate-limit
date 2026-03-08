const express = require("express");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const app = express();
app.use(express.json());

// Shared secret between backend and lambda (in production, use asymmetric keys)
const JWT_SECRET = "poc-shared-secret-between-backend-and-lambda";

// Queue state (in-memory for POC)
const queueState = new Map();

// Poll interval config
const POLL_DELAY_MS = 10000;
const WINDOW_SIZE_MS = 3000;

function generateChallenge() {
  return crypto.randomBytes(16).toString("hex");
}

function createQueueJWT(publicKeyJwk, challenge, ticketId) {
  const nowMs = Date.now();

  return jwt.sign(
    {
      ticketId,
      publicKey: publicKeyJwk,
      challenge,
      queueStatus: "waiting",
      issuedAtMs: nowMs,
      earliest: nowMs + POLL_DELAY_MS - WINDOW_SIZE_MS / 2,
      latest: nowMs + POLL_DELAY_MS + WINDOW_SIZE_MS / 2,
    },
    JWT_SECRET,
    { expiresIn: "5m" }
  );
}

// POST /queue/enter
app.post("/queue/enter", (req, res) => {
  const { publicKey } = req.body;

  if (!publicKey) {
    return res.status(400).json({ error: "publicKey required" });
  }

  const ticketId = crypto.randomUUID();
  const challenge = generateChallenge();

  queueState.set(ticketId, {
    publicKey,
    failures: 0,
  });

  const token = createQueueJWT(publicKey, challenge, ticketId);

  console.log(`[backend] New queue entry: ticket=${ticketId}`);

  res.json({ token });
});

// POST /queue/poll
app.post("/queue/poll", (req, res) => {
  const { token, solution, signature } = req.body;

  // Verify JWT (lambda already verified, but backend double-checks)
  let payload;
  try {
    payload = jwt.verify(token, JWT_SECRET);
  } catch (err) {
    return res.status(401).json({ error: "Invalid token" });
  }

  const state = queueState.get(payload.ticketId);
  if (!state) {
    return res.status(404).json({ error: "Unknown ticket" });
  }

  // Validate challenge solution (for POC: solution must equal the challenge)
  if (solution !== payload.challenge) {
    state.failures++;
    console.log(`[backend] Bad solution for ticket=${payload.ticketId} failures=${state.failures}`);
    return res.status(400).json({ error: "Invalid challenge solution" });
  }

  const newChallenge = generateChallenge();
  const newToken = createQueueJWT(
    payload.publicKey,
    newChallenge,
    payload.ticketId
  );

  console.log(`[backend] Poll OK: ticket=${payload.ticketId}`);

  res.json({ token: newToken });
});

const PORT = 3201;
app.listen(PORT, () => {
  console.log(`[backend] Queue backend running on http://localhost:${PORT}`);
});
