const LAMBDA_URL = "http://localhost:3200";

let keyPair = null;
let publicKeyJwk = null;
let currentToken = null;
let currentPayload = null;
let pollTimer = null;

// --- Crypto helpers ---

async function generateKeypair() {
  keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  publicKeyJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  log("Generated ECDSA P-256 keypair");
}

async function signPayload(solution, token) {
  const signedData = JSON.stringify({
    solution,
    jwtHash: await sha256(token),
  });

  const signatureBuffer = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    keyPair.privateKey,
    new TextEncoder().encode(signedData)
  );

  return btoa(String.fromCharCode(...new Uint8Array(signatureBuffer)));
}

async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

// --- Proof of Work ---

async function solvePoW(challenge, pubKeyStr) {
  const { nonce, difficulty } = challenge;
  const t_now = Date.now();
  const prefix = `${nonce}|${pubKeyStr}|${t_now}|`;

  const powStatus = document.getElementById("pow-status");
  const powProgress = document.getElementById("pow-progress");
  const powHashViz = document.getElementById("pow-hash-viz");
  const powSection = document.getElementById("pow-section");
  powSection.style.display = "block";
  powStatus.textContent = "Mining...";
  powProgress.style.width = "0%";

  let clientNonce = 0;
  let hash = "";
  let found = false;
  const startTime = performance.now();

  // Work in batches to keep UI responsive
  const BATCH_SIZE = 5000;

  while (!found) {
    for (let i = 0; i < BATCH_SIZE; i++) {
      const preimage = prefix + clientNonce;
      hash = await sha256fast(preimage);

      const leadingZeros = countLeadingZeroBits(hash);
      if (leadingZeros >= difficulty) {
        found = true;
        break;
      }
      clientNonce++;
    }

    // Update UI between batches
    const elapsed = ((performance.now() - startTime) / 1000).toFixed(1);
    const rate = Math.round(clientNonce / (performance.now() - startTime) * 1000);
    powStatus.textContent = `Mining... ${clientNonce.toLocaleString()} hashes, ${elapsed}s, ${rate.toLocaleString()} H/s`;
    renderHashViz(hash, difficulty, powHashViz);

    // Yield to browser
    await new Promise(r => setTimeout(r, 0));
  }

  const elapsed = ((performance.now() - startTime) / 1000).toFixed(2);
  const rate = Math.round(clientNonce / (performance.now() - startTime) * 1000);

  powStatus.textContent = `Solved! ${clientNonce.toLocaleString()} hashes in ${elapsed}s (${rate.toLocaleString()} H/s)`;
  powStatus.classList.add("solved");
  powProgress.style.width = "100%";
  powProgress.classList.add("solved");
  renderHashViz(hash, difficulty, powHashViz);

  log(`PoW solved: nonce=${clientNonce}, ${elapsed}s, ${rate} H/s`);

  return { clientNonce: String(clientNonce), hash, t_now };
}

// Fast SHA-256 using subtle crypto with reusable encoder
const encoder = new TextEncoder();
async function sha256fast(str) {
  const buf = await crypto.subtle.digest("SHA-256", encoder.encode(str));
  const bytes = new Uint8Array(buf);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function countLeadingZeroBits(hexHash) {
  for (let i = 0; i < hexHash.length; i++) {
    const nibble = parseInt(hexHash[i], 16);
    if (nibble === 0) continue;
    // Count leading zeros in this nibble (4 bits)
    return i * 4 + Math.clz32(nibble) - 28;
  }
  return hexHash.length * 4;
}

function renderHashViz(hash, difficulty, container) {
  const requiredHexChars = Math.ceil(difficulty / 4);
  let html = "";
  for (let i = 0; i < hash.length; i++) {
    const isZeroZone = i < requiredHexChars;
    const isZero = hash[i] === "0";
    if (isZeroZone && isZero) {
      html += `<span class="hz-good">${hash[i]}</span>`;
    } else if (isZeroZone && !isZero) {
      html += `<span class="hz-bad">${hash[i]}</span>`;
    } else if (i === requiredHexChars) {
      html += `<span class="hz-rest">${hash.slice(i)}</span>`;
      break;
    }
  }
  container.innerHTML = html;
}

// --- API calls ---

async function enterQueue() {
  // Step 1: Fetch challenge
  log("Fetching challenge from edge...");
  const challengeRes = await fetch(`${LAMBDA_URL}/queue/challenge`);
  const challenge = await challengeRes.json();
  log(`Challenge received: difficulty=${challenge.difficulty}, nonce=${challenge.nonce.slice(0, 8)}...`);

  // Step 2: Generate keypair
  await generateKeypair();

  // Step 3: Compute PoW
  const pubKeyStr = JSON.stringify(publicKeyJwk);
  const { clientNonce, hash, t_now } = await solvePoW(challenge, pubKeyStr);

  // Step 4: Send commitment
  log("Submitting commitment to queue/enter...");
  const res = await fetch(`${LAMBDA_URL}/queue/enter`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      challenge,
      proof: { clientNonce, hash },
      publicKey: publicKeyJwk,
      t_now,
    }),
  });

  const data = await res.json();
  if (!res.ok) {
    log(`Enter queue failed: ${data.error}`, "error");
    document.getElementById("enter-btn").disabled = false;
    return;
  }

  currentToken = data.token;
  currentPayload = parseJwt(currentToken);

  log("Entered queue successfully!");
  showTokenInfo();
  schedulePoll();
}

async function poll() {
  if (!currentToken || !currentPayload) return;

  const solution = currentPayload.challenge;
  const signature = await signPayload(solution, currentToken);

  log(`Sending poll with solution=${solution.slice(0, 8)}...`);

  const res = await fetch(`${LAMBDA_URL}/queue/poll`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: currentToken, solution, signature }),
  });

  const data = await res.json();

  if (!res.ok) {
    log(`Poll rejected: ${data.error}${data.detail ? " (" + data.detail + ")" : ""}`, "error");
    return;
  }

  currentToken = data.token;
  currentPayload = parseJwt(currentToken);

  log(`Poll OK! Status: ${currentPayload.queueStatus}`);
  showTokenInfo();
  schedulePoll();
}

async function beNaughty() {
  if (!currentToken || !currentPayload) {
    log("Enter the queue first!", "error");
    return;
  }

  log("Being naughty: polling immediately (outside timing window)...", "warn");

  const solution = currentPayload.challenge;
  const signature = await signPayload(solution, currentToken);

  const res = await fetch(`${LAMBDA_URL}/queue/poll`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: currentToken, solution, signature }),
  });

  const data = await res.json();
  log(`Response: ${data.error}${data.detail ? " (" + data.detail + ")" : ""}`, res.ok ? "info" : "error");
}

// --- UI helpers ---

function parseJwt(token) {
  return JSON.parse(atob(token.split(".")[1]));
}

function showTokenInfo() {
  const el = document.getElementById("token-info");
  const p = currentPayload;

  el.innerHTML = `<pre>${JSON.stringify(p, null, 2)}</pre>`;

  document.getElementById("queue-actions").style.display = "block";
  updateTimelineZones();
}

let countdownInterval = null;
let timelineStart = 0;
let timelineEnd = 0;

function updateTimelineZones() {
  if (!currentPayload) return;

  const { issuedAtMs, earliest, latest } = currentPayload;
  const padding = (latest - earliest) * 0.5;
  timelineStart = issuedAtMs;
  timelineEnd = latest + padding;

  const total = timelineEnd - timelineStart;
  const earlyPct = ((earliest - timelineStart) / total) * 100;
  const greenPct = ((latest - earliest) / total) * 100;

  document.getElementById("zone-early").style.width = earlyPct + "%";
  document.getElementById("zone-green").style.left = earlyPct + "%";
  document.getElementById("zone-green").style.width = greenPct + "%";
  document.getElementById("zone-late").style.left = (earlyPct + greenPct) + "%";
  document.getElementById("zone-late").style.width = (100 - earlyPct - greenPct) + "%";

  const fmt = (ms) => new Date(ms).toLocaleTimeString();
  document.getElementById("tl-start").textContent = fmt(issuedAtMs);
  document.getElementById("tl-earliest").textContent = fmt(earliest);
  document.getElementById("tl-latest").textContent = fmt(latest);
  document.getElementById("tl-end").textContent = fmt(timelineEnd);
}

function updateNeedle() {
  if (!currentPayload) return;

  const now = Date.now();
  const total = timelineEnd - timelineStart;
  const pct = Math.min(100, Math.max(0, ((now - timelineStart) / total) * 100));

  const needle = document.getElementById("timeline-needle");
  needle.style.left = pct + "%";

  const { earliest, latest } = currentPayload;
  needle.classList.remove("in-green", "in-red");
  if (now >= earliest && now <= latest) {
    needle.classList.add("in-green");
  } else {
    needle.classList.add("in-red");
  }
}

function schedulePoll() {
  if (pollTimer) clearTimeout(pollTimer);
  if (countdownInterval) clearInterval(countdownInterval);

  const target = currentPayload.earliest + (currentPayload.latest - currentPayload.earliest) / 2;
  const delay = target - Date.now();

  log(`Next poll in ${Math.round(delay / 1000)}s (window: ${new Date(currentPayload.earliest).toLocaleTimeString()} - ${new Date(currentPayload.latest).toLocaleTimeString()})`);

  const timerEl = document.getElementById("timer");

  countdownInterval = setInterval(() => {
    const remaining = target - Date.now();
    if (remaining <= 0) {
      timerEl.textContent = "Polling now...";
      clearInterval(countdownInterval);
    } else {
      timerEl.textContent = `Next poll in ${(remaining / 1000).toFixed(1)}s`;
    }
    updateNeedle();
  }, 100);

  pollTimer = setTimeout(() => {
    clearInterval(countdownInterval);
    poll();
  }, Math.max(0, delay));
}

function log(msg, level = "info") {
  const logEl = document.getElementById("log");
  const entry = document.createElement("div");
  entry.className = `log-${level}`;
  entry.textContent = `[${new Date().toLocaleTimeString()}] ${msg}`;
  logEl.prepend(entry);
}
