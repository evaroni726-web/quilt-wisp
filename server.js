import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import { server as wisp } from "@mercuryworkshop/wisp-js/server";

const PORT = Number(process.env.PORT || 8080);
const TOKEN_SECRET = process.env.QUILT_SECRET || "quilt-device-auth-v1-secret-9f2c7b1e";
const ADMIN_KEY = process.env.QUILT_ADMIN_KEY || "QUILT-ADMIN-2026";
const STATE_FILE = "./auth-state.json";

// Default one-time invite codes (each code can only be claimed by ONE device).
// You can also add more via Render Env Var: QUILT_INVITES="CODE1=Name One,CODE2=Name Two"
// And revoke any user or device via Render Env Var: QUILT_REVOKED="Austin Kishmarton,dev_123"
const DEFAULT_INVITES = {
  "EVAN-8421": "Evan Hoffman",
  "MATTHEW-3917": "Matthew Thomson",
  "STELLA-6204": "Stella Cavanaugh",
  "AUSTIN-5183": "Austin Kishmarton",
  "ROMAN-2946": "Roman Voitovych",
  "CARTER-6815": "Carter Brady",
  "JOSHUA-9374": "Joshua Fernando",
  "IAN-4629": "Ian Dotson",
  "QUILT-DEV-7402": "Quilt Tester"
};

// Reusable multi-device codes (not locked to one device — for testing).
// Optional Render Env Var: QUILT_UNLIMITED="CODE1,CODE2"
const DEFAULT_UNLIMITED = ["QUILT-DEV-7402"];
function isUnlimitedCode(code) {
  const set = new Set([...DEFAULT_UNLIMITED, ...(authState?.unlimited || [])].map((c) => c.trim().toUpperCase()));
  const envUnl = String(process.env.QUILT_UNLIMITED || "").trim();
  if (envUnl) {
    for (const part of envUnl.split(/[,;\n]+/)) {
      if (part.trim()) set.add(part.trim().toUpperCase());
    }
  }
  return set.has(String(code || "").trim().toUpperCase());
}

function loadState() {
  const state = { invites: {}, claimed: {}, revoked: [], unlimited: [] };
  for (const [k, v] of Object.entries(DEFAULT_INVITES)) {
    state.invites[k.trim().toUpperCase()] = String(v).trim();
  }
  // Merge optional QUILT_INVITES env var ("CODE=Name,CODE2=Name2")
  const envInvites = String(process.env.QUILT_INVITES || "").trim();
  if (envInvites) {
    for (const part of envInvites.split(/[,;\n]+/)) {
      const idx = part.indexOf("=");
      if (idx > 0) {
        const code = part.slice(0, idx).trim().toUpperCase();
        const name = part.slice(idx + 1).trim();
        if (code && name) state.invites[code] = name;
      }
    }
  }
  try {
    if (fs.existsSync(STATE_FILE)) {
      const saved = JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
      if (saved.invites) Object.assign(state.invites, saved.invites);
      if (saved.claimed) Object.assign(state.claimed, saved.claimed);
      if (Array.isArray(saved.revoked)) state.revoked = saved.revoked;
      if (Array.isArray(saved.unlimited)) state.unlimited = saved.unlimited;
    }
  } catch {}
  return state;
}

const authState = loadState();

function saveState() {
  try {
    fs.writeFileSync(STATE_FILE, JSON.stringify(authState, null, 2), "utf8");
  } catch {}
}

function getRevokedSet() {
  const set = new Set(authState.revoked.map((x) => String(x).trim().toLowerCase()));
  const envRev = String(process.env.QUILT_REVOKED || "").trim();
  if (envRev) {
    for (const item of envRev.split(/[,;\n]+/)) {
      if (item.trim()) set.add(item.trim().toLowerCase());
    }
  }
  return set;
}

function isRevoked(name, deviceId, code) {
  const rev = getRevokedSet();
  return (
    rev.has(String(name || "").trim().toLowerCase()) ||
    rev.has(String(deviceId || "").trim().toLowerCase()) ||
    rev.has(String(code || "").trim().toLowerCase())
  );
}

function signToken(payloadObj) {
  const payload = Buffer.from(JSON.stringify(payloadObj), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (typeof token !== "string" || !token.includes(".")) return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;
  const expected = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    return JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

function sendJson(res, status, obj) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Admin-Key",
    "Cache-Control": "no-store"
  });
  res.end(JSON.stringify(obj));
}

function readJsonBody(req) {
  return new Promise((resolve) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
      if (raw.length > 32768) req.destroy();
    });
    req.on("end", () => {
      try { resolve(raw ? JSON.parse(raw) : {}); }
      catch { resolve({}); }
    });
    req.on("error", () => resolve({}));
  });
}

const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, X-Admin-Key"
    });
    res.end();
    return;
  }

  const url = new URL(req.url ?? "/", "http://localhost");
  const pathname = url.pathname;

  // 1. Claim a one-time invite code on a device
  if (pathname === "/auth/claim" && req.method === "POST") {
    const body = await readJsonBody(req);
    const code = String(body.code || "").trim().toUpperCase();
    const deviceId = String(body.deviceId || "").trim();

    if (!code || !deviceId || deviceId.length < 8) {
      return sendJson(res, 400, { allowed: false, error: "Please enter a valid invite code." });
    }
    const userName = authState.invites[code];
    if (!userName) {
      return sendJson(res, 403, { allowed: false, error: "Invalid invite code." });
    }
    if (isRevoked(userName, deviceId, code)) {
      return sendJson(res, 403, { allowed: false, error: "This invite code has been revoked." });
    }

    if (!isUnlimitedCode(code)) {
      const existing = authState.claimed[code];
      if (existing && existing.deviceId !== deviceId) {
        return sendJson(res, 403, {
          allowed: false,
          error: "This invite code has already been used on another device."
        });
      }

      authState.claimed[code] = {
        deviceId,
        name: userName,
        claimedAt: existing?.claimedAt || new Date().toISOString()
      };
      saveState();
    }

    const token = signToken({ code, name: userName, deviceId, iat: Date.now() });
    return sendJson(res, 200, { allowed: true, name: userName, token });
  }

  // 2. Verify an already-claimed device token
  if (pathname === "/auth/verify" && req.method === "POST") {
    const body = await readJsonBody(req);
    const token = String(body.token || "").trim();
    const deviceId = String(body.deviceId || "").trim();
    const data = verifyToken(token);

    if (!data || !data.deviceId || data.deviceId !== deviceId) {
      return sendJson(res, 403, { allowed: false, error: "Device session invalid. Enter your invite code." });
    }
    if (isRevoked(data.name, data.deviceId, data.code)) {
      return sendJson(res, 403, { allowed: false, error: "Access revoked for this device." });
    }
    // Re-record claim in memory after a cold restart
    if (!authState.claimed[data.code]) {
      authState.claimed[data.code] = { deviceId: data.deviceId, name: data.name, claimedAt: new Date().toISOString() };
    }
    return sendJson(res, 200, { allowed: true, name: data.name });
  }

  // 3. Admin endpoints (requires X-Admin-Key header)
  if (pathname.startsWith("/auth/admin/")) {
    const key = String(req.headers["x-admin-key"] || "").trim();
    if (key !== ADMIN_KEY) return sendJson(res, 401, { error: "Unauthorized" });

    if (pathname === "/auth/admin/list" && req.method === "GET") {
      const unlimitedList = [...new Set([...DEFAULT_UNLIMITED, ...(authState.unlimited || [])])];
      return sendJson(res, 200, {
        invites: authState.invites,
        claimed: authState.claimed,
        revoked: [...getRevokedSet()],
        unlimited: unlimitedList
      });
    }
    if (pathname === "/auth/admin/create" && req.method === "POST") {
      const body = await readJsonBody(req);
      const name = String(body.name || "").trim();
      if (!name) return sendJson(res, 400, { error: "Name required" });
      const prefix = name.split(/\s+/)[0].replace(/[^A-Za-z0-9]/g, "").toUpperCase().slice(0, 8) || "QUILT";
      const code = String(body.code || `${prefix}-${crypto.randomInt(1000, 9999)}`).trim().toUpperCase();
      authState.invites[code] = name;
      delete authState.claimed[code];
      if (body.unlimited && !authState.unlimited.includes(code)) authState.unlimited.push(code);
      saveState();
      return sendJson(res, 200, { created: true, code, name, unlimited: Boolean(body.unlimited) });
    }
    if (pathname === "/auth/admin/reset" && req.method === "POST") {
      const body = await readJsonBody(req);
      const code = String(body.code || "").trim().toUpperCase();
      if (!code || !authState.invites[code]) return sendJson(res, 400, { error: "Code not found" });
      delete authState.claimed[code];
      saveState();
      return sendJson(res, 200, { reset: true, code });
    }
    if (pathname === "/auth/admin/revoke" && req.method === "POST") {
      const body = await readJsonBody(req);
      const target = String(body.target || "").trim();
      if (!target) return sendJson(res, 400, { error: "Target name, code, or deviceId required" });
      if (!authState.revoked.includes(target)) authState.revoked.push(target);
      saveState();
      return sendJson(res, 200, { revoked: true, target });
    }
    if (pathname === "/auth/admin/unrevoke" && req.method === "POST") {
      const body = await readJsonBody(req);
      const target = String(body.target || "").trim().toLowerCase();
      authState.revoked = authState.revoked.filter((x) => String(x).trim().toLowerCase() !== target);
      saveState();
      return sendJson(res, 200, { unrevoked: true, target });
    }
  }

  res.writeHead(200, {
    "Content-Type": "text/plain; charset=utf-8",
    "Access-Control-Allow-Origin": "*"
  });
  res.end("quilt-wisp online");
});

server.on("upgrade", (req, socket, head) => {
  try {
    const pathname = new URL(req.url ?? "/", "http://localhost").pathname;
    if (pathname === "/wisp" || pathname === "/wisp/") {
      req.url = "/wisp/";
      wisp.routeRequest(req, socket, head);
      return;
    }
  } catch {}
  socket.destroy();
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`quilt-wisp listening on port ${PORT}`);
});
