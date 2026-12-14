import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import { server as wisp } from "@mercuryworkshop/wisp-js/server";

const PORT = Number(process.env.PORT || 8080);
const TOKEN_SECRET = process.env.QUILT_SECRET || "quilt-device-auth-v1-secret-9f2c7b1e";
const ADMIN_KEY = process.env.QUILT_ADMIN_KEY || "QUILT-ADMIN-2026";
const STATE_FILE = "./auth-state.json";
const CHAT_FILE = "./chat-state.json";

// Optional permanent cloud persistence across Render free-tier restarts (Upstash Redis REST)
const UPSTASH_URL = String(process.env.UPSTASH_REDIS_REST_URL || "").trim().replace(/\/$/, "");
const UPSTASH_TOKEN = String(process.env.UPSTASH_REDIS_REST_TOKEN || "").trim();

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
  const state = { invites: {}, claimed: {}, revoked: [], unlimited: [], bannedDevices: {}, shutdown: false, shutdownAt: null };
  for (const [k, v] of Object.entries(DEFAULT_INVITES)) {
    state.invites[k.trim().toUpperCase()] = String(v).trim();
  }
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
      if (saved.bannedDevices && typeof saved.bannedDevices === "object") state.bannedDevices = saved.bannedDevices;
      if (typeof saved.shutdown === "boolean") state.shutdown = saved.shutdown;
      if (saved.shutdownAt) state.shutdownAt = saved.shutdownAt;
    }
  } catch {}
  return state;
}

const authState = loadState();

async function upstashCmd(args) {
  if (!UPSTASH_URL || !UPSTASH_TOKEN) return null;
  try {
    const res = await fetch(UPSTASH_URL, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${UPSTASH_TOKEN}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(args)
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

function saveState() {
  try {
    fs.writeFileSync(STATE_FILE, JSON.stringify(authState, null, 2), "utf8");
  } catch {}
  upstashCmd(["SET", "quilt_auth_state_v1", JSON.stringify(authState)]);
}

async function hydrateAuthFromCloud() {
  const json = await upstashCmd(["GET", "quilt_auth_state_v1"]);
  if (!json?.result) return;
  try {
    const saved = typeof json.result === "string" ? JSON.parse(json.result) : json.result;
    if (saved.invites) Object.assign(authState.invites, saved.invites);
    if (saved.claimed) Object.assign(authState.claimed, saved.claimed);
    if (Array.isArray(saved.revoked)) authState.revoked = [...new Set([...authState.revoked, ...saved.revoked])];
    if (Array.isArray(saved.unlimited)) authState.unlimited = [...new Set([...authState.unlimited, ...saved.unlimited])];
    if (saved.bannedDevices && typeof saved.bannedDevices === "object") Object.assign(authState.bannedDevices, saved.bannedDevices);
    if (typeof saved.shutdown === "boolean") authState.shutdown = saved.shutdown;
    if (saved.shutdownAt) authState.shutdownAt = saved.shutdownAt;
    // Re-apply DEFAULT_INVITES so built-in codes always exist
    for (const [k, v] of Object.entries(DEFAULT_INVITES)) {
      if (!authState.invites[k]) authState.invites[k] = v;
    }
    console.log("Hydrated auth state from Upstash Redis.");
  } catch {}
}
hydrateAuthFromCloud();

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

function isDeviceBanned(deviceId) {
  const id = String(deviceId || "").trim().toLowerCase();
  if (!id) return false;
  return Boolean(authState.bannedDevices && authState.bannedDevices[id]);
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

function authFromHeadersOrQuery(req, url, body = null) {
  const token = String(
    req.headers["x-quilt-token"] ||
    url.searchParams.get("token") ||
    body?.token ||
    ""
  ).trim();
  const deviceId = String(
    req.headers["x-quilt-device"] ||
    url.searchParams.get("deviceId") ||
    body?.deviceId ||
    ""
  ).trim();
  if (authState.shutdown) return null;
  const data = verifyToken(token);
  if (!data || !data.deviceId || data.deviceId !== deviceId) return null;
  if (isDeviceBanned(data.deviceId)) return null;
  if (isRevoked(data.name, data.deviceId, data.code)) return null;
  return data;
}

// --- Quilt Chat State & Real-Time SSE Broker ---
function loadChatState() {
  const base = {
    general: [],      // [{ id, from, text, ts }]
    dms: {},          // threadKey ("User A||User B" sorted) -> [{ id, from, to, text, ts }]
    requests: {}      // threadKey -> { id, from, to, status: "pending"|"accepted"|"declined", createdAt, updatedAt }
  };
  try {
    if (fs.existsSync(CHAT_FILE)) {
      const saved = JSON.parse(fs.readFileSync(CHAT_FILE, "utf8"));
      if (Array.isArray(saved.general)) base.general = saved.general;
      if (saved.dms && typeof saved.dms === "object") base.dms = saved.dms;
      if (saved.requests && typeof saved.requests === "object") base.requests = saved.requests;
    }
  } catch {}
  return base;
}

const chatState = loadChatState();

async function persistChatToCloud() {
  await upstashCmd(["SET", "quilt_chat_state_v1", JSON.stringify(chatState)]);
}

async function hydrateChatFromCloud() {
  const json = await upstashCmd(["GET", "quilt_chat_state_v1"]);
  if (!json?.result) return;
  try {
    const parsed = typeof json.result === "string" ? JSON.parse(json.result) : json.result;
    if (Array.isArray(parsed.general)) chatState.general = parsed.general;
    if (parsed.dms) chatState.dms = parsed.dms;
    if (parsed.requests) chatState.requests = parsed.requests;
    console.log("Hydrated chat state from Upstash Redis.");
  } catch {}
}
hydrateChatFromCloud();

function saveChatState() {
  try {
    fs.writeFileSync(CHAT_FILE, JSON.stringify(chatState, null, 2), "utf8");
  } catch {}
  persistChatToCloud();
}

function dmKey(a, b) {
  return [String(a).trim(), String(b).trim()].sort((x, y) => x.localeCompare(y)).join("||");
}

function getAllUsers() {
  const names = new Set();
  for (const [code, name] of Object.entries(authState.invites)) {
    if (!isRevoked(name, "", code)) names.add(name);
  }
  return [...names].sort((a, b) => a.localeCompare(b));
}

// Active SSE connections: Set of { name, res }
const sseClients = new Set();

function getOnlineUsers() {
  const online = new Set();
  for (const c of sseClients) online.add(c.name);
  return [...online];
}

function pushSse(client, eventName, payload) {
  try {
    client.res.write(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`);
  } catch {}
}

function broadcastEvent(eventName, payload, targetNames = null) {
  for (const client of sseClients) {
    if (!targetNames || targetNames.includes(client.name)) {
      pushSse(client, eventName, payload);
    }
  }
}

function buildUserChatSnapshot(me) {
  const users = getAllUsers();
  const online = getOnlineUsers();
  const myRequests = [];
  const myDms = {};
  for (const [key, reqObj] of Object.entries(chatState.requests)) {
    if (reqObj.from === me || reqObj.to === me) {
      myRequests.push({ ...reqObj, threadKey: key });
    }
  }
  for (const [key, msgs] of Object.entries(chatState.dms)) {
    const [u1, u2] = key.split("||");
    if (u1 === me || u2 === me) {
      myDms[key] = msgs;
    }
  }
  return {
    me,
    users,
    online,
    general: chatState.general.slice(-200),
    dms: myDms,
    requests: myRequests
  };
}

function sendJson(res, status, obj) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Admin-Key, X-Quilt-Token, X-Quilt-Device",
    "Cache-Control": "no-store"
  });
  res.end(JSON.stringify(obj));
}

function readJsonBody(req) {
  return new Promise((resolve) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
      if (raw.length > 65536) req.destroy();
    });
    req.on("end", () => {
      try { resolve(raw ? JSON.parse(raw) : {}); }
      catch { resolve({}); }
    });
    req.on("error", () => resolve({}));
  });
}

// Keep SSE connections alive through Render proxy
setInterval(() => {
  for (const client of sseClients) {
    try { client.res.write(": ping\n\n"); } catch {}
  }
}, 20000);

const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, X-Admin-Key, X-Quilt-Token, X-Quilt-Device"
    });
    res.end();
    return;
  }

  const url = new URL(req.url ?? "/", "http://localhost");
  const pathname = url.pathname;

  // 0. Public site status & emergency admin restore
  if (pathname === "/auth/status" && req.method === "GET") {
    return sendJson(res, 200, { shutdown: Boolean(authState.shutdown) });
  }

  if (pathname === "/auth/restore" && req.method === "POST") {
    const body = await readJsonBody(req);
    const key = String(req.headers["x-admin-key"] || body.adminKey || body.code || "").trim();
    if (key !== ADMIN_KEY) {
      return sendJson(res, 401, { ok: false, error: "Invalid admin code." });
    }
    authState.shutdown = false;
    authState.shutdownAt = null;
    saveState();
    return sendJson(res, 200, { ok: true, shutdown: false });
  }

  // 1. Claim a one-time invite code on a device
  if (pathname === "/auth/claim" && req.method === "POST") {
    if (authState.shutdown) {
      return sendJson(res, 503, { allowed: false, shutdown: true, error: "This page failed to load." });
    }
    const body = await readJsonBody(req);
    const code = String(body.code || "").trim().toUpperCase();
    const deviceId = String(body.deviceId || "").trim();

    if (!code || !deviceId || deviceId.length < 8) {
      return sendJson(res, 400, { allowed: false, error: "Please enter a valid invite code." });
    }
    if (isDeviceBanned(deviceId)) {
      return sendJson(res, 403, { allowed: false, banned: true, error: "This device has been permanently banned." });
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
    if (authState.shutdown) {
      return sendJson(res, 503, { allowed: false, shutdown: true, error: "This page failed to load." });
    }
    const body = await readJsonBody(req);
    const token = String(body.token || "").trim();
    const deviceId = String(body.deviceId || "").trim();
    if (isDeviceBanned(deviceId)) {
      return sendJson(res, 403, { allowed: false, banned: true, error: "This device has been permanently banned." });
    }
    const data = verifyToken(token);

    if (!data || !data.deviceId || data.deviceId !== deviceId) {
      return sendJson(res, 403, { allowed: false, error: "Device session invalid. Enter your invite code." });
    }
    if (isDeviceBanned(data.deviceId)) {
      return sendJson(res, 403, { allowed: false, banned: true, error: "This device has been permanently banned." });
    }
    if (isRevoked(data.name, data.deviceId, data.code)) {
      return sendJson(res, 403, { allowed: false, error: "Access revoked for this device." });
    }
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
        unlimited: unlimitedList,
        bannedDevices: authState.bannedDevices || {},
        shutdown: Boolean(authState.shutdown)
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
      broadcastEvent("presence", { users: getAllUsers(), online: getOnlineUsers() });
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
    if (pathname === "/auth/admin/ban-device" && req.method === "POST") {
      const body = await readJsonBody(req);
      const deviceId = String(body.deviceId || "").trim();
      if (!deviceId) return sendJson(res, 400, { error: "Device ID required" });
      const key = deviceId.toLowerCase();
      if (!authState.bannedDevices) authState.bannedDevices = {};
      authState.bannedDevices[key] = {
        deviceId,
        name: String(body.name || "").trim(),
        code: String(body.code || "").trim().toUpperCase(),
        reason: String(body.reason || "Permabanned by admin").trim(),
        bannedAt: new Date().toISOString()
      };
      saveState();
      for (const client of [...sseClients]) {
        if (String(client.deviceId || "").toLowerCase() === key) {
          pushSse(client, "banned", { deviceId, error: "This device has been permanently banned." });
          try { client.res.end(); } catch {}
          sseClients.delete(client);
        }
      }
      broadcastEvent("presence", { users: getAllUsers(), online: getOnlineUsers() });
      return sendJson(res, 200, { banned: true, deviceId });
    }
    if (pathname === "/auth/admin/unban-device" && req.method === "POST") {
      const body = await readJsonBody(req);
      const deviceId = String(body.deviceId || "").trim().toLowerCase();
      if (!deviceId) return sendJson(res, 400, { error: "Device ID required" });
      if (authState.bannedDevices) delete authState.bannedDevices[deviceId];
      saveState();
      return sendJson(res, 200, { unbanned: true, deviceId });
    }
    if (pathname === "/auth/admin/shutdown" && req.method === "POST") {
      authState.shutdown = true;
      authState.shutdownAt = new Date().toISOString();
      saveState();
      for (const client of [...sseClients]) {
        pushSse(client, "shutdown", { shutdown: true });
        try { client.res.end(); } catch {}
        sseClients.delete(client);
      }
      return sendJson(res, 200, { ok: true, shutdown: true });
    }
    if (pathname === "/auth/admin/restore" && req.method === "POST") {
      authState.shutdown = false;
      authState.shutdownAt = null;
      saveState();
      return sendJson(res, 200, { ok: true, shutdown: false });
    }
  }

  // 4. Quilt Chat Real-Time Endpoints
  if (pathname === "/chat/stream" && req.method === "GET") {
    if (authState.shutdown) return sendJson(res, 503, { shutdown: true, error: "This page failed to load." });
    const user = authFromHeadersOrQuery(req, url);
    if (!user) return sendJson(res, 401, { error: "Unauthorized" });

    res.writeHead(200, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      "Connection": "keep-alive",
      "Access-Control-Allow-Origin": "*",
      "X-Accel-Buffering": "no"
    });
    res.flushHeaders?.();

    const client = { name: user.name, deviceId: user.deviceId, res };
    sseClients.add(client);
    pushSse(client, "snapshot", buildUserChatSnapshot(user.name));
    broadcastEvent("presence", { users: getAllUsers(), online: getOnlineUsers() });

    req.on("close", () => {
      sseClients.delete(client);
      broadcastEvent("presence", { users: getAllUsers(), online: getOnlineUsers() });
    });
    return;
  }

  if (pathname === "/chat/state" && req.method === "GET") {
    const user = authFromHeadersOrQuery(req, url);
    if (!user) return sendJson(res, 401, { error: "Unauthorized" });
    return sendJson(res, 200, buildUserChatSnapshot(user.name));
  }

  if (pathname === "/chat/send" && req.method === "POST") {
    const body = await readJsonBody(req);
    const user = authFromHeadersOrQuery(req, url, body);
    if (!user) return sendJson(res, 401, { error: "Unauthorized" });

    const text = String(body.text || "").trim().slice(0, 1500);
    const to = String(body.to || "general").trim();
    if (!text) return sendJson(res, 400, { error: "Message cannot be empty." });

    const msg = {
      id: "m_" + crypto.randomBytes(6).toString("hex"),
      from: user.name,
      to,
      text,
      ts: Date.now()
    };

    if (to === "general") {
      chatState.general.push(msg);
      if (chatState.general.length > 500) chatState.general.splice(0, chatState.general.length - 500);
      saveChatState();
      broadcastEvent("message", { channel: "general", message: msg });
      return sendJson(res, 200, { ok: true, channel: "general", message: msg });
    }

    // Direct Message — verify recipient exists
    const allUsers = getAllUsers();
    if (!allUsers.includes(to) || to === user.name) {
      return sendJson(res, 400, { error: "Invalid recipient." });
    }
    const key = dmKey(user.name, to);
    let reqObj = chatState.requests[key];

    if (!reqObj || reqObj.status === "declined") {
      // First message automatically creates a pending Message Request!
      reqObj = {
        id: "r_" + crypto.randomBytes(5).toString("hex"),
        from: user.name,
        to,
        status: "pending",
        createdAt: Date.now(),
        updatedAt: Date.now()
      };
      chatState.requests[key] = reqObj;
    }

    if (!Array.isArray(chatState.dms[key])) chatState.dms[key] = [];
    chatState.dms[key].push(msg);
    if (chatState.dms[key].length > 300) chatState.dms[key].splice(0, chatState.dms[key].length - 300);
    saveChatState();

    broadcastEvent("dm", { threadKey: key, message: msg, request: { ...reqObj, threadKey: key } }, [user.name, to]);
    return sendJson(res, 200, { ok: true, threadKey: key, message: msg, request: { ...reqObj, threadKey: key } });
  }

  if (pathname === "/chat/request/respond" && req.method === "POST") {
    const body = await readJsonBody(req);
    const user = authFromHeadersOrQuery(req, url, body);
    if (!user) return sendJson(res, 401, { error: "Unauthorized" });

    const fromUser = String(body.from || "").trim();
    const action = String(body.action || "").trim().toLowerCase();
    if (!fromUser || !["accept", "decline"].includes(action)) {
      return sendJson(res, 400, { error: "Invalid request response." });
    }
    const key = dmKey(user.name, fromUser);
    const reqObj = chatState.requests[key];
    if (!reqObj || reqObj.to !== user.name) {
      return sendJson(res, 404, { error: "Message request not found." });
    }

    reqObj.status = action === "accept" ? "accepted" : "declined";
    reqObj.updatedAt = Date.now();
    if (action === "decline") {
      delete chatState.dms[key];
    }
    saveChatState();

    broadcastEvent("request_update", { threadKey: key, request: { ...reqObj, threadKey: key } }, [reqObj.from, reqObj.to]);
    return sendJson(res, 200, { ok: true, threadKey: key, request: { ...reqObj, threadKey: key } });
  }

  res.writeHead(200, {
    "Content-Type": "text/plain; charset=utf-8",
    "Access-Control-Allow-Origin": "*"
  });
  res.end(`quilt-wisp online | storage: ${UPSTASH_URL && UPSTASH_TOKEN ? "upstash-redis" : "local-ephemeral"}`);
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
