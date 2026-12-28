const express = require("express");
const session = require("express-session");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const QRCode = require("qrcode");
const { spawn } = require("child_process");

const app = express();
const PORT = Number(process.env.PORT || 8080);
const USER = process.env.MANAGER_USER || "admin";
const PASSWORD = process.env.MANAGER_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const CONFIG_DIR = process.env.CONFIG_DIR || "/data";
const DOCKER_BIN = process.env.DOCKER_BIN || "/usr/bin/docker";   // path of docker ON THE HOST (used in the unit files)
const UNIT_PREFIX = process.env.UNIT_PREFIX || "bootstack-";      // units are named <prefix><id>.service / .timer
const UNIT_DIR = process.env.UNIT_DIR || "/etc/systemd/system";
const SCAN_DIRS = (process.env.SCAN_DIRS || "/DATA/.casaos/apps,/DATA/AppData").split(",").map(s => s.trim()).filter(Boolean);

if (!PASSWORD || PASSWORD.includes("CHANGE-THIS")) { console.error("Set MANAGER_PASSWORD to a strong password before starting."); process.exit(1); }
if (SESSION_SECRET.length < 32) { console.error("Set SESSION_SECRET to a random value of at least 32 characters."); process.exit(1); }
fs.mkdirSync(CONFIG_DIR, { recursive: true });
try { fs.accessSync(CONFIG_DIR, fs.constants.W_OK); } catch { console.error(`WARNING: ${CONFIG_DIR} is not writable. Settings and stacks will not be saved.`); }

const SETTINGS_FILE = path.join(CONFIG_DIR, "settings.json");
// Writes a file atomically. The folder is re-created first, because a bind-mounted /data
// can disappear while the container is running (folder deleted or moved on the host).
function writeFileAtomic(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = file + ".tmp";
  try {
    fs.writeFileSync(tmp, text, { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch {}
    throw new Error(`Could not save ${path.basename(file)} in ${path.dirname(file)} (${e.code || e.message}). Check that the ./data folder exists and is mounted to ${CONFIG_DIR}.`);
  }
}
// Last good copy of each file. If the file on disk vanishes or is unreadable, the manager keeps
// using this copy (so Block HTTP, two-factor and saved routes do not silently switch off) and
// writes it back to disk.
const lastGood = new Map();
let storageProblem = "";
function readJsonSafe(file, valid) {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!valid(parsed)) throw new Error("unexpected content");
    lastGood.set(file, parsed);
    storageProblem = "";
    return { value: parsed };
  } catch (e) {
    const missing = e && e.code === "ENOENT";
    const cached = lastGood.get(file);
    if (cached) {
      storageProblem = missing
        ? `${path.basename(file)} is missing from ${path.dirname(file)}. The folder mounted as ${CONFIG_DIR} may have been deleted or moved.`
        : `${path.basename(file)} could not be read (${e.message}).`;
      try { writeFileAtomic(file, JSON.stringify(cached, null, 2)); } catch {}
      return { value: JSON.parse(JSON.stringify(cached)) };
    }
    return { value: null, missing };
  }
}
function readSettings() {
  const r = readJsonSafe(SETTINGS_FILE, v => v && typeof v === "object" && !Array.isArray(v));
  return r.value || {};
}
function writeSettings(settings) {
  writeFileAtomic(SETTINGS_FILE, JSON.stringify(settings, null, 2));
  lastGood.set(SETTINGS_FILE, JSON.parse(JSON.stringify(settings)));
}

function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

// ---- Two-factor authentication (TOTP, RFC 6238) -------------------------
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32Encode(buf) {
  let bits = 0, value = 0, out = "";
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  let bits = 0, value = 0; const out = [];
  for (const ch of String(str).toUpperCase().replace(/[^A-Z2-7]/g, "")) {
    value = (value << 5) | B32.indexOf(ch); bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function hotp(key, counter) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac("sha1", key).update(msg).digest();
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1000000).padStart(6, "0");
}
// Returns the matching time step, or null. Steps at or before lastStep are refused so a code can't be reused.
function verifyTotp(secret, code, lastStep = 0) {
  const clean = String(code || "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(clean)) return null;
  const key = base32Decode(secret);
  const now = Math.floor(Date.now() / 30000);
  for (let d = -1; d <= 1; d++) {
    const step = now + d;
    if (step > lastStep && safeEqual(hotp(key, step), clean)) return step;
  }
  return null;
}
const normRecovery = c => String(c || "").toLowerCase().replace(/[^a-z0-9]/g, "");
const hashRecovery = c => crypto.createHash("sha256").update(normRecovery(c)).digest("hex");
function newRecoveryCodes() {
  return Array.from({ length: 8 }, () => { const h = crypto.randomBytes(5).toString("hex"); return `${h.slice(0, 5)}-${h.slice(5)}`; });
}
const twoFactorConfig = () => { const t = readSettings().twoFactor; return t && typeof t.secret === "string" && t.secret ? t : null; };
// Accepts an authenticator code or an unused recovery code. Saves the used step / consumes the recovery code.
function checkSecondFactor(code) {
  const settings = readSettings();
  const tf = settings.twoFactor;
  if (!tf || !tf.secret) return { ok: false };
  const step = verifyTotp(tf.secret, code, Number(tf.lastStep) || 0);
  if (step !== null) { tf.lastStep = step; writeSettings(settings); return { ok: true }; }
  // A genuine code that was already used (or is for an earlier period) gets a clearer message.
  const reused = verifyTotp(tf.secret, code, 0) !== null;
  const hash = hashRecovery(code);
  if (normRecovery(code).length >= 8 && Array.isArray(tf.recovery)) {
    const i = tf.recovery.findIndex(h => safeEqual(h, hash));
    if (i !== -1) { tf.recovery.splice(i, 1); writeSettings(settings); return { ok: true, recovery: true, left: tf.recovery.length }; }
  }
  return { ok: false, reused };
}
const REUSED_MSG = "That code was already used. Wait for your app to show the next code, then try again.";

// Simple in-memory brake on repeated failed sign-ins (per client address).
const failMap = new Map();
const FAIL_LIMIT = 8, FAIL_WINDOW = 15 * 60 * 1000;
function isLocked(req) {
  const e = failMap.get(req.ip);
  if (!e) return false;
  if (Date.now() - e.first > FAIL_WINDOW) { failMap.delete(req.ip); return false; }
  return e.count >= FAIL_LIMIT;
}
function noteFail(req) {
  const e = failMap.get(req.ip);
  if (!e || Date.now() - e.first > FAIL_WINDOW) failMap.set(req.ip, { count: 1, first: Date.now() });
  else e.count++;
}
const LOCKED_MSG = "Too many failed attempts. Please wait a few minutes and try again.";
function requireLogin(req, res, next) {
  if (req.session && req.session.authenticated === true) return next();
  res.status(401).json({ error: "Please sign in again." });
}

app.disable("x-powered-by");

// ---- HTTPS-only mode ----------------------------------------------------
// The manager itself speaks plain HTTP on its container port. HTTPS reaches it through
// a reverse proxy (or Tailscale Serve), which marks each request with X-Forwarded-Proto.
// When "Block HTTP" is switched on in Settings, any request that did not arrive over
// HTTPS is refused. Set ALLOW_HTTP=true to override the setting (lock-out recovery).
const httpsOnlyEnabled = () => readSettings().httpsOnly === true;
const httpsOnlyActive = () => httpsOnlyEnabled() && process.env.ALLOW_HTTP !== "true";
function isHttps(req) {
  if (req.socket && req.socket.encrypted) return true;
  const first = v => String(v || "").split(",")[0].trim().toLowerCase();
  if (first(req.headers["x-forwarded-proto"]) === "https") return true;
  if (first(req.headers["x-forwarded-ssl"]) === "on") return true;
  return /(?:^|[;,\s])proto=https(?:[;,\s]|$)/i.test(String(req.headers["forwarded"] || ""));
}
const HTTP_BLOCKED_MSG = "Plain HTTP is blocked. Open this manager through its HTTPS address.";
const HTTP_BLOCKED_PAGE = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HTTPS required</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0e1623;color:#e8f1fb;font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}main{max-width:460px;margin:24px;padding:28px;border:1px solid #34465d;border-radius:16px;background:#192638}h1{margin:0 0 10px;font-size:20px}p{margin:0;color:#a9b8cb}</style></head><body><main><h1>HTTPS required</h1><p>Plain HTTP access to Boot Stack Manager is turned off. Open it through its HTTPS address instead.</p></main></body></html>`;
app.use((req, res, next) => {
  if (!httpsOnlyActive() || isHttps(req) || req.path === "/api/health") return next();
  res.status(403);
  if (req.path.startsWith("/api/")) return res.json({ error: HTTP_BLOCKED_MSG, httpBlocked: true });
  res.set("Cache-Control", "no-store").type("html").send(HTTP_BLOCKED_PAGE);
});
app.use(express.json({ limit: "16kb" }));
app.use(session({
  name: "bsm.sid",
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.COOKIE_SECURE === "true",
    maxAge: 8 * 60 * 60 * 1000
  }
}));

function startSession(req, res, next, extra = {}) {
  req.session.regenerate(err => {
    if (err) return next(err);
    req.session.authenticated = true;
    req.session.username = USER;
    req.session.save(saveErr => {
      if (saveErr) return next(saveErr);
      res.json({ ok: true, username: USER, ...extra });
    });
  });
}
app.post("/api/login", (req, res, next) => {
  if (isLocked(req)) return res.status(429).json({ error: LOCKED_MSG });
  const username = String(req.body.username || "");
  const password = String(req.body.password || "");
  if (!safeEqual(username, USER) || !safeEqual(password, PASSWORD)) {
    noteFail(req);
    return res.status(401).json({ error: "Incorrect username or password." });
  }
  if (!twoFactorConfig()) { failMap.delete(req.ip); return startSession(req, res, next); }
  // Password is right, but a second step is needed before the session counts as signed in.
  req.session.regenerate(err => {
    if (err) return next(err);
    req.session.pending2fa = Date.now();
    req.session.pendingFails = 0;
    req.session.save(saveErr => {
      if (saveErr) return next(saveErr);
      res.json({ ok: true, twoFactorRequired: true });
    });
  });
});
app.post("/api/login/2fa", (req, res, next) => {
  const started = req.session && req.session.pending2fa;
  if (!started || Date.now() - started > 5 * 60 * 1000) {
    return res.status(401).json({ error: "Your sign-in timed out. Enter your password again.", restart: true });
  }
  if (isLocked(req)) return res.status(429).json({ error: LOCKED_MSG });
  const result = checkSecondFactor(req.body.code);
  if (!result.ok && result.reused) return res.status(401).json({ error: REUSED_MSG });
  if (!result.ok) {
    noteFail(req);
    req.session.pendingFails = (req.session.pendingFails || 0) + 1;
    if (req.session.pendingFails >= 5) {
      return req.session.destroy(() => res.status(401).json({ error: "Too many incorrect codes. Enter your password again.", restart: true }));
    }
    return res.status(401).json({ error: "That code is not correct. Check the code and try again." });
  }
  failMap.delete(req.ip);
  startSession(req, res, next, result.recovery ? { recoveryCodesLeft: result.left } : {});
});
app.get("/api/session", (req, res) => {
  res.json({ authenticated: Boolean(req.session && req.session.authenticated), username: req.session?.username || null });
});
app.post("/api/logout", (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("bsm.sid", { httpOnly: true, sameSite: "strict", secure: process.env.COOKIE_SECURE === "true" });
    res.json({ ok: true });
  });
});

app.use("/api", (req, res, next) => {
  if (req.path === "/login" || req.path === "/login/2fa" || req.path === "/session" || req.path === "/logout" || req.path === "/health") return next();
  requireLogin(req, res, next);
});
app.use(express.static(path.join(__dirname, "public"), {
  index: "index.html",
  setHeaders(res) {
    res.setHeader("Cache-Control", "no-store");
  }
}));

// ---- Host access: run commands in the host's namespaces (needs privileged + pid: host) ----
function host(args, { input = "", timeout = 60000 } = {}) {
  return new Promise(resolve => {
    const p = spawn("nsenter", ["-t", "1", "-m", "-u", "-i", "-n", "-p", "--", ...args], { stdio: ["pipe", "pipe", "pipe"] });
    let out = "", done = false;
    const t = setTimeout(() => { out += "\n[timed out]"; try { p.kill("SIGKILL"); } catch {} }, timeout);
    const end = r => { if (done) return; done = true; clearTimeout(t); resolve(r); };
    p.stdout.on("data", d => out += d);
    p.stderr.on("data", d => out += d);
    p.on("error", e => end({ code: 127, out: e.message }));
    p.on("close", code => end({ code, out: out.trim() }));
    p.stdin.on("error", () => {});
    p.stdin.end(input);
  });
}
async function must(args, opts) {
  const r = await host(args, opts);
  if (r.code !== 0) throw new Error(r.out || `${args[0]} failed (exit ${r.code})`);
  return r.out;
}
const kv = text => Object.fromEntries(String(text).split("\n").filter(l => l.includes("=")).map(l => { const i = l.indexOf("="); return [l.slice(0, i), l.slice(i + 1)]; }));

// ---- Stacks ----------------------------------------------------------------
const STACKS_FILE = path.join(CONFIG_DIR, "stacks.json");
const readStacks = () => (readJsonSafe(STACKS_FILE, v => v && Array.isArray(v.stacks)).value) || { stacks: [] };
function writeStacks(c) { writeFileAtomic(STACKS_FILE, JSON.stringify(c, null, 2)); lastGood.set(STACKS_FILE, JSON.parse(JSON.stringify(c))); }
const ID_RE = /^[a-z0-9][a-z0-9-]{0,40}$/;
const FILE_RE = /^\/[A-Za-z0-9_@+=:,.\/-]{1,300}\.ya?ml$/;
const PROJECT_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/;
const slug = s => String(s).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
const unit = (id, kind) => `${UNIT_PREFIX}${id}.${kind}`;
const unitPath = (id, kind) => `${UNIT_DIR}/${unit(id, kind)}`;
const fmtDelay = s => s === 0 ? "0s" : s % 60 === 0 ? `${s / 60}min` : `${s}s`;

function cleanStack(b) {
  const name = String(b.name || "").trim();
  if (!name || name.length > 60 || /[\x00-\x1f%\\]/.test(name)) throw new Error("Enter a name (up to 60 characters, no % or backslash).");
  const composeFile = String(b.composeFile || "").trim();
  if (!FILE_RE.test(composeFile) || composeFile.includes("..")) throw new Error("Compose file must be an absolute path ending in .yml or .yaml, without spaces.");
  const project = String(b.project || "").trim();
  if (!PROJECT_RE.test(project)) throw new Error("Project name may only contain letters, digits, dot, dash and underscore.");
  const delaySec = Number(b.delaySec);
  if (!Number.isInteger(delaySec) || delaySec < 0 || delaySec > 86400) throw new Error("Delay must be between 0 and 1440 minutes.");
  return { name, composeFile, project, delaySec };
}
const serviceText = s => `# Managed by Boot Stack Manager. Changes made here may be overwritten.
[Unit]
Description=Start ${s.name} stack
After=docker.service network-online.target
Wants=network-online.target
Requires=docker.service

[Service]
Type=oneshot
ExecStart=${DOCKER_BIN} compose -f ${s.composeFile} -p ${s.project} up -d
`;
const timerText = s => `# Managed by Boot Stack Manager. Changes made here may be overwritten.
[Unit]
Description=Start ${s.name} ${fmtDelay(s.delaySec)} after boot

[Timer]
OnBootSec=${s.delaySec}s
Unit=${unit(s.id, "service")}

[Install]
WantedBy=timers.target
`;
// ---- Interval health check --------------------------------------------------
// Every healthMin minutes: if the watched container is not healthy, restart the "restart first"
// containers, wait (up to 3 minutes) for them, then restart the watched container.
const CONTAINER_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
function cleanHealth(b) {
  const healthMin = Number(b.intervalMin);
  if (!Number.isInteger(healthMin) || healthMin < 0 || healthMin > 1440) throw new Error("Interval must be a whole number of minutes from 0 (off) to 1440.");
  if (!healthMin) return { healthMin: 0 };
  const healthContainer = String(b.container || "").trim();
  const healthDeps = [...new Set(String(b.restartFirst || "").split(/[\s,]+/).filter(Boolean))].filter(n => n !== healthContainer);
  if (![healthContainer, ...healthDeps].every(n => CONTAINER_RE.test(n))) throw new Error("Enter valid container names.");
  return { healthMin, healthContainer, healthDeps };
}
function healthScript(s) {   // must not contain double quotes or backslashes (see healthText)
  const main = s.healthContainer, deps = s.healthDeps.join(" ");
  const tpl = "{{if .State.Health}}{{.State.Health.Status}}{{else}}none-{{.State.Status}}{{end}}";
  return [
    `[ $(cut -d. -f1 /proc/uptime) -ge ${s.delaySec + 60} ] || exit 0`,   // leave the boot timer time to work
    `s() { ${DOCKER_BIN} inspect -f '${tpl}' $1; }`,
    `x=$(s ${main}) || exit 1`,
    `case $x in healthy|starting|none-running) exit 0;; esac`,
    `echo ${main} is $x, restarting`,
    ...(deps ? [
      `${DOCKER_BIN} restart ${deps} || exit 1`,
      `i=0`,
      `for d in ${deps}; do until case $(s $d) in healthy|none-running) true;; *) false;; esac || [ $i -ge 36 ]; do sleep 5; i=$((i+1)); done; done`
    ] : []),
    `${DOCKER_BIN} restart ${main}`
  ].join("; ");
}
// systemd expands $ and % itself, so both are doubled.
const healthText = s => `# Managed by Boot Stack Manager. Changes made here may be overwritten.
[Unit]
Description=Health check for ${s.name}
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
TimeoutStartSec=600
ExecStart=/bin/sh -c "${healthScript(s).replace(/\$/g, "$$$$").replace(/%/g, "%%")}"
`;
const healthTimerText = s => `# Managed by Boot Stack Manager. Changes made here may be overwritten.
[Unit]
Description=Check ${s.name} health every ${s.healthMin}min

[Timer]
OnActiveSec=${s.healthMin}min
OnUnitInactiveSec=${s.healthMin}min
AccuracySec=5s
Unit=${unit(s.id, "health.service")}

[Install]
WantedBy=timers.target
`;
// Hold until timer: stop the containers at shutdown, so Docker's "unless-stopped" leaves them off
// until the boot timer runs. No Requires=, so restarting Docker alone does not trigger the stop.
const holdText = s => `# Managed by Boot Stack Manager. Changes made here may be overwritten.
[Unit]
Description=Stop ${s.name} before shutdown
After=docker.service
Wants=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
${serviceText(s).match(/^ExecStart=.*$/m)[0].replace(/^ExecStart=/, "ExecStop=").replace(/ up -d$/, " stop")}
TimeoutStopSec=5min

[Install]
WantedBy=multi-user.target
`;
// Stopping the unit would run "compose stop", so empty it first.
async function removeHoldFile(n) {
  if ((await host(["test", "-f", `${UNIT_DIR}/${n}`])).code !== 0) return;
  await must(["tee", `${UNIT_DIR}/${n}`], { input: "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n\n[Install]\nWantedBy=multi-user.target\n" });
  await must(["systemctl", "daemon-reload"]);
  await host(["systemctl", "disable", "--now", n]);
  await must(["rm", "-f", `${UNIT_DIR}/${n}`]);
  await must(["systemctl", "daemon-reload"]);
}
const removeHold = id => removeHoldFile(unit(id, "hold.service"));
const UNIT_TEXT = { "hold.service": holdText, service: serviceText, timer: timerText, "health.service": healthText, "health.timer": healthTimerText };
async function removeHealth(id) {
  await host(["systemctl", "disable", "--now", unit(id, "health.timer")]);
  await host(["systemctl", "stop", unit(id, "health.service")]);
  await host(["rm", "-f", unitPath(id, "health.service"), unitPath(id, "health.timer")]);
  await host(["systemctl", "daemon-reload"]);
  await host(["systemctl", "reset-failed", unit(id, "health.service")]);
}
async function writeUnits(s, which = ["service", "timer"]) {
  for (const k of which) await must(["tee", unitPath(s.id, k)], { input: UNIT_TEXT[k](s) });
  await must(["systemctl", "daemon-reload"]);
}
function getStack(id) {
  const s = readStacks().stacks.find(x => x.id === id);
  if (!s) throw new Error("Stack not found.");
  return s;
}
async function stackInfo(s) {
  const [t, v, c, f, h, hs] = await Promise.all([
    host(["systemctl", "show", unit(s.id, "timer"), "-p", "LoadState,ActiveState,UnitFileState,LastTriggerUSec"]),
    host(["systemctl", "show", unit(s.id, "service"), "-p", "LoadState,ActiveState,SubState,Result,ExecMainStatus,ExecMainExitTimestamp"]),
    host([DOCKER_BIN, "ps", "-a", "--filter", `label=com.docker.compose.project=${s.project.toLowerCase()}`, "--format", "{{.State}}"]),
    host(["test", "-f", s.composeFile]),
    host(["systemctl", "show", unit(s.id, "health.timer"), "-p", "ActiveState"]),
    host(["systemctl", "show", unit(s.id, "health.service"), "-p", "Result"])
  ]);
  const tm = kv(t.out), sv = kv(v.out);
  const states = c.code === 0 ? c.out.split("\n").filter(Boolean) : [];
  return {
    ...s,
    unitsPresent: tm.LoadState === "loaded" && sv.LoadState === "loaded",
    timerEnabled: /^enabled/.test(tm.UnitFileState || ""),
    timerActive: tm.ActiveState === "active",
    lastTrigger: tm.LastTriggerUSec && tm.LastTriggerUSec !== "n/a" ? tm.LastTriggerUSec : "",
    serviceState: sv.ActiveState || "",
    result: sv.Result || "",
    lastRun: sv.ExecMainExitTimestamp || "",
    fileExists: f.code === 0,
    healthActive: kv(h.out).ActiveState === "active",
    healthFailed: Boolean(s.healthMin) && !["", "success"].includes(kv(hs.out).Result || ""),
    containers: { total: states.length, running: states.filter(x => x === "running").length }
  };
}
const wrap = fn => async (req, res) => { try { res.json({ ok: true, ...(await fn(req, res)) }); } catch (e) { res.status(400).json({ error: e.message }); } };

app.get("/api/status", async (_req, res) => {
  try {
    const v = await host(["systemctl", "--version"], { timeout: 10000 });
    const hostInfo = v.code === 0 ? { ok: true, version: (v.out.split("\n")[0] || "").replace(/^systemd\s*/, "") } : { ok: false, error: `Cannot reach the host: ${v.out}. The container needs "privileged: true" and "pid: host".` };
    const stacks = hostInfo.ok ? await Promise.all(readStacks().stacks.map(stackInfo)) : [];
    res.json({ ok: true, host: hostInfo, stacks, storageProblem });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
app.get("/api/compose-files", wrap(async () => {
  const names = ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"].flatMap((n, i) => (i ? ["-o"] : []).concat(["-name", n]));
  const r = await host(["find", ...SCAN_DIRS, "-maxdepth", "3", "-type", "f", "(", ...names, ")"], { timeout: 20000 });
  const added = new Set(readStacks().stacks.map(s => s.composeFile));
  const files = [...new Set(r.out.split("\n").filter(l => FILE_RE.test(l)))].sort().map(file => {
    const dir = path.basename(path.dirname(file));
    return { file, dir, added: added.has(file) };
  });
  return { files, scanned: SCAN_DIRS };
}));
async function addStack(body, { uniqueId = false } = {}) {
  const s = cleanStack(body);
  const base = slug(s.name);
  if (!ID_RE.test(base)) throw new Error("The name needs at least one letter or digit.");
  const config = readStacks();
  s.id = base;
  // A unit file blocks a name only if this manager did not write it. Ones it did write, for a stack
  // no longer in stacks.json (for example after the data folder changed), are left over and reused.
  const foreignUnit = async id => {
    for (const k of ["service", "timer"]) {
      if ((await host(["test", "-e", unitPath(id, k)])).code !== 0) continue;
      if (!(await host(["cat", unitPath(id, k)])).out.startsWith("# Managed by Boot Stack Manager")) return unit(id, k);
    }
    return "";
  };
  if (uniqueId) for (let n = 2; config.stacks.some(x => x.id === s.id) || await foreignUnit(s.id); n++) {
    if (n > 50) throw new Error("Could not find a free unit name.");
    s.id = `${base.slice(0, 36)}-${n}`;
  }
  if (config.stacks.some(x => x.id === s.id)) throw new Error("A stack with that name already exists.");
  if (config.stacks.some(x => x.composeFile === s.composeFile && x.project === s.project)) throw new Error("That compose file and project are already managed.");
  if ((await host(["test", "-f", s.composeFile])).code !== 0) throw new Error(`Compose file not found on the host: ${s.composeFile}`);
  const taken = await foreignUnit(s.id);
  if (taken) throw new Error(`${taken} already exists on the host and is not managed here. Pick another name.`);
  await removeHealth(s.id);   // drop any left-over health check under this name
  await removeHold(s.id);
  try {
    await host(["systemctl", "disable", "--now", unit(s.id, "timer")]);   // reset a left-over timer
    await writeUnits(s);
    if (body.enableTimer !== false) await must(["systemctl", "enable", unit(s.id, "timer")]);
    if (body.startNow === true) await must(["systemctl", "start", "--no-block", unit(s.id, "service")]);
  } catch (e) {
    await host(["rm", "-f", unitPath(s.id, "service"), unitPath(s.id, "timer")]); await host(["systemctl", "daemon-reload"]);
    throw e;
  }
  config.stacks.push({ ...s, created: new Date().toISOString() });
  writeStacks(config);
  return s;
}
app.post("/api/stacks", wrap(async req => { await addStack(req.body); return {}; }));

// ---- Existing stack detection ----------------------------------------------
// Finds stacks that already start after boot on the host but are not managed here:
//  hand-written systemd units (e.g. owncloud.service + owncloud.timer) that run "docker compose ... up"
//  and have a timer with a boot delay (OnBootSec).
function parseSpan(v) {   // systemd time span ("5min", "1h 30min", "300") -> seconds, or null
  const t = String(v || "").trim();
  if (!t) return null;
  if (/^\d+$/.test(t)) return Math.min(86400, Number(t));
  const U = { us: 1e-6, usec: 1e-6, ms: 1e-3, msec: 1e-3, s: 1, sec: 1, second: 1, seconds: 1, m: 60, min: 60, minute: 60, minutes: 60, h: 3600, hr: 3600, hour: 3600, hours: 3600, d: 86400, day: 86400, days: 86400 };
  const re = /(\d+(?:\.\d+)?)\s*([a-z]*)/g;
  let total = 0, m;
  while ((m = re.exec(t))) { const f = m[2] === "" ? 1 : U[m[2]]; if (f === undefined) return null; total += Number(m[1]) * f; }
  if (t.replace(re, "").trim() !== "") return null;
  return Math.min(86400, Math.round(total));
}
function parseComposeExec(text) {   // ExecStart line of "docker compose -f FILE -p PROJECT ... up" -> { composeFile, project } or null
  const line = String(text).split("\n").map(l => l.trim()).find(l => /^ExecStart=/.test(l));
  if (!line) return null;
  const tok = line.replace(/^ExecStart=[-@+!:]*/, "").split(/\s+/).map(x => x.replace(/^["']|["']$/g, "")).filter(Boolean);
  const ci = tok.findIndex((x, i) => x === "compose" || (i === 0 && /docker-compose$/.test(x)));
  if (ci === -1 || !tok.includes("up")) return null;
  const files = [];
  let project = "";
  for (let i = ci + 1; i < tok.length && tok[i] !== "up"; i++) {
    const t = tok[i];
    if ((t === "-f" || t === "--file") && tok[i + 1]) files.push(tok[++i]);
    else if (t.startsWith("--file=")) files.push(t.slice(7));
    else if ((t === "-p" || t === "--project-name") && tok[i + 1]) project = tok[++i];
    else if (t.startsWith("--project-name=")) project = t.slice(15);
  }
  if (files.length !== 1 || !FILE_RE.test(files[0]) || files[0].includes("..")) return null;
  if (!project) project = path.basename(path.dirname(files[0])).toLowerCase().replace(/[^a-z0-9_-]/g, "");
  if (!PROJECT_RE.test(project)) return null;
  return { composeFile: files[0], project };
}
async function detectExisting() {
  const managed = readStacks().stacks;
  const isManaged = (file, project) => managed.some(m => m.composeFile === file || m.project.toLowerCase() === project.toLowerCase());
  const items = [];
  // 1. hand-written units
  const svc = await host(["find", UNIT_DIR, "-maxdepth", "1", "-type", "f", "-name", "*.service", "-exec", "grep", "-lE", "compose", "{}", "+"], { timeout: 20000 });
  const tim = await host(["find", UNIT_DIR, "-maxdepth", "1", "-type", "f", "-name", "*.timer", "-exec", "grep", "-HE", "^(OnBootSec|OnStartupSec|Unit)=", "{}", "+"], { timeout: 20000 });
  const timers = {};
  for (const l of tim.out.split("\n")) {
    const m = /^(.+\.timer):(OnBootSec|OnStartupSec|Unit)=(.*)$/.exec(l.trim());
    if (!m) continue;
    const name = path.basename(m[1]);
    (timers[name] = timers[name] || {})[m[2]] = m[3].trim();
  }
  const files = svc.out.split("\n").map(l => l.trim()).filter(l => l.endsWith(".service") && !path.basename(l).startsWith(UNIT_PREFIX));
  const parsed = await Promise.all(files.map(async f => {
    const c = await host(["cat", f], { timeout: 10000 });
    const p = c.code === 0 ? parseComposeExec(c.out) : null;
    return p && { ...p, service: path.basename(f) };
  }));
  for (const p of parsed.filter(Boolean)) {
    if (isManaged(p.composeFile, p.project)) continue;
    const tname = Object.keys(timers).find(n => timers[n].Unit === p.service) || (timers[p.service.replace(/\.service$/, ".timer")] && !timers[p.service.replace(/\.service$/, ".timer")].Unit ? p.service.replace(/\.service$/, ".timer") : "");
    let timerEnabled = false, delaySec = null;
    if (tname) {
      const t = timers[tname];
      delaySec = parseSpan(t.OnBootSec || t.OnStartupSec);
      const st = kv((await host(["systemctl", "show", tname, "-p", "UnitFileState,ActiveState"])).out);
      timerEnabled = /^enabled/.test(st.UnitFileState || "") || st.ActiveState === "active";
    }
    if (delaySec === null) continue;   // only stacks that already start after a delay are listed
    items.push({ kind: "unit", name: p.service.replace(/\.service$/, ""), composeFile: p.composeFile, project: p.project, service: p.service, timer: tname, timerEnabled, delaySec });
  }
  items.sort((a, b) => a.name.localeCompare(b.name));
  return items;
}
// Leftover units that no stack card shows: our own units for a stack missing from stacks.json,
// and hand-written compose units for a stack that is already managed here.
async function findLeftovers() {
  const managed = readStacks().stacks;
  const found = await host(["find", UNIT_DIR, "-maxdepth", "1", "-type", "f", "(", "-name", "*.service", "-o", "-name", "*.timer", ")"]);
  const names = found.out.split("\n").filter(Boolean).map(f => path.basename(f)).sort();
  const read = async n => (await host(["cat", `${UNIT_DIR}/${n}`])).out;
  const groups = new Map();
  for (const n of names) {
    if (n.startsWith(UNIT_PREFIX)) {
      const id = n.slice(UNIT_PREFIX.length).replace(/(\.health|\.hold)?\.(service|timer)$/, "");
      if (managed.some(m => m.id === id)) continue;
      const text = await read(n);
      if (!text.startsWith("# Managed by Boot Stack Manager")) continue;
      const g = groups.get(id) || { key: `bsm:${id}`, name: id, note: "Not in the app's list", files: [] };
      g.files.push(n);
      groups.set(id, g);
    } else if (n.endsWith(".service")) {
      const p = parseComposeExec(await read(n));
      if (!p || !managed.some(m => m.composeFile === p.composeFile || m.project.toLowerCase() === p.project.toLowerCase())) continue;
      const files = [n];
      const timer = n.replace(/\.service$/, ".timer");
      if (names.includes(timer) && !/^Unit=/m.test(await read(timer))) files.push(timer);
      groups.set(n, { key: `unit:${n}`, name: n.replace(/\.service$/, ""), note: "Old hand-written unit, already managed here", files });
    }
  }
  return [...groups.values()];
}
async function deleteUnits(files) {
  for (const n of files.filter(f => f.startsWith(UNIT_PREFIX) && f.endsWith(".hold.service"))) await removeHoldFile(n);
  files = files.filter(f => !f.endsWith(".hold.service"));
  if (!files.length) return;
  // timers first, so nothing fires while its service is being removed
  for (const n of [...files].sort((a, b) => b.endsWith(".timer") - a.endsWith(".timer"))) await host(["systemctl", "disable", "--now", n]);
  await must(["rm", "-f", ...files.map(n => `${UNIT_DIR}/${n}`)]);
  await must(["systemctl", "daemon-reload"]);
  await host(["systemctl", "reset-failed", ...files]);
}
app.get("/api/detected", wrap(async () => ({ items: await detectExisting(), leftovers: await findLeftovers() })));
app.post("/api/detected/delete", wrap(async req => {
  const b = req.body || {};
  // Only units found by a fresh scan can be deleted, never a file name sent by the browser.
  let files;
  if (b.key) files = (await findLeftovers()).find(l => l.key === b.key)?.files;
  else {
    const f = (await detectExisting()).find(i => i.service === b.service);
    if (f) files = [f.service, f.timer].filter(Boolean);
  }
  if (!files) throw new Error("Those unit files are no longer found. Rescan and try again.");
  await deleteUnits(files);
  return {};
}));
app.post("/api/detected/import", wrap(async req => {
  const b = req.body || {};
  const found = (await detectExisting()).find(i => i.composeFile === b.composeFile && i.project === b.project);
  if (!found) throw new Error("That stack is no longer detected. Refresh the list and try again.");
  const delaySec = Number.isInteger(Number(b.delaySec)) && b.delaySec !== null && b.delaySec !== "" ? Number(b.delaySec) : found.delaySec;
  const s = await addStack({ name: String(b.name || found.name), composeFile: found.composeFile, project: found.project, delaySec, enableTimer: true, startNow: false }, { uniqueId: true });
  // Take over from a hand-written timer so the stack is not started twice. The old unit files stay in place.
  let disabledTimer = "";
  if (found.timer && found.timerEnabled) { await host(["systemctl", "disable", "--now", found.timer]); disabledTimer = found.timer; }
  return { id: s.id, disabledTimer };
}));
// Saves the order from the drag-and-drop list. Stacks missing from the list keep their place at the end.
app.post("/api/stacks/order", wrap(async req => {
  const raw = req.body.order;
  if (!Array.isArray(raw) || raw.length > 500) throw new Error("Invalid order");
  const config = readStacks();
  const pos = new Map([...new Set(raw.map(String))].map((id, i) => [id, i]));
  const rank = s => pos.has(s.id) ? pos.get(s.id) : Infinity;
  config.stacks = config.stacks.map((s, i) => ({ s, i })).sort((a, b) => (rank(a.s) - rank(b.s)) || (a.i - b.i)).map(x => x.s);
  writeStacks(config);
  return {};
}));
app.post("/api/stacks/:id/start", wrap(async req => {
  const s = getStack(req.params.id);
  await must(["systemctl", "start", "--no-block", unit(s.id, "service")]);
  if (s.healthMin) await must(["systemctl", "restart", unit(s.id, "health.timer")]);   // resume after Stop
  return {};
}));
app.post("/api/stacks/:id/stop", wrap(async req => {
  const s = getStack(req.params.id);
  // Pause the health check first, or it would restart what is being stopped.
  if (s.healthMin) await must(["systemctl", "stop", unit(s.id, "health.timer"), unit(s.id, "health.service")]);
  await must([DOCKER_BIN, "compose", "-f", s.composeFile, "-p", s.project, "stop"], { timeout: 240000 });
  return {};
}));
app.post("/api/stacks/:id/timer", wrap(async req => {
  const s = getStack(req.params.id);
  if (req.body.enabled === true) { await writeUnits(s, ["timer"]); await must(["systemctl", "enable", unit(s.id, "timer")]); }
  else {
    await must(["systemctl", "disable", "--now", unit(s.id, "timer")]);
    const config = readStacks();   // without the timer, a held stack would never start
    await removeHold(s.id);
    delete config.stacks.find(x => x.id === s.id).hold;
    writeStacks(config);
  }
  return {};
}));
app.post("/api/stacks/:id/delay", wrap(async req => {
  const config = readStacks();
  const s = config.stacks.find(x => x.id === req.params.id);
  if (!s) throw new Error("Stack not found.");
  s.delaySec = cleanStack({ ...s, delaySec: req.body.delaySec }).delaySec;
  await writeUnits(s, s.healthMin ? ["timer", "health.service"] : ["timer"]);   // applies from the next boot; a timer that already fired is not re-run
  writeStacks(config);
  return {};
}));
app.post("/api/stacks/:id/health", wrap(async req => {
  const config = readStacks();
  const s = config.stacks.find(x => x.id === req.params.id);
  if (!s) throw new Error("Stack not found.");
  const health = cleanHealth(req.body || {});
  if (!health.healthMin) {
    await removeHealth(s.id);
    delete s.healthContainer; delete s.healthDeps; delete s.healthMin;
  } else {
    for (const n of [health.healthContainer, ...health.healthDeps]) {
      if ((await host([DOCKER_BIN, "inspect", "--type", "container", "-f", "{{.Id}}", n])).code !== 0) throw new Error(`Container not found on the host: ${n}`);
    }
    Object.assign(s, health);
    await writeUnits(s, ["health.service", "health.timer"]);
    await must(["systemctl", "enable", unit(s.id, "health.timer")]);
    await must(["systemctl", "restart", unit(s.id, "health.timer")]);
  }
  writeStacks(config);
  return {};
}));
app.post("/api/stacks/:id/hold", wrap(async req => {
  const config = readStacks();
  const s = config.stacks.find(x => x.id === req.params.id);
  if (!s) throw new Error("Stack not found.");
  if (req.body && req.body.enabled === true) {
    const t = await host(["systemctl", "show", unit(s.id, "timer"), "-p", "UnitFileState"]);
    if (!/^enabled/.test(kv(t.out).UnitFileState || "")) throw new Error("Enable the boot timer first, or the stack would stay off after a reboot.");
    const ids = (await must([DOCKER_BIN, "ps", "-a", "-q", "--filter", `label=com.docker.compose.project=${s.project.toLowerCase()}`])).split("\n").filter(Boolean);
    if (ids.length && (await must([DOCKER_BIN, "inspect", "-f", "{{.HostConfig.RestartPolicy.Name}}", ...ids])).split("\n").includes("always"))
      throw new Error('A container uses restart: always, which starts at boot anyway. Change it to "unless-stopped" first.');
    await writeUnits(s, ["hold.service"]);
    await must(["systemctl", "enable", unit(s.id, "hold.service")]);
    await must(["systemctl", "start", unit(s.id, "hold.service")]);
    s.hold = true;
  } else {
    await removeHold(s.id);
    delete s.hold;
  }
  writeStacks(config);
  return {};
}));
app.get("/api/stacks/:id/containers", wrap(async req => {
  const s = getStack(req.params.id);
  const out = await must([DOCKER_BIN, "ps", "-a", "--filter", `label=com.docker.compose.project=${s.project.toLowerCase()}`, "--format", "{{.Names}}|{{.Status}}"]);
  return { containers: out.split("\n").filter(Boolean).map(l => { const [name, status] = l.split("|"); return { name, status }; }).sort((a, b) => a.name.localeCompare(b.name)) };
}));
app.get("/api/stacks/:id/logs", wrap(async req => {
  const s = getStack(req.params.id);
  const n = Math.min(500, Math.max(10, Number(req.query.lines) || 50));
  const r = await host(["journalctl", "-u", unit(s.id, "service"), ...(s.healthMin ? ["-u", unit(s.id, "health.service")] : []), "-n", String(n), "--no-pager", "-o", "short-iso"], { timeout: 20000 });
  return { logs: r.out || "No log entries yet. The service has not run." };
}));
app.delete("/api/stacks/:id", wrap(async req => {
  const config = readStacks();
  const s = config.stacks.find(x => x.id === req.params.id);
  if (!s) throw new Error("Stack not found.");
  await host(["systemctl", "disable", "--now", unit(s.id, "timer")]);
  await removeHealth(s.id);
  await removeHold(s.id);
  await host(["rm", "-f", unitPath(s.id, "service"), unitPath(s.id, "timer")]);
  await Promise.all([host(["systemctl", "daemon-reload"]), host(["systemctl", "reset-failed", unit(s.id, "service")])]);
  config.stacks = config.stacks.filter(x => x.id !== s.id);
  writeStacks(config);
  return {};
}));
app.get("/api/settings", (req, res) => {
  const tf = twoFactorConfig();
  res.json({ ok: true, httpsOnly: { enabled: httpsOnlyEnabled(), overridden: httpsOnlyEnabled() && process.env.ALLOW_HTTP === "true", viaHttps: isHttps(req) }, twoFactor: { enabled: Boolean(tf), recoveryLeft: tf && Array.isArray(tf.recovery) ? tf.recovery.length : 0 }, storageProblem });
});

// ---- Settings: block plain HTTP -------------------------------------------
app.post("/api/https-only", (req, res) => {
  try {
    const enable = req.body.enabled === true;
    // Refuse to switch on from a plain-HTTP page: the very next request would be blocked and lock the person out.
    if (enable && !isHttps(req)) throw new Error("You are on plain HTTP right now. Open the manager through its HTTPS address first, then turn this on.");
    const settings = readSettings();
    if (enable) settings.httpsOnly = true; else delete settings.httpsOnly;
    writeSettings(settings);
    res.json({ ok: true, enabled: enable });
  } catch (e) { res.status(400).json({ error: e.message }); }
});

// ---- Settings: two-factor authentication --------------------------------
app.post("/api/2fa/setup", async (req, res) => {
  try {
    if (twoFactorConfig()) throw new Error("Two-factor authentication is already on. Turn it off first to set it up again.");
    const secret = base32Encode(crypto.randomBytes(20));
    req.session.pendingSecret = secret;
    const issuer = "Boot Stack Manager";
    const otpauth = `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(USER)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
    const qr = await QRCode.toDataURL(otpauth, { margin: 2, width: 220 });
    res.json({ ok: true, secret, qr });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
app.post("/api/2fa/enable", (req, res) => {
  try {
    if (twoFactorConfig()) throw new Error("Two-factor authentication is already on.");
    const secret = req.session.pendingSecret;
    if (!secret) throw new Error("Start the setup again to get a new QR code.");
    if (isLocked(req)) throw new Error(LOCKED_MSG);
    const step = verifyTotp(secret, req.body.code, 0);
    if (step === null) { noteFail(req); throw new Error("That code is not correct. Check the code in your app and try again."); }
    const recoveryCodes = newRecoveryCodes();
    const settings = readSettings();
    settings.twoFactor = { secret, lastStep: step, recovery: recoveryCodes.map(hashRecovery), enabledAt: new Date().toISOString() };
    writeSettings(settings);
    delete req.session.pendingSecret;
    res.json({ ok: true, recoveryCodes });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
app.post("/api/2fa/disable", (req, res) => {
  try {
    if (!twoFactorConfig()) throw new Error("Two-factor authentication is not on.");
    if (isLocked(req)) throw new Error(LOCKED_MSG);
    if (!safeEqual(String(req.body.password || ""), PASSWORD)) { noteFail(req); throw new Error("Incorrect password."); }
    const second = checkSecondFactor(req.body.code);
    if (!second.ok && second.reused) throw new Error(REUSED_MSG);
    if (!second.ok) { noteFail(req); throw new Error("That code is not correct."); }
    const settings = readSettings();
    delete settings.twoFactor;
    writeSettings(settings);
    res.json({ ok: true });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
app.post("/api/2fa/cancel", (req, res) => { delete req.session.pendingSecret; res.json({ ok: true }); });
app.get("/api/health", (_req, res) => res.json({ ok: true }));
app.listen(PORT, "0.0.0.0", () => console.log(`Boot Stack Manager listening on ${PORT}`));
