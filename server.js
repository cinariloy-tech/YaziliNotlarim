"use strict";

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

// ---- Ayarlar ----
const PORT = process.env.PORT || 10000;
const ROOT = __dirname;
// Render'da kalıcı disk bağlıysa DATA_DIR ortamı değişkenini disk yoluna ayarlayın (ör. /var/data)
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");
const SESSION_MS = 30 * 24 * 60 * 60 * 1000; // 30 gün
const MAX_BODY = 2 * 1024 * 1024;            // 2 MB
const MAX_STROKES_PER_PAGE = 3000;
const MAX_POINTS_PER_STROKE = 4000;

const USER_RE = /^[a-z0-9_]{3,20}$/;
const FILE_RE = /^pdf\/[a-z0-9-]+\.pdf$/;
const TOKEN_RE = /^Bearer ([a-f0-9]{64})$/;
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".pdf": "application/pdf",
};

// ---- Veritabanı (tek JSON dosyası) ----
fs.mkdirSync(DATA_DIR, { recursive: true });

let db = { users: {}, sessions: {}, annotations: {} };
let dbLoadFailed = false;

try {
  const parsed = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  db = Object.assign({ users: {}, sessions: {}, annotations: {} }, parsed);
} catch (e) {
  if (e.code !== "ENOENT") {
    // Dosya bozuksa üzerine yazmayalım; kullanıcı verisini kaybetmeyelim
    dbLoadFailed = true;
    console.error("HATA: Veritabanı okunamadı, kayıt yapılmayacak:", e.message);
  }
}

function writeDbSync() {
  if (dbLoadFailed) return;
  const tmp = DB_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DB_FILE);
}

let saveTimer = null;
function scheduleSave() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    try {
      writeDbSync();
    } catch (e) {
      console.error("Kayıt hatası:", e.message);
    }
  }, 500);
}

function purgeSessions() {
  const now = Date.now();
  for (const t of Object.keys(db.sessions)) {
    if (db.sessions[t].expires < now) delete db.sessions[t];
  }
}
setInterval(() => { purgeSessions(); scheduleSave(); }, 60 * 60 * 1000);

// ---- Yardımcılar ----
function hasUser(name) {
  return Object.prototype.hasOwnProperty.call(db.users, name);
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function checkPassword(password, user) {
  const a = Buffer.from(hashPassword(password, user.salt), "hex");
  const b = Buffer.from(user.hash, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function createSession(username) {
  const token = crypto.randomBytes(32).toString("hex");
  db.sessions[token] = { username, expires: Date.now() + SESSION_MS };
  scheduleSave();
  return token;
}

function getUsername(req) {
  const m = TOKEN_RE.exec(req.headers.authorization || "");
  if (!m) return null;
  const s = db.sessions[m[1]];
  if (!s || s.expires < Date.now()) return null;
  return s.username;
}

function annKey(username, file) {
  return username + "|" + file;
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(Object.assign(new Error("Veri çok büyük."), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {});
      } catch (e) {
        reject(Object.assign(new Error("Geçersiz veri."), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

// Çizim verisini doğrula ve temizle
function cleanPages(pages) {
  if (!pages || typeof pages !== "object" || Array.isArray(pages)) return null;
  const out = {};
  for (const key of Object.keys(pages)) {
    if (!/^\d{1,3}$/.test(key)) return null;
    const strokes = pages[key];
    if (!Array.isArray(strokes) || strokes.length > MAX_STROKES_PER_PAGE) return null;
    out[key] = [];
    for (const s of strokes) {
      if (!s || typeof s.c !== "string" || !/^#[0-9a-fA-F]{6}$/.test(s.c)) return null;
      const w = Number(s.w);
      if (!(w > 0 && w <= 1)) return null;
      if (!Array.isArray(s.p) || s.p.length < 1 || s.p.length > MAX_POINTS_PER_STROKE) return null;
      const pts = [];
      for (const pt of s.p) {
        if (!Array.isArray(pt) || pt.length !== 2) return null;
        const x = Number(pt[0]);
        const y = Number(pt[1]);
        if (!(x >= 0 && x <= 1 && y >= 0 && y <= 1)) return null;
        pts.push([Math.round(x * 10000) / 10000, Math.round(y * 10000) / 10000]);
      }
      out[key].push({ c: s.c, w: w, p: pts });
    }
  }
  return out;
}

// ---- API ----
async function handleApi(req, res, url) {
  const p = url.pathname;
  const m = req.method;

  if (p === "/api/register" && m === "POST") {
    const body = await readBody(req);
    const username = String(body.username || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (!USER_RE.test(username)) {
      return sendJson(res, 400, { error: "Kullanıcı adı 3-20 karakter olmalı; yalnızca harf (a-z), rakam ve _ kullanın." });
    }
    if (password.length < 6 || password.length > 64) {
      return sendJson(res, 400, { error: "Şifre 6 ila 64 karakter olmalı." });
    }
    if (hasUser(username)) {
      return sendJson(res, 409, { error: "Bu kullanıcı adı alınmış." });
    }
    const salt = crypto.randomBytes(16).toString("hex");
    db.users[username] = { salt: salt, hash: hashPassword(password, salt), createdAt: Date.now() };
    const token = createSession(username);
    return sendJson(res, 200, { token: token, username: username });
  }

  if (p === "/api/login" && m === "POST") {
    const body = await readBody(req);
    const username = String(body.username || "").trim().toLowerCase();
    const password = String(body.password || "");
    const user = hasUser(username) ? db.users[username] : null;
    if (!user || !checkPassword(password, user)) {
      return sendJson(res, 401, { error: "Kullanıcı adı veya şifre hatalı." });
    }
    const token = createSession(username);
    return sendJson(res, 200, { token: token, username: username });
  }

  if (p === "/api/logout" && m === "POST") {
    const mm = TOKEN_RE.exec(req.headers.authorization || "");
    if (mm && db.sessions[mm[1]]) {
      delete db.sessions[mm[1]];
      scheduleSave();
    }
    return sendJson(res, 200, { ok: true });
  }

  // Bundan sonrası giriş gerektirir
  const user = getUsername(req);
  if (!user) {
    return sendJson(res, 401, { error: "Giriş yapmalısınız." });
  }

  if (p === "/api/annotations" && m === "GET") {
    const file = url.searchParams.get("file") || "";
    if (!FILE_RE.test(file)) return sendJson(res, 400, { error: "Geçersiz dosya." });
    const rec = db.annotations[annKey(user, file)];
    return sendJson(res, 200, rec
      ? { title: rec.title, pages: rec.pages, updatedAt: rec.updatedAt }
      : { title: "", pages: {}, updatedAt: null });
  }

  if (p === "/api/annotations" && m === "PUT") {
    const body = await readBody(req);
    const file = String(body.file || "");
    if (!FILE_RE.test(file)) return sendJson(res, 400, { error: "Geçersiz dosya." });
    const pages = cleanPages(body.pages);
    if (!pages) return sendJson(res, 400, { error: "Geçersiz kayıt verisi." });
    const title = String(body.title || file).slice(0, 200);
    const updatedAt = Date.now();
    db.annotations[annKey(user, file)] = { title: title, pages: pages, updatedAt: updatedAt };
    scheduleSave();
    return sendJson(res, 200, { ok: true, updatedAt: updatedAt });
  }

  if (p === "/api/files" && m === "GET") {
    const prefix = user + "|";
    const list = [];
    for (const k of Object.keys(db.annotations)) {
      if (!k.startsWith(prefix)) continue;
      const r = db.annotations[k];
      const count = Object.keys(r.pages).reduce((n, key) => n + r.pages[key].length, 0);
      if (count === 0) continue; // boş kayıtları gösterme
      list.push({ file: k.slice(prefix.length), title: r.title, updatedAt: r.updatedAt, count: count });
    }
    list.sort((a, b) => b.updatedAt - a.updatedAt);
    return sendJson(res, 200, { files: list });
  }

  return sendJson(res, 404, { error: "Bulunamadı." });
}

// ---- Statik dosyalar (index.html ve pdf klasörü) ----
function serveStatic(req, res, pathname) {
  let rel;
  try {
    rel = pathname === "/" ? "index.html" : (pathname === "/oyun" || pathname === "/oyun/") ? "game.html" : decodeURIComponent(pathname.slice(1));
  } catch (e) {
    return sendJson(res, 400, { error: "Geçersiz adres." });
  }
  const full = path.normalize(path.join(ROOT, rel));
  const isIndex = full === path.join(ROOT, "index.html");
  const isGame = full === path.join(ROOT, "game.html");
  const isPdf = full.startsWith(path.join(ROOT, "pdf") + path.sep);
  if (!isIndex && !isGame && !isPdf) return sendJson(res, 404, { error: "Bulunamadı." });

  fs.stat(full, (err, st) => {
    if (err || !st.isFile()) return sendJson(res, 404, { error: "Bulunamadı." });
    const ext = path.extname(full).toLowerCase();
    res.writeHead(200, {
      "Content-Type": MIME[ext] || "application/octet-stream",
      "Content-Length": st.size,
      "Cache-Control": (isIndex || isGame) ? "no-cache" : "public, max-age=300",
      "X-Content-Type-Options": "nosniff",
    });
    if (req.method === "HEAD") return res.end();
    fs.createReadStream(full).pipe(res);
  });
}

// ---- Sunucu ----
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://localhost");
    if (url.pathname.startsWith("/api/")) {
      return await handleApi(req, res, url);
    }
    if (req.method !== "GET" && req.method !== "HEAD") {
      return sendJson(res, 405, { error: "Desteklenmeyen istek." });
    }
    return serveStatic(req, res, url.pathname);
  } catch (e) {
    const status = e.status || 500;
    if (status === 500) console.error(e);
    if (!res.headersSent) {
      sendJson(res, status, { error: status === 500 ? "Sunucu hatası." : e.message });
    }
  }
});

server.listen(PORT, () => {
  console.log("YazılıNotları çalışıyor. Port:", PORT, "Veri klasörü:", DATA_DIR);
});

function shutdown() {
  try {
    writeDbSync();
  } catch (e) {
    console.error("Kapanışta kayıt hatası:", e.message);
  }
  process.exit(0);
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
