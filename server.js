const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const ROOT = __dirname;

function loadEnvFile() {
  const file = path.join(ROOT, ".env");
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
    if (!match || match[1] in process.env) continue;
    let value = match[2].trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1);
    process.env[match[1]] = value;
  }
}
loadEnvFile();

const IS_PRODUCTION = process.env.NODE_ENV === "production";
const HOST = process.env.HOST || (IS_PRODUCTION ? "0.0.0.0" : "127.0.0.1");
const PORT = Number(process.env.PORT || 41746);
const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/$/, "");
const SUPABASE_SECRET_KEY = process.env.SUPABASE_SECRET_KEY || "";
const LEGACY_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const SUPABASE_KEY = SUPABASE_SECRET_KEY || LEGACY_SERVICE_ROLE_KEY;
const USER_SESSION_SECRET = process.env.USER_SESSION_SECRET || SUPABASE_KEY;
const ADMIN_CODE = process.env.ADMIN_ACCESS_CODE || (IS_PRODUCTION ? "" : "46046P");
const SESSION_TTL = 30 * 24 * 60 * 60 * 1000;
const sessions = new Map();
const userSessions = new Map();
const attempts = new Map();
const MIME = {".html":"text/html; charset=utf-8",".css":"text/css; charset=utf-8",".js":"text/javascript; charset=utf-8",".png":"image/png",".jpg":"image/jpeg",".jpeg":"image/jpeg",".webp":"image/webp",".svg":"image/svg+xml",".ico":"image/x-icon"};

function readCookie(req, name) {
  for (const item of String(req.headers.cookie || "").split(";")) {
    const [key, ...value] = item.trim().split("=");
    if (key === name) return value.join("=");
  }
  return "";
}
function isAdmin(req) {
  const token = readCookie(req, "46p_admin");
  const expires = sessions.get(token);
  if (!expires || expires < Date.now()) { sessions.delete(token); return false; }
  return true;
}
function respond(res, status, body, headers = {}) {
  res.writeHead(status, {"Cache-Control":"no-store", "X-Content-Type-Options":"nosniff", ...headers});
  res.end(body);
}
function json(res, status, value, headers = {}) {
  return respond(res, status, JSON.stringify(value), {"Content-Type":"application/json; charset=utf-8", ...headers});
}
function requestBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", chunk => {
      body += chunk;
      if (Buffer.byteLength(body) > maxBytes) { reject(new Error("too_large")); req.destroy(); }
    });
    req.on("end", () => resolve(body));
    req.on("error", reject);
  });
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function hashPersonalCode(code) {
  const salt = crypto.randomBytes(16);
  return new Promise((resolve, reject) => crypto.scrypt(code, salt, 64, (error, key) => {
    if (error) return reject(error);
    resolve(`scrypt$${salt.toString("hex")}$${key.toString("hex")}`);
  }));
}
function verifyPersonalCode(code, stored) {
  const [scheme, saltHex, hashHex] = String(stored || "").split("$");
  if (scheme !== "scrypt" || !/^[a-f0-9]{32}$/i.test(saltHex || "") || !/^[a-f0-9]{128}$/i.test(hashHex || "")) return Promise.resolve(false);
  return new Promise((resolve, reject) => crypto.scrypt(code, Buffer.from(saltHex, "hex"), 64, (error, key) => {
    if (error) return reject(error);
    resolve(safeEqual(key.toString("hex"), hashHex));
  }));
}
function currentUserSession(req) {
  const token = readCookie(req, "46p_user");
  if (!token || token.length > 512) return null;
  const legacySession = userSessions.get(token);
  if (legacySession && legacySession.expires >= Date.now()) return {token, ...legacySession};
  const separator = token.lastIndexOf(".");
  if (separator < 1 || !USER_SESSION_SECRET) return null;
  const payload = token.slice(0, separator), signature = token.slice(separator + 1);
  const expected = crypto.createHmac("sha256", USER_SESSION_SECRET).update(payload).digest("base64url");
  if (!safeEqual(signature, expected)) return null;
  try {
    const session = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!/^[0-9a-f-]{36}$/i.test(session.userId || "") || !Number.isFinite(session.expires) || session.expires < Date.now()) return null;
    return {token, userId:session.userId, expires:session.expires};
  } catch { return null; }
}
function setUserSession(res, userId) {
  const expires = Date.now() + SESSION_TTL;
  let token;
  if (USER_SESSION_SECRET) {
    const payload = Buffer.from(JSON.stringify({userId,expires})).toString("base64url");
    const signature = crypto.createHmac("sha256", USER_SESSION_SECRET).update(payload).digest("base64url");
    token = `${payload}.${signature}`;
  } else {
    token = crypto.randomBytes(32).toString("hex");
    userSessions.set(token, {userId, expires});
  }
  return {"Set-Cookie":`46p_user=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL / 1000}${secureCookie()}`};
}
function userDto(row) {
  return {id:row.id, username:row.username};
}
function hitRateLimit(ip) {
  const now = Date.now();
  const record = attempts.get(ip) || {count:0, until:now + 10 * 60 * 1000};
  if (record.until < now) { record.count = 0; record.until = now + 10 * 60 * 1000; }
  record.count++;
  attempts.set(ip, record);
  return record.count > 30;
}
function getSupabaseConfig() {
  if (!SUPABASE_URL || !SUPABASE_KEY) return null;
  try {
    const url = new URL(SUPABASE_URL);
    if (url.protocol !== "https:" || !url.hostname.endsWith(".supabase.co")) return null;
    return url;
  } catch { return null; }
}
async function supabase(table, query = "", options = {}) {
  const base = getSupabaseConfig();
  if (!base) throw new Error("database_not_configured");
  const tablePath = String(table).startsWith("rpc/")
    ? `rpc/${encodeURIComponent(String(table).slice(4))}`
    : encodeURIComponent(table);
  const url = `${base.origin}/rest/v1/${tablePath}${query ? `?${query}` : ""}`;
  let response;
  try {
    response = await fetch(url, {
      method: options.method || "GET",
      headers: {
        apikey: SUPABASE_KEY,
        // Modern sb_secret keys are sent only as `apikey`; legacy service_role JWTs also need Authorization.
        ...(LEGACY_SERVICE_ROLE_KEY && !SUPABASE_SECRET_KEY ? {Authorization:`Bearer ${LEGACY_SERVICE_ROLE_KEY}`} : {}),
        "Content-Type": "application/json",
        Accept: "application/json",
        ...(options.prefer ? {Prefer:options.prefer} : {})
      },
      ...(options.body === undefined ? {} : {body:JSON.stringify(options.body)})
    });
  } catch (cause) {
    const error = new Error("database_unreachable", {cause});
    error.code = "database_unreachable";
    throw error;
  }
  const raw = await response.text();
  if (!response.ok) {
    const error = new Error("database_request_failed");
    error.status = response.status;
    try {
      const details = JSON.parse(raw);
      error.code = typeof details.code === "string" ? details.code : undefined;
      error.detail = typeof details.message === "string" ? details.message : undefined;
      error.hint = typeof details.hint === "string" ? details.hint : undefined;
    } catch {}
    throw error;
  }
  return raw ? JSON.parse(raw) : null;
}
async function insertNotifications(records) {
  for (let offset=0; offset<records.length; offset+=500) {
    await supabase("notifications", "", {method:"POST",prefer:"return=minimal",body:records.slice(offset,offset+500)});
  }
}
function expectedSameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try { return new URL(origin).host === req.headers.host; } catch { return false; }
}
function secureCookie() { return IS_PRODUCTION ? "; Secure" : ""; }

function safeMediaUrl(value, {image=false, optional=false}={}) {
  const text = String(value || "").trim();
  if (!text && optional) return null;
  if (image && /^data:image\/(?:png|jpeg|webp);base64,[a-z0-9+/=]+$/i.test(text) && text.length <= 2_500_000) return text;
  try {
    const parsed = new URL(text);
    if (!["https:","http:"].includes(parsed.protocol) || text.length > 2000) return undefined;
    return parsed.href;
  } catch { return undefined; }
}
function mediaSlug(title) {
  return String(title || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase()
    .replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 100) || `publication-${crypto.randomBytes(4).toString("hex")}`;
}
function normalizeMediaPublication(data, partial=false) {
  const title = String(data.title || "").trim();
  const description = String(data.description || "").trim();
  const body = String(data.body || "").trim();
  const sourceName = String(data.source_name || "").trim();
  const category = String(data.category || "Actualité").trim();
  const contentType = ["article","media","video","communique","photo"].includes(data.content_type) ? data.content_type : "article";
  const authorName = String(data.author_name || "La rédaction").trim();
  const slug = mediaSlug(data.slug || title);
  const image = safeMediaUrl(data.image_url, {image:true, optional:true});
  const video = safeMediaUrl(data.video_url, {optional:true});
  const source = safeMediaUrl(data.source_url);
  const publishedAt = data.published_at ? new Date(data.published_at) : new Date();
  const status = data.status === "draft" ? "draft" : "published";
  if ((!partial || data.title !== undefined) && (title.length < 3 || title.length > 180)) return {error:"invalid_title"};
  if (description.length > 1000 || body.length > 50000 || sourceName.length > 120 || authorName.length > 120 || category.length < 2 || category.length > 80) return {error:"invalid_publication"};
  if (image === undefined || video === undefined || source === undefined) return {error:"invalid_media_url"};
  if ((!partial || data.source_url !== undefined) && (!source || !sourceName)) return {error:"source_required"};
  if (!Number.isFinite(publishedAt.getTime())) return {error:"invalid_date"};
  const value = {};
  if (!partial || data.title !== undefined) value.title = title;
  if (!partial || data.slug !== undefined || data.title !== undefined) value.slug = slug;
  if (!partial || data.description !== undefined) value.description = description;
  if (!partial || data.body !== undefined) value.body = body;
  if (!partial || data.content_type !== undefined) value.content_type = contentType;
  if (!partial || data.author_name !== undefined) value.author_name = authorName;
  if (!partial || data.image_url !== undefined) value.image_url = image;
  if (!partial || data.video_url !== undefined) value.video_url = video;
  if (!partial || data.source_name !== undefined) value.source_name = sourceName;
  if (!partial || data.source_url !== undefined) value.source_url = source;
  if (!partial || data.category !== undefined) value.category = category;
  value.status = status;
  if (status === "published") value.published_at = publishedAt.toISOString();
  return {value};
}
function normalizeMediaPartner(data) {
  const name = String(data.name || "").trim(), description = String(data.description || "").trim();
  const logo = safeMediaUrl(data.logo_url, {image:true, optional:true}), site = safeMediaUrl(data.site_url);
  if (name.length < 2 || name.length > 120 || description.length > 1000 || logo === undefined || site === undefined || !site) return {error:"invalid_partner"};
  return {value:{name,logo_url:logo,site_url:site,description}};
}
async function storeMediaImage(value) {
  if (!String(value || "").startsWith("data:image/")) return value || null;
  const match = String(value).match(/^data:(image\/(?:webp|png|jpeg));base64,([a-z0-9+/=]+)$/i);
  if (!match || value.length > 2_500_000) throw new Error("invalid_image");
  const base = getSupabaseConfig();
  const ext = match[1] === "image/webp" ? "webp" : match[1] === "image/png" ? "png" : "jpg";
  const key = `${crypto.randomUUID()}.${ext}`;
  const headers = {apikey:SUPABASE_KEY,"Content-Type":match[1],"Cache-Control":"public, max-age=31536000","x-upsert":"false"};
  if (LEGACY_SERVICE_ROLE_KEY && !SUPABASE_SECRET_KEY) headers.Authorization=`Bearer ${LEGACY_SERVICE_ROLE_KEY}`;
  const response = await fetch(`${base.origin}/storage/v1/object/46information-media/${key}`,{method:"POST",headers,body:Buffer.from(match[2],"base64")});
  if (!response.ok) throw new Error("image_upload_failed");
  return `${base.origin}/storage/v1/object/public/46information-media/${key}`;
}

const server = http.createServer(async (req, res) => {
  const hostForUrl = req.headers.host || `${HOST}:${PORT}`;
  let url;
  try { url = new URL(req.url, `http://${hostForUrl}`); }
  catch { return respond(res, 400, "Bad request"); }

  if (url.pathname.startsWith("/api/") && req.method !== "GET" && req.method !== "HEAD" && !expectedSameOrigin(req)) {
    return json(res, 403, {error:"origin_denied"});
  }

  if (url.pathname === "/api/health" && req.method === "GET") {
    return json(res, 200, {ok:true, databaseConfigured:Boolean(getSupabaseConfig()), adminConfigured:Boolean(ADMIN_CODE)});
  }

  if (url.pathname === "/api/database/health" && req.method === "GET") {
    if (!getSupabaseConfig()) return json(res, 503, {ok:false, error:"database_not_configured"});
    try {
      await supabase("users", "select=id&limit=1");
      return json(res, 200, {ok:true});
    } catch (error) {
      console.error("Supabase health check failed:", error.code || error.status || error.name || "unknown_error");
      return json(res, 503, {ok:false, error:error.code || "database_connection_failed"});
    }
  }

  if (url.pathname === "/api/auth/register" && req.method === "POST") {
    const ip = req.socket.remoteAddress || "unknown";
    if (hitRateLimit(ip)) return json(res, 429, {error:"too_many_attempts"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const data = JSON.parse(await requestBody(req, 2048));
      const username = String(data.username || "").normalize("NFKC").trim();
      const personalCode = String(data.personalCode || "");
      if (!/^[\p{L}\p{N} _.-]{2,32}$/u.test(username)) return json(res, 400, {error:"invalid_username"});
      if (personalCode.length !== 5 || /\s/.test(personalCode)) return json(res, 400, {error:"invalid_personal_code"});
      const recoveryCodeHash = await hashPersonalCode(personalCode);
      const rows = await supabase("users", "select=id,username,diamonds,energy,status", {
        method:"POST",
        prefer:"return=representation",
        body:{username, recovery_code_hash:recoveryCodeHash, diamonds:0, energy:0, status:"active"}
      });
      const row = Array.isArray(rows) ? rows[0] : null;
      if (!row) return json(res, 503, {error:"account_creation_failed"});
      return json(res, 201, {ok:true, user:userDto(row)}, setUserSession(res, row.id));
    } catch (error) {
      if (error.status === 409) return json(res, 409, {error:"username_taken"});
      console.error("Account registration failed:", error.code || error.status || error.name || "unknown_error");
      if (error.code === "database_unreachable") return json(res, 503, {error:"database_unreachable"});
      if (error.status === 401 || error.status === 403) return json(res, 503, {error:"database_key_invalid"});
      if (error.status === 400 || error.status === 404) return json(res, 503, {error:"database_schema_error"});
      return json(res, 503, {error:"account_creation_failed"});
    }
  }

  if (url.pathname === "/api/auth/login" && req.method === "POST") {
    const ip = req.socket.remoteAddress || "unknown";
    if (hitRateLimit(ip)) return json(res, 429, {error:"too_many_attempts"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const data = JSON.parse(await requestBody(req, 2048));
      const username = String(data.username || "").normalize("NFKC").trim();
      const personalCode = String(data.personalCode || "");
      if (!username || !personalCode || personalCode.length > 128) return json(res, 401, {error:"invalid_credentials"});
      const query = new URLSearchParams({select:"id,username,status,recovery_code_hash", username_normalized:`eq.${username.toLowerCase()}`, limit:"1"}).toString();
      const rows = await supabase("users", query);
      const row = Array.isArray(rows) ? rows[0] : null;
      if (!row || row.status !== "active" || !(await verifyPersonalCode(personalCode, row.recovery_code_hash))) return json(res, 401, {error:"invalid_credentials"});
      return json(res, 200, {ok:true, user:userDto(row)}, setUserSession(res, row.id));
    } catch {
      return json(res, 503, {error:"login_unavailable"});
    }
  }

  if (url.pathname === "/api/auth/session" && req.method === "GET") {
    const session = currentUserSession(req);
    if (!session) return json(res, 200, {authenticated:false});
    try {
      const query = new URLSearchParams({select:"id,username,status", id:`eq.${session.userId}`, limit:"1"}).toString();
      const rows = await supabase("users", query);
      const row = Array.isArray(rows) ? rows[0] : null;
      if (!row || row.status !== "active") return json(res, 200, {authenticated:false});
      return json(res, 200, {authenticated:true, user:userDto(row)});
    } catch {
      return json(res, 503, {error:"session_unavailable"});
    }
  }

  if (url.pathname === "/api/auth/logout" && req.method === "POST") {
    userSessions.delete(readCookie(req, "46p_user"));
    return json(res, 200, {ok:true}, {"Set-Cookie":`46p_user=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureCookie()}`});
  }

  if (url.pathname === "/api/admin/auth" && req.method === "POST") {
    const ip = req.socket.remoteAddress || "unknown";
    if (hitRateLimit(ip)) return json(res, 429, {error:"too_many_attempts"});
    if (!ADMIN_CODE) return json(res, 503, {error:"admin_access_not_configured"});
    try {
      const data = JSON.parse(await requestBody(req, 2048));
      if (!safeEqual(data.code || "", ADMIN_CODE)) return json(res, 401, {error:"invalid_code"});
      const token = crypto.randomBytes(32).toString("hex");
      sessions.set(token, Date.now() + SESSION_TTL);
      return json(res, 200, {ok:true}, {"Set-Cookie":`46p_admin=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL / 1000}${secureCookie()}`});
    } catch {
      return json(res, 400, {error:"invalid_request"});
    }
  }
  if (url.pathname === "/api/admin/logout" && req.method === "POST") {
    sessions.delete(readCookie(req, "46p_admin"));
    return json(res, 200, {ok:true}, {"Set-Cookie":`46p_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secureCookie()}`});
  }
  if (url.pathname === "/api/admin/session" && req.method === "GET") return json(res, 200, {authenticated:isAdmin(req)});

  // Public media pages expose published summaries and their original sources only.
  if ((url.pathname === "/api/media" || url.pathname === "/api/actualites") && req.method === "GET") {
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const isNews = url.pathname === "/api/actualites";
      const kindFilter = isNews ? "&content_type=eq.article" : "&content_type=neq.article";
      const rows = await supabase("media_publications", `select=id,title,slug,content_type,description,image_url,video_url,author_name,source_name,source_url,category,published_at,created_at&status=eq.published${kindFilter}&order=published_at.desc&limit=100`);
      return json(res, 200, rows);
    } catch { return json(res, 503, {error:"media_unavailable"}); }
  }
  if (url.pathname === "/api/media/partners" && req.method === "GET") {
    try { return json(res, 200, await supabase("media_partners", "select=id,name,logo_url,site_url,description&order=name.asc&limit=200")); }
    catch { return json(res, 503, {error:"media_unavailable"}); }
  }
  const publicMediaMatch = url.pathname.match(/^\/api\/(?:media|actualites)\/([a-z0-9]+(?:-[a-z0-9]+)*)$/);
  if (publicMediaMatch && req.method === "GET") {
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const rows = await supabase("media_publications", `select=id,title,slug,content_type,description,body,image_url,video_url,author_name,source_name,source_url,category,published_at,created_at&slug=eq.${publicMediaMatch[1]}&status=eq.published&limit=1`);
      if (!Array.isArray(rows) || !rows[0]) return json(res, 404, {error:"publication_not_found"});
      return json(res, 200, rows[0]);
    } catch { return json(res, 503, {error:"media_unavailable"}); }
  }
  if (url.pathname === "/api/admin/media" && req.method === "GET") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const [publications, partners] = await Promise.all([
        supabase("media_publications", "select=*&order=created_at.desc&limit=500"),
        supabase("media_partners", "select=*&order=name.asc&limit=500")
      ]);
      return json(res, 200, {publications, partners});
    } catch { return json(res, 503, {error:"media_unavailable"}); }
  }
  if (url.pathname === "/api/admin/media" && req.method === "POST") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const data = JSON.parse(await requestBody(req, 3 * 1024 * 1024));
      const item = normalizeMediaPublication(data);
      if (item.error) return json(res, 400, {error:item.error});
      item.value.image_url = await storeMediaImage(item.value.image_url);
      const rows = await supabase("media_publications", "select=*", {method:"POST",prefer:"return=representation",body:item.value});
      return json(res, 201, Array.isArray(rows) ? rows[0] : {});
    } catch { return json(res, 503, {error:"media_save_failed"}); }
  }
  const adminMediaMatch = url.pathname.match(/^\/api\/admin\/media\/([0-9a-f-]+)$/i);
  if (adminMediaMatch && req.method === "PATCH") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const data = JSON.parse(await requestBody(req, 3 * 1024 * 1024));
      const item = normalizeMediaPublication(data, true);
      if (item.error) return json(res, 400, {error:item.error});
      if (item.value.image_url !== undefined) item.value.image_url = await storeMediaImage(item.value.image_url);
      const rows = await supabase("media_publications", `id=eq.${adminMediaMatch[1]}`, {method:"PATCH",prefer:"return=representation",body:item.value});
      if (!Array.isArray(rows) || !rows[0]) return json(res, 404, {error:"publication_not_found"});
      return json(res, 200, rows[0]);
    } catch { return json(res, 503, {error:"media_save_failed"}); }
  }
  if (adminMediaMatch && req.method === "DELETE") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      await supabase("media_publications", `id=eq.${adminMediaMatch[1]}`, {method:"PATCH",prefer:"return=minimal",body:{status:"archived"}});
      return json(res, 200, {ok:true});
    } catch { return json(res, 503, {error:"media_delete_failed"}); }
  }
  if (url.pathname === "/api/admin/media/partners" && req.method === "POST") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const data = JSON.parse(await requestBody(req, 2048));
      const value = normalizeMediaPartner(data);
      if (value.error) return json(res, 400, {error:value.error});
      const rows = await supabase("media_partners", "select=*", {method:"POST",prefer:"return=representation",body:value.value});
      return json(res, 201, Array.isArray(rows) ? rows[0] : {});
    } catch { return json(res, 503, {error:"partner_save_failed"}); }
  }
  const partnerMatch = url.pathname.match(/^\/api\/admin\/media\/partners\/([0-9a-f-]+)$/i);
  if (partnerMatch && req.method === "PATCH") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    try {
      const data = JSON.parse(await requestBody(req, 2048));
      const value = normalizeMediaPartner(data);
      if (value.error) return json(res, 400, {error:value.error});
      const rows = await supabase("media_partners", `id=eq.${partnerMatch[1]}`, {method:"PATCH",prefer:"return=representation",body:value.value});
      if (!Array.isArray(rows) || !rows[0]) return json(res, 404, {error:"partner_not_found"});
      return json(res, 200, rows[0]);
    } catch { return json(res, 503, {error:"partner_save_failed"}); }
  }
  if (partnerMatch && req.method === "DELETE") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    try {
      await supabase("media_partners", `id=eq.${partnerMatch[1]}`, {method:"DELETE",prefer:"return=minimal"});
      return json(res, 200, {ok:true});
    } catch { return json(res, 503, {error:"partner_delete_failed"}); }
  }

  // Read endpoints use only the server-side secret key. Browser code never sees it.
  if (url.pathname === "/api/predictions" && req.method === "GET") {
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const rows = await supabase("predictions", "select=id,title,description,category,image_url,source_url,yes_label,no_label,closes_at,min_diamonds,energy_per_diamond,status,outcome,created_at,resolved_at,votes(id,user_id,choice,diamonds,created_at,users!votes_user_id_fkey(username)),comments(id,user_id,body,created_at,status,users!comments_user_id_fkey(username),comment_likes(user_id)),prediction_likes(user_id)&order=created_at.desc");
      return json(res, 200, rows);
    } catch (error) {
      console.error("Prediction list load failed:", JSON.stringify({status:error.status || null,code:error.code || error.name || "unknown_error",message:error.detail || null,hint:error.hint || null}));
      return json(res, 503, {error:"database_unavailable"});
    }
  }

  const voteMatch = url.pathname.match(/^\/api\/predictions\/([0-9a-f-]+)\/votes$/i);
  if (voteMatch && req.method === "POST") {
    const session = currentUserSession(req);
    if (!session) return json(res, 401, {error:"login_required"});
    const predictionId = voteMatch[1];
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(predictionId)) return json(res, 400, {error:"invalid_prediction_id"});
    try {
      const data = JSON.parse(await requestBody(req, 2048));
      const choice = String(data.choice || "").toLowerCase();
      if (!["yes","no"].includes(choice)) return json(res, 400, {error:"invalid_vote"});
      const result = await supabase("rpc/cast_prediction_vote", "", {method:"POST", body:{p_prediction_id:predictionId,p_user_id:session.userId,p_choice:choice,p_diamonds:0}});
      if (result?.error) {
        const status = ({prediction_not_found:404,prediction_closed:409,already_voted:409,user_unavailable:401})[result.error] || 400;
        return json(res, status, {error:result.error});
      }
      return json(res, 201, {ok:true,vote:result.vote});
    } catch (error) {
      console.error("Vote save failed:", error.code || error.status || error.name || "unknown_error");
      return json(res, 503, {error:"vote_save_failed"});
    }
  }

  const commentMatch = url.pathname.match(/^\/api\/predictions\/([0-9a-f-]+)\/comments$/i);
  if (commentMatch && req.method === "POST") {
    const session = currentUserSession(req);
    if (!session) return json(res, 401, {error:"login_required"});
    const predictionId = commentMatch[1];
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(predictionId)) return json(res, 400, {error:"invalid_prediction_id"});
    try {
      const data = JSON.parse(await requestBody(req, 2048));
      const body = String(data.body || "").trim();
      if (!body || body.length > 500) return json(res, 400, {error:"invalid_comment"});
      const rows = await supabase("comments", "select=id,prediction_id,user_id,body,created_at,users!comments_user_id_fkey(username)", {method:"POST",prefer:"return=representation",body:{prediction_id:predictionId,user_id:session.userId,body,status:"visible"}});
      if (!Array.isArray(rows) || !rows[0]) return json(res, 503, {error:"comment_save_failed"});
      return json(res, 201, rows[0]);
    } catch (error) {
      console.error("Comment save failed:", error.code || error.status || error.name || "unknown_error");
      return json(res, 503, {error:"comment_save_failed"});
    }
  }

  const predictionLikeMatch = url.pathname.match(/^\/api\/predictions\/([0-9a-f-]+)\/like$/i);
  if (predictionLikeMatch && req.method === "POST") {
    const session = currentUserSession(req);
    if (!session) return json(res, 401, {error:"login_required"});
    const predictionId = predictionLikeMatch[1];
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(predictionId)) return json(res, 400, {error:"invalid_prediction_id"});
    try {
      const query = `prediction_id=eq.${predictionId}&user_id=eq.${session.userId}`;
      const existing = await supabase("prediction_likes", `select=user_id&${query}&limit=1`);
      if (Array.isArray(existing) && existing.length) {
        await supabase("prediction_likes", query, {method:"DELETE",prefer:"return=minimal"});
        return json(res, 200, {liked:false});
      }
      await supabase("prediction_likes", "", {method:"POST",prefer:"return=minimal",body:{prediction_id:predictionId,user_id:session.userId}});
      return json(res, 200, {liked:true});
    } catch (error) {
      console.error("Prediction like failed:", error.code || error.status || error.name || "unknown_error");
      return json(res, 503, {error:"like_save_failed"});
    }
  }

  const commentLikeMatch = url.pathname.match(/^\/api\/comments\/([0-9a-f-]+)\/like$/i);
  if (commentLikeMatch && req.method === "POST") {
    const session = currentUserSession(req);
    if (!session) return json(res, 401, {error:"login_required"});
    const commentId = commentLikeMatch[1];
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(commentId)) return json(res, 400, {error:"invalid_comment_id"});
    try {
      const query = `comment_id=eq.${commentId}&user_id=eq.${session.userId}`;
      const existing = await supabase("comment_likes", `select=user_id&${query}&limit=1`);
      if (Array.isArray(existing) && existing.length) {
        await supabase("comment_likes", query, {method:"DELETE",prefer:"return=minimal"});
        return json(res, 200, {liked:false});
      }
      await supabase("comment_likes", "", {method:"POST",prefer:"return=minimal",body:{comment_id:commentId,user_id:session.userId}});
      return json(res, 200, {liked:true});
    } catch (error) {
      console.error("Comment like failed:", error.code || error.status || error.name || "unknown_error");
      return json(res, 503, {error:"like_save_failed"});
    }
  }

  if (url.pathname === "/api/admin/predictions" && req.method === "GET") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const rows = await supabase("predictions", "select=*,votes(id,user_id,choice,diamonds,created_at,users!votes_user_id_fkey(username)),comments(id,user_id,body,created_at,status,users!comments_user_id_fkey(username),comment_likes(user_id)),prediction_likes(user_id)&order=created_at.desc");
      return json(res, 200, rows);
    } catch { return json(res, 503, {error:"database_unavailable"}); }
  }

  if (url.pathname === "/api/admin/predictions" && req.method === "POST") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const data = JSON.parse(await requestBody(req, 3 * 1024 * 1024));
      const title = String(data.title || "").trim();
      if (title.length < 3 || title.length > 240) return json(res, 400, {error:"invalid_prediction"});
      const rows = await supabase("predictions", "select=*", {method:"POST", prefer:"return=representation", body:{
        title, description:String(data.description || "").slice(0,5000), category:String(data.category || "Autre").slice(0,80),
        image_url:String(data.image_url || "").slice(0, 2_800_000) || null, source_url:String(data.source_url || "").slice(0,2000) || null,
        yes_label:String(data.yes_label || "Oui").slice(0,120), no_label:String(data.no_label || "Non").slice(0,120),
        closes_at:null, min_diamonds:1, energy_per_diamond:0, status:"open"
      }});
      const prediction = Array.isArray(rows) ? rows[0] : null;
      if (prediction) try {
        const people = await supabase("users", "select=id&status=eq.active&limit=10000");
        const notices = (people||[]).map(person => ({user_id:person.id,kind:"prediction_new",title:"Nouvelle prédiction",message:`Une nouvelle prédiction est disponible : ${prediction.title}`}));
        if (notices.length) await insertNotifications(notices);
      } catch (error) { console.warn("New prediction notifications failed:", error.code || error.status || error.name || "unknown_error"); }
      return json(res, 201, prediction || {});
    } catch { return json(res, 503, {error:"database_unavailable"}); }
  }
  if (url.pathname.startsWith("/api/admin/predictions/") && req.method === "PATCH") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    const predictionId = url.pathname.slice("/api/admin/predictions/".length);
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(predictionId)) return json(res, 400, {error:"invalid_prediction_id"});
    try {
      const data = JSON.parse(await requestBody(req, 4096));
      const body = {};
      const previousRows = Object.hasOwn(data,"status") ? await supabase("predictions", `id=eq.${predictionId}&select=status&limit=1`) : [];
      if (Object.hasOwn(data,"status")) {
        const status = data.status === "resolved" ? "resolved" : data.status === "cancelled" ? "cancelled" : "open";
        const outcome = status === "resolved" && ["yes","no"].includes(data.outcome) ? data.outcome : null;
        if (status === "resolved" && !outcome) return json(res, 400, {error:"invalid_outcome"});
        Object.assign(body,{status,outcome,resolved_at:status === "open" ? null : new Date().toISOString()});
      }
      if (data.title !== undefined) {
        const title=String(data.title||"").trim(), description=String(data.description||"").slice(0,5000), category=String(data.category||"Autre").slice(0,80), source=safeMediaUrl(data.source_url,{optional:true}), image=safeMediaUrl(data.image_url,{image:true,optional:true});
        if(title.length<3||title.length>240||source===undefined||image===undefined) return json(res,400,{error:"invalid_prediction"});
        Object.assign(body,{title,description,category,source_url:source,image_url:image});
        if(image?.startsWith("data:image/")) body.image_url=await storeMediaImage(image);
      }
      if(!Object.keys(body).length) return json(res,400,{error:"empty_update"});
      const rows = await supabase("predictions", `id=eq.${predictionId}`, {method:"PATCH",prefer:"return=representation",body});
      if (!Array.isArray(rows) || !rows[0]) return json(res, 404, {error:"prediction_not_found"});
      const prediction = rows[0];
      if (previousRows[0]?.status === "open" && ["resolved","cancelled"].includes(body.status)) try {
        const votes = await supabase("votes", `select=user_id,choice&prediction_id=eq.${predictionId}`);
        const notices = (votes||[]).map(vote => {
          const won = body.status === "resolved" && vote.choice === body.outcome;
          const title = body.status === "cancelled" ? "Prédiction annulée" : won ? "Tu as gagné !" : "Résultat publié";
          const message = body.status === "cancelled" ? `La prédiction « ${prediction.title} » a été annulée.` : won ? `Bonne réponse sur « ${prediction.title} » ! Ton énergie a été mise à jour.` : `Le résultat de « ${prediction.title} » est ${body.outcome.toUpperCase()}.`;
          return {user_id:vote.user_id,kind:"prediction_result",title,message};
        });
        if (notices.length) await insertNotifications(notices);
      } catch (error) { console.warn("Prediction result notifications failed:", error.code || error.status || error.name || "unknown_error"); }
      return json(res, 200, prediction);
    } catch { return json(res, 503, {error:"prediction_update_failed"}); }
  }
  if (url.pathname.startsWith("/api/admin/predictions/") && req.method === "DELETE") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    const predictionId = decodeURIComponent(url.pathname.slice("/api/admin/predictions/".length));
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(predictionId)) return json(res, 400, {error:"invalid_prediction_id"});
    try {
      const rows = await supabase("predictions", `id=eq.${predictionId}&status=neq.resolved`, {method:"PATCH",prefer:"return=representation",body:{status:"cancelled"}});
      if (!Array.isArray(rows) || !rows.length) return json(res, 404, {error:"prediction_not_found"});
      return json(res, 200, {ok:true});
    } catch { return json(res, 503, {error:"database_unavailable"}); }
  }

  if (url.pathname === "/api/admin/announcements" && req.method === "GET") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    try { return json(res, 200, await supabase("announcements", "select=id,title,message,image_url,video_url,created_at&order=created_at.desc")); }
    catch { return json(res, 503, {error:"database_unavailable"}); }
  }
  if (url.pathname === "/api/admin/announcements" && req.method === "POST") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const data = JSON.parse(await requestBody(req, 2 * 1024 * 1024));
      const title = String(data.title || "").trim(), message = String(data.message || "").trim();
      const image = String(data.image_url || ""), video = String(data.video_url || "");
      if (!title || title.length > 160 || message.length > 5000 || image.length > 1_500_000 || video.length > 2000) return json(res, 400, {error:"invalid_announcement"});
      const inserted = await supabase("announcements", "select=id,title,message,image_url,video_url,created_at", {method:"POST",prefer:"return=representation",body:{title,message,image_url:image||null,video_url:video||null}});
      const announcement = Array.isArray(inserted) ? inserted[0] : null;
      if (!announcement) return json(res, 503, {error:"announcement_failed"});
      const people = await supabase("users", "select=id&status=eq.active&limit=10000");
      if (Array.isArray(people) && people.length) {
        const notifications = people.map(person => ({user_id:person.id,announcement_id:announcement.id,kind:"announcement",title,message}));
        for (let offset=0; offset<notifications.length; offset+=500) await supabase("notifications", "", {method:"POST",prefer:"return=minimal",body:notifications.slice(offset,offset+500)});
      }
      return json(res, 201, announcement);
    } catch { return json(res, 503, {error:"announcement_failed"}); }
  }
  if (url.pathname === "/api/notifications" && req.method === "GET") {
    const session = currentUserSession(req);
    if (!session) return json(res, 401, {error:"login_required"});
    try {
      const notifications = await supabase("notifications", `select=id,title,message,kind,read_at,created_at,announcement_id&user_id=eq.${session.userId}&order=created_at.desc&limit=200`);
      const ids = [...new Set((notifications||[]).map(x=>x.announcement_id).filter(Boolean))];
      const announcements = ids.length ? await supabase("announcements", `select=id,image_url,video_url&id=in.(${ids.join(",")})`) : [];
      const byId = new Map((announcements||[]).map(x=>[x.id,x]));
      return json(res, 200, (notifications||[]).map(x=>({...x,...(byId.get(x.announcement_id)||{})})));
    } catch { return json(res, 503, {error:"notifications_unavailable"}); }
  }
  if (url.pathname === "/api/notifications/read" && req.method === "POST") {
    const session = currentUserSession(req);
    if (!session) return json(res, 401, {error:"login_required"});
    try {
      await supabase("notifications", `user_id=eq.${session.userId}&read_at=is.null`, {method:"PATCH",prefer:"return=minimal",body:{read_at:new Date().toISOString()}});
      return json(res, 200, {ok:true});
    } catch { return json(res, 503, {error:"notifications_unavailable"}); }
  }

  if (url.pathname === "/api/admin/users" && req.method === "GET") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    try {
      const rows = await supabase("users", "select=id,username,status,created_at&status=neq.deleted&order=created_at.desc");
      return json(res, 200, Array.isArray(rows) ? rows : []);
    } catch { return json(res, 503, {error:"database_unavailable"}); }
  }
  if (url.pathname.startsWith("/api/admin/users/") && url.pathname.endsWith("/recovery-code") && req.method === "POST") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    const userId = decodeURIComponent(url.pathname.slice("/api/admin/users/".length, -"/recovery-code".length));
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(userId)) return json(res, 400, {error:"invalid_user_id"});
    try {
      const accounts = await supabase("users", `select=id,username&id=eq.${userId}&status=eq.active&limit=1`);
      if (!Array.isArray(accounts) || !accounts[0]) return json(res, 404, {error:"user_not_found"});
      const temporaryCode = crypto.randomBytes(18).toString("base64url");
      const recoveryCodeHash = await hashPersonalCode(temporaryCode);
      const updated = await supabase("users", `id=eq.${userId}&status=eq.active`, {method:"PATCH",prefer:"return=representation",body:{recovery_code_hash:recoveryCodeHash}});
      if (!Array.isArray(updated) || !updated.length) return json(res, 404, {error:"user_not_found"});
      try { await supabase("admin_audit_log", "", {method:"POST",prefer:"return=minimal",body:{action:"recovery_code_reset",target_type:"user",target_id:userId,details:{username:accounts[0].username}}}); } catch { console.error("Recovery reset audit entry failed"); }
      return json(res, 200, {ok:true,username:accounts[0].username,temporaryCode});
    } catch { return json(res, 503, {error:"recovery_reset_failed"}); }
  }
  if (url.pathname.startsWith("/api/admin/users/") && req.method === "DELETE") {
    if (!isAdmin(req)) return json(res, 401, {error:"admin_required"});
    if (!getSupabaseConfig()) return json(res, 503, {error:"database_not_configured"});
    const userId = decodeURIComponent(url.pathname.slice("/api/admin/users/".length));
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(userId)) return json(res, 400, {error:"invalid_user_id"});
    try {
      const rows = await supabase("users", `id=eq.${userId}&status=eq.active`, {method:"PATCH",prefer:"return=representation",body:{status:"suspended"}});
      if (!Array.isArray(rows) || !rows.length) return json(res, 404, {error:"user_not_found"});
      return json(res, 200, {ok:true});
    } catch { return json(res, 503, {error:"database_unavailable"}); }
  }
  if (req.method !== "GET" && req.method !== "HEAD") return respond(res, 405, "Method not allowed");
  let pathname;
  try { pathname = decodeURIComponent(url.pathname); } catch { return respond(res, 400, "Bad request"); }
  const permalinkMatch = pathname.match(/^\/(actualites|medias)\/([a-z0-9]+(?:-[a-z0-9]+)*)$/);
  if (pathname === "/") pathname = "/index.html";
  if (permalinkMatch) pathname = "/article.html";
  const basename = path.basename(pathname);
  if (basename.startsWith(".") || basename === "server.js" || basename === "start-46prediction.bat" || basename === ".env.example") return respond(res, 404, "Not found");
  if (basename.startsWith("admin") && basename !== "admin-login.html" && basename.endsWith(".html") && !isAdmin(req)) {
    res.writeHead(302, {"Location":"/","Cache-Control":"no-store"});
    return res.end();
  }
  const target = path.resolve(ROOT, "." + pathname);
  const relative = path.relative(ROOT, target);
  if (relative.startsWith("..") || path.isAbsolute(relative) || !fs.existsSync(target) || !fs.statSync(target).isFile()) return respond(res, 404, "Not found");
  const type = MIME[path.extname(target).toLowerCase()] || "application/octet-stream";
  if (permalinkMatch && req.method === "GET") {
    try {
      const rows = await supabase("media_publications", `select=title,description,image_url,source_url,slug,content_type&slug=eq.${permalinkMatch[2]}&status=eq.published&limit=1`);
      if (!Array.isArray(rows) || !rows[0]) return respond(res, 404, "Publication introuvable");
      const item = rows[0];
      const escapeHtml = value => String(value || "").replace(/[&<>\"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'\"':"&quot;"}[c]));
      let html = fs.readFileSync(target,"utf8");
      html = html.replace("<title>Publication — 46 INFORMATION</title>", `<title>${escapeHtml(item.title)} — 46 INFORMATION</title>`)
        .replace('content="Publication — 46 INFORMATION"', `content="${escapeHtml(item.title)}"`)
        .replace('content="Consulte cette publication et sa source originale sur 46 INFORMATION."', `content="${escapeHtml(item.description)}"`)
        .replace('content=""', `content="${escapeHtml(item.image_url)}"`)
        .replace('<meta property="og:url" content="">', `<meta property="og:url" content="${escapeHtml(new URL(req.url, `${IS_PRODUCTION ? "https" : "http"}://${req.headers.host}`).href)}">`);
      return respond(res,200,html,{"Content-Type":"text/html; charset=utf-8","Cache-Control":"public, max-age=60"});
    } catch { return respond(res,503,"Publication temporairement indisponible"); }
  }
  res.writeHead(200, {"Content-Type":type,"Cache-Control":"no-cache","X-Content-Type-Options":"nosniff"});
  if (req.method === "HEAD") return res.end();
  fs.createReadStream(target).pipe(res);
});

server.listen(PORT, HOST, () => {
  console.log(`46 INFORMATION server listening on ${HOST}:${PORT}`);
  console.log(`Supabase database: ${getSupabaseConfig() ? "configured" : "not yet configured"}`);
  console.log(`Admin code: ${ADMIN_CODE ? "configured" : "missing (required in production)"}`);
});

