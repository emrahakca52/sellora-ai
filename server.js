const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const port = Number(process.env.PORT || 3000);
const root = path.join(__dirname, "public");
const dataDir = path.join(__dirname, "data");
const draftsFile = path.join(dataDir, "drafts.json");
const types = { ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript" };

fs.mkdirSync(dataDir, { recursive: true });
let drafts = [];
try { drafts = JSON.parse(fs.readFileSync(draftsFile, "utf8")); if (!Array.isArray(drafts)) drafts = []; } catch { drafts = []; }

function persistDrafts() {
  const temp = draftsFile + ".tmp";
  fs.writeFileSync(temp, JSON.stringify(drafts, null, 2), { mode: 0o600 });
  fs.renameSync(temp, draftsFile);
}
function out(res, status, value, type = "application/json; charset=utf-8") {
  res.writeHead(status, { "content-type": type, "cache-control": "no-store", "x-content-type-options": "nosniff" });
  res.end(type.includes("json") ? JSON.stringify(value) : value);
}
function sessionToken(expiresAt) {
  const payload = Buffer.from(JSON.stringify({ exp: expiresAt })).toString("base64url");
  const signature = crypto.createHmac("sha256", process.env.ADMIN_API_KEY || "").update(payload).digest("base64url");
  return payload + "." + signature;
}
function validSession(token) {
  const secret = process.env.ADMIN_API_KEY || "";
  if (!secret || !token) return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const signature = crypto.createHmac("sha256", secret).update(parts[0]).digest("base64url");
  const a = Buffer.from(signature), b = Buffer.from(parts[1]);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  try { return Number(JSON.parse(Buffer.from(parts[0], "base64url").toString()).exp) > Date.now(); } catch { return false; }
}
function authorized(req) {
  const cookie = (req.headers.cookie || "").split(";").map(x => x.trim()).find(x => x.startsWith("sellora_session="));
  if (validSession(cookie?.slice("sellora_session=".length))) return true;
  const expected = process.env.ADMIN_API_KEY || "";
  const supplied = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  const a = Buffer.from(expected), b = Buffer.from(supplied);
  return !!expected && a.length === b.length && crypto.timingSafeEqual(a, b);
}
async function readBody(req, max = 50000) {
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (Buffer.byteLength(raw) > max) throw Object.assign(new Error("İstek çok büyük."), { status: 413 });
  }
  return JSON.parse(raw || "{}");
}
async function upstream(url, options = {}) {
  const response = await fetch(url, { ...options, signal: AbortSignal.timeout(15000) });
  const text = await response.text();
  let data;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { message: text.slice(0, 500) }; }
  if (!response.ok) throw Object.assign(new Error(data.message || data.error || `Servis HTTP ${response.status}`), { status: response.status >= 500 ? 502 : response.status });
  return data;
}
function printifyHeaders() {
  if (!process.env.PRINTIFY_API_TOKEN) throw Object.assign(new Error("PRINTIFY_API_TOKEN tanımlı değil."), { status: 503 });
  return { Authorization: `Bearer ${process.env.PRINTIFY_API_TOKEN}`, "User-Agent": "SelloraAI/1.0" };
}
const etsyOAuth = { state: null, verifier: null, accessToken: null, refreshToken: null, expiresAt: 0, userId: null };
function tokenEncryptionKey() {
  const key = Buffer.from(process.env.SUPABASE_TOKEN_ENCRYPTION_KEY || "", "base64");
  if (key.length !== 32) throw Object.assign(new Error("SUPABASE_TOKEN_ENCRYPTION_KEY 32 bayt base64 olmalı."), { status: 503 });
  return key;
}
function encryptToken(value) {
  if (!value) return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", tokenEncryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(String(value), "utf8"), cipher.final()]);
  return [iv.toString("base64"), cipher.getAuthTag().toString("base64"), encrypted.toString("base64")].join(".");
}
function decryptToken(value) {
  if (!value) return null;
  const [iv, tag, data] = String(value).split(".");
  const decipher = crypto.createDecipheriv("aes-256-gcm", tokenEncryptionKey(), Buffer.from(iv, "base64"));
  decipher.setAuthTag(Buffer.from(tag, "base64"));
  return Buffer.concat([decipher.update(Buffer.from(data, "base64")), decipher.final()]).toString("utf8");
}
function supabaseConfig() {
  const url = (process.env.SUPABASE_URL || "").replace(/\/+$/, "");
  const key = process.env.SUPABASE_SECRET_KEY || "";
  if (!url.startsWith("https://") || !key) throw Object.assign(new Error("Supabase URL ve sunucu gizli anahtarı tanımlı değil."), { status: 503 });
  return { url, key };
}
async function supabaseRequest(table, query = "", options = {}) {
  const { url, key } = supabaseConfig();
  const response = await fetch(url + "/rest/v1/" + table + query, {
    ...options,
    signal: AbortSignal.timeout(15000),
    headers: { apikey: key, Authorization: "Bearer " + key, "Content-Type": "application/json", ...(options.headers || {}) }
  });
  const body = await response.text();
  if (!response.ok) throw new Error("Supabase veri işlemi başarısız (HTTP " + response.status + ").");
  return body ? JSON.parse(body) : null;
}
async function saveEtsyTokens() {
  if (!etsyOAuth.accessToken || !etsyOAuth.refreshToken) throw new Error("Etsy token bilgileri eksik.");
  const row = {
    provider: "etsy",
    account_key: String(etsyOAuth.userId || "EmayStudio52"),
    access_token_ciphertext: encryptToken(etsyOAuth.accessToken),
    refresh_token_ciphertext: encryptToken(etsyOAuth.refreshToken),
    expires_at: new Date(etsyOAuth.expiresAt).toISOString(),
    metadata: { userId: etsyOAuth.userId, shopName: "EmayStudio52" },
    updated_at: new Date().toISOString()
  };
  await supabaseRequest("integration_tokens", "?on_conflict=provider,account_key", {
    method: "POST", headers: { Prefer: "resolution=merge-duplicates,return=minimal" }, body: JSON.stringify(row)
  });
}
async function restoreEtsyTokens() {
  if (!process.env.SUPABASE_URL || !process.env.SUPABASE_SECRET_KEY || !process.env.SUPABASE_TOKEN_ENCRYPTION_KEY) return;
  const rows = await supabaseRequest("integration_tokens", "?provider=eq.etsy&select=*&limit=1");
  if (!rows || !rows.length) return;
  const row = rows[0];
  etsyOAuth.accessToken = decryptToken(row.access_token_ciphertext);
  etsyOAuth.refreshToken = decryptToken(row.refresh_token_ciphertext);
  etsyOAuth.expiresAt = row.expires_at ? new Date(row.expires_at).getTime() : 0;
  etsyOAuth.userId = row.metadata?.userId || row.account_key;
}
function etsyKey() {
  if (!process.env.ETSY_API_KEY || !process.env.ETSY_SHARED_SECRET)
    throw Object.assign(new Error("Render ortamına ETSY_API_KEY ve ETSY_SHARED_SECRET eklenmeli."), { status: 503 });
  return process.env.ETSY_API_KEY + ":" + process.env.ETSY_SHARED_SECRET;
}
function etsyBearer() {
  const token = process.env.ETSY_ACCESS_TOKEN || etsyOAuth.accessToken;
  if (!token) throw Object.assign(new Error("Önce Etsy OAuth bağlantısı kurulmalı."), { status: 401 });
  return token.includes(".") ? token : (etsyOAuth.userId ? etsyOAuth.userId + "." + token : token);
}
async function etsyRequest(url, options = {}) {
  if (!process.env.ETSY_ACCESS_TOKEN && etsyOAuth.refreshToken && etsyOAuth.expiresAt && Date.now() > etsyOAuth.expiresAt - 60000) {
    const body = new URLSearchParams({ grant_type: "refresh_token", client_id: process.env.ETSY_API_KEY || "", refresh_token: etsyOAuth.refreshToken });
    const renewed = await upstream("https://api.etsy.com/v3/public/oauth/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: body.toString() });
    etsyOAuth.accessToken = renewed.access_token;
    etsyOAuth.refreshToken = renewed.refresh_token || etsyOAuth.refreshToken;
    etsyOAuth.expiresAt = Date.now() + Number(renewed.expires_in || 3600) * 1000;
    etsyOAuth.userId = String(renewed.access_token || "").split(".")[0] || etsyOAuth.userId;
    await saveEtsyTokens();
  }
  return upstream(url, { ...options, headers: { "x-api-key": etsyKey(), Authorization: "Bearer " + etsyBearer(), ...(options.headers || {}) } });
}
function pkcePair() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}
async function route(req, res) {
  const url = new URL(req.url, "http://localhost");
  if (req.method === "GET" && (url.pathname === "/health" || url.pathname === "/api/health"))
    return out(res, 200, { ok: true, app: "Sellora AI" });

  if (req.method === "POST" && url.pathname === "/api/login") {
    try {
      const body = await readBody(req, 5000);
      const expected = process.env.ADMIN_API_KEY || "";
      const supplied = String(body.password || "");
      const a = Buffer.from(expected), b = Buffer.from(supplied);
      if (!expected || a.length !== b.length || !crypto.timingSafeEqual(a, b))
        return out(res, 401, { error: "Yönetici şifresi hatalı." });
      const expiresAt = Date.now() + 30 * 24 * 60 * 60 * 1000;
      res.setHeader("Set-Cookie", "sellora_session=" + sessionToken(expiresAt) + "; Max-Age=2592000; Path=/; HttpOnly; Secure; SameSite=Strict");
      return out(res, 200, { ok: true, expiresAt });
    } catch (e) { return out(res, e.status || 400, { error: e.message || "Giriş başarısız." }); }
  }
  if (req.method === "POST" && url.pathname === "/api/logout") {
    res.setHeader("Set-Cookie", "sellora_session=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Strict");
    return out(res, 200, { ok: true });
  }

  if (req.method === "GET" && url.pathname === "/api/status") {
    return out(res, 200, {
      shop: "EmayStudio52", draftCount: drafts.length, publishingEnabled: false,
      configuration: {
        adminKeyConfigured: !!process.env.ADMIN_API_KEY,
        etsyApiKeyConfigured: !!process.env.ETSY_API_KEY,
        etsySharedSecretConfigured: !!process.env.ETSY_SHARED_SECRET,
        etsyRedirectUriConfigured: !!process.env.ETSY_REDIRECT_URI,
        etsyRedirectUri: process.env.ETSY_REDIRECT_URI || null,
        oauthSessionActive: !!(etsyOAuth.state && etsyOAuth.verifier)
      },
      integrations: {
        etsy: !!(process.env.ETSY_API_KEY && process.env.ETSY_SHARED_SECRET && (process.env.ETSY_ACCESS_TOKEN || etsyOAuth.accessToken)),
        printify: !!process.env.PRINTIFY_API_TOKEN,
        cj: !!(process.env.CJ_ACCESS_TOKEN || process.env.CJ_API_KEY),
        openai: !!process.env.OPENAI_API_KEY
      }
    });
  }

  if (req.method === "GET" && url.pathname === "/api/etsy/oauth/callback") {
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    if (!code || !state || !etsyOAuth.state || state !== etsyOAuth.state || !etsyOAuth.verifier)
      return out(res, 400, "<h2>Etsy bağlantısı doğrulanamadı.</h2><p>Güvenlik doğrulaması başarısız. Panelden yeniden başlat.</p>", "text/html; charset=utf-8");
    try {
      const body = new URLSearchParams({ grant_type: "authorization_code", client_id: process.env.ETSY_API_KEY || "", redirect_uri: process.env.ETSY_REDIRECT_URI || "", code, code_verifier: etsyOAuth.verifier });
      const token = await upstream("https://api.etsy.com/v3/public/oauth/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: body.toString() });
      etsyOAuth.accessToken = token.access_token;
      etsyOAuth.refreshToken = token.refresh_token;
      etsyOAuth.expiresAt = Date.now() + Number(token.expires_in || 3600) * 1000;
      etsyOAuth.userId = String(token.access_token || "").split(".")[0] || null;
      await saveEtsyTokens();
      etsyOAuth.state = null; etsyOAuth.verifier = null;
      return out(res, 200, "<h2>Etsy bağlantısı başarıyla kaydedildi.</h2><p>Etsy erişim ve yenileme tokenları Supabase veritabanına şifreli olarak kaydedildi.</p><p>Sellora paneline dönebilirsin.</p>", "text/html; charset=utf-8");
    } catch (e) { return out(res, e.status || 502, "<h2>Etsy token alınamadı.</h2><p>" + String(e.message).replace(/[<>&"]/g, "") + "</p>", "text/html; charset=utf-8"); }
  }

  if (url.pathname.startsWith("/api/") && !authorized(req))
    return out(res, 401, { error: "Yönetici anahtarı gerekli." });

  if (req.method === "POST" && url.pathname === "/api/design/generate-and-upload") {
    try {
      const body = await readBody(req, 5000);
      const theme = String(body.theme || "scenic").slice(0, 30);
      if (theme !== "scenic") return out(res, 400, { error: "Şimdilik scenic tasarım teması destekleniyor." });
      // Print-ready vector artwork: geometry only (no font-dependent text), transparent canvas.
      const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="4500" height="5400" viewBox="0 0 4500 5400">
        <g transform="translate(450 620)">
          <circle cx="1800" cy="1450" r="790" fill="#D87942"/>
          <path d="M0 3000 L1020 1580 L1500 2180 L2220 1120 L3150 2460 L3600 3000 Z" fill="#244B3A"/>
          <path d="M1020 1580 L1500 2180 L1300 2000 L1120 1880 Z" fill="#F2D49B"/>
          <path d="M2220 1120 L3150 2460 L2670 2090 L2410 1810 Z" fill="#F2D49B"/>
          <path d="M0 3000 Q850 2520 1510 2830 T3600 2740 L3600 3400 L0 3400 Z" fill="#355E48"/>
          <path d="M0 3400 Q780 3170 1430 3440 T3600 3320 L3600 3860 L0 3860 Z" fill="#D9A45D"/>
          <path d="M1770 3860 C1640 3400 2020 3260 1880 2920 C1770 2650 2050 2500 2180 2360" fill="none" stroke="#F5E7C8" stroke-width="88" stroke-linecap="round"/>
          <g fill="#173A2C">
            <path d="M300 3050 l170 -500 170 500 h-95 l150 340 h-350 l150 -340z"/>
            <path d="M2950 2900 l150 -450 150 450 h-85 l135 310 h-300 l135 -310z"/>
            <path d="M700 3200 l115 -340 115 340 h-65 l100 230 h-230 l100 -230z"/>
          </g>
          <path d="M250 4050 H3350" stroke="#D87942" stroke-width="42" stroke-linecap="round"/>
          <path d="M650 4210 H2950" stroke="#D9A45D" stroke-width="28" stroke-linecap="round"/>
        </g>
      </svg>`;
      const contents = Buffer.from(svg, "utf8").toString("base64");
      const uploaded = await upstream("https://api.printify.com/v1/uploads/images.json", {
        method: "POST", headers: { ...printifyHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ file_name: "sellora-original-scenic-route.svg", contents })
      });
      return out(res, 201, { upload: uploaded, design: { name: "Scenic Route — original geometric vector", format: "SVG", width: 4500, height: 5400 }, note: "Özgün vektör tasarımı Printify medya kütüphanesine yüklendi; henüz ürün oluşturulmadı." });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "POST" && url.pathname === "/api/printify/uploads") {
    try {
      const body = await readBody(req, 15000000);
      const fileName = String(body.fileName || "sellora-design.png").slice(0, 180);
      const contents = String(body.contents || "");
      if (!contents || contents.length > 14000000 || !/^[A-Za-z0-9+/]+={0,2}$/.test(contents))
        return out(res, 400, { error: "Geçerli base64 görsel içeriği gerekli (PNG/JPG)." });
      const uploaded = await upstream("https://api.printify.com/v1/uploads/images.json", {
        method: "POST", headers: { ...printifyHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ file_name: fileName, contents })
      });
      return out(res, 201, { upload: uploaded });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/etsy/oauth/start") {
    try {
      const key = etsyKey();
      const redirect = process.env.ETSY_REDIRECT_URI || "";
      if (!redirect.startsWith("https://")) return out(res, 503, { error: "ETSY_REDIRECT_URI Render ortamında HTTPS callback adresi olarak tanımlanmalı." });
      const { verifier, challenge } = pkcePair();
      etsyOAuth.verifier = verifier;
      etsyOAuth.state = crypto.randomBytes(24).toString("hex");
      const params = new URLSearchParams({ response_type: "code", client_id: process.env.ETSY_API_KEY, redirect_uri: redirect, scope: "listings_r listings_w shops_r transactions_r transactions_w", state: etsyOAuth.state, code_challenge: challenge, code_challenge_method: "S256" });
      return out(res, 200, { authorizationUrl: "https://www.etsy.com/oauth/connect?" + params.toString(), redirectUri: redirect, apiKeyConfigured: !!key });
    } catch (e) { return out(res, e.status || 503, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/etsy/receipts") {
    try {
      const shopId = url.searchParams.get("shopId");
      if (!shopId || !/^\d+$/.test(shopId)) return out(res, 400, { error: "Etsy shopId gerekli." });
      const limit = Math.max(1, Math.min(100, Number(url.searchParams.get("limit") || 25)));
      const receipts = await etsyRequest(`https://openapi.etsy.com/v3/application/shops/${shopId}/receipts?limit=${limit}&was_shipped=false`);
      return out(res, 200, receipts);
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "POST" && url.pathname === "/api/printify/orders") {
    try {
      const body = await readBody(req, 100000);
      const shopId = String(body.shopId || "");
      const externalId = String(body.externalId || "").slice(0, 100);
      const lineItems = Array.isArray(body.line_items) ? body.line_items : [];
      const address = body.address_to;
      if (!/^\d+$/.test(shopId) || !externalId || !lineItems.length || !address || !address.first_name || !address.address1 || !address.city || !address.country || !address.zip)
        return out(res, 400, { error: "Printify shopId, externalId, line_items ve eksiksiz teslimat adresi gerekli." });
      const order = await upstream(`https://api.printify.com/v1/shops/${shopId}/orders.json`, {
        method: "POST", headers: { ...printifyHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ external_id: externalId, label: String(body.label || externalId), line_items: lineItems, shipping_method: Number(body.shipping_method || 1), send_shipping_notification: false, address_to: address })
      });
      return out(res, 201, { order, note: "Printify siparişi oluşturuldu. Üretime gönderme ayrıca onaylanmalıdır." });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "POST" && url.pathname === "/api/printify/orders/send-to-production") {
    try {
      const body = await readBody(req);
      const shopId = String(body.shopId || ""), orderId = String(body.orderId || "");
      if (!/^\d+$/.test(shopId) || !orderId) return out(res, 400, { error: "shopId ve orderId gerekli." });
      const result = await upstream(`https://api.printify.com/v1/shops/${shopId}/orders/${encodeURIComponent(orderId)}/send_to_production.json`, { method: "POST", headers: printifyHeaders() });
      return out(res, 200, { result });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "POST" && url.pathname === "/api/etsy/receipts/tracking") {
    try {
      const body = await readBody(req);
      const shopId = String(body.shopId || ""), receiptId = String(body.receiptId || "");
      const trackingCode = String(body.trackingCode || ""), carrierName = String(body.carrierName || "");
      if (!/^\d+$/.test(shopId) || !/^\d+$/.test(receiptId) || !trackingCode || !carrierName)
        return out(res, 400, { error: "shopId, receiptId, trackingCode ve carrierName gerekli." });
      const result = await etsyRequest(`https://openapi.etsy.com/v3/application/shops/${shopId}/receipts/${receiptId}/tracking`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tracking_code: trackingCode, carrier_name: carrierName, send_bcc: false })
      });
      return out(res, 200, { result });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/etsy/shipping-profiles") {
    try {
      const shopId = url.searchParams.get("shopId");
      if (!shopId || !/^\d+$/.test(shopId)) return out(res, 400, { error: "Etsy shopId gerekli." });
      const data = await etsyRequest(`https://api.etsy.com/v3/application/shops/${shopId}/shipping-profiles`);
      return out(res, 200, data);
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/etsy/readiness-states") {
    try {
      const data = await etsyRequest("https://api.etsy.com/v3/application/shipping/readiness-state-definitions");
      return out(res, 200, data);
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "POST" && url.pathname === "/api/etsy/listings/draft") {
    try {
      const body = await readBody(req, 200000);
      const shopId = String(body.shopId || "");
      const title = String(body.title || "").trim().slice(0, 140);
      const description = String(body.description || "").trim();
      const price = Number(body.price);
      const quantity = Math.max(1, Math.min(999, Number(body.quantity || 1)));
      const taxonomyId = Number(body.taxonomyId);
      const shippingProfileId = Number(body.shippingProfileId);
      const readinessStateId = Number(body.readinessStateId);
      if (!/^\d+$/.test(shopId) || !title || !description || !Number.isFinite(price) || price <= 0 || !Number.isInteger(taxonomyId) || taxonomyId <= 0 || !Number.isInteger(shippingProfileId) || shippingProfileId <= 0 || !Number.isInteger(readinessStateId) || readinessStateId <= 0)
        return out(res, 400, { error: "shopId, title, description, price, taxonomyId, shippingProfileId ve readinessStateId zorunlu." });
      const payload = new URLSearchParams({
        quantity: String(quantity), title, description, price: String(price),
        who_made: "i_did", when_made: "made_to_order",
        taxonomy_id: String(taxonomyId), shipping_profile_id: String(shippingProfileId),
        readiness_state_id: String(readinessStateId), is_supply: "false", type: "physical"
      });
      const created = await etsyRequest(`https://api.etsy.com/v3/application/shops/${shopId}/listings`, {
        method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: payload.toString()
      });
      return out(res, 201, { listing: created, state: "draft", note: "Etsy ilanı taslak olarak oluşturuldu; yayınlanmadı." });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/etsy/shop") {
    try {
      const userId = etsyOAuth.userId || String(process.env.ETSY_ACCESS_TOKEN || "").split(".")[0];
      if (!userId) return out(res, 502, { error: "Etsy kullanıcı kimliği alınamadı." });
      const shops = await etsyRequest(`https://api.etsy.com/v3/application/users/${userId}/shops`);
      return out(res, 200, { userId, shops });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/printify/shops") {
    try {
      const shops = await upstream("https://api.printify.com/v1/shops.json", { headers: printifyHeaders() });
      return out(res, 200, { shops });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/printify/catalog/blueprints") {
    try {
      const blueprints = await upstream("https://api.printify.com/v1/catalog/blueprints.json", { headers: printifyHeaders() });
      return out(res, 200, { blueprints });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/printify/catalog/providers") {
    const blueprintId = url.searchParams.get("blueprintId");
    if (!blueprintId || !/^\d+$/.test(blueprintId)) return out(res, 400, { error: "Geçerli blueprintId gerekli." });
    try {
      const providers = await upstream(`https://api.printify.com/v1/catalog/blueprints/${blueprintId}/print_providers.json`, { headers: printifyHeaders() });
      return out(res, 200, { providers });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/printify/catalog/shipping") {
    const blueprintId = url.searchParams.get("blueprintId");
    const providerId = url.searchParams.get("providerId");
    if (!blueprintId || !/^\d+$/.test(blueprintId) || !providerId || !/^\d+$/.test(providerId))
      return out(res, 400, { error: "Geçerli blueprintId ve providerId gerekli." });
    try {
      const shipping = await upstream(`https://api.printify.com/v1/catalog/blueprints/${blueprintId}/print_providers/${providerId}/shipping.json`, { headers: printifyHeaders() });
      return out(res, 200, { shipping });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/printify/catalog/variants") {
    const blueprintId = url.searchParams.get("blueprintId");
    const providerId = url.searchParams.get("providerId");
    if (!blueprintId || !/^\d+$/.test(blueprintId) || !providerId || !/^\d+$/.test(providerId))
      return out(res, 400, { error: "Geçerli blueprintId ve providerId gerekli." });
    try {
      const variants = await upstream(`https://api.printify.com/v1/catalog/blueprints/${blueprintId}/print_providers/${providerId}/variants.json`, { headers: printifyHeaders() });
      return out(res, 200, { variants });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/printify/catalog/preflight") {
    const blueprintId = String(url.searchParams.get("blueprintId") || "5");
    const country = String(url.searchParams.get("country") || "TR").toUpperCase();
    if (!/^\\d+$/.test(blueprintId) || !/^[A-Z]{2}$/.test(country))
      return out(res, 400, { error: "Geçerli blueprintId ve iki harfli ülke kodu gerekli." });
    try {
      const providers = await upstream(`https://api.printify.com/v1/catalog/blueprints/${blueprintId}/print_providers.json`, { headers: printifyHeaders() });
      const results = await Promise.all((Array.isArray(providers) ? providers : providers.data || []).map(async provider => {
        const [variantsResult, shippingResult] = await Promise.allSettled([
          upstream(`https://api.printify.com/v1/catalog/blueprints/${blueprintId}/print_providers/${provider.id}/variants.json?show-out-of-stock=1`, { headers: printifyHeaders() }),
          upstream(`https://api.printify.com/v1/catalog/blueprints/${blueprintId}/print_providers/${provider.id}/shipping.json`, { headers: printifyHeaders() })
        ]);
        const rawVariants = variantsResult.status === "fulfilled" ? variantsResult.value : {};
        const variantList = Array.isArray(rawVariants) ? rawVariants :
          Array.isArray(rawVariants.variants) ? rawVariants.variants :
          Array.isArray(rawVariants.data) ? rawVariants.data :
          Array.isArray(rawVariants.items) ? rawVariants.items : [];
        const shipping = shippingResult.status === "fulfilled" ? shippingResult.value : {};
        const profiles = Array.isArray(shipping.profiles) ? shipping.profiles :
          Array.isArray(shipping.data?.attributes?.profiles) ? shipping.data.attributes.profiles :
          Array.isArray(shipping.data) ? shipping.data : [];
        const exactCountryProfiles = profiles.filter(p => Array.isArray(p.countries) && p.countries.includes(country));
        const worldwideFallbackProfiles = profiles.filter(p => Array.isArray(p.countries) && p.countries.includes("REST_OF_THE_WORLD"));
        const printable = variantList.filter(v => Array.isArray(v.placeholders) && v.placeholders.some(p => p.position === "front"));
        return {
          providerId: provider.id, provider: provider.title,
          variantsFound: variantList.length, frontPrintVariants: printable.length,
          catalogProductionCostField: false,
          exactCountryShippingRecords: exactCountryProfiles.length,
          worldwideFallbackShippingRecords: worldwideFallbackProfiles.length,
          shippingSample: [...exactCountryProfiles, ...worldwideFallbackProfiles].slice(0, 3).map(p => ({
            matchType: p.countries.includes(country) ? "exact_country" : "rest_of_world_fallback",
            countries: p.countries,
            firstItem: p.first_item, additionalItems: p.additional_items,
            variantCount: Array.isArray(p.variant_ids) ? p.variant_ids.length : 0
          })),
          variantResponseKeys: rawVariants && typeof rawVariants === "object" && !Array.isArray(rawVariants) ? Object.keys(rawVariants) : [],
          variantLookupError: variantsResult.status === "rejected" ? variantsResult.reason.message : null,
          shippingLookupError: shippingResult.status === "rejected" ? shippingResult.reason.message : null
        };
      }));
      const hasExactShipping = results.some(x => x.exactCountryShippingRecords > 0);
      const hasWorldwideFallback = results.some(x => x.worldwideFallbackShippingRecords > 0);
      return out(res, 200, {
        blueprintId: Number(blueprintId), country, providers: results,
        productCreationReady: false,
        productionCostSource: "Printify V1 catalog variants endpoint does not expose a production-cost field; variant price is supplied by the merchant when creating a shop product.",
        shippingCoverage: hasExactShipping ? "exact_country_profile_available" : hasWorldwideFallback ? "REST_OF_THE_WORLD_fallback_only" : "no_country_profile_found",
        blockedReason: "Printify katalog API'si varyant kimliği ve baskı alanlarını sağlıyor; üretim maliyetini sağlamıyor. Türkiye için ayrıca ülkeye özel kargo profili bulunup bulunmadığı ayrıştırıldı. Maliyet doğrulanmadan ürün oluşturulmadı.",
        source: "Printify V1 catalog variants and shipping profiles"
      });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "POST" && url.pathname === "/api/automation/create-printify-draft") {
    let createdProduct = null;
    try {
      const body = await readBody(req, 10000);
      const shopId = String(body.shopId || "29938430");
      const uploadId = String(body.uploadId || "");
      const blueprintId = 5;
      const providerId = 99;
      const margin = Number(body.margin ?? 40);
      if (!/^\\d+$/.test(shopId) || !/^[a-f0-9]{16,40}$/i.test(uploadId) || !Number.isFinite(margin) || margin < 15 || margin > 80)
        return out(res, 400, { error: "Geçerli Printify görsel kimliği gerekli; kâr marjı %15–80 arasında olmalı." });

      const raw = await upstream(`https://api.printify.com/v1/catalog/blueprints/${blueprintId}/print_providers/${providerId}/variants.json?show-out-of-stock=0`, { headers: printifyHeaders() });
      const catalogVariants = Array.isArray(raw) ? raw : Array.isArray(raw.variants) ? raw.variants : [];
      const selected = catalogVariants.filter(v => Array.isArray(v.placeholders) && v.placeholders.some(p => p.position === "front" && p.decoration_method));
      if (!selected.length) return out(res, 422, { error: "Printify Choice sağlayıcısında uygun ön baskı varyantı bulunamadı." });

      const variantIds = selected.map(v => Number(v.id)).filter(Number.isInteger);
      const decoration = selected[0].placeholders.find(p => p.position === "front" && p.decoration_method);
      const title = "Scenic Route — Original Graphic T-Shirt";
      const description = "Original geometric landscape artwork, created for EmayStudio52. Made to order. Please review the size guide before ordering.";
      const productPayload = {
        title, description, blueprint_id: blueprintId, print_provider_id: providerId,
        variants: variantIds.map(id => ({ id, price: 1000, is_enabled: true })),
        print_areas: [{
          variant_ids: variantIds,
          placeholders: [{
            position: "front", decoration_method: decoration.decoration_method,
            images: [{ id: uploadId, x: 0.5, y: 0.5, scale: 1, angle: 0 }]
          }]
        }]
      };
      createdProduct = await upstream(`https://api.printify.com/v1/shops/${shopId}/products.json`, {
        method: "POST", headers: { ...printifyHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify(productPayload)
      });
      const productId = String(createdProduct.id || "");
      if (!productId) throw new Error("Printify ürün oluşturdu ancak ürün kimliği dönmedi.");

      const fullProduct = await upstream(`https://api.printify.com/v1/shops/${shopId}/products/${encodeURIComponent(productId)}.json`, { headers: printifyHeaders() });
      const pricedVariants = (fullProduct.variants || []).filter(v => v.is_enabled && Number.isFinite(Number(v.cost)) && Number(v.cost) > 0);
      if (!pricedVariants.length) {
        await upstream(`https://api.printify.com/v1/shops/${shopId}/products/${encodeURIComponent(productId)}.json`, { method: "DELETE", headers: printifyHeaders() });
        return out(res, 422, { state: "COST_NOT_VERIFIED", productRemoved: true, note: "Printify üretim maliyeti doğrulanamadığı için geçici ürün silindi. Satış fiyatı veya Etsy taslağı oluşturulmadı." });
      }
      const updatedVariants = (fullProduct.variants || []).map(v => {
        if (!v.is_enabled || !Number.isFinite(Number(v.cost)) || Number(v.cost) <= 0) return { id: v.id, price: v.price, is_enabled: !!v.is_enabled };
        const retail = Math.ceil((Number(v.cost) / (1 - margin / 100)) / 10) * 10;
        return { id: v.id, price: retail, is_enabled: true };
      });
      await upstream(`https://api.printify.com/v1/shops/${shopId}/products/${encodeURIComponent(productId)}.json`, {
        method: "PUT", headers: { ...printifyHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ variants: updatedVariants })
      });
      const costs = pricedVariants.map(v => ({ variantId: v.id, title: v.title, productionCost: Number(v.cost) / 100, retailPrice: (updatedVariants.find(x => x.id === v.id)?.price || 0) / 100, currency: "Printify shop currency" }));
      return out(res, 201, {
        state: "PRINTIFY_DRAFT_PRICED", productId, productTitle: title,
        provider: "Printify Choice", blueprintId, variantsCreated: variantIds.length,
        marginPercent: margin, costs, printifyVisible: fullProduct.visible,
        etsyPublished: false, note: "Printify ürünü oluşturuldu ve gerçek üretim maliyetine göre fiyatlandı. Etsy'ye aktarılmadı veya yayınlanmadı. Kargo ve Etsy ücretleri henüz bu marja dahil değildir."
      });
    } catch (e) {
      return out(res, e.status || 502, { error: e.message, productCreated: !!createdProduct, productId: createdProduct?.id || null, note: createdProduct ? "Ürün Printify'da oluşmuş olabilir; tekrar denemeden önce ürün listesini kontrol et." : "Ürün oluşturulamadı." });
    }
  }

  if (req.method === "POST" && url.pathname === "/api/printify/products/create") {
    try {
      const body = await readBody(req, 200000);
      const shopId = String(body.shopId || "");
      const product = body.product;
      if (!/^\d+$/.test(shopId) || !product || typeof product !== "object" || !Array.isArray(product.print_areas) || !Array.isArray(product.variants))
        return out(res, 400, { error: "Shop ID ile Printify ürün tanımı (variants ve print_areas) gerekli." });
      const created = await upstream(`https://api.printify.com/v1/shops/${shopId}/products.json`, {
        method: "POST", headers: { ...printifyHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify(product)
      });
      return out(res, 201, { product: created });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/printify/products") {
    const shopId = url.searchParams.get("shopId");
    if (!shopId || !/^\d+$/.test(shopId)) return out(res, 400, { error: "Geçerli Printify shopId gerekli." });
    try {
      const page = Math.max(1, Math.min(1000, Number(url.searchParams.get("page") || 1)));
      const products = await upstream(`https://api.printify.com/v1/shops/${shopId}/products.json?page=${page}&limit=50`, { headers: printifyHeaders() });
      return out(res, 200, products);
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/etsy/me") {
    if (!process.env.ETSY_API_KEY || !process.env.ETSY_SHARED_SECRET || !process.env.ETSY_ACCESS_TOKEN)
      return out(res, 503, { error: "ETSY_API_KEY ve ETSY_ACCESS_TOKEN tanımlanmalı." });
    try {
      const me = await upstream("https://openapi.etsy.com/v3/application/users/me", {
        headers: { "x-api-key": process.env.ETSY_API_KEY + ":" + process.env.ETSY_SHARED_SECRET, Authorization: `Bearer ${process.env.ETSY_ACCESS_TOKEN}` }
      });
      return out(res, 200, { connected: true, userId: me.user_id || me.userId || null });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET" && url.pathname === "/api/drafts")
    return out(res, 200, { drafts });

  if (req.method === "POST" && url.pathname === "/api/drafts") {
    try {
      const body = await readBody(req);
      const title = String(body.title || "").trim().slice(0, 140);
      const concept = String(body.concept || "").trim();
      const cost = Number(body.cost);
      const margin = Number(body.margin ?? 40);
      if (!title || !concept || concept.length > 10000 || !Number.isFinite(cost) || cost < 0 || !Number.isFinite(margin) || margin < 0 || margin > 95)
        return out(res, 400, { error: "Başlık, açıklama, maliyet ve %0–95 arası geçerli marj girin." });
      const draft = {
        id: crypto.randomUUID(), title, concept, cost, margin,
        suggestedPrice: Math.ceil((cost / (1 - margin / 100)) * 100) / 100,
        status: "DRAFT_REQUIRES_REVIEW", createdAt: new Date().toISOString(), published: false
      };
      drafts.unshift(draft); persistDrafts();
      return out(res, 201, { draft });
    } catch (e) { return out(res, e.status || 400, { error: e.status ? e.message : "Geçersiz JSON." }); }
  }

  if (req.method === "POST" && url.pathname === "/api/drafts/from-printify") {
    try {
      const body = await readBody(req);
      const shopId = String(body.shopId || "");
      const productId = String(body.productId || "");
      const margin = Number(body.margin ?? 40);
      if (!/^\d+$/.test(shopId) || !productId || productId.length > 100 || !Number.isFinite(margin) || margin < 0 || margin > 95)
        return out(res, 400, { error: "Shop ID, ürün ID ve geçerli marj gerekli." });
      const product = await upstream(`https://api.printify.com/v1/shops/${shopId}/products/${encodeURIComponent(productId)}.json`, { headers: printifyHeaders() });
      const enabled = (product.variants || []).filter(v => v.is_enabled && Number.isFinite(Number(v.price)));
      if (!product.title || !enabled.length) return out(res, 422, { error: "Ürün başlığı veya etkin varyant fiyatı bulunamadı." });
      const cost = Math.min(...enabled.map(v => Number(v.price))) / 100;
      const draft = {
        id: crypto.randomUUID(), title: String(product.title).slice(0, 140),
        concept: String(product.description || ""), cost, margin,
        suggestedPrice: Math.ceil((cost / (1 - margin / 100)) * 100) / 100,
        printifyProductId: product.id, printifyShopId: shopId,
        image: product.images?.[0]?.src || null,
        status: "DRAFT_REQUIRES_REVIEW", createdAt: new Date().toISOString(), published: false
      };
      drafts.unshift(draft); persistDrafts();
      return out(res, 201, { draft });
    } catch (e) { return out(res, e.status || 502, { error: e.message }); }
  }

  if (req.method === "GET") {
    const requested = decodeURIComponent(url.pathname === "/" ? "/index.html" : url.pathname);
    const file = path.resolve(root, "." + requested);
    if (file !== root && !file.startsWith(root + path.sep)) return out(res, 403, { error: "Forbidden" });
    return fs.readFile(file, (err, content) => err ? out(res, 404, { error: "Not found" }) : out(res, 200, content, types[path.extname(file)] || "application/octet-stream"));
  }
  return out(res, 404, { error: "Not found" });
}
const server = http.createServer((req, res) => route(req, res).catch(err => out(res, err.status || 500, { error: err.message || "Sunucu hatası." })));
async function start() {
  try {
    await restoreEtsyTokens();
    console.log(etsyOAuth.accessToken ? "Etsy kalıcı bağlantısı yüklendi." : "Etsy için kayıtlı token bulunamadı.");
  } catch (err) {
    console.error("Supabase token yükleme hatası:", err.message);
  }
  server.listen(port, "0.0.0.0", () => console.log("Sellora AI listening on " + port));
}
start();
