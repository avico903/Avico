'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const scrypt = promisify(crypto.scrypt);

(function loadDotEnv() {
  try {
    const raw = fs.readFileSync(path.join(__dirname, '.env'), 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq < 1) continue;
      const key = trimmed.slice(0, eq).trim();
      let value = trimmed.slice(eq + 1).trim();
      if ((value.startsWith('"') && value.endsWith('"')) ||
          (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1);
      if (!(key in process.env)) process.env[key] = value;
    }
  } catch {}
})();

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const PUBLIC_DIR = path.resolve(__dirname, 'public');
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const DB_FILE = path.join(DATA_DIR, 'db.json');
const MIN_USDT = Number(process.env.MIN_USDT) > 0 ? Number(process.env.MIN_USDT) : 1;
const MAX_USDT = Number(process.env.MAX_USDT) > 0 ? Number(process.env.MAX_USDT) : 100000;
const ORDER_TTL_MS = (Number(process.env.ORDER_TTL_MINUTES) > 0 ? Number(process.env.ORDER_TTL_MINUTES) : 30) * 60 * 1000;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const DEPOSIT_ADDRESS = String(process.env.DEPOSIT_ADDRESS || '').trim();
const ALLOW_PLACEHOLDER_ADDRESS = String(process.env.ALLOW_PLACEHOLDER_ADDRESS || '').toLowerCase() === 'true';
const ALLOWED_ORIGIN = String(process.env.ALLOWED_ORIGIN || '').trim();
const TRUST_PROXY = String(process.env.TRUST_PROXY || '').toLowerCase() === 'true';
const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const MAX_BODY_BYTES = 100 * 1024;
const CARD_ENCRYPTION_KEY_HEX = String(process.env.CARD_ENCRYPTION_KEY || '').trim();

if (ALLOWED_ORIGIN) {
  try {
    const origin = new URL(ALLOWED_ORIGIN);
    if (!['http:', 'https:'].includes(origin.protocol)) throw new Error('invalid origin');
  } catch {
    console.error('[config] ALLOWED_ORIGIN نامعتبر است.');
    process.exit(1);
  }
}
if (DEPOSIT_ADDRESS && !/^0x[a-fA-F0-9]{40}$/.test(DEPOSIT_ADDRESS)) {
  console.error('[config] DEPOSIT_ADDRESS باید یک آدرس BEP20 معتبر باشد.');
  process.exit(1);
}
if (IS_PRODUCTION && !DEPOSIT_ADDRESS && !ALLOW_PLACEHOLDER_ADDRESS) {
  console.error('[config] در production باید DEPOSIT_ADDRESS تنظیم شود.');
  process.exit(1);
}
if (IS_PRODUCTION && !/^[a-fA-F0-9]{64}$/.test(CARD_ENCRYPTION_KEY_HEX)) {
  console.error('[config] در production باید CARD_ENCRYPTION_KEY شصت‌وچهار رقمی hex تنظیم شود.');
  process.exit(1);
}

let cardEncryptionKey;
function cardKey() {
  if (cardEncryptionKey) return cardEncryptionKey;
  if (/^[a-fA-F0-9]{64}$/.test(CARD_ENCRYPTION_KEY_HEX)) {
    cardEncryptionKey = Buffer.from(CARD_ENCRYPTION_KEY_HEX, 'hex');
  } else if (!CARD_ENCRYPTION_KEY_HEX) {
    const keyFile = path.join(DATA_DIR, '.card-key');
    try {
      cardEncryptionKey = Buffer.from(fs.readFileSync(keyFile, 'utf8').trim(), 'hex');
      if (!cardEncryptionKey.length || cardEncryptionKey.length !== 32) throw new Error('invalid key');
    } catch {
      fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
      cardEncryptionKey = crypto.randomBytes(32);
      fs.writeFileSync(keyFile, cardEncryptionKey.toString('hex'), { mode: 0o600, flag: 'wx' });
    }
  } else {
    console.error('[config] CARD_ENCRYPTION_KEY باید دقیقاً ۶۴ کاراکتر hex باشد.');
    process.exit(1);
  }
  return cardEncryptionKey;
}

function encryptCardNumber(number) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', cardKey(), iv);
  const encrypted = Buffer.concat([cipher.update(String(number), 'utf8'), cipher.final()]);
  return `${iv.toString('hex')}:${cipher.getAuthTag().toString('hex')}:${encrypted.toString('hex')}`;
}

function decryptCardNumber(payload) {
  const parts = String(payload || '').split(':');
  if (parts.length !== 3) return '';
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', cardKey(), Buffer.from(parts[0], 'hex'));
    decipher.setAuthTag(Buffer.from(parts[1], 'hex'));
    return Buffer.concat([decipher.update(Buffer.from(parts[2], 'hex')), decipher.final()]).toString('utf8');
  } catch {
    return '';
  }
}

function normalizeCardNumber(value) {
  return String(value || '').replace(/[\s-]/g, '').replace(/[^\d]/g, '');
}

function validCardNumber(number) {
  if (!/^\d{16}$/.test(number)) return false;
  let sum = 0;
  let doubleDigit = false;
  for (let i = number.length - 1; i >= 0; i--) {
    let digit = Number(number[i]);
    if (doubleDigit) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

function emptyDB() {
  return { rate: Number(process.env.DEFAULT_RATE) || 0, users: [], orders: [], cards: [], cardAudit: [], sessions: [], seq: 1000 };
}

function loadDB() {
  try {
    const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    const base = emptyDB();
    return {
      rate: Number(parsed.rate) || base.rate,
      users: Array.isArray(parsed.users) ? parsed.users : [],
      orders: Array.isArray(parsed.orders) ? parsed.orders : [],
      cards: Array.isArray(parsed.cards) ? parsed.cards : [],
      cardAudit: Array.isArray(parsed.cardAudit) ? parsed.cardAudit : [],
      sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
      seq: Number(parsed.seq) || base.seq
    };
  } catch {
    return emptyDB();
  }
}

let db = loadDB();

function saveDB() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
    const tmp = `${DB_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600, flag: 'wx' });
    fs.renameSync(tmp, DB_FILE);
    fs.chmodSync(DB_FILE, 0o600);
  } catch (err) {
    console.error('[saveDB] خطا در ذخیره داده‌ها:', err.message);
  }
}

const USER_RE = /^[A-Za-z0-9_]{3,32}$/;

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(String(password), salt, 64);
  return `${salt.toString('hex')}:${Buffer.from(hash).toString('hex')}`;
}

async function verifyPassword(password, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const [saltHex, hashHex] = parts;
  if (!/^[a-f0-9]+$/i.test(saltHex) || !/^[a-f0-9]{128}$/i.test(hashHex)) return false;
  try {
    const actual = await scrypt(String(password), Buffer.from(saltHex, 'hex'), 64);
    const expected = Buffer.from(hashHex, 'hex');
    return crypto.timingSafeEqual(expected, Buffer.from(actual));
  } catch {
    return false;
  }
}

function newToken() { return crypto.randomBytes(32).toString('hex'); }
function newOrderId() {
  db.seq += 1;
  return `AV-${Date.now().toString(36).toUpperCase().slice(-5)}${db.seq}`;
}
function placeholderAddress() { return '0x' + crypto.randomBytes(20).toString('hex'); }
function depositAddressFor() {
  if (DEPOSIT_ADDRESS) return DEPOSIT_ADDRESS;
  if (ALLOW_PLACEHOLDER_ADDRESS) return placeholderAddress();
  return null;
}

function securityHeaders(extra) {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    ...extra
  };
}

function sendJSON(res, status, payload, req) {
  const body = JSON.stringify(payload);
  const headers = securityHeaders({
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store'
  });
  if (ALLOWED_ORIGIN && req && req.headers.origin === ALLOWED_ORIGIN) {
    headers['Access-Control-Allow-Origin'] = ALLOWED_ORIGIN;
    headers['Vary'] = 'Origin';
  }
  res.writeHead(status, headers);
  res.end(body);
}
function sendError(res, status, message, req) { sendJSON(res, status, { error: message }, req); }

function readJSONBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        if (!req.destroyed) req.destroy();
        reject(Object.assign(new Error('بدنه درخواست بیش از حد بزرگ است.'), { status: 413 }));
      } else chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve(parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {});
      } catch {
        reject(Object.assign(new Error('بدنه JSON نامعتبر است.'), { status: 400 }));
      }
    });
    req.on('aborted', () => reject(Object.assign(new Error('درخواست قطع شد.'), { status: 400 })));
    req.on('error', () => reject(Object.assign(new Error('خطا در دریافت درخواست.'), { status: 400 })));
  });
}

const buckets = new Map();
function rateLimit(req, key, limit, windowMs) {
  const forwarded = TRUST_PROXY ? String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() : '';
  const ip = forwarded || req.socket.remoteAddress || 'unknown';
  const k = `${key}:${ip}`;
  const now = Date.now();
  const entry = buckets.get(k);
  if (!entry || now > entry.resetAt) {
    buckets.set(k, { count: 1, resetAt: now + windowMs });
    return true;
  }
  entry.count++;
  return entry.count <= limit;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of buckets) if (now > v.resetAt) buckets.delete(k);
}, 60 * 1000).unref();

function getAuthUser(req) {
  const match = /^Bearer\s+([a-f0-9]{64})$/i.exec(String(req.headers.authorization || '').trim());
  if (!match) return null;
  const session = db.sessions.find(s => s.token === match[1] && s.expiresAt > Date.now());
  if (!session) return null;
  const user = db.users.find(u => u.username.toLowerCase() === session.username.toLowerCase());
  return user ? { user, token: match[1] } : null;
}

async function issueSession(user) {
  const now = Date.now();
  db.sessions = db.sessions.filter(s => s.expiresAt > now);
  const token = newToken();
  db.sessions.push({ token, username: user.username, expiresAt: now + SESSION_TTL_MS, createdAt: now });
  const mine = db.sessions.filter(s => s.username.toLowerCase() === user.username.toLowerCase());
  if (mine.length > 5) {
    const oldest = mine.sort((a, b) => a.createdAt - b.createdAt).slice(0, mine.length - 5);
    db.sessions = db.sessions.filter(s => !oldest.includes(s));
  }
  saveDB();
  return token;
}

async function ensureAdmin() {
  if (db.users.some(u => u.role === 'operator')) return;
  const username = String(process.env.ADMIN_USERNAME || 'admin').trim() || 'admin';
  let password = String(process.env.ADMIN_PASSWORD || '').trim();
  let generated = false;
  if (!password) {
    password = crypto.randomBytes(9).toString('base64url');
    generated = true;
  }
  if (!USER_RE.test(username)) throw new Error('ADMIN_USERNAME نامعتبر است.');
  if (password.length < 8) throw new Error('ADMIN_PASSWORD باید حداقل ۸ کاراکتر باشد.');
  db.users.push({ username, passwordHash: await hashPassword(password), role: 'operator', createdAt: Date.now() });
  saveDB();
  console.log('──────────────────────────────────────────────');
  console.log(' حساب مدیر ساخته شد:', username);
  console.log(generated ? ` رمز عبور تصادفی: ${password}` : ' رمز عبور از متغیر ADMIN_PASSWORD خوانده شد');
  console.log('──────────────────────────────────────────────');
}

function expireStaleOrders() {
  const now = Date.now();
  let changed = false;
  for (const o of db.orders) {
    if (o.status === 'pending' && o.expiresAt <= now) { o.status = 'expired'; changed = true; }
  }
  if (changed) saveDB();
}
function publicOrder(o, includeUsername) {
  const out = {
    id: o.id, amount: o.amount, rial_amount: o.rial_amount, status: o.status,
    tx_hash: o.tx_hash || null, deposit_address: o.deposit_address || null,
    expiresAt: o.expiresAt, createdAt: o.createdAt
  };
  if (includeUsername) out.username = o.username;
  return out;
}

function auditCard(action, operator, cardId, ownerUsername) {
  db.cardAudit.push({
    id: crypto.randomUUID(),
    action,
    operator,
    cardId: cardId || null,
    ownerUsername: ownerUsername || null,
    createdAt: Date.now()
  });
  if (db.cardAudit.length > 5000) db.cardAudit = db.cardAudit.slice(-5000);
  saveDB();
}

async function handleApi(req, res, url) {
  const method = req.method || 'GET';
  const pathname = url.pathname;
  if (method === 'GET' && pathname === '/api/health') return sendJSON(res, 200, { ok: true, time: Date.now() }, req);
  if (method === 'GET' && pathname === '/api/rate') return sendJSON(res, 200, { rate: Number(db.rate) || 0 }, req);
  if (method === 'GET' && pathname === '/api/me') {
    const auth = getAuthUser(req);
    if (!auth) return sendError(res, 401, 'ابتدا وارد حساب خود شوید.', req);
    return sendJSON(res, 200, { username: auth.user.username, role: auth.user.role }, req);
  }

  if (method === 'POST' && pathname === '/api/register') {
    if (!rateLimit(req, 'register', 10, 600000)) return sendError(res, 429, 'تعداد تلاش‌ها زیاد است؛ چند دقیقه بعد دوباره امتحان کنید.', req);
    const body = await readJSONBody(req);
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    if (!USER_RE.test(username)) return sendError(res, 400, 'نام کاربری باید ۳ تا ۳۲ کاراکتر و فقط شامل حروف انگلیسی، عدد و _ باشد.', req);
    if (password.length < 8 || password.length > 1024) return sendError(res, 400, 'رمز عبور باید بین ۸ تا ۱۰۲۴ کاراکتر باشد.', req);
    if (db.users.some(u => u.username.toLowerCase() === username.toLowerCase())) return sendError(res, 409, 'این نام کاربری قبلاً گرفته شده است.', req);
    db.users.push({ username, passwordHash: await hashPassword(password), role: 'user', createdAt: Date.now() });
    saveDB();
    return sendJSON(res, 201, { ok: true, user: { username, role: 'user' } }, req);
  }

  if (method === 'POST' && pathname === '/api/login') {
    if (!rateLimit(req, 'login', 20, 600000)) return sendError(res, 429, 'تعداد تلاش‌های ورود زیاد است؛ کمی بعد دوباره تلاش کنید.', req);
    const body = await readJSONBody(req);
    const username = String(body.username || '').trim();
    const password = String(body.password || '');
    if (!username || password.length > 1024) return sendError(res, 400, 'نام کاربری و رمز عبور را وارد کنید.', req);
    const user = db.users.find(u => u.username.toLowerCase() === username.toLowerCase());
    const valid = user ? await verifyPassword(password, user.passwordHash) : false;
    if (!user || !valid) {
      await new Promise(r => setTimeout(r, 250));
      return sendError(res, 401, 'نام کاربری یا رمز عبور اشتباه است.', req);
    }
    return sendJSON(res, 200, { token: await issueSession(user), user: { username: user.username, role: user.role } }, req);
  }

  if (method === 'POST' && pathname === '/api/logout') {
    const auth = getAuthUser(req);
    if (auth) { db.sessions = db.sessions.filter(s => s.token !== auth.token); saveDB(); }
    return sendJSON(res, 200, { ok: true }, req);
  }

  if (method === 'POST' && pathname === '/api/orders/create') {
    const auth = getAuthUser(req);
    if (!auth) return sendError(res, 401, 'ابتدا وارد حساب خود شوید.', req);
    if (!rateLimit(req, 'order-create', 30, 600000)) return sendError(res, 429, 'تعداد درخواست‌های سفارش زیاد است؛ کمی بعد دوباره تلاش کنید.', req);
    const body = await readJSONBody(req);
    const amount = Number(body.amount);
    if (!Number.isFinite(amount) || amount <= 0) return sendError(res, 400, 'مقدار تتر نامعتبر است.', req);
    if (amount < MIN_USDT || amount > MAX_USDT) return sendError(res, 400, `مقدار سفارش باید بین ${MIN_USDT} و ${MAX_USDT} USDT باشد.`, req);
    if (!(Number(db.rate) > 0)) return sendError(res, 503, 'نرخ تتر هنوز تعیین نشده است؛ لطفاً کمی بعد تلاش کنید.', req);
    const address = depositAddressFor();
    if (!address) return sendError(res, 503, 'درگاه واریز هنوز پیکربندی نشده است.', req);
    expireStaleOrders();
    const rounded = Math.round(amount * 100) / 100;
    const now = Date.now();
    const order = { id: newOrderId(), username: auth.user.username, amount: rounded, rial_amount: Math.round(rounded * Number(db.rate)), rate_used: Number(db.rate), status: 'pending', deposit_address: address, tx_hash: null, createdAt: now, expiresAt: now + ORDER_TTL_MS };
    db.orders.push(order);
    saveDB();
    return sendJSON(res, 201, { orderId: order.id, amount: order.amount, rialAmount: order.rial_amount, depositAddress: order.deposit_address, expiresAt: order.expiresAt }, req);
  }

  if (method === 'GET' && pathname === '/api/orders/my') {
    const auth = getAuthUser(req);
    if (!auth) return sendError(res, 401, 'ابتدا وارد حساب خود شوید.', req);
    expireStaleOrders();
    const rows = db.orders.filter(o => o.username.toLowerCase() === auth.user.username.toLowerCase()).sort((a, b) => b.createdAt - a.createdAt).map(o => publicOrder(o, false));
    return sendJSON(res, 200, rows, req);
  }

  if (method === 'POST' && pathname === '/api/cards') {
    const auth = getAuthUser(req);
    if (!auth) return sendError(res, 401, 'ابتدا وارد حساب خود شوید.', req);
    if (!rateLimit(req, `card-create:${auth.user.username.toLowerCase()}`, 30, 600000)) return sendError(res, 429, 'تعداد درخواست‌ها زیاد است؛ کمی بعد دوباره تلاش کنید.', req);
    const body = await readJSONBody(req);
    const holderName = String(body.holderName || '').trim().replace(/\s+/g, ' ').slice(0, 80);
    const number = normalizeCardNumber(body.cardNumber);
    if (!holderName) return sendError(res, 400, 'نام صاحب کارت را وارد کنید.', req);
    if (!validCardNumber(number)) return sendError(res, 400, 'شماره کارت نامعتبر است.', req);
    const mine = db.cards.filter(c => c.username.toLowerCase() === auth.user.username.toLowerCase());
    if (mine.length >= 20) return sendError(res, 400, 'حداکثر تعداد کارت‌ها ۲۰ عدد است.', req);
    if (mine.some(c => decryptCardNumber(c.cardNumberEncrypted) === number)) return sendError(res, 409, 'این کارت قبلاً ثبت شده است.', req);
    db.cards.push({
      id: crypto.randomUUID(),
      username: auth.user.username,
      holderName,
      cardNumberEncrypted: encryptCardNumber(number),
      createdAt: Date.now()
    });
    saveDB();
    return sendJSON(res, 201, { ok: true }, req);
  }

  if (method === 'GET' && pathname === '/api/cards/my') {
    const auth = getAuthUser(req);
    if (!auth) return sendError(res, 401, 'ابتدا وارد حساب خود شوید.', req);
    const rows = db.cards
      .filter(c => c.username.toLowerCase() === auth.user.username.toLowerCase())
      .sort((a, b) => b.createdAt - a.createdAt)
      .map(c => {
        const number = decryptCardNumber(c.cardNumberEncrypted);
        return { id: c.id, holderName: c.holderName, cardNumber: number, masked: number ? `**** **** **** ${number.slice(-4)}` : 'خطا در رمزگشایی', createdAt: c.createdAt };
      });
    return sendJSON(res, 200, rows, req);
  }

  if (method === 'DELETE' && /^\/api\/cards\/[^/]+$/.test(pathname)) {
    const auth = getAuthUser(req);
    if (!auth) return sendError(res, 401, 'ابتدا وارد حساب خود شوید.', req);
    const id = decodeURIComponent(pathname.split('/').pop());
    const before = db.cards.length;
    db.cards = db.cards.filter(c => !(c.id === id && c.username.toLowerCase() === auth.user.username.toLowerCase()));
    if (db.cards.length === before) return sendError(res, 404, 'کارت پیدا نشد.', req);
    saveDB();
    return sendJSON(res, 200, { ok: true }, req);
  }

  const adminAuth = () => {
    const auth = getAuthUser(req);
    if (!auth) return { error: sendError(res, 401, 'ابتدا وارد حساب خود شوید.', req) };
    if (auth.user.role !== 'operator') return { error: sendError(res, 403, 'دسترسی غیرمجاز.', req) };
    return { auth };
  };

  if (method === 'GET' && pathname === '/api/admin/cards') {
    const a = adminAuth(); if (a.error) return;
    const rows = db.cards.sort((a, b) => b.createdAt - a.createdAt).map(c => {
      const number = decryptCardNumber(c.cardNumberEncrypted);
      return {
        id: c.id,
        username: c.username,
        holderName: c.holderName,
        masked: number ? `**** **** **** ${number.slice(-4)}` : 'خطا در رمزگشایی',
        createdAt: c.createdAt
      };
    });
    auditCard('list', a.auth.user.username, null, null);
    return sendJSON(res, 200, rows, req);
  }

  if (method === 'GET' && pathname === '/api/admin/cards/export') {
    const a = adminAuth(); if (a.error) return;
    const csvValue = value => {
      let text = String(value ?? '');
      if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
      return `"${text.replace(/"/g, '""')}"`;
    };
    const lines = [['شناسه', 'کاربر', 'نام صاحب کارت', 'شماره کارت', 'تاریخ ثبت']];
    for (const c of db.cards.sort((a, b) => b.createdAt - a.createdAt)) {
      lines.push([c.id, c.username, c.holderName, decryptCardNumber(c.cardNumberEncrypted), new Date(c.createdAt).toISOString()]);
    }
    const csv = '\ufeff' + lines.map(row => row.map(csvValue).join(',')).join('\r\n');
    const headers = securityHeaders({
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="avico-cards.csv"',
      'Content-Length': Buffer.byteLength(csv),
      'Cache-Control': 'no-store'
    });
    if (ALLOWED_ORIGIN && req.headers.origin === ALLOWED_ORIGIN) {
      headers['Access-Control-Allow-Origin'] = ALLOWED_ORIGIN;
      headers['Vary'] = 'Origin';
    }
    auditCard('export', a.auth.user.username, null, null);
    res.writeHead(200, headers);
    return res.end(csv);
  }

  const copyCardMatch = /^\/api\/admin\/cards\/([^/]+)\/copy$/.exec(pathname);
  if (method === 'POST' && copyCardMatch) {
    const a = adminAuth(); if (a.error) return;
    let id;
    try { id = decodeURIComponent(copyCardMatch[1]); } catch { return sendError(res, 400, 'شناسه نامعتبر است.', req); }
    const card = db.cards.find(c => c.id === id);
    if (!card) return sendError(res, 404, 'کارت پیدا نشد.', req);
    auditCard('copy', a.auth.user.username, card.id, card.username);
    return sendJSON(res, 200, { cardNumber: decryptCardNumber(card.cardNumberEncrypted) }, req);
  }

  if (method === 'GET' && pathname === '/api/admin/orders') {
    const a = adminAuth(); if (a.error) return;
    expireStaleOrders();
    return sendJSON(res, 200, db.orders.sort((a, b) => b.createdAt - a.createdAt).map(o => publicOrder(o, true)), req);
  }

  if (method === 'POST' && pathname === '/api/admin/rate') {
    const a = adminAuth(); if (a.error) return;
    const body = await readJSONBody(req);
    const rate = Number(body.rate);
    if (!Number.isFinite(rate) || rate <= 0 || rate > 1e12) return sendError(res, 400, 'نرخ وارد شده نامعتبر است.', req);
    db.rate = Math.round(rate);
    saveDB();
    return sendJSON(res, 200, { ok: true, rate: db.rate }, req);
  }

  const statusMatch = /^\/api\/admin\/orders\/([^/]+)\/status$/.exec(pathname);
  if (method === 'POST' && statusMatch) {
    const a = adminAuth(); if (a.error) return;
    let id;
    try { id = decodeURIComponent(statusMatch[1]); } catch { return sendError(res, 400, 'شناسه نامعتبر است.', req); }
    const order = db.orders.find(o => o.id === id);
    if (!order) return sendError(res, 404, 'سفارش پیدا نشد.', req);
    const body = await readJSONBody(req);
    const status = String(body.status || '');
    if (!['pending', 'paid', 'expired', 'canceled'].includes(status)) return sendError(res, 400, 'وضعیت نامعتبر است.', req);
    order.status = status;
    if (body.tx_hash !== undefined) {
      const hash = body.tx_hash === null || body.tx_hash === '' ? '' : String(body.tx_hash).trim();
      if (hash && !/^0x[a-fA-F0-9]{64}$/.test(hash)) return sendError(res, 400, 'فرمت هش تراکنش نامعتبر است.', req);
      order.tx_hash = hash || null;
    }
    order.updatedAt = Date.now();
    saveDB();
    return sendJSON(res, 200, { ok: true, order: publicOrder(order, true) }, req);
  }
  return sendError(res, 404, 'مسیر پیدا نشد.', req);
}

const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8',
  '.woff2': 'font/woff2'
};

function serveStatic(req, res, pathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return sendJSON(res, 405, { error: 'Method Not Allowed' }, req);
  let rel;
  try { rel = decodeURIComponent(pathname === '/' ? '/index.html' : pathname); } catch { return sendJSON(res, 400, { error: 'Bad Request' }, req); }
  if (rel.includes('\0') || rel.includes('\\')) return sendJSON(res, 400, { error: 'Bad Request' }, req);
  const filePath = path.resolve(PUBLIC_DIR, '.' + rel);
  if (filePath !== PUBLIC_DIR && !filePath.startsWith(PUBLIC_DIR + path.sep)) return sendJSON(res, 403, { error: 'Forbidden' }, req);
  fs.stat(filePath, (err, stat) => {
    if (err || !stat.isFile()) return sendJSON(res, 404, { error: 'صفحه پیدا نشد.' }, req);
    const ext = path.extname(filePath).toLowerCase();
    const headers = securityHeaders({
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Content-Length': stat.size,
      'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=3600'
    });
    res.writeHead(200, headers);
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(filePath).on('error', () => res.end()).pipe(res);
  });
}

const server = http.createServer(async (req, res) => {
  let url;
  try { url = new URL(req.url, `http://${req.headers.host || 'localhost'}`); }
  catch { return sendError(res, 400, 'درخواست نامعتبر.', req); }
  if (ALLOWED_ORIGIN && req.headers.origin) {
    if (req.headers.origin !== ALLOWED_ORIGIN && !req.headers.origin.startsWith('http://localhost') && !req.headers.origin.startsWith('http://127.0.0.1')) {
      if (req.method === 'OPTIONS') return res.writeHead(403, securityHeaders()).end();
      return sendError(res, 403, 'Origin مجاز نیست.', req);
    }
  }
  if (req.method === 'OPTIONS') {
    const headers = securityHeaders({
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Max-Age': '86400'
    });
    if (ALLOWED_ORIGIN && req.headers.origin === ALLOWED_ORIGIN) headers['Access-Control-Allow-Origin'] = ALLOWED_ORIGIN;
    res.writeHead(204, headers); return res.end();
  }
  try {
    if (url.pathname.startsWith('/api/')) return await handleApi(req, res, url);
    return serveStatic(req, res, url.pathname);
  } catch (err) {
    const status = Number(err && err.status) || 500;
    console.error(status >= 500 ? '[server]' : '[request]', err.message);
    if (!res.headersSent) sendError(res, status, status === 500 ? 'خطای داخلی سرور.' : err.message, req);
    else res.end();
  }
});

ensureAdmin().then(() => {
  expireStaleOrders();
  server.listen(PORT, HOST, () => {
    console.log(`AVICO سرور روی پورت ${PORT} اجرا شد → http://localhost:${PORT}`);
  });
}).catch(err => {
  console.error('[bootstrap]', err.message);
  process.exit(1);
});

function shutdown() {
  saveDB();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
