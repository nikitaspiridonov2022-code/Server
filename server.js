const http = require('http');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 8080);
const CREATOR_ID = '1780243477';
const DATA = path.join(__dirname, 'data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
const INDEX_FILE = path.join(PUBLIC_DIR, 'index.html');
const MAX_BODY = 2 * 1024 * 1024;
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const SESSION_CLEANUP_MS = 60 * 60 * 1000;

const ADMIN_SALT_HEX = process.env.ADMIN_SALT || '';
const ADMIN_HASH_HEX = process.env.ADMIN_HASH || '';
const ADMIN_SALT = ADMIN_SALT_HEX ? Buffer.from(ADMIN_SALT_HEX, 'hex') : null;
const ADMIN_HASH = ADMIN_HASH_HEX ? Buffer.from(ADMIN_HASH_HEX, 'hex') : null;
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || '';

const sessions = new Map();
const sseClients = new Set();

// Lightweight fixed-window rate limiter to slow down brute-force / spam
// against sensitive endpoints (admin login, registration, telegram auth).
const rateBuckets = new Map();
const rateLimitCleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [key, bucket] of rateBuckets) {
    if (bucket.resetAt <= now) rateBuckets.delete(key);
  }
}, 5 * 60 * 1000);
rateLimitCleanupTimer.unref?.();

function clientIp(req) {
  // Only trust X-Forwarded-For if explicitly running behind a reverse proxy
  // (TRUST_PROXY=1) that sanitizes/sets this header itself — otherwise a
  // client could spoof it to dodge the rate limiter.
  if (process.env.TRUST_PROXY === '1') {
    const xff = String(req.headers['x-forwarded-for'] || '');
    const first = xff.split(',')[0].trim();
    if (first) return first;
  }
  return req.socket.remoteAddress || 'unknown';
}

function rateLimited(req, res, name, max, windowMs) {
  const key = `${name}:${clientIp(req)}`;
  const now = Date.now();
  let bucket = rateBuckets.get(key);
  if (!bucket || bucket.resetAt <= now) {
    bucket = { count: 0, resetAt: now + windowMs };
    rateBuckets.set(key, bucket);
  }
  bucket.count += 1;
  if (bucket.count > max) {
    json(res, 429, { error: 'Too many requests, please slow down.' });
    return true;
  }
  return false;
}

// Same as rateLimited but keyed by authenticated user ID rather than IP —
// used to cap write volume per account (rooms, messages, transfers) so one
// account can't unboundedly grow data.json regardless of which IP it uses.
function userRateLimited(res, session, name, max, windowMs) {
  const key = `${name}:user:${session.userId}`;
  const now = Date.now();
  let bucket = rateBuckets.get(key);
  if (!bucket || bucket.resetAt <= now) {
    bucket = { count: 0, resetAt: now + windowMs };
    rateBuckets.set(key, bucket);
  }
  bucket.count += 1;
  if (bucket.count > max) {
    json(res, 429, { error: 'Too many requests, please slow down.' });
    return true;
  }
  return false;
}

// Prevent abandoned/expired session tokens from accumulating in memory.
const sessionCleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [token, session] of sessions) {
    if (!session || session.expiresAt <= now) sessions.delete(token);
  }
}, SESSION_CLEANUP_MS);
sessionCleanupTimer.unref?.();
let saveQueue = Promise.resolve();

function defaultDb() {
  return {
    users: [{
      id: CREATOR_ID, username: '', name: '', premium: false, verified: true,
      nft_username: '', nfts: []
    }],
    rooms: [], messages: [], nft_transfers: []
  };
}

function load() {
  try {
    const parsed = JSON.parse(fs.readFileSync(DATA, 'utf8'));
    parsed.users ||= [];
    parsed.rooms ||= [];
    parsed.messages ||= [];
    parsed.nft_transfers ||= [];
    for (const u of parsed.users) if (!Array.isArray(u.nfts)) u.nfts = [];
    return parsed;
  } catch {
    return defaultDb();
  }
}

let db = load();
if (!db.users.find(u => String(u.id) === CREATOR_ID)) {
  db.users.push({ id: CREATOR_ID, username: '', name: '', premium: false, verified: true, nft_username: '', nfts: [] });
}

// Serialize JSON writes so concurrent requests cannot overwrite one another.
function save() {
  const snapshot = JSON.stringify(db, null, 2);
  saveQueue = saveQueue.then(async () => {
    const tmp = `${DATA}.tmp`;
    await fsp.writeFile(tmp, snapshot, 'utf8');
    await fsp.rename(tmp, DATA);
  });
  return saveQueue;
}

function json(res, status, obj) {
  const b = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(b),
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'no-store'
  });
  res.end(b);
}

function body(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    let settled = false;
    let tooLarge = false;

    const fail = (err, destroy = false) => {
      if (settled) return;
      settled = true;
      if (destroy && !req.destroyed) req.destroy();
      reject(err);
    };

    // Reject oversized requests before allocating/concatenating their body.
    const contentLength = Number(req.headers['content-length'] || 0);
    if (Number.isFinite(contentLength) && contentLength > MAX_BODY) {
      return fail(Object.assign(new Error('Request body too large'), { code: 'BODY_TOO_LARGE' }), true);
    }

    req.on('data', chunk => {
      if (settled || tooLarge) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (total + buf.length > MAX_BODY) {
        tooLarge = true;
        fail(Object.assign(new Error('Request body too large'), { code: 'BODY_TOO_LARGE' }), true);
        return;
      }
      total += buf.length;
      chunks.push(buf);
    });

    req.on('end', () => {
      if (settled || tooLarge) return;
      settled = true;
      const raw = Buffer.concat(chunks).toString('utf8');
      try { resolve(raw ? JSON.parse(raw) : {}); }
      catch { reject(Object.assign(new Error('Invalid JSON'), { code: 'INVALID_JSON' })); }
    });

    req.on('aborted', () => {
      fail(Object.assign(new Error('Request aborted'), { code: 'REQUEST_ABORTED' }));
    });

    // A premature socket close can otherwise leave this Promise pending.
    req.on('close', () => {
      if (!req.complete && !settled) {
        fail(Object.assign(new Error('Request connection closed'), { code: 'REQUEST_CLOSED' }));
      }
    });

    req.on('error', err => fail(err));
  });
}

function bearer(req) {
  const h = String(req.headers.authorization || '');
  return h.startsWith('Bearer ') ? h.slice(7).trim() : '';
}

function getSession(req) {
  const token = bearer(req);
  const s = token ? sessions.get(token) : null;
  if (!s) return null;
  if (s.expiresAt <= Date.now()) {
    sessions.delete(token);
    return null;
  }
  return s;
}

function requireAuth(req, res) {
  const session = getSession(req);
  if (!session) {
    json(res, 401, { error: 'Unauthorized', message: 'Нужна действующая сессия.' });
    return null;
  }
  return session;
}

function isCreator(req) {
  const s = getSession(req);
  return !!s && String(s.userId) === CREATOR_ID;
}

function createSession(userId, role = 'user') {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { userId: String(userId), role, expiresAt: Date.now() + SESSION_TTL_MS });
  return token;
}

function findUserById(id) {
  return db.users.find(u => String(u.id) === String(id));
}

function findUserByUsername(username) {
  const x = String(username || '').replace(/^@/, '').toLowerCase();
  return db.users.find(u => String(u.username || '').toLowerCase() === x);
}

// Broadcast an event to a specific set of connected clients.
// `audience` is either 'all' (public info only) or a Set/array of user IDs
// who are allowed to see this event (e.g. room members).
function emit(event, data, audience = 'all') {
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  const allowed = audience === 'all' ? null : new Set([...audience].map(String));
  for (const client of sseClients) {
    if (allowed && !allowed.has(String(client.userId))) continue;
    try { client.res.write(payload); } catch { sseClients.delete(client); }
  }
}

// Strip fields from a user object that shouldn't be broadcast to everyone
// (e.g. phone number) before sending a public-ish 'user_update' event.
function publicUser(u) {
  const { phone, ...rest } = u;
  return rest;
}

function safeEqualHex(password, salt, expected) {
  if (!salt || !expected || expected.length !== 64) return false;
  try {
    const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
    return crypto.timingSafeEqual(hash, expected);
  } catch { return false; }
}

function checkTelegramInitData(initData) {
  if (!TELEGRAM_BOT_TOKEN) throw new Error('Telegram auth is not configured');
  const params = new URLSearchParams(String(initData || ''));
  const hash = params.get('hash');
  if (!hash) throw new Error('Missing Telegram hash');
  params.delete('hash');
  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');
  const secret = crypto.createHmac('sha256', 'WebAppData').update(TELEGRAM_BOT_TOKEN).digest();
  const expected = crypto.createHmac('sha256', secret).update(dataCheckString).digest('hex');
  if (expected.length !== hash.length || !crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(hash))) {
    throw new Error('Invalid Telegram signature');
  }
  const authDate = Number(params.get('auth_date') || 0);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!authDate || authDate > nowSec + 60 || nowSec - authDate > 86400) throw new Error('Telegram initData expired or invalid timestamp');
  const user = JSON.parse(params.get('user') || '{}');
  if (!user.id) throw new Error('Telegram user missing');
  return user;
}

function serveIndex(res) {
  fs.access(INDEX_FILE, fs.constants.F_OK | fs.constants.R_OK, err => {
    if (err) {
      console.error('index.html unavailable:', err.message);
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('index.html не найден. Ожидается файл public/index.html');
    }
    fs.readFile(INDEX_FILE, (readErr, data) => {
      if (readErr) {
        console.error('Failed to read index.html:', readErr.message);
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Ошибка чтения index.html');
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      res.end(data);
    });
  });
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        'Access-Control-Allow-Methods': 'GET,POST,OPTIONS'
      });
      return res.end();
    }

    if (req.url === '/api/health') {
      return json(res, 200, { ok: true, users: db.users.length, rooms: db.rooms.length, messages: db.messages.length, nft_transfers: db.nft_transfers.length });
    }

    if (req.method === 'POST' && req.url === '/api/auth/telegram') {
      if (rateLimited(req, res, 'auth_telegram', 20, 5 * 60 * 1000)) return;
      try {
        const b = await body(req);
        const tgUser = checkTelegramInitData(b.initData);
        let u = findUserById(tgUser.id);
        if (!u) {
          u = { id: String(tgUser.id), username: '', name: '', premium: false, verified: false, nft_username: '', nfts: [] };
          db.users.push(u);
        }
        // Telegram is the source of truth for identity fields, but never let it
        // silently steal a username that already belongs to a different account.
        const tgUsername = String(tgUser.username || '').replace(/^@/, '');
        if (tgUsername) {
          const clash = findUserByUsername(tgUsername);
          if (!clash || String(clash.id) === String(u.id)) {
            u.username = tgUsername;
          } else {
            console.warn(`Telegram auth: username @${tgUsername} already belongs to user ${clash.id}, not reassigning to ${u.id}`);
          }
        }
        u.name = [tgUser.first_name, tgUser.last_name].filter(Boolean).join(' ').trim() || u.name;
        await save();
        const token = createSession(u.id, String(u.id) === CREATOR_ID ? 'creator' : 'user');
        return json(res, 200, { ok: true, token, user: u });
      } catch (e) {
        return json(res, 401, { error: e.message || 'Telegram authentication failed' });
      }
    }

    if (req.method === 'POST' && req.url === '/api/auth/logout') {
      const token = bearer(req);
      if (token) sessions.delete(token);
      return json(res, 200, { ok: true });
    }

    if (req.method === 'POST' && req.url === '/api/auth/register') {
      if (rateLimited(req, res, 'auth_register', 10, 5 * 60 * 1000)) return;
      const b = await body(req);
      const id = String(b.id || '');
      const username = String(b.username || '').replace(/^@/, '');
      const name = String(b.name || '').trim().slice(0, 64);
      if (!/^\d{5,15}$/.test(id) || !/^[A-Za-z0-9_]{4,32}$/.test(username) || !name) return json(res, 400, { error: 'Invalid registration' });
      if (findUserById(id)) return json(res, 409, { error: 'User already exists. Authenticate instead of overwriting the account.' });
      if (findUserByUsername(username)) return json(res, 409, { error: 'Username занят' });
      const u = { id, username, name, premium: false, verified: false, nft_username: '', nfts: [] };
      db.users.push(u);
      await save();
      const token = createSession(id, 'user');
      return json(res, 201, { ok: true, token, user: u });
    }

    if (req.method === 'GET' && req.url === '/api/me') {
      const session = requireAuth(req, res); if (!session) return;
      const u = findUserById(session.userId); if (!u) return json(res, 401, { error: 'Account not found' });
      return json(res, 200, { user: u });
    }

    if (req.method === 'POST' && req.url === '/api/admin/login') {
      if (rateLimited(req, res, 'admin_login', 5, 15 * 60 * 1000)) return;
      const b = await body(req);
      if (String(b.user_id) !== CREATOR_ID || !safeEqualHex(String(b.password || ''), ADMIN_SALT, ADMIN_HASH)) return json(res, 401, { error: 'Unauthorized' });
      return json(res, 200, { token: createSession(CREATOR_ID, 'creator') });
    }

    if (req.method === 'GET' && req.url === '/api/events') {
      // Live events can include private room messages, so this must be
      // authenticated — an anonymous stream would leak everything to anyone.
      const session = requireAuth(req, res); if (!session) return;
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive', 'Access-Control-Allow-Origin': '*' });
      res.write('retry: 3000\n\n');
      const client = { res, userId: String(session.userId) };
      sseClients.add(client);
      req.on('close', () => sseClients.delete(client));
      return;
    }

    if (req.method === 'POST' && req.url === '/api/admin/give') {
      if (!isCreator(req)) return json(res, 403, { error: 'Creator only' });
      const b = await body(req);
      const u = findUserById(b.user_id);
      if (!u) return json(res, 404, { error: 'User not found' });
      if (b.kind === 'premium') u.premium = true;
      else if (b.kind === 'verified') u.verified = true;
      else if (b.kind === 'phone') u.phone = String(b.value || '').slice(0, 32);
      else if (b.kind === 'nft_username') u.nft_username = String(b.value || '').replace(/^@/, '').slice(0, 32);
      else if (b.kind === 'nft') {
        if (!b.value || typeof b.value !== 'object' || Array.isArray(b.value)) {
          return json(res, 400, { error: 'nft value must be an object' });
        }
        u.nfts.push({ ...b.value, id: 'nft_' + crypto.randomUUID(), from: 'Cryptogram creator' });
      }
      else return json(res, 400, { error: 'Unknown kind' });
      await save(); emit('user_update', publicUser(u)); return json(res, 200, { ok: true, user: u });
    }

    if (req.method === 'POST' && req.url === '/api/nft/transfer') {
      const session = requireAuth(req, res); if (!session) return;
      if (userRateLimited(res, session, 'nft_transfer', 30, 60 * 60 * 1000)) return;
      const b = await body(req);
      const from = findUserById(session.userId);
      const to = findUserByUsername(b.to_username);
      if (!from) return json(res, 404, { error: 'Sender not found' });
      if (!to) return json(res, 404, { error: 'Получатель не найден' });
      if (String(b.from_user_id || session.userId) !== String(session.userId)) return json(res, 403, { error: 'Cannot act as another user' });
      const nft = b.nft || {};
      const idx = from.nfts.findIndex(x => String(x.id) === String(nft.id));
      if (idx < 0) return json(res, 409, { error: 'NFT отсутствует у отправителя' });
      const moved = from.nfts.splice(idx, 1)[0];
      to.nfts.push({ ...moved, from: from.name || from.username || 'Cryptogram user', received_at: new Date().toISOString() });
      const transfer = { id: 'tr_' + crypto.randomUUID(), from_user_id: from.id, to_user_id: to.id, nft: moved, message: String(b.message || '').slice(0, 120), created_at: new Date().toISOString() };
      db.nft_transfers.push(transfer);
      await save(); emit('nft_transfer', transfer, [from.id, to.id]); return json(res, 200, { ok: true, transfer });
    }

    if (req.method === 'GET' && req.url.startsWith('/api/search')) {
      const session = requireAuth(req, res); if (!session) return;
      if (userRateLimited(res, session, 'search', 60, 60 * 1000)) return;
      const q = new URL(req.url, 'http://localhost').searchParams.get('q') || '';
      const clean = q.replace(/^@/, '').toLowerCase();
      const users = db.users
        .filter(u => String(u.username || '').toLowerCase().includes(clean) || String(u.name || '').toLowerCase().includes(clean))
        .slice(0, 30)
        .map(publicUser); // never leak other users' phone numbers via search
      return json(res, 200, { users, rooms: db.rooms.filter(r => String(r.username || '').toLowerCase().includes(clean)).slice(0, 30) });
    }

    if (req.method === 'POST' && req.url === '/api/rooms') {
      const session = requireAuth(req, res); if (!session) return;
      if (userRateLimited(res, session, 'rooms_create', 20, 60 * 60 * 1000)) return;
      const b = await body(req);
      const r = { id: 'room_' + crypto.randomUUID(), type: b.type === 'channel' ? 'channel' : 'group', name: String(b.name || 'Новая группа').slice(0, 64), username: String(b.username || '').replace(/^@/, '').slice(0, 32), members: [String(session.userId)] };
      db.rooms.push(r); await save(); emit('room_update', r, [session.userId]); return json(res, 200, { ok: true, room: r });
    }

    if (req.method === 'POST' && /^\/api\/rooms\/[^/]+\/messages$/.test(req.url)) {
      const session = requireAuth(req, res); if (!session) return;
      if (userRateLimited(res, session, 'messages_send', 60, 60 * 1000)) return;
      const roomId = req.url.split('/')[3];
      const room = db.rooms.find(r => r.id === roomId);
      if (!room || !room.members.includes(String(session.userId))) return json(res, 403, { error: 'Нет доступа к чату' });
      const b = await body(req);
      if (String(b.user_id || session.userId) !== String(session.userId)) return json(res, 403, { error: 'Cannot act as another user' });
      const m = { id: 'msg_' + crypto.randomUUID(), room_id: roomId, user_id: String(session.userId), text: String(b.text || '').slice(0, 4000), created_at: new Date().toISOString() };
      db.messages.push(m); await save(); emit('message', m, room.members); return json(res, 200, { ok: true, message: m });
    }

    if (req.method === 'GET' && /^\/api\/rooms\/[^/]+\/messages$/.test(req.url)) {
      const session = requireAuth(req, res); if (!session) return;
      const roomId = req.url.split('/')[3];
      const room = db.rooms.find(r => r.id === roomId);
      if (!room || !room.members.includes(String(session.userId))) return json(res, 403, { error: 'Нет доступа к чату' });
      return json(res, 200, { messages: db.messages.filter(m => m.room_id === roomId).slice(-200) });
    }

    if (req.method === 'GET' && (req.url === '/' || req.url === '/index.html')) return serveIndex(res);

    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
  } catch (e) {
    console.error('Unhandled server error:', e);
    if (!res.headersSent) {
      const status = e.code === 'BODY_TOO_LARGE' ? 413 : e.code === 'INVALID_JSON' ? 400 : 500;
      return json(res, status, { error: e.message || 'Server error' });
    }
    res.end();
  }
});

server.requestTimeout = 30_000;
server.headersTimeout = 15_000;

server.on('close', () => {
  clearInterval(sessionCleanupTimer);
  clearInterval(rateLimitCleanupTimer);
  for (const client of sseClients) {
    try { client.res.end(); } catch {}
  }
  sseClients.clear();
});

server.on('error', err => {
  if (err.code === 'EADDRINUSE') {
    console.error(`Port ${PORT} is already in use. Another instance of this server (or something else) is already listening on it.`);
    console.error(`Find and stop it first, e.g.: lsof -i :${PORT}  (or)  netstat -ano | findstr ${PORT}`);
    process.exit(1);
  }
  console.error('Server failed to start:', err);
  process.exit(1);
});

server.listen(PORT, '0.0.0.0', () => console.log(`Cryptogram server listening on 0.0.0.0:${PORT}`));
