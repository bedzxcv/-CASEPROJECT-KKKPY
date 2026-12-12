'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const scrypt = promisify(crypto.scrypt);

const PORT = Number(process.env.PORT) || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const INDEX_FILE = path.join(__dirname, 'public', 'index.html');
const ADMIN_KEY = process.env.ADMIN_KEY || '';       // пустой ключ = админка выключена
const TRUST_PROXY = process.env.TRUST_PROXY === '1'; // включать только за своим прокси
const TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // токен живёт 30 дней
const MAX_BODY = 10 * 1024;                     // тело запроса не больше 10 КБ
const MAX_SESSIONS_PER_USER = 200;
const AUTH_LIMIT = 30;                          // попыток входа/регистрации с одного IP...
const AUTH_WINDOW_MS = 10 * 60 * 1000;          // ...за 10 минут

const USERNAME_RE = /^[\p{L}\p{N}_.-]{3,20}$/u;

// ПОМЕТКА: эти списки повторены в public/index.html. Менять вместе.
const CITIES = ['semey', 'ustkam', 'pavlodar'];
const GRADES = [8, 9, 10, 11];
const DIRS = ['tech', 'food', 'craft', 'care', 'biz'];
const COUNTS = ['0', '1–2', '3–4', '5+'];       // в '1–2' длинное тире, не дефис
const CLEARS = ['1', '2', '3', '4', '5'];
const FEEDBACK = ['all', 'one', 'none'];
// Поля сводки: название, допустимые значения, где лежит в записи
const STATS = {
  city: [CITIES, (s) => s.city], grade: [GRADES, (s) => s.grade], dir: [DIRS, (s) => s.dir],
  preCount: [COUNTS, (s) => s.pre?.count], postCount: [COUNTS, (s) => s.post?.count],
  preClear: [CLEARS, (s) => s.pre?.clear], postClear: [CLEARS, (s) => s.post?.clear],
  feedback: [FEEDBACK, (s) => s.feedback]
};

// ПОМЕТКА: на сервер попадает только то, что прошло проверку. Пропущенный ответ = null.
function parseSession(body) {
  const optional = (value, allowed, field) => {
    if (value === undefined || value === null) return null;
    if (!allowed.includes(value)) throw new HttpError(400, 'bad_' + field);
    return value;
  };
  const required = (value, allowed, field) => {
    if (!allowed.includes(value)) throw new HttpError(400, 'bad_' + field);
    return value;
  };
  if (typeof body.sid !== 'string' || !/^\d{1,20}$/.test(body.sid)) throw new HttpError(400, 'bad_sid');
  const metric = (m) => ({ count: optional(m?.count, COUNTS, 'count'), clear: optional(m?.clear, CLEARS, 'clear') });
  return {
    sid: body.sid,
    city: required(body.city, CITIES, 'city'),
    grade: required(body.grade, GRADES, 'grade'),
    dir: required(body.dir, DIRS, 'dir'),
    pre: metric(body.pre),
    post: metric(body.post),
    feedback: optional(body.feedback, FEEDBACK, 'feedback')
  };
}

// ---------- база ----------
let db = { users: {}, tokens: {}, sessions: [] };
try {
  db = Object.assign(db, JSON.parse(fs.readFileSync(DB_FILE, 'utf8')));
} catch (e) {
  // ПОМЕТКА: пустая база только если файла ещё нет. Иначе стоп, чтобы не затереть данные.
  if (e.code !== 'ENOENT') throw e;
}

let writeChain = Promise.resolve();
// Записи идут по очереди, файл пишется через временный, чтобы не остаться с половиной данных.
// ПОМЕТКА: ошибка записи возвращается вызывающему, чтобы не ответить «сохранено» зря.
function saveDb() {
  const write = writeChain.then(async () => {
    await fs.promises.mkdir(DATA_DIR, { recursive: true });
    const tmp = DB_FILE + '.tmp';
    await fs.promises.writeFile(tmp, JSON.stringify(db));
    await fs.promises.rename(tmp, DB_FILE);
  });
  writeChain = write.catch((err) => console.error('Не удалось сохранить базу:', err.message));
  return write;
}

function pruneTokens() {
  const now = Date.now();
  for (const h of Object.keys(db.tokens)) if (db.tokens[h].exp < now) delete db.tokens[h];
}
pruneTokens();

// ---------- вспомогательное ----------
const sha256 = (s) => crypto.createHash('sha256').update(s).digest();
// ПОМЕТКА: префикс 'u:' защищает от ников вроде __proto__
const userKey = (name) => 'u:' + name.toLowerCase();

class HttpError extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}

// Страница читается один раз при запуске: после правки index.html перезапустите сервер.
const indexHtml = fs.readFileSync(INDEX_FILE, 'utf8').replace(/\r\n/g, '\n');
// CSP разрешает только те <style> и <script>, что лежат в самой странице (по их хешам)
const cspHash = (tag) => [...indexHtml.matchAll(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, 'g'))]
  .map((m) => `'sha256-${sha256(m[1]).toString('base64')}'`).join(' ');
const SECURITY_HEADERS = {
  'Content-Security-Policy': `default-src 'none'; style-src ${cspHash('style')} https://fonts.googleapis.com; ` +
    // ПОМЕТКА: в странице есть атрибуты style="..." и шрифты Google, поэтому они разрешены отдельно
    `style-src-attr 'unsafe-inline'; font-src https://fonts.gstatic.com; script-src ${cspHash('script')}; ` +
    "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store'
};

function send(res, status, body, type = 'application/json; charset=utf-8') {
  res.writeHead(status, { ...SECURITY_HEADERS, 'Content-Type': type });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
}

async function readJson(req) {
  if (!String(req.headers['content-type']).startsWith('application/json')) throw new HttpError(415, 'bad_content_type');
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    // большое тело дочитываем, но не копим, чтобы клиент получил ответ 413
    if (size <= MAX_BODY) chunks.push(chunk);
  }
  if (size > MAX_BODY) throw new HttpError(413, 'too_large');
  let data;
  try { data = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (e) { throw new HttpError(400, 'bad_json'); }
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new HttpError(400, 'bad_json');
  return data;
}

// ПОМЕТКА: счётчик живёт в памяти и сбрасывается при перезапуске
const attempts = new Map();
function rateLimit(req) {
  const forwarded = TRUST_PROXY && req.headers['x-forwarded-for'];
  const ip = forwarded ? forwarded.split(',').pop().trim() : req.socket.remoteAddress;
  const now = Date.now();
  if (attempts.size > 10000) for (const [k, v] of attempts) if (v.reset < now) attempts.delete(k);
  let a = attempts.get(ip);
  if (!a || a.reset < now) attempts.set(ip, a = { n: 0, reset: now + AUTH_WINDOW_MS });
  if (++a.n > AUTH_LIMIT) throw new HttpError(429, 'too_many_requests');
}

async function hashPassword(password, salt) {
  return (await scrypt(password, salt, 64)).toString('hex');
}

async function issueToken(key) {
  pruneTokens();
  const token = crypto.randomBytes(32).toString('hex');
  // в базе лежит только хеш токена
  db.tokens[sha256(token).toString('hex')] = { user: key, exp: Date.now() + TOKEN_TTL_MS };
  await saveDb();
  return token;
}

// ПОМЕТКА: срок токена проверяется при каждом запросе, а не только при запуске
function auth(req) {
  const m = /^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization || '');
  const hash = m && sha256(m[1]).toString('hex');
  const t = hash && db.tokens[hash];
  if (!t || t.exp < Date.now() || !db.users[t.user]) throw new HttpError(401, 'unauthorized');
  return { key: t.user, hash, user: db.users[t.user] };
}

function credentials(body) {
  const username = typeof body.username === 'string' ? body.username.normalize('NFC') : '';
  const password = typeof body.password === 'string' ? body.password : '';
  return { username, password };
}

// ---------- маршруты ----------
const routes = {
  'GET /healthz': async () => [200, { ok: true }],

  'POST /api/register': async (req) => {
    rateLimit(req);
    const { username, password } = credentials(await readJson(req));
    if (!USERNAME_RE.test(username)) throw new HttpError(400, 'bad_username');
    if (password.length < 6 || password.length > 100) throw new HttpError(400, 'bad_password');
    const key = userKey(username);
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = await hashPassword(password, salt);
    // проверка после await, чтобы два одновременных запроса не заняли один ник
    if (db.users[key]) throw new HttpError(409, 'username_taken');
    db.users[key] = { name: username, salt, hash, createdAt: Date.now() };
    try { await saveDb(); } catch (e) { delete db.users[key]; throw e; }
    return [201, { token: await issueToken(key), username }];
  },

  'POST /api/login': async (req) => {
    rateLimit(req);
    const { username, password } = credentials(await readJson(req));
    if (password.length > 100) throw new HttpError(401, 'bad_credentials');
    const key = userKey(username);
    const user = db.users[key];
    // хеш считаем и для несуществующего ника, чтобы по времени ответа его нельзя было угадать
    const hash = await hashPassword(password, user ? user.salt : 'no-such-user');
    if (!user || !crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(user.hash))) {
      throw new HttpError(401, 'bad_credentials');
    }
    return [200, { token: await issueToken(key), username: user.name }];
  },

  'POST /api/logout': async (req) => {
    delete db.tokens[auth(req).hash];
    await saveDb();
    return [200, { ok: true }];
  },

  'GET /api/me': async (req) => [200, { username: auth(req).user.name }],

  'GET /api/sessions': async (req) => {
    const { key } = auth(req);
    const mine = db.sessions.filter((s) => s.user === key).map(({ user, ...rest }) => rest);
    return [200, { sessions: mine.reverse() }];
  },

  // Одно прохождение = одна запись: повторная отправка с тем же sid обновляет её
  'POST /api/sessions': async (req) => {
    const { key } = auth(req);
    const body = await readJson(req);
    const entry = { user: key, at: Date.now(), ...parseSession(body) };
    const i = db.sessions.findIndex((s) => s.user === key && s.sid === entry.sid);
    const previous = db.sessions[i];
    if (!previous && db.sessions.filter((s) => s.user === key).length >= MAX_SESSIONS_PER_USER) {
      throw new HttpError(409, 'too_many_sessions');
    }
    if (previous) db.sessions[i] = entry; else db.sessions.push(entry);
    try { await saveDb(); } catch (e) {
      const j = db.sessions.indexOf(entry);
      if (j >= 0) previous ? db.sessions.splice(j, 1, previous) : db.sessions.splice(j, 1);
      throw e;
    }
    const { user, ...saved } = entry;
    return [previous ? 200 : 201, { session: saved }];
  },

  // Сводка без имён пользователей. Заголовок: X-Admin-Key
  'GET /api/admin/stats': async (req) => {
    rateLimit(req);
    // ПОМЕТКА: клиент кодирует ключ (encodeURIComponent), чтобы работали и русские буквы
    let given = String(req.headers['x-admin-key'] || '');
    try { given = decodeURIComponent(given); } catch (e) {}
    if (!ADMIN_KEY || !crypto.timingSafeEqual(sha256(given), sha256(ADMIN_KEY))) throw new HttpError(403, 'forbidden');
    const stats = {};
    for (const [field, [allowed, get]] of Object.entries(STATS)) {
      stats[field] = Object.fromEntries(allowed.map((v) => [v, db.sessions.filter((s) => get(s) === v).length]));
    }
    return [200, { users: Object.keys(db.users).length, sessions: db.sessions.length, stats }];
  }
};

const server = http.createServer(async (req, res) => {
  try {
    const url = req.url.split('?')[0];
    if (req.method === 'GET' && url === '/') return send(res, 200, indexHtml, 'text/html; charset=utf-8');
    const handler = Object.hasOwn(routes, `${req.method} ${url}`) && routes[`${req.method} ${url}`];
    if (!handler) return send(res, 404, { error: 'not_found' });
    send(res, ...(await handler(req)));
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.status, { error: e.code });
    console.error(e);
    send(res, 500, { error: 'server_error' });
  }
});

if (require.main === module) {
  server.listen(PORT, () => console.log(`Мой город: http://localhost:${PORT}`));
}
module.exports = { server };
