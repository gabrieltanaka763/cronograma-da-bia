// Servidor do Cronograma da BIA: guarda o progresso do checklist no Upstash Redis.
// Sem dependências: usa só o Node 18+ (http, crypto e fetch nativos).
const http = require('http');
const crypto = require('crypto');

const PORT = process.env.PORT || 10000;
const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL;
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN;
const LOGIN_HASH = process.env.LOGIN_HASH; // sha256 de "usuario:senha"
// chave para assinar o token de acesso: usa SECRET se existir, senão deriva do token do Upstash
const SECRET = process.env.SECRET || crypto.createHash('sha256').update('cronograma-bia:' + (REDIS_TOKEN || '')).digest('hex');
const ORIGINS = (process.env.ALLOWED_ORIGINS || 'https://cronograma-da-bia.onrender.com').split(',').map(s => s.trim());

const sha256 = s => crypto.createHash('sha256').update(s).digest('hex');
const sign = user => crypto.createHmac('sha256', SECRET).update('v1:' + user).digest('hex');
const safeEq = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));

async function redis(cmd) {
  const r = await fetch(REDIS_URL, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + REDIS_TOKEN, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd)
  });
  if (!r.ok) throw new Error('redis ' + r.status);
  return (await r.json()).result;
}

function send(res, status, data, origin) {
  const h = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' };
  if (origin && ORIGINS.includes(origin)) {
    h['Access-Control-Allow-Origin'] = origin;
    h['Vary'] = 'Origin';
  }
  res.writeHead(status, h);
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > 20000) { reject(new Error('grande demais')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString() || '{}')); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}

function userFromToken(req) {
  const m = (req.headers.authorization || '').match(/^Bearer (.+)\.([a-f0-9]{64})$/);
  if (!m) return null;
  const user = m[1];
  return safeEq(sign(user), m[2]) ? user : null;
}

const server = http.createServer(async (req, res) => {
  const origin = req.headers.origin;
  const path = new URL(req.url, 'http://x').pathname;

  if (req.method === 'OPTIONS') {
    const h = { 'Access-Control-Allow-Methods': 'GET,PUT,POST,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Max-Age': '86400' };
    if (origin && ORIGINS.includes(origin)) { h['Access-Control-Allow-Origin'] = origin; h['Vary'] = 'Origin'; }
    res.writeHead(204, h); return res.end();
  }

  try {
    if (path === '/' || path === '/api/health') return send(res, 200, { ok: true, servico: 'cronograma-da-bia-api' }, origin);

    if (path === '/api/login' && req.method === 'POST') {
      const { u = '', p = '' } = await readBody(req);
      const user = String(u).trim();
      if (!LOGIN_HASH || !safeEq(sha256(user + ':' + String(p)), LOGIN_HASH)) return send(res, 401, { erro: 'Usuário ou senha incorretos' }, origin);
      return send(res, 200, { token: user + '.' + sign(user) }, origin);
    }

    if (path === '/api/progress') {
      const user = userFromToken(req);
      if (!user) return send(res, 401, { erro: 'Faça login de novo' }, origin);
      const key = 'progresso:' + user;

      if (req.method === 'GET') {
        const raw = await redis(['GET', key]);
        return send(res, 200, raw ? JSON.parse(raw) : { done: {}, at: 0 }, origin);
      }
      if (req.method === 'PUT') {
        const body = await readBody(req);
        const done = {};
        for (const k of Object.keys(body.done || {})) if (/^p\d{1,2}w\d{1,2}$/.test(k)) done[k] = 1;
        const at = Number(body.at) || Date.now();
        await redis(['SET', key, JSON.stringify({ done, at })]);
        return send(res, 200, { ok: true, at }, origin);
      }
    }
    send(res, 404, { erro: 'Não encontrado' }, origin);
  } catch (e) {
    console.error(e);
    send(res, 500, { erro: 'Erro no servidor' }, origin);
  }
});

server.listen(PORT, () => console.log('API do Cronograma da BIA na porta ' + PORT));
