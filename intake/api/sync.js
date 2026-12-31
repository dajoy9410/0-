/* 2027학년도 입소서류 확인: 함께 보기 서버
   - 일련번호는 서버에서만 확인한다 (환경변수 INTAKE_CODES: {해시: 역할})
   - 담임은 자기 반만, 원장·원감은 모든 반을 읽고 쓴다
   - 확인 표시·메모(rec), 제출 현황(sub), PDF 조각(pdf)을 저장한다
   - 제출 현황과 PDF는 페이지에서 반마다 다른 열쇠로 암호화해서 보낸다. 서버는 내용을 읽을 수 없다.
     열쇠 묶음은 역할마다 일련번호로 잠가 둔 것(INTAKE_KEYS)이고, 로그인할 때 그 역할 것만 돌려준다. */
const crypto = require('crypto');
const SALT = 'arcbay-intake-2027|';
const CLASSES = ['도담반', '소담반', '나래반', '슬기반', '별하반'];
const ROLES = { '원장': { admin: 1 }, '원감': { admin: 1 }, '도담반': { cls: '도담반' }, '소담반': { cls: '소담반' }, '나래반': { cls: '나래반' }, '슬기반': { cls: '슬기반' }, '별하반': { cls: '별하반' } };
const PART_MAX = 4 * 1024 * 1024;     // 조각 하나 최대 크기 (버셀 함수 요청 한도 4.5MB 안)
const SUB_MAX = 400 * 1024;           // 제출 현황 한 명 최대 크기

const jsonEnv = k => { try { return JSON.parse(process.env[k] || '{}') } catch (e) { return {} } };
const codes = () => jsonEnv('INTAKE_CODES');
const secret = () => process.env.TOKEN_SECRET || '';
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const hmac = s => crypto.createHmac('sha256', secret()).update(s).digest('base64url');

/* ---- 저장소: Upstash Redis (REST). 환경변수가 없으면 시험용 메모리 ---- */
const RURL = () => process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || '';
const RTOK = () => process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || '';
const MEM = global.__intakeMem || (global.__intakeMem = new Map());
const PROD = !!process.env.VERCEL;   // 버셀에서는 메모리 대신 꼭 저장소를 쓴다 (없으면 멈춤)
async function redis(cmds) {
  if (!RURL() && PROD) throw new Error('nostore');
  if (RURL()) {
    const r = await fetch(RURL().replace(/\/$/, '') + '/pipeline', { method: 'POST', headers: { Authorization: 'Bearer ' + RTOK(), 'Content-Type': 'application/json' }, body: JSON.stringify(cmds) });
    if (!r.ok) throw new Error('store ' + r.status);
    const j = await r.json();
    return j.map(x => { if (x.error) throw new Error(x.error); return x.result });
  }
  return cmds.map(([c, k, ...a]) => {
    c = c.toUpperCase();
    if (c === 'HGETALL') { const h = MEM.get(k) || new Map(); return [...h].flat() }
    if (c === 'HGET') { const h = MEM.get(k); return h && h.has(a[0]) ? h.get(a[0]) : null }
    if (c === 'HSET') { const h = MEM.get(k) || new Map(); for (let i = 0; i < a.length; i += 2) h.set(a[i], a[i + 1]); MEM.set(k, h); return 1 }
    if (c === 'INCR') { const v = (+MEM.get(k) || 0) + 1; MEM.set(k, String(v)); return v }
    if (c === 'EXPIRE') { setTimeout(() => MEM.delete(k), +a[0] * 1000).unref?.(); return 1 }
    if (c === 'GET') { return MEM.has(k) ? MEM.get(k) : null }
    if (c === 'SET') { MEM.set(k, a[0]); return 'OK' }
    throw new Error('unknown ' + c);
  });
}

/* ---- PDF 조각 저장소: 버셀 Blob. 환경변수가 없으면 시험용 메모리 ---- */
const BLOBS = global.__intakeBlobs || (global.__intakeBlobs = new Map());
async function blobPut(path, buf) {
  if (!process.env.BLOB_READ_WRITE_TOKEN && PROD) throw new Error('nostore');
  if (process.env.BLOB_READ_WRITE_TOKEN) {
    const { put } = require('@vercel/blob');
    const b = await put(path, buf, { access: 'public', addRandomSuffix: true, contentType: 'application/octet-stream', token: process.env.BLOB_READ_WRITE_TOKEN });
    return b.url;
  }
  const u = 'mem://' + path + '-' + crypto.randomBytes(8).toString('hex');
  BLOBS.set(u, Buffer.from(buf));
  return u;
}
async function blobGet(url) {
  if (url.startsWith('mem://')) { const b = BLOBS.get(url); if (!b) throw new Error('nofile'); return b }
  const r = await fetch(url, { cache: 'no-store' });
  if (!r.ok) throw new Error('blob ' + r.status);
  return Buffer.from(await r.arrayBuffer());
}

/* ---- 로그인 표 ---- */
function makeToken(role, h) {
  const p = Buffer.from(JSON.stringify({ r: role, h: h.slice(0, 16), t: Date.now() })).toString('base64url');
  return p + '.' + hmac(p);
}
function readToken(tok) {
  if (!tok || !secret()) return null;
  const [p, s] = String(tok).split('.');
  if (!p || !s) return null;
  const a = Buffer.from(hmac(p)), b = Buffer.from(s);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  let o; try { o = JSON.parse(Buffer.from(p, 'base64url').toString()) } catch (e) { return null }
  /* 일련번호가 바뀌면 예전 로그인은 풀린다 */
  const ok = Object.entries(codes()).some(([h, r]) => r === o.r && h.slice(0, 16) === o.h);
  return ok && ROLES[o.r] ? o.r : null;
}
const mayCls = (role, c) => !!ROLES[role] && (ROLES[role].admin ? CLASSES.includes(c) : ROLES[role].cls === c);
const clip = (v, n) => String(v == null ? '' : v).slice(0, n);
const isId = v => /^[0-9a-f]{24}$/.test(String(v || ''));

async function rawBody(req) {
  if (Buffer.isBuffer(req.body)) return req.body;
  const chunks = []; let n = 0;
  for await (const c of req) { n += c.length; if (n > PART_MAX + 1024) throw new Error('big'); chunks.push(c) }
  return Buffer.concat(chunks);
}
async function body(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) return req.body;
  const b = await rawBody(req);
  try { return JSON.parse(b.toString() || '{}') } catch (e) { return {} }
}
function send(res, code, obj) {
  res.statusCode = code;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(obj));
}
const parseHash = arr => { const m = {}; for (let j = 0; j < (arr || []).length; j += 2) { try { m[arr[j]] = JSON.parse(arr[j + 1]) } catch (e) { } } return m };

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Cls, X-File, X-Part, X-Parts');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end() }
  const q = new URL(req.url, 'http://x').searchParams, act = q.get('act');
  try {
    if (act === 'selftest') {
      /* 배포 점검: 저장소 두 곳에 잠깐 쓰고 읽고 지운다. 아이 기록은 건드리지 않는다. */
      const k = process.env.SELFTEST_KEY || '';
      if (!k || q.get('key') !== k) return send(res, 404, { error: 'act' });
      const out = { codes: Object.keys(codes()).length, keys: Object.keys(jsonEnv('INTAKE_KEYS')).length, secret: !!secret(), redis: '', blob: '' };
      try { const v = crypto.randomBytes(6).toString('hex'); const r = await redis([['SET', 'selftest', v, 'EX', '60'], ['GET', 'selftest']]); out.redis = r[1] === v ? 'ok' : 'mismatch' } catch (e) { out.redis = 'err:' + e.message }
      try {
        const buf = crypto.randomBytes(1024), url = await blobPut('intake/selftest', buf), back = await blobGet(url);
        out.blob = Buffer.compare(buf, back) === 0 ? 'ok' : 'mismatch';
        if (process.env.BLOB_READ_WRITE_TOKEN) { try { await require('@vercel/blob').del(url, { token: process.env.BLOB_READ_WRITE_TOKEN }) } catch (e) { out.blob += ' (지우기 실패)' } }
      } catch (e) { out.blob = 'err:' + e.message }
      return send(res, 200, out);
    }
    if (act === 'login') {
      if (req.method !== 'POST') return send(res, 405, { error: 'method' });
      const ip = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',')[0].trim() || 'x';
      const fk = 'fail:' + sha(ip).slice(0, 20);
      const [fails] = await redis([['GET', fk]]);
      if (+fails >= 10) return send(res, 429, { error: 'wait' });
      const b = await body(req), d = String(b.code || '').replace(/\D/g, '');
      const h = d.length === 8 ? sha(SALT + d) : '', role = h && codes()[h];
      if (!role || !ROLES[role]) { await redis([['INCR', fk], ['EXPIRE', fk, '600']]); return send(res, 401, { error: 'code' }) }
      return send(res, 200, { role, token: makeToken(role, h), keys: jsonEnv('INTAKE_KEYS')[role] || null });
    }
    const role = readToken(String(req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
    if (!role) return send(res, 401, { error: 'login' });
    const mine = CLASSES.filter(c => mayCls(role, c));

    if (act === 'pull') {
      /* 바뀐 반만 보낸다: 페이지가 알고 있는 반별 판 번호(v)와 비교 */
      let known = {}; try { known = JSON.parse(Buffer.from(q.get('v') || '', 'base64url').toString() || '{}') } catch (e) { }
      const vers = await redis(mine.map(c => ['GET', 'ver:' + c]));
      const want = mine.filter((c, i) => String(vers[i] || '0') !== String(known[c] ?? ''));
      const out = want.length ? await redis(want.flatMap(c => [['HGETALL', 'rec:' + c], ['HGETALL', 'sub:' + c]])) : [];
      const recs = {}, subs = {}, ver = {};
      mine.forEach((c, i) => { ver[c] = String(vers[i] || '0') });
      want.forEach((c, i) => { recs[c] = parseHash(out[i * 2]); subs[c] = parseHash(out[i * 2 + 1]) });
      return send(res, 200, { role, recs, subs, ver, now: Date.now() });
    }
    if (act === 'push') {
      if (req.method !== 'POST') return send(res, 405, { error: 'method' });
      const b = await body(req), items = Array.isArray(b.items) ? b.items.slice(0, 200) : [];
      let saved = 0, denied = 0; const touched = new Set();
      for (const it of items) {
        const c = String(it.cls || ''), id = String(it.id || '');
        if (!mayCls(role, c) || !isId(id)) { denied++; continue }
        const [curS] = await redis([['HGET', 'rec:' + c, id]]);
        let cur = {}; try { cur = curS ? JSON.parse(curS) : {} } catch (e) { cur = {} }
        let ch = false;
        const cts = +it.cts || 0, mts = +it.mts || 0;
        if (cts > (cur.cts || 0)) { cur.checked = !!it.checked; cur.by = it.checked ? clip(it.by, 40) : ''; cur.at = it.checked ? clip(it.at, 10) : ''; cur.cts = cts; ch = true }
        if (mts > (cur.mts || 0)) { cur.memo = clip(it.memo, 300); cur.mts = mts; ch = true }
        if (ch) { await redis([['HSET', 'rec:' + c, id, JSON.stringify(cur)]]); saved++; touched.add(c) }
      }
      if (touched.size) await redis([...touched].map(c => ['INCR', 'ver:' + c]));
      return send(res, denied && !saved ? 403 : 200, { saved, denied });
    }
    if (act === 'sub') {
      /* 제출 현황(암호화된 덩어리) 저장: 같은 아이는 보낸 시각(t)이 늦은 쪽이 남는다 */
      if (req.method !== 'POST') return send(res, 405, { error: 'method' });
      const b = await body(req), items = Array.isArray(b.items) ? b.items.slice(0, 60) : [];
      let saved = 0, denied = 0; const touched = new Set();
      for (const it of items) {
        const c = String(it.cls || ''), id = String(it.id || ''), ct = String(it.c || ''), t = +it.t || 0;
        if (!mayCls(role, c) || !isId(id) || !/^[A-Za-z0-9+/=]+$/.test(ct) || ct.length > SUB_MAX) { denied++; continue }
        const [curS] = await redis([['HGET', 'sub:' + c, id]]);
        let cur = null; try { cur = curS ? JSON.parse(curS) : null } catch (e) { }
        if (cur && (cur.t || 0) > t) continue;
        await redis([['HSET', 'sub:' + c, id, JSON.stringify({ c: ct, t })]]); saved++; touched.add(c);
      }
      if (touched.size) await redis([...touched].map(c => ['INCR', 'ver:' + c]));
      return send(res, denied && !saved ? 403 : 200, { saved, denied });
    }
    if (act === 'up') {
      /* PDF 한 조각(암호화된 것) 올리기 */
      if (req.method !== 'POST') return send(res, 405, { error: 'method' });
      const c = decodeURIComponent(String(req.headers['x-cls'] || '')), file = String(req.headers['x-file'] || ''), part = +req.headers['x-part'], parts = +req.headers['x-parts'];
      if (!mayCls(role, c) || !isId(file) || !(parts >= 1 && parts <= 64) || !(part >= 0 && part < parts)) return send(res, 403, { error: 'deny' });
      const buf = await rawBody(req);
      if (!buf.length || buf.length > PART_MAX) return send(res, 413, { error: 'size' });
      const url = await blobPut('intake/' + sha(c).slice(0, 8) + '/' + file + '-' + part, buf);
      const [curS] = await redis([['HGET', 'pdf:' + c, file]]);
      let cur = { n: parts, u: [] }; try { if (curS) cur = JSON.parse(curS) } catch (e) { }
      if (cur.n !== parts) cur = { n: parts, u: [] };
      cur.u[part] = url;
      await redis([['HSET', 'pdf:' + c, file, JSON.stringify(cur)]]);
      return send(res, 200, { ok: 1, done: cur.u.filter(Boolean).length === parts });
    }
    if (act === 'down') {
      /* PDF 한 조각 내려받기 (암호화된 그대로) */
      const c = String(q.get('cls') || ''), file = String(q.get('file') || ''), part = +q.get('part');
      if (!mayCls(role, c) || !isId(file)) return send(res, 403, { error: 'deny' });
      const [curS] = await redis([['HGET', 'pdf:' + c, file]]);
      let cur = null; try { cur = curS ? JSON.parse(curS) : null } catch (e) { }
      const url = cur && cur.u && cur.u[part];
      if (!url) return send(res, 404, { error: 'notyet' });
      const buf = await blobGet(url);
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Cache-Control', 'no-store');
      return res.end(buf);
    }
    return send(res, 404, { error: 'act' });
  } catch (e) {
    return send(res, e && e.message === 'big' ? 413 : e && e.message === 'nostore' ? 503 : 500, { error: e && e.message === 'nostore' ? 'setup' : 'server' });
  }
};
