/* 2027학년도 입소서류 확인: 함께 보기 서버
   - 일련번호는 서버에서만 확인한다 (환경변수 INTAKE_CODES: {해시: 역할})
   - 담임은 자기 반만, 원장·원감은 모든 반을 읽고 쓴다
   - 확인 표시·메모(rec), 제출 현황(sub), PDF 조각(pdf)을 Supabase Storage 비공개 버킷에 저장한다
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

/* ---- 저장소: Supabase Storage 비공개 버킷 하나. 환경변수가 없으면 시험용 메모리 ----
   rec/<반>/<아이>.json  확인·메모        sub/<반>/<아이>.json  제출 현황(암호화)
   pdf/<반>/<파일>/<n>.bin  PDF 조각(암호화)   ver/<반>.txt  반이 바뀔 때마다 새 값
   fail/<ip>.json  틀린 일련번호 횟수 (반 이름은 해시로 바꿔 경로에 쓴다) */
const PROD = !!process.env.VERCEL;   // 버셀에서는 메모리 대신 꼭 저장소를 쓴다 (없으면 멈춤)
const SB_URL = () => (process.env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
const SB_KEY = () => (process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
const BUCKET = 'intake';
const cid = c => sha('arcbay-cls|' + c).slice(0, 10);
async function pmap(arr, n, fn) {
  const out = new Array(arr.length); let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, arr.length) }, async () => { while (i < arr.length) { const k = i++; out[k] = await fn(arr[k], k) } }));
  return out;
}
const MEMS = global.__intakeMemStore || (global.__intakeMemStore = new Map());
const memStore = {
  async get(p) { const o = MEMS.get(p); return o ? Buffer.from(o.buf) : null },
  async put(p, buf) { MEMS.set(p, { buf: Buffer.from(buf), tag: Date.now() + '.' + crypto.randomBytes(4).toString('hex') }) },
  async list(pre) {
    const pp = pre.replace(/\/+$/, '') + '/', out = [];
    const dirs = new Set();
    for (const [k, o] of MEMS) { if (!k.startsWith(pp)) continue; const r = k.slice(pp.length); if (r.includes('/')) dirs.add(r.split('/')[0]); else out.push({ name: r, tag: o.tag, size: o.buf.length }) }
    dirs.forEach(d => out.push({ name: d, dir: true }));
    return out;
  },
  async del(paths) { paths.forEach(p => MEMS.delete(p)) }
};
/* 새 열쇠(sb_secret_)는 apikey와 Authorization에 똑같은 값을 넣어야 받아 준다. 예전 service_role 열쇠도 같은 방식으로 된다. */
const sbHead = extra => Object.assign({ apikey: SB_KEY(), Authorization: 'Bearer ' + SB_KEY() }, extra || {});
async function sb(path, opt, tries) {
  tries = tries || 2;
  for (let t = 1; ; t++) {
    try {
      const r = await fetch(SB_URL() + '/storage/v1/' + path, Object.assign({ signal: AbortSignal.timeout(9000) }, opt));
      if (r.status >= 500 && t < tries) { await new Promise(z => setTimeout(z, 250)); continue }
      return r;
    } catch (e) { if (t >= tries) throw new Error('store net'); await new Promise(z => setTimeout(z, 250)) }
  }
}
let bucketOk = false;
async function bucket() {
  if (bucketOk) return;
  const r = await sb('bucket', { method: 'POST', headers: sbHead({ 'Content-Type': 'application/json' }), body: JSON.stringify({ id: BUCKET, name: BUCKET, public: false }) });
  const t = r.ok ? '' : await r.text();
  if (r.ok || /exist|duplicate|409/i.test(t)) { bucketOk = true; return }
  throw new Error('store bucket ' + r.status);
}
const notFound = async r => { if (r.status === 404) return true; if (r.status === 400) { const t = await r.text(); return /not.?found|404/i.test(t) } return false };
const sbStore = {
  async get(p) {
    await bucket();
    const r = await sb('object/' + BUCKET + '/' + p, { headers: sbHead(), cache: 'no-store' });
    if (r.ok) return Buffer.from(await r.arrayBuffer());
    if (await notFound(r)) return null;
    throw new Error('store get ' + r.status);
  },
  async put(p, buf, type) {
    await bucket();
    const r = await sb('object/' + BUCKET + '/' + p, { method: 'POST', headers: sbHead({ 'Content-Type': type || 'application/octet-stream', 'x-upsert': 'true', 'cache-control': 'no-cache' }), body: buf });
    if (!r.ok) throw new Error('store put ' + r.status);
  },
  async list(pre) {
    await bucket();
    const out = [];
    for (let off = 0; off < 20000; off += 1000) {
      const r = await sb('object/list/' + BUCKET, { method: 'POST', headers: sbHead({ 'Content-Type': 'application/json' }), body: JSON.stringify({ prefix: pre.replace(/\/+$/, ''), limit: 1000, offset: off, sortBy: { column: 'name', order: 'asc' } }) });
      if (!r.ok) { if (await notFound(r)) return out; throw new Error('store list ' + r.status) }
      const a = await r.json();
      for (const x of a) { if (!x) continue; if (!x.id) { out.push({ name: x.name, dir: true }); continue } const m = x.metadata || {}; out.push({ name: x.name, tag: [x.updated_at, m.eTag, m.size].join('|'), size: +m.size || 0 }) }
      if (a.length < 1000) break;
    }
    return out;
  },
  async del(paths) {
    if (!paths.length) return;
    await bucket();
    const r = await sb('object/' + BUCKET, { method: 'DELETE', headers: sbHead({ 'Content-Type': 'application/json' }), body: JSON.stringify({ prefixes: paths }) });
    if (!r.ok) throw new Error('store del ' + r.status);
  }
};
function store() {
  if (SB_URL() && SB_KEY()) return sbStore;
  if (PROD) throw new Error('nostore');
  return memStore;
}
const getJSON = async p => { const b = await store().get(p); if (!b) return null; try { return JSON.parse(b.toString()) } catch (e) { return null } };
const putJSON = (p, o) => store().put(p, Buffer.from(JSON.stringify(o)), 'application/json');
const bump = cs => pmap([...cs], 5, c => store().put('ver/' + cid(c) + '.txt', Buffer.from(Date.now().toString(36) + '-' + crypto.randomBytes(5).toString('hex')), 'text/plain'));

/* ---- 무료 한도 지키기 ----
   저장: Supabase 무료 1GB. 95%에 닿으면 새 PDF 올리기만 멈춘다 (확인·메모는 계속).
   내려받기: 무료 한 달 5GB. 이 서버가 내준 PDF 양을 달마다 세어 4GB에 닿으면 PDF 내려받기만 멈춘다. */
const MB = 1048576;
const STORE_LIMIT = () => (+process.env.STORE_LIMIT_MB || 1000) * MB;
const EGRESS_STOP = () => (+process.env.EGRESS_STOP_MB || 4000) * MB;
const USE = global.__intakeUse || (global.__intakeUse = { at: 0, bytes: 0, files: 0, added: 0 });
async function usage(force) {
  if (!force && Date.now() - USE.at < 10 * 60000) return { bytes: USE.bytes + USE.added, files: USE.files };
  let bytes = 0, files = 0;
  await pmap(CLASSES, 2, async c => {
    const id = cid(c);
    for (const k of ['rec', 'sub']) for (const x of await store().list(k + '/' + id)) bytes += x.size || 0;
    const dirs = (await store().list('pdf/' + id)).filter(x => x.dir).map(x => x.name);
    const sz = await pmap(dirs, 8, async d => (await store().list('pdf/' + id + '/' + d)).reduce((a, x) => a + (x.size || 0), 0));
    sz.forEach(v => { bytes += v; if (v) files++ });
  });
  Object.assign(USE, { at: Date.now(), bytes, files, added: 0 });
  return { bytes, files };
}
const month = () => new Date(Date.now() + 9 * 3600000).toISOString().slice(0, 7).replace('-', '');
const egressPath = () => 'meta/egress-' + month() + '.json';
async function egress() { const o = await getJSON(egressPath()); return o && +o.b || 0 }

/* 반 하나의 확인·메모 또는 제출 현황을 모두 읽는다. 바뀐 파일만 새로 받고 나머지는 이 서버에 잠깐 기억해 둔 것을 쓴다. */
const CACHE = global.__intakeCache || (global.__intakeCache = new Map());
async function readFolder(kind, c) {
  const pre = kind + '/' + cid(c), key = pre + '|' + SB_URL();
  const items = await store().list(pre), old = CACHE.get(key) || new Map(), now = new Map(), need = [];
  for (const it of items) {
    if (it.dir) continue;
    const id = it.name.replace(/\.json$/, '');
    if (!it.name.endsWith('.json') || !isId(id)) continue;
    const o = old.get(id);
    if (o && o.tag === it.tag) now.set(id, o); else need.push([id, it.tag]);
  }
  await pmap(need, 12, async ([id, tag]) => {
    const b = await store().get(pre + '/' + id + '.json'); if (!b) return;
    try { now.set(id, { tag, val: JSON.parse(b.toString()) }) } catch (e) { }
  });
  CACHE.set(key, now);
  const out = {}; for (const [id, o] of now) out[id] = o.val;
  return out;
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

const fp = v => sha(String(v || '')).slice(0, 10);

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Cls, X-File, X-Part, X-Parts');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  if (req.method === 'OPTIONS') { res.statusCode = 204; return res.end() }
  const q = new URL(req.url, 'http://x').searchParams, act = q.get('act');
  try {
    if (act === 'ping') {
      /* 하루 한 번 버셀 예약 작업이 부른다. 무료 저장소가 쉬는 상태로 넘어가지 않게 한 번 들른다. */
      const cs = process.env.CRON_SECRET || '';
      if (!cs || String(req.headers.authorization || '') !== 'Bearer ' + cs) return send(res, 404, { error: 'act' });
      await store().list('ver');
      return send(res, 200, { ok: 1 });
    }
    if (act === 'selftest') {
      /* 배포 점검: 저장소에 잠깐 쓰고 읽고 지운다. 아이 기록은 건드리지 않는다. */
      const k = process.env.SELFTEST_KEY || '';
      if (!k || q.get('key') !== k) return send(res, 404, { error: 'act' });
      const out = { kind: SB_URL() && SB_KEY() ? 'supabase' : 'memory', codes: Object.keys(codes()).length, keys: Object.keys(jsonEnv('INTAKE_KEYS')).length,
        fp: { codes: fp(process.env.INTAKE_CODES), keys: fp(process.env.INTAKE_KEYS), secret: fp(secret()) }, cron: !!process.env.CRON_SECRET, store: '' };
      try {
        const p = 'selftest/' + crypto.randomBytes(6).toString('hex') + '.bin', buf = crypto.randomBytes(2048);
        await store().put(p, buf);
        const back = await store().get(p), listed = (await store().list('selftest')).some(x => 'selftest/' + x.name === p);
        await store().del([p]);
        const gone = !(await store().get(p));
        out.store = back && Buffer.compare(buf, back) === 0 && listed && gone ? 'ok' : 'mismatch ' + [!!back, listed, gone].join(',');
      } catch (e) { out.store = 'err:' + e.message }
      return send(res, 200, out);
    }
    if (act === 'gauge') {
      /* 사용량 퍼센트만 알려 준다 (아이·반 정보 없음). 매일 아침 점검 작업이 읽는다. */
      const u = await usage(), e = await egress();
      return send(res, 200, { storePct: Math.round(u.bytes / STORE_LIMIT() * 100), storeMB: Math.round(u.bytes / MB), limitMB: Math.round(STORE_LIMIT() / MB),
        uploadsStopped: u.bytes >= STORE_LIMIT() * 0.95, downloadPct: Math.round(e / EGRESS_STOP() * 100), downloadsStopped: e > EGRESS_STOP(), checkedAt: new Date(USE.at || Date.now()).toISOString() });
    }
    if (act === 'login') {
      if (req.method !== 'POST') return send(res, 405, { error: 'method' });
      const ip = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',')[0].trim() || 'x';
      const fk = 'fail/' + sha('arcbay-ip|' + ip).slice(0, 20) + '.json';
      let f = await getJSON(fk); if (f && Date.now() - (f.t || 0) > 600000) f = null;
      if (f && f.n >= 10) return send(res, 429, { error: 'wait' });
      const b = await body(req), d = String(b.code || '').replace(/\D/g, '');
      const h = d.length === 8 ? sha(SALT + d) : '', role = h && codes()[h];
      if (!role || !ROLES[role]) { await putJSON(fk, { n: (f ? f.n : 0) + 1, t: f ? f.t : Date.now() }); return send(res, 401, { error: 'code' }) }
      return send(res, 200, { role, token: makeToken(role, h), keys: jsonEnv('INTAKE_KEYS')[role] || null });
    }
    const role = readToken(String(req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
    if (!role) return send(res, 401, { error: 'login' });
    const mine = CLASSES.filter(c => mayCls(role, c));

    if (act === 'usage') {
      if (!ROLES[role].admin) return send(res, 403, { error: 'deny' });
      const u = await usage(q.get('fresh') === '1' || USE.added > 0 || Date.now() - USE.at > 120000), e = await egress();
      return send(res, 200, { bytes: u.bytes, files: u.files, limit: STORE_LIMIT(), stopAt: Math.floor(STORE_LIMIT() * 0.95), egress: e, egressStop: EGRESS_STOP() });
    }
    if (act === 'pull') {
      /* 바뀐 반만 보낸다: 페이지가 알고 있는 반별 판 번호(v)와 비교 */
      let known = {}; try { known = JSON.parse(Buffer.from(q.get('v') || '', 'base64url').toString() || '{}') } catch (e) { }
      const vers = await pmap(mine, 5, async c => { const b = await store().get('ver/' + cid(c) + '.txt'); return b ? b.toString() : '0' });
      const want = mine.filter((c, i) => vers[i] !== String(known[c] ?? ''));
      const recs = {}, subs = {}, ver = {};
      mine.forEach((c, i) => { ver[c] = vers[i] });
      await pmap(want.flatMap(c => [['rec', c], ['sub', c]]), 4, async ([k, c]) => { (k === 'rec' ? recs : subs)[c] = await readFolder(k, c) });
      return send(res, 200, { role, recs, subs, ver, now: Date.now() });
    }
    /* 같은 아이 것은 차례로, 다른 아이 것은 함께 저장한다 */
    const byKid = (items, ok) => { const g = new Map(); let denied = 0; for (const it of items) { const c = String(it.cls || ''), id = String(it.id || ''); if (!mayCls(role, c) || !isId(id) || !ok(it)) { denied++; continue } const k = c + '|' + id; if (!g.has(k)) g.set(k, { c, id, list: [] }); g.get(k).list.push(it) } return { groups: [...g.values()], denied } };
    if (act === 'push') {
      if (req.method !== 'POST') return send(res, 405, { error: 'method' });
      const b = await body(req), items = Array.isArray(b.items) ? b.items.slice(0, 200) : [];
      const { groups, denied } = byKid(items, () => true); let saved = 0; const touched = new Set();
      await pmap(groups, 8, async ({ c, id, list }) => {
        const p = 'rec/' + cid(c) + '/' + id + '.json', cur = (await getJSON(p)) || {}; let ch = false;
        for (const it of list) {
          const cts = +it.cts || 0, mts = +it.mts || 0;
          if (cts > (cur.cts || 0)) { cur.checked = !!it.checked; cur.by = it.checked ? clip(it.by, 40) : ''; cur.at = it.checked ? clip(it.at, 10) : ''; cur.cts = cts; ch = true }
          if (mts > (cur.mts || 0)) { cur.memo = clip(it.memo, 300); cur.mts = mts; ch = true }
        }
        if (ch) { await putJSON(p, cur); saved += list.length; touched.add(c) }
      });
      if (touched.size) await bump(touched);
      return send(res, denied && !saved ? 403 : 200, { saved, denied });
    }
    if (act === 'sub') {
      /* 제출 현황(암호화된 덩어리) 저장: 같은 아이는 보낸 시각(t)이 늦은 쪽이 남는다 */
      if (req.method !== 'POST') return send(res, 405, { error: 'method' });
      const b = await body(req), items = Array.isArray(b.items) ? b.items.slice(0, 60) : [];
      const { groups, denied } = byKid(items, it => { const ct = String(it.c || ''); return /^[A-Za-z0-9+/=]+$/.test(ct) && ct.length <= SUB_MAX });
      let saved = 0; const touched = new Set();
      await pmap(groups, 8, async ({ c, id, list }) => {
        const best = list.reduce((a, x) => (+x.t || 0) >= (+a.t || 0) ? x : a);
        const p = 'sub/' + cid(c) + '/' + id + '.json', cur = await getJSON(p), t = +best.t || 0;
        if (cur && (cur.t || 0) > t) return;
        await putJSON(p, { c: String(best.c), t }); saved++; touched.add(c);
      });
      if (touched.size) await bump(touched);
      return send(res, denied && !saved ? 403 : 200, { saved, denied });
    }
    if (act === 'up') {
      /* PDF 한 조각(암호화된 것) 올리기 */
      if (req.method !== 'POST') return send(res, 405, { error: 'method' });
      const c = decodeURIComponent(String(req.headers['x-cls'] || '')), file = String(req.headers['x-file'] || ''), part = +req.headers['x-part'], parts = +req.headers['x-parts'];
      if (!mayCls(role, c) || !isId(file) || !(parts >= 1 && parts <= 64) || !Number.isInteger(part) || !(part >= 0 && part < parts)) return send(res, 403, { error: 'deny' });
      const buf = await rawBody(req);
      if (!buf.length || buf.length > PART_MAX) return send(res, 413, { error: 'size' });
      const dir = 'pdf/' + cid(c) + '/' + file;
      const u = await usage();
      if (u.bytes + buf.length > STORE_LIMIT() * 0.95) return send(res, 507, { error: 'full', bytes: u.bytes, limit: STORE_LIMIT() });
      await store().put(dir + '/' + part + '.bin', buf); USE.added += buf.length;
      const have = new Set((await store().list(dir)).filter(x => !x.dir).map(x => parseInt(x.name, 10)).filter(n => n >= 0 && n < parts));
      return send(res, 200, { ok: 1, done: have.size === parts });
    }
    if (act === 'down') {
      /* PDF 한 조각 내려받기 (암호화된 그대로) */
      const c = String(q.get('cls') || ''), file = String(q.get('file') || ''), part = +q.get('part');
      if (!mayCls(role, c) || !isId(file) || !Number.isInteger(part) || part < 0 || part > 63) return send(res, 403, { error: 'deny' });
      const e = await egress();
      if (e > EGRESS_STOP()) return send(res, 503, { error: 'egress' });
      const buf = await store().get('pdf/' + cid(c) + '/' + file + '/' + part + '.bin');
      if (!buf) return send(res, 404, { error: 'notyet' });
      try { await putJSON(egressPath(), { b: (await egress()) + buf.length }) } catch (x) { }
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Cache-Control', 'no-store');
      return res.end(buf);
    }
    return send(res, 404, { error: 'act' });
  } catch (e) {
    const m = e && e.message || '';
    return send(res, m === 'big' ? 413 : m === 'nostore' ? 503 : 500, { error: m === 'nostore' ? 'setup' : 'server' });
  }
};
