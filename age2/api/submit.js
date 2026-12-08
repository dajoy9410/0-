// 학부모님이 작성한 제출 서류 PDF를 어린이집 메일로 보내는 함수
// 메일 계정 정보는 코드에 넣지 않고 버셀 환경 변수(SMTP_USER, SMTP_PASS)에서 읽는다.
// 받은 파일은 메일로 보내기만 하고 어디에도 저장하지 않는다.
const crypto = require('crypto');
const nodemailer = require('nodemailer');

const TO = 'arcbay1004@naver.com';
// 안내서(비밀번호로 잠긴 페이지) 안에만 들어 있는 제출 키의 해시
const TOKEN_SHA256 = 'd1965534cd3220c9dd6e2579db0069863e2b8bb24ed710748791de071db5bf34';
const MAX_BYTES = 4.3 * 1024 * 1024;

function reply(res, status, body) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size <= MAX_BYTES) chunks.push(c);
    });
    req.on('end', () => {
      if (size > MAX_BYTES) reject(Object.assign(new Error('too big'), { code: 'size' }));
      else resolve(Buffer.concat(chunks));
    });
    req.on('error', reject);
  });
}

// 메일 제목과 본문에 들어갈 글자만 남긴다 (줄바꿈, 제어 문자 제거, 길이 제한)
const clean = (v, n = 60) => String(v == null ? '' : v).replace(/[\u0000-\u001f\u007f\u2060\u200b]/g, ' ').trim().slice(0, n);

function sameToken(given) {
  const a = crypto.createHash('sha256').update(String(given || '')).digest();
  const b = Buffer.from(TOKEN_SHA256, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') return reply(res, 405, { ok: false, error: 'method' });
  if (!sameToken(req.headers['x-token'])) return reply(res, 403, { ok: false, error: 'auth' });
  const user = process.env.SMTP_USER, pass = process.env.SMTP_PASS;
  if (!user || !pass) return reply(res, 503, { ok: false, error: 'config' });

  let meta = {};
  try { meta = JSON.parse(decodeURIComponent(req.headers['x-meta'] || '%7B%7D')); } catch (e) { meta = {}; }

  let pdf;
  try { pdf = await readBody(req); } catch (e) { return reply(res, 413, { ok: false, error: e.code || 'read' }); }
  if (pdf.length < 1000 || pdf.subarray(0, 5).toString('latin1') !== '%PDF-') return reply(res, 400, { ok: false, error: 'file' });

  const age = clean(meta.age, 10), cls = clean(meta.cls, 20), child = clean(meta.child, 20);
  const subject = `[${clean(meta.year, 4) || '2027'} 원아개인기록부] ${age} ${cls} ${child}`.replace(/\s+/g, ' ');
  const lines = [
    `${age} ${cls} ${child} 아이의 입소 서류가 제출되었습니다.`,
    '',
    `아이 생년월일: ${clean(meta.birth, 20)}`,
    `작성 보호자: ${clean(meta.guardian, 20)}${meta.rel ? ` (${clean(meta.rel, 10)})` : ''}`,
    `보호자 연락처: ${clean(meta.phone, 20)}`,
    `제출한 날: ${clean(meta.date, 20)}`,
    '',
    '작성 서류',
    ...(Array.isArray(meta.forms) ? meta.forms.slice(0, 30).map((f) => `- ${clean(f, 80)}`) : []),
    '',
    '서류 사진',
    ...(Array.isArray(meta.docs) ? meta.docs.slice(0, 10).map((f) => `- ${clean(f, 80)}`) : []),
    '',
    '첨부한 PDF 파일 하나에 모든 서류가 들어 있습니다.',
  ];
  const filename = clean(meta.filename, 120).replace(/[\\/:*?"<>|]/g, '') || 'submission.pdf';
  const from = user.includes('@') ? user : `${user}@naver.com`;

  try {
    const mailer = nodemailer.createTransport({
      host: 'smtp.naver.com', port: 465, secure: true,
      auth: { user, pass },
    });
    await mailer.sendMail({
      from: { name: '아크베이 운영안내서', address: from },
      to: TO,
      subject,
      text: lines.join('\n'),
      attachments: [{ filename: filename.endsWith('.pdf') ? filename : filename + '.pdf', content: pdf, contentType: 'application/pdf' }],
    });
  } catch (e) {
    console.error('send failed', e && e.code, e && e.responseCode);
    return reply(res, 502, { ok: false, error: 'send' });
  }
  return reply(res, 200, { ok: true });
};
