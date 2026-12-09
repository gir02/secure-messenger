// Relay server with phone + OTP registration.
// Stores: phone -> { pubJwk, tokenHash }. Message/file/voice payloads pass
// through as ciphertext; the server cannot read them. WebRTC signaling is
// relayed; media flows peer-to-peer.
//
// OTP delivery: set TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM to
// send real SMS via Twilio. Without them the code is printed to the server
// console (development mode only).
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 8080;
const users = new Map();    // phone -> { pubJwk, ws, tokenHash, emailHash }
const pending = new Map();  // phone -> { codeHash, salt, expires, attempts, sentAt, sends }
const emailPending = new Map(); // phone -> { codeHash, salt, expires, attempts, emailHash }
const phoneIndex = new Map();   // sha256(phone) -> phone
const emailIndex = new Map();   // sha256(email) -> phone
const discoverLog = new Map();  // phone -> [timestamps]
const CODE_TTL = 5 * 60 * 1000, MAX_ATTEMPTS = 5, RESEND_MS = 60 * 1000, MAX_SENDS_HOUR = 5;

const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const normPhone = p => String(p || '').replace(/[^\d+]/g, '');

async function sendSms(phone, code) {
  const { TWILIO_ACCOUNT_SID: sid, TWILIO_AUTH_TOKEN: tok, TWILIO_FROM: from } = process.env;
  if (sid && tok && from) {
    const body = new URLSearchParams({ To: phone, From: from, Body: `Secure Messenger code: ${code}` });
    const r = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`, {
      method: 'POST',
      headers: { Authorization: 'Basic ' + Buffer.from(`${sid}:${tok}`).toString('base64') },
      body,
    });
    if (!r.ok) throw new Error('sms provider error ' + r.status);
  } else {
    console.log(`[dev SMS] code for ${phone}: ${code}`);
  }
}

async function requestCode(phone) {
  phone = normPhone(phone);
  if (!/^\+\d{10,15}$/.test(phone)) return { error: 'Введите телефон в формате +1XXXXXXXXXX' };
  const now = Date.now();
  const p = pending.get(phone) || { sends: [] };
  p.sends = (p.sends || []).filter(t => now - t < 3600e3);
  if (p.sentAt && now - p.sentAt < RESEND_MS) return { error: 'Подождите минуту перед повторной отправкой' };
  if (p.sends.length >= MAX_SENDS_HOUR) return { error: 'Слишком много запросов кода, попробуйте позже' };
  const code = String(crypto.randomInt(100000, 1000000));
  const salt = crypto.randomBytes(8).toString('hex');
  pending.set(phone, { codeHash: sha(salt + code), salt, expires: now + CODE_TTL, attempts: 0, sentAt: now, sends: [...p.sends, now] });
  await sendSms(phone, code);
  return { ok: true };
}

function verifyCode(phone, code, pubJwk) {
  phone = normPhone(phone);
  const p = pending.get(phone);
  if (!p) return { error: 'Сначала запросите код' };
  if (Date.now() > p.expires) { pending.delete(phone); return { error: 'Код истёк, запросите новый' }; }
  if (p.attempts >= MAX_ATTEMPTS) { pending.delete(phone); return { error: 'Слишком много попыток, запросите новый код' }; }
  p.attempts++;
  const ok = crypto.timingSafeEqual(Buffer.from(sha(p.salt + String(code || ''))), Buffer.from(p.codeHash));
  if (!ok) return { error: 'Неверный код' };
  pending.delete(phone);
  const token = crypto.randomBytes(32).toString('hex');
  const prev = users.get(phone);
  users.set(phone, { pubJwk, ws: prev?.ws, tokenHash: sha(token), emailHash: prev?.emailHash });
  phoneIndex.set(sha(phone), phone);
  return { ok: true, token, phone };
}

const server = http.createServer((req, res) => {
  const file = req.url === '/' ? '/index.html' : req.url.split('?')[0];
  const fp = path.join(__dirname, 'public', file);
  if (!fp.startsWith(path.join(__dirname, 'public')) || !fs.existsSync(fp)) {
    res.writeHead(404); return res.end('not found');
  }
  const type = fp.endsWith('.html') ? 'text/html; charset=utf-8'
    : fp.endsWith('.js') ? 'text/javascript' : 'text/plain';
  res.writeHead(200, { 'Content-Type': type });
  fs.createReadStream(fp).pipe(res);
});

const wss = new WebSocketServer({ server });

function roster() {
  return [...users.entries()].filter(([, u]) => u.ws && u.ws.readyState === 1)
    .map(([phone, u]) => ({ name: phone, pubJwk: u.pubJwk }));
}
function broadcastRoster() {
  const msg = JSON.stringify({ type: 'roster', users: roster() });
  for (const u of users.values()) if (u.ws && u.ws.readyState === 1) u.ws.send(msg);
}

wss.on('connection', (ws) => {
  let me = null;
  ws.on('message', async (raw) => {
    let m; try { m = JSON.parse(raw); } catch { return; }
    if (m.type === 'register_phone') {
      // No-SMS mode (default): phone is claimed on first registration and
      // bound to the device key. With SMS_ENABLED=1, OTP is required.
      if (process.env.SMS_ENABLED === '1')
        return ws.send(JSON.stringify({ type: 'auth_result', error: 'otp_required' }));
      const phone = normPhone(m.phone);
      if (!/^\+\d{10,15}$/.test(phone) || !m.pubJwk)
        return ws.send(JSON.stringify({ type: 'auth_result', error: 'Введите телефон в формате +1XXXXXXXXXX' }));
      const prev = users.get(phone);
      const sameKey = prev && prev.pubJwk && prev.pubJwk.x === m.pubJwk.x && prev.pubJwk.y === m.pubJwk.y;
      if (prev && !sameKey)
        return ws.send(JSON.stringify({ type: 'auth_result', error: 'Этот номер уже зарегистрирован на другом устройстве' }));
      const token = crypto.randomBytes(32).toString('hex');
      users.set(phone, { pubJwk: m.pubJwk, ws, tokenHash: sha(token), emailHash: prev?.emailHash });
      phoneIndex.set(sha(phone), phone);
      me = phone; broadcastRoster();
      return ws.send(JSON.stringify({ type: 'auth_result', ok: true, token, phone }));
    }
    if (m.type === 'request_code') {
      const r = await requestCode(m.phone).catch(e => ({ error: e.message }));
      return ws.send(JSON.stringify({ type: 'code_result', ...r }));
    }
    if (m.type === 'verify_code') {
      if (!m.pubJwk) return ws.send(JSON.stringify({ type: 'auth_result', error: 'нет ключа' }));
      const r = verifyCode(m.phone, m.code, m.pubJwk);
      if (r.ok) { me = r.phone; users.get(me).ws = ws; broadcastRoster(); }
      return ws.send(JSON.stringify({ type: 'auth_result', ...r }));
    }
    if (m.type === 'auth') { // reconnect with stored token
      const phone = normPhone(m.phone), u = users.get(phone);
      if (u && m.token && crypto.timingSafeEqual(Buffer.from(sha(m.token)), Buffer.from(u.tokenHash))) {
        if (m.pubJwk) u.pubJwk = m.pubJwk;
        me = phone; u.ws = ws;
        ws.send(JSON.stringify({ type: 'auth_result', ok: true, phone }));
        broadcastRoster();
      } else ws.send(JSON.stringify({ type: 'auth_result', error: 'Сессия недействительна, войдите по коду' }));
      return;
    }
    if (!me) return;
    if (m.type === 'request_email_code') {
      const email = String(m.email || '').trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
        return ws.send(JSON.stringify({ type: 'email_result', error: 'Некорректный email' }));
      const code = String(crypto.randomInt(100000, 1000000));
      const salt = crypto.randomBytes(8).toString('hex');
      emailPending.set(me, { codeHash: sha(salt + code), salt, expires: Date.now() + CODE_TTL, attempts: 0, emailHash: sha(email) });
      if (process.env.RESEND_API_KEY && process.env.MAIL_FROM) {
        fetch('https://api.resend.com/emails', { method: 'POST',
          headers: { Authorization: `Bearer ${process.env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ from: process.env.MAIL_FROM, to: email, subject: 'Secure Messenger code', text: `Your code: ${code}` }) })
          .catch(e => console.log('mail error', e.message));
      } else console.log(`[dev email] code for ${email}: ${code}`);
      return ws.send(JSON.stringify({ type: 'email_result', ok: true, stage: 'sent' }));
    }
    if (m.type === 'verify_email') {
      const p = emailPending.get(me);
      if (!p) return ws.send(JSON.stringify({ type: 'email_result', error: 'Сначала запросите код' }));
      if (Date.now() > p.expires) { emailPending.delete(me); return ws.send(JSON.stringify({ type: 'email_result', error: 'Код истёк' })); }
      if (++p.attempts > MAX_ATTEMPTS) { emailPending.delete(me); return ws.send(JSON.stringify({ type: 'email_result', error: 'Слишком много попыток' })); }
      if (!crypto.timingSafeEqual(Buffer.from(sha(p.salt + String(m.code || ''))), Buffer.from(p.codeHash)))
        return ws.send(JSON.stringify({ type: 'email_result', error: 'Неверный код' }));
      emailPending.delete(me);
      const u = users.get(me);
      if (u.emailHash) emailIndex.delete(u.emailHash);
      u.emailHash = p.emailHash;
      emailIndex.set(p.emailHash, me);
      return ws.send(JSON.stringify({ type: 'email_result', ok: true, stage: 'linked' }));
    }
    if (m.type === 'discover') {
      // Contact discovery by SHA-256 hashes of phone/email. Note: phone-number
      // hashing is enumerable; production messengers use private discovery
      // protocols. Rate-limited here as a mitigation.
      const now = Date.now();
      const log = (discoverLog.get(me) || []).filter(t => now - t < 60000);
      if (log.length >= 20) return ws.send(JSON.stringify({ type: 'discover_result', error: 'Слишком много запросов' }));
      log.push(now); discoverLog.set(me, log);
      const hashes = Array.isArray(m.hashes) ? m.hashes.slice(0, 500) : [];
      const matches = [];
      for (const h of hashes) {
        const phone = phoneIndex.get(h) || emailIndex.get(h);
        if (phone && phone !== me) {
          const u = users.get(phone);
          matches.push({ hash: h, phone, pubJwk: u.pubJwk, online: !!(u.ws && u.ws.readyState === 1) });
        }
      }
      return ws.send(JSON.stringify({ type: 'discover_result', matches }));
    }
    if (['msg', 'file', 'voice', 'rtc', 'reaction'].includes(m.type) && m.to) {
      const peer = users.get(m.to);
      if (peer && peer.ws && peer.ws.readyState === 1)
        peer.ws.send(JSON.stringify({ ...m, from: me }));
      else
        ws.send(JSON.stringify({ type: 'error', error: 'Собеседник не в сети', to: m.to }));
    }
  });
  ws.on('close', () => {
    if (me && users.get(me)?.ws === ws) { users.get(me).ws = null; broadcastRoster(); }
  });
});

server.listen(PORT, () => console.log(`messenger relay on http://localhost:${PORT}`));
