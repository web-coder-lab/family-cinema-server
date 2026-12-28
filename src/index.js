const express = require('express');
const http = require('http');
const https = require('https');
const path = require('path');
const crypto = require('crypto');
const argon2 = require('argon2');
const { Server } = require('socket.io');
const { q, init, claimSeat, addMember } = require('./db');

const OWNER = process.env.OWNER_PASSWORD;
if (!OWNER || OWNER.length < 8) throw new Error('OWNER_PASSWORD kam se kam 8 characters ka set karo');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '150kb' }));
app.use(express.static(path.join(__dirname, '..', 'public')));
const server = http.createServer(app);
const io = new Server(server);

const sha = s => crypto.createHash('sha256').update(s).digest();
const wrap = fn => (req, res, next) => fn(req, res).catch(next);
const fail = (res, code, error) => res.status(code).json({ error });

async function newSession(memberId) {
  const token = crypto.randomBytes(32).toString('hex');
  await q("INSERT INTO sessions VALUES($1,$2,now()+interval '30 days')", [sha(token).toString('hex'), memberId]);
  return token;
}
async function findSession(token) {
  if (typeof token !== 'string' || !token) return null;
  const r = await q('SELECT member_id FROM sessions WHERE token_hash=$1 AND expires_at>now()', [sha(token).toString('hex')]);
  return r.rows[0] || null;
}
function guard(role) {
  return (req, res, next) => findSession((req.get('authorization') || '').replace('Bearer ', ''))
    .then(s => {
      if (!s || (role === 'owner') !== (s.member_id === null)) return fail(res, 401, 'Dobara login karo');
      req.memberId = s.member_id;
      next();
    }).catch(next);
}

// 5 minute mein 10 ghalat koshish
const tries = new Map();
setInterval(() => tries.clear(), 5 * 60_000).unref();
const blocked = req => (tries.get(req.ip) || 0) >= 10;
const miss = req => tries.set(req.ip, (tries.get(req.ip) || 0) + 1);

const online = new Map(); // memberId -> connections
const leaving = new Map(); // memberId -> timer
const voice = new Set();
const micStatus = new Map();
const dropVoice = id => {
  if (voice.delete(id)) io.emit('voice:gone', id);
  micStatus.set(id, false);
};
const ice = () => [{ urls: 'stun:stun.l.google.com:19302' }, ...(process.env.TURN_URL
  ? [{ urls: process.env.TURN_URL, username: process.env.TURN_USER, credential: process.env.TURN_PASS }] : [])];

async function state() {
  const r = await q('SELECT m.id,m.name,m.dp,s.seat FROM members m LEFT JOIN seats s ON s.member_id=m.id ORDER BY m.id');
  const members = r.rows.map(m => ({ ...m, online: online.has(m.id), micOn: micStatus.get(m.id) === true }));
  return { members, online: online.size, max: 8 };
}
const broadcast = async () => io.emit('state', await state());

app.get('/health', (_req, res) => res.json({ ok: true, service: 'family-cinema' }));

app.get('/api/stream', (req, res) => {
  let target;
  try { target = new URL(String(req.query.u || '')); } catch { return res.status(400).end('bad url'); }
  if (target.protocol !== 'https:' && target.protocol !== 'http:') return res.status(400).end('bad url');
  const lib = target.protocol === 'https:' ? https : http;
  const headers = {
    'user-agent': 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/122.0.0.0 Mobile Safari/537.36',
    accept: '*/*',
    referer: target.origin + '/'
  };
  if (req.headers.range) headers.range = req.headers.range;
  const preq = lib.request(target, { method: 'GET', headers }, pres => {
    if (pres.statusCode >= 300 && pres.statusCode < 400 && pres.headers.location) {
      return res.redirect(302, '/api/stream?u=' + encodeURIComponent(new URL(pres.headers.location, target).href));
    }
    res.status(pres.statusCode || 200);
    for (const h of ['content-type', 'content-length', 'content-range', 'accept-ranges']) {
      if (pres.headers[h]) res.setHeader(h, pres.headers[h]);
    }
    if (!pres.headers['content-type']) res.setHeader('content-type', 'video/mp4');
    pres.pipe(res);
  });
  preq.on('error', () => { if (!res.headersSent) res.status(502).end('stream fail'); });
  preq.end();
});

app.post('/api/owner/login', wrap(async (req, res) => {
  if (blocked(req)) return fail(res, 429, 'Thori der baad koshish karo');
  if (!crypto.timingSafeEqual(sha(String(req.body.password || '')), sha(OWNER))) {
    miss(req);
    return fail(res, 401, 'Password ghalat hai');
  }
  res.json({ token: await newSession(null) });
}));

app.post('/api/login', wrap(async (req, res) => {
  if (blocked(req)) return fail(res, 429, 'Thori der baad koshish karo');
  const r = await q('SELECT * FROM members WHERE lower(name)=lower($1)', [String(req.body.name || '').trim()]);
  const m = r.rows[0];
  if (!m || !(await argon2.verify(m.password_hash, String(req.body.password || '')))) {
    miss(req);
    return fail(res, 401, 'Naam ya password ghalat hai');
  }
  res.json({ token: await newSession(m.id), me: { id: m.id, name: m.name, dp: m.dp } });
}));

app.put('/api/me/dp', guard('member'), wrap(async (req, res) => {
  const dp = String(req.body.dp || '');
  if (!/^data:image\/(jpeg|png);base64,[A-Za-z0-9+/=]+$/.test(dp) || dp.length > 80_000)
    return fail(res, 400, 'Photo chhoti JPG ya PNG honi chahiye');
  await q('UPDATE members SET dp=$1 WHERE id=$2', [dp, req.memberId]);
  await broadcast();
  res.json({ ok: true });
}));

app.post('/api/owner/members', guard('owner'), wrap(async (req, res) => {
  const name = String(req.body.name || '').trim();
  const password = String(req.body.password || '');
  if (!name || name.length > 20 || password.length < 6) return fail(res, 400, 'Naam (20 tak) aur password (6 ya zyada) likho');
  try {
    const result = await addMember(name, await argon2.hash(password, { type: argon2.argon2id }));
    if (result.full) return fail(res, 409, '8 members poore ho gaye');
  } catch (e) {
    if (e.code === '23505') return fail(res, 409, 'Ye naam pehle se hai');
    throw e;
  }
  await broadcast();
  res.json({ ok: true });
}));

app.delete('/api/owner/members/:id', guard('owner'), wrap(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return fail(res, 400, 'Ghalat member');
  await q('DELETE FROM members WHERE id=$1', [id]);
  micStatus.delete(id);
  io.in('m:' + id).disconnectSockets(true);
  await broadcast();
  res.json({ ok: true });
}));

// Movie ka asal waqt sirf server ke paas hai
let movie = { url: null, position: 0, rate: 1, playing: false, at: Date.now() };
const now = () => movie.playing ? movie.position + (Date.now() - movie.at) / 1000 * movie.rate : movie.position;
const publicBase = (process.env.PUBLIC_BASE_URL || '').replace(/\/$/, '');
const view = () => ({
  url: movie.url && publicBase ? `${publicBase}/api/stream?u=${encodeURIComponent(movie.url)}` : movie.url,
  position: now(),
  rate: movie.rate,
  playing: movie.playing
});
setInterval(() => io.emit('movie', view()), 5000).unref();

app.post('/api/owner/movie', guard('owner'), wrap(async (req, res) => {
  const { action, url, position, rate } = req.body;
  const next = { ...movie, position: now(), at: Date.now() };
  if (action === 'load') {
    let raw = String(url || '').trim();
    if (!/^https?:\/\//i.test(raw)) raw = 'https://' + raw;
    let link;
    try { link = new URL(raw); } catch { return fail(res, 400, 'Link ghalat hai'); }
    if (link.protocol !== 'https:' && link.protocol !== 'http:') return fail(res, 400, 'Link ghalat hai');
    Object.assign(next, { url: link.href, position: 0, rate: 1, playing: true });
  } else if (!movie.url) return fail(res, 409, 'Pehle movie load karo');
  else if (action === 'play') next.playing = true;
  else if (action === 'stop') next.playing = false;
  else if (action === 'seek' && Number.isFinite(position)) next.position = Math.max(0, position);
  else if (action === 'rate' && (rate === 1 || rate === 2)) next.rate = rate;
  else return fail(res, 400, 'Ghalat command');
  await q('INSERT INTO movie VALUES(1,$1) ON CONFLICT (id) DO UPDATE SET data=$1', [JSON.stringify(next)]);
  movie = next;
  io.emit('movie', view());
  res.json({ ok: true });
}));

let reactions = [0, 0, 0, 0];
async function history() {
  const r = await q('SELECT id,name,text,at FROM messages ORDER BY id DESC LIMIT 50');
  return r.rows.reverse().map(m => ({ ...m, at: m.at.getTime() }));
}
app.delete('/api/owner/messages/:id', guard('owner'), wrap(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return fail(res, 400, 'Ghalat message');
  await q('DELETE FROM messages WHERE id=$1', [id]);
  io.emit('chat', await history());
  res.json({ ok: true });
}));
app.delete('/api/owner/reactions', guard('owner'), (req, res) => {
  reactions = [0, 0, 0, 0];
  io.emit('reactions', reactions);
  res.json({ ok: true });
});

app.post('/api/owner/mute/:id', guard('owner'), async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return fail(res, 400, 'Ghalat member');
  micStatus.set(id, false);
  io.to('m:' + id).emit('voice:mute');
  await broadcast();
  res.json({ ok: true });
});

app.use((err, req, res, next) => {
  console.error(err);
  fail(res, err.status || 500, 'Server error');
});

io.use((socket, next) => findSession(socket.handshake.auth.token)
  .then(s => {
    if (!s) return next(new Error('unauthorized'));
    socket.data.memberId = s.member_id;
    next();
  }).catch(next));

io.on('connection', socket => {
  const id = socket.data.memberId;
  const safe = fn => (...a) => Promise.resolve(fn(...a)).catch(e => console.error(e));

  if (id !== null) {
    socket.join('m:' + id);
    clearTimeout(leaving.get(id));
    online.set(id, (online.get(id) || 0) + 1);

    socket.on('seat:take', safe(async (seat, ack) => {
      const ok = Number.isInteger(seat) && seat >= 1 && seat <= 8 && await claimSeat(id, seat);
      if (typeof ack === 'function') ack({ ok });
      if (!ok) return;
      await broadcast();
      const m = await q('SELECT name FROM members WHERE id=$1', [id]);
      socket.broadcast.emit('joined', m.rows[0].name);
    }));
    let last = 0;
    socket.on('chat:send', safe(async (text, ack) => {
      const clean = typeof text === 'string' ? text.trim().slice(0, 300) : '';
      const ok = !!clean && Date.now() - last > 500;
      if (ok) {
        last = Date.now();
        await q('INSERT INTO messages(name,text) SELECT name,$2 FROM members WHERE id=$1', [id, clean]);
        io.emit('chat', await history());
      }
      if (typeof ack === 'function') ack({ ok });
    }));
    let reacted = 0;
    socket.on('react', i => {
      if (![0, 1, 2, 3].includes(i) || Date.now() - reacted < 400) return;
      reacted = Date.now();
      reactions[i]++;
      io.emit('reactions', reactions);
      io.emit('reaction', i);
    });
    socket.on('voice:join', safe(async ack => {
      const r = await q('SELECT 1 FROM seats WHERE member_id=$1', [id]);
      if (!r.rowCount || typeof ack !== 'function') return;
      const peers = [...voice].filter(p => p !== id);
      voice.add(id);
      ack({ peers, ice: ice() });
    }));
    socket.on('voice:leave', () => {
      dropVoice(id);
      broadcast().catch(e => console.error(e));
    });
    socket.on('voice:mic', safe(async on => {
      const r = await q('SELECT 1 FROM seats WHERE member_id=$1', [id]);
      micStatus.set(id, !!on && !!r.rowCount);
      await broadcast();
    }));
    socket.on('voice:signal', msg => {
      if (msg && voice.has(id) && voice.has(msg.to)) io.to('m:' + msg.to).emit('voice:signal', { from: id, data: msg.data });
    });
    socket.on('leave', safe(async () => {
      dropVoice(id);
      await q('DELETE FROM seats WHERE member_id=$1', [id]);
      await broadcast();
    }));
    socket.on('disconnect', safe(async () => {
      const left = online.get(id) - 1;
      if (left > 0) return online.set(id, left);
      online.delete(id);
      dropVoice(id);
      // 60 second tak seat mehfooz, taake reconnect par wapas mile
      leaving.set(id, setTimeout(safe(async () => {
        await q('DELETE FROM seats WHERE member_id=$1', [id]);
        await broadcast();
      }), 60_000));
      await broadcast();
    }));
  }
  socket.emit('movie', view());
  socket.emit('reactions', reactions);
  safe(async () => socket.emit('chat', await history()))();
  safe(async () => id === null ? socket.emit('state', await state()) : broadcast())();
});

init().then(async () => {
  const saved = await q('SELECT data FROM movie WHERE id=1');
  if (saved.rows[0]) movie = JSON.parse(saved.rows[0].data);
}).then(() => server.listen(process.env.PORT || 3000, () => console.log('Cinema server chal raha hai')))
  .catch(e => { console.error(e); process.exit(1); });
