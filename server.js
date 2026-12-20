
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const crypto = require('crypto');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));

const io = new Server(server, {
  cors: { origin: false },
  maxHttpBufferSize: 1e5
});

const PORT = process.env.PORT || 3000;

app.use(express.static(__dirname));

app.get('/health', (_req, res) =>
  res.json({ ok: true, service: 'IU GEZI' })
);

const ADMIN_USERNAME = process.env.ADMIN_USERNAME || '';
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH || '';
const ADMIN_SESSION_SECRET = process.env.ADMIN_SESSION_SECRET || '';

const ADMIN_COOKIE = 'iu_gezi_admin';
const SESSION_DURATION = 4 * 60 * 60 * 1000;

function verifyPassword(password, storedHash) {
  try {
    const [salt, hash] = storedHash.split(':');
    if (!salt || !hash) return false;

    const expected = Buffer.from(hash, 'hex');
    const actual = crypto.scryptSync(password, salt, expected.length);

    return expected.length === actual.length &&
      crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length &&
    crypto.timingSafeEqual(x, y);
}

function createAdminToken() {
  const payload = Buffer.from(JSON.stringify({
    username: ADMIN_USERNAME,
    expires: Date.now() + SESSION_DURATION
  })).toString('base64url');

  const signature = crypto.createHmac('sha256', ADMIN_SESSION_SECRET)
    .update(payload).digest('base64url');

  return `${payload}.${signature}`;
}

function verifyAdminToken(token) {
  try {
    const [payload, signature] = token.split('.');
    if (!payload || !signature) return false;

    const expected = crypto.createHmac('sha256', ADMIN_SESSION_SECRET)
      .update(payload).digest('base64url');

    if (!safeEqual(signature, expected)) return false;

    const data = JSON.parse(
      Buffer.from(payload, 'base64url').toString()
    );

    return data.username === ADMIN_USERNAME &&
      data.expires > Date.now();
  } catch {
    return false;
  }
}

const loginAttempts = new Map();

function adminAuth(req, res, next) {
  const token = (req.headers.cookie || '')
    .split(';')
    .map(item => item.trim())
    .find(item => item.startsWith(ADMIN_COOKIE + '='))
    ?.slice(ADMIN_COOKIE.length + 1);

  if (!token || !verifyAdminToken(token)) {
    return res.status(401).json({
      error: 'Admin authentication required.'
    });
  }

  next();
}

app.post('/admin/api/login', (req, res) => {
  res.set('Cache-Control', 'no-store');

  if (!ADMIN_USERNAME || !ADMIN_PASSWORD_HASH ||
      ADMIN_SESSION_SECRET.length < 32) {
    return res.status(503).json({
      error: 'Admin authentication is not configured.'
    });
  }

  const ip = req.ip;
  const attempt = loginAttempts.get(ip);

  if (attempt && attempt.lockedUntil > Date.now()) {
    return res.status(429).json({
      error: 'Too many attempts. Try again later.'
    });
  }

  const username = String(req.body?.username || '');
  const password = String(req.body?.password || '');

  const valid = safeEqual(username, ADMIN_USERNAME) &&
    verifyPassword(password, ADMIN_PASSWORD_HASH);

  if (!valid) {
    const count = (attempt?.count || 0) + 1;

    loginAttempts.set(ip, {
      count,
      lockedUntil: count >= 5
        ? Date.now() + 15 * 60 * 1000
        : 0
    });

    return res.status(401).json({
      error: 'Invalid username or password.'
    });
  }

  loginAttempts.delete(ip);

  res.cookie(ADMIN_COOKIE, createAdminToken(), {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/admin',
    maxAge: SESSION_DURATION
  });

  res.json({ success: true });
});

app.get('/admin/api/me', adminAuth, (_req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ authenticated: true });
});

app.post('/admin/api/logout', (_req, res) => {
  res.clearCookie(ADMIN_COOKIE, {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/admin'
  });

  res.json({ success: true });
});

app.get('/admin/api/status', adminAuth, (_req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ message: 'Authorized admin access.' });
});

const ADMIN_USERNAME = process.env.ADMIN_USERNAME || '';
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH || '';
const ADMIN_SESSION_SECRET = process.env.ADMIN_SESSION_SECRET || '';

const ADMIN_COOKIE = 'iu_gezi_admin';
const SESSION_DURATION = 4 * 60 * 60 * 1000;

function verifyPassword(password, storedHash) {
  try {
    const [salt, hash] = storedHash.split(':');
    if (!salt || !hash) return false;

    const expected = Buffer.from(hash, 'hex');
    const actual = crypto.scryptSync(password, salt, expected.length);

    return expected.length === actual.length &&
      crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length &&
    crypto.timingSafeEqual(x, y);
}

function createAdminToken() {
  const payload = Buffer.from(JSON.stringify({
    username: ADMIN_USERNAME,
    expires: Date.now() + SESSION_DURATION
  })).toString('base64url');

  const signature = crypto.createHmac('sha256', ADMIN_SESSION_SECRET)
    .update(payload).digest('base64url');

  return `${payload}.${signature}`;
}

function verifyAdminToken(token) {
  try {
    const [payload, signature] = token.split('.');
    if (!payload || !signature) return false;

    const expected = crypto.createHmac('sha256', ADMIN_SESSION_SECRET)
      .update(payload).digest('base64url');

    if (!safeEqual(signature, expected)) return false;

    const data = JSON.parse(
      Buffer.from(payload, 'base64url').toString()
    );

    return data.username === ADMIN_USERNAME &&
      data.expires > Date.now();
  } catch {
    return false;
  }
}

const loginAttempts = new Map();

function adminAuth(req, res, next) {
  const token = (req.headers.cookie || '')
    .split(';')
    .map(item => item.trim())
    .find(item => item.startsWith(ADMIN_COOKIE + '='))
    ?.slice(ADMIN_COOKIE.length + 1);

  if (!token || !verifyAdminToken(token)) {
    return res.status(401).json({
      error: 'Admin authentication required.'
    });
  }

  next();
}

app.post('/admin/api/login', (req, res) => {
  res.set('Cache-Control', 'no-store');

  if (!ADMIN_USERNAME || !ADMIN_PASSWORD_HASH ||
      ADMIN_SESSION_SECRET.length < 32) {
    return res.status(503).json({
      error: 'Admin authentication is not configured.'
    });
  }

  const ip = req.ip;
  const attempt = loginAttempts.get(ip);

  if (attempt && attempt.lockedUntil > Date.now()) {
    return res.status(429).json({
      error: 'Too many attempts. Try again later.'
    });
  }

  const username = String(req.body?.username || '');
  const password = String(req.body?.password || '');

  const valid = safeEqual(username, ADMIN_USERNAME) &&
    verifyPassword(password, ADMIN_PASSWORD_HASH);

  if (!valid) {
    const count = (attempt?.count || 0) + 1;

    loginAttempts.set(ip, {
      count,
      lockedUntil: count >= 5
        ? Date.now() + 15 * 60 * 1000
        : 0
    });

    return res.status(401).json({
      error: 'Invalid username or password.'
    });
  }

  loginAttempts.delete(ip);

  res.cookie(ADMIN_COOKIE, createAdminToken(), {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/admin',
    maxAge: SESSION_DURATION
  });

  res.json({ success: true });
});

app.get('/admin/api/me', adminAuth, (_req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ authenticated: true });
});

app.post('/admin/api/logout', (_req, res) => {
  res.clearCookie(ADMIN_COOKIE, {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/admin'
  });

  res.json({ success: true });
});

app.get('/admin/api/status', adminAuth, (_req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ message: 'Authorized admin access.' });
});


// In-memory matchmaking
const waiting = [];
const partners = new Map();
const profiles = new Map();
const blocked = new Map();
const reports = [];

const LINK_RE =
  /(https?:\/\/|www\.|\b[a-z0-9-]+\.(com|net|org|bd|io)\b)/i;

function removeFromQueue(id) {
  const i = waiting.indexOf(id);
  if (i !== -1) waiting.splice(i, 1);
}

function isBlocked(a, b) {
  return (blocked.get(a) || new Set()).has(b) ||
         (blocked.get(b) || new Set()).has(a);
}

function unpair(id, notify = true) {
  const p = partners.get(id);
  if (!p) return null;

  partners.delete(id);
  partners.delete(p);

  if (notify && io.sockets.sockets.has(p)) {
    io.to(p).emit('partner-left');
  }

  return p;
}

function pairUp(a, b) {
  partners.set(a, b);
  partners.set(b, a);

  const matchData = {
    partner: 'Anonymous IU student'
  };

  io.to(a).emit('matched', matchData);
  io.to(b).emit('matched', matchData);

  console.log('Matched:', a, '<->', b);
}

function findPartner(id) {
  removeFromQueue(id);
  unpair(id);

  const idx = waiting.findIndex(other =>
    other !== id &&
    io.sockets.sockets.has(other) &&
    !isBlocked(id, other)
  );

  if (idx !== -1) {
    const other = waiting.splice(idx, 1)[0];

    // Match found: notify BOTH users.
    // Do NOT send searching after this.
    pairUp(id, other);

  } else {
    // No student available.
    // Only now send searching.
    waiting.push(id);
    io.to(id).emit('searching');
  }
}

io.on('connection', socket => {

  console.log('Connected:', socket.id);

  socket.on('join', data => {
    const session = String(data?.session || '')
      .trim().slice(0, 20);

    const department = String(data?.department || '')
      .trim().slice(0, 80);

    if (!session) {
      return socket.emit(
        'error-message',
        'Please select your session first.'
      );
    }

    profiles.set(socket.id, { session, department });
    findPartner(socket.id);
  });

  socket.on('next', () => {
    findPartner(socket.id);
  });

  socket.on('message', raw => {
    const partner = partners.get(socket.id);
    if (!partner) return;

    if (!io.sockets.sockets.has(partner)) {
      unpair(socket.id);
      return;
    }

    const message = String(raw || '').trim().slice(0, 500);
    if (!message) return;

    if (LINK_RE.test(message)) {
      return socket.emit(
        'error-message',
        'Links are not allowed in chat.'
      );
    }

    io.to(partner).emit('message', {
      text: message,
      at: Date.now()
    });
  });

  socket.on('block', () => {
    const partner = partners.get(socket.id);

    if (partner) {
      if (!blocked.has(socket.id)) {
        blocked.set(socket.id, new Set());
      }

      blocked.get(socket.id).add(partner);
      unpair(socket.id);
      socket.emit('report-received');
    }
  });

  socket.on('report', reason => {
    const partner = partners.get(socket.id);

    reports.push({
      reporter: socket.id,
      reported: partner || null,
      reason: String(reason || 'Other').slice(0, 100),
      at: Date.now()
    });

    if (partner) unpair(socket.id);

    socket.emit('report-received');
  });

  socket.on('leave', () => {
    removeFromQueue(socket.id);
    unpair(socket.id);
  });

  socket.on('disconnect', () => {
    removeFromQueue(socket.id);
    unpair(socket.id);

    profiles.delete(socket.id);
    blocked.delete(socket.id);

    console.log('Disconnected:', socket.id);
  });
});

server.listen(PORT, () => {
  console.log(`IU GEZI running on port ${PORT}`);
});
