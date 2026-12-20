

const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const crypto = require('crypto');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));

const server = http.createServer(app);

const io = new Server(server, {
  cors: { origin: false },
  maxHttpBufferSize: 1e5
});

const PORT = process.env.PORT || 3000;

app.use(express.static(__dirname));

app.get('/health', (_req, res) => {
  res.json({ ok: true, service: 'IU GEZI' });
});

// =====================================
// ADMIN CONFIGURATION
// =====================================

const ADMIN_USERNAME = process.env.ADMIN_USERNAME || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const ADMIN_SESSION_SECRET = process.env.ADMIN_SESSION_SECRET || '';

const ADMIN_COOKIE = 'iu_gezi_admin';
const SESSION_DURATION = 4 * 60 * 60 * 1000;

// Enable only after adding a monitoring
// disclosure to the student-facing chat page.
const CHAT_MONITORING_ENABLED =
  process.env.CHAT_MONITORING_NOTICE_ENABLED === 'true';

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));

  return x.length === y.length &&
    crypto.timingSafeEqual(x, y);
}

function verifyPassword(password) {
  return safeEqual(password, ADMIN_PASSWORD);
}

function createAdminToken() {
  const payload = Buffer.from(JSON.stringify({
    username: ADMIN_USERNAME,
    expires: Date.now() + SESSION_DURATION
  })).toString('base64url');

  const signature = crypto
    .createHmac('sha256', ADMIN_SESSION_SECRET)
    .update(payload)
    .digest('base64url');

  return `${payload}.${signature}`;
}

function verifyAdminToken(token) {
  try {
    const [payload, signature] = token.split('.');
    if (!payload || !signature) return false;

    const expected = crypto
      .createHmac('sha256', ADMIN_SESSION_SECRET)
      .update(payload)
      .digest('base64url');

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

function getCookie(req) {
  return (req.headers.cookie || '')
    .split(';')
    .map(item => item.trim())
    .find(item => item.startsWith(ADMIN_COOKIE + '='))
    ?.slice(ADMIN_COOKIE.length + 1);
}

function adminAuth(req, res, next) {
  const token = getCookie(req);

  if (!token || !verifyAdminToken(token)) {
    return res.status(401).json({
      error: 'Admin authentication required.'
    });
  }

  next();
}

// =====================================
// ADMIN LOGIN
// =====================================

const loginAttempts = new Map();

app.get('/admin', (_req, res) => {
  res.set('Cache-Control', 'no-store');

  res.send(`<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IU-Gezi Owner Dashboard</title>
<style>
body {
  font-family: Arial, sans-serif;
  background: #f1f4f9;
  margin: 0;
  padding: 20px;
  color: #17233b;
}
.container {
  max-width: 650px;
  margin: 35px auto;
}
.box {
  background: white;
  padding: 24px;
  border-radius: 12px;
  margin-bottom: 16px;
  box-shadow: 0 2px 10px #00000010;
}
input, button {
  box-sizing: border-box;
  width: 100%;
  padding: 13px;
  margin: 8px 0;
  border-radius: 6px;
}
input {
  border: 1px solid #ccc;
}
button {
  background: #173b70;
  color: white;
  border: 0;
  font-weight: bold;
}
.stats {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
}
.stat {
  background: #eef3fa;
  padding: 16px;
  border-radius: 9px;
}
.number {
  font-size: 27px;
  font-weight: bold;
  margin-top: 8px;
}
#dashboard {
  display: none;
}
#message {
  color: #c62828;
}
#liveMessages {
  max-height: 350px;
  overflow-y: auto;
  overflow-wrap: anywhere;
}
.live {
  padding: 10px;
  background: #f1f4f9;
  margin: 8px 0;
  border-radius: 6px;
}
.notice {
  background: #fff4d8;
  padding: 12px;
  border-radius: 7px;
  font-size: 14px;
}
</style>
</head>

<body>
<div class="container">

<div id="login" class="box">
<h2>IU-Gezi Admin</h2>
<p>Owner Login</p>

<form id="loginForm">
<input id="username" placeholder="Username" required>
<input id="password" type="password"
placeholder="Password" required>
<button type="submit">Login</button>
</form>

<p id="message"></p>
</div>

<div id="dashboard">

<div class="box">
<h2>IU-Gezi Owner Dashboard</h2>
<p>Live administration panel</p>
<button id="logout">Logout</button>
</div>

<div class="box">
<h3>Live Activity</h3>
<div class="stats">
<div class="stat">
Active Users
<div class="number" id="users">0</div>
</div>
<div class="stat">
Active Conversations
<div class="number" id="conversations">0</div>
</div>
<div class="stat">
Waiting Users
<div class="number" id="waiting">0</div>
</div>
<div class="stat">
Reports Received
<div class="number" id="reports">0</div>
</div>
<div class="stat">
Block Actions
<div class="number" id="blocks">0</div>
</div>
<div class="stat">
Live Monitoring
<div class="number" id="monitoring">Disabled</div>
</div>
</div>
</div>

<div class="box">
<h3>Live Conversations</h3>
<div id="conversationList">
Waiting for activity...
</div>
</div>

<div class="box">
<h3>Live Message Monitor</h3>
<div class="notice">
Message monitoring must only be enabled after
students are clearly informed that authorized
administrators may monitor live messages.
Messages are not permanently stored by this monitor.
</div>
<div id="liveMessages">
<p>Waiting for live messages...</p>
</div>
</div>

<div class="box">
<h3>System Status</h3>
<p id="connection">Connecting...</p>
</div>

</div>
</div>

<script src="/socket.io/socket.io.js"></script>
<script>
const login = document.getElementById('login');
const dashboard = document.getElementById('dashboard');
const message = document.getElementById('message');

let socket;

async function checkLogin() {
  try {
    const response = await fetch('/admin/api/me');

    if (response.ok) {
      showDashboard();
    }
  } catch (e) {}
}

function showDashboard() {
  login.style.display = 'none';
  dashboard.style.display = 'block';

  socket = io();

  socket.on('connect', () => {
    document.getElementById('connection').textContent =
      'Connected';
  });

  socket.on('disconnect', () => {
    document.getElementById('connection').textContent =
      'Disconnected';
  });

  socket.on('admin:stats', updateStats);
  socket.on('admin:message', showLiveMessage);
}

function updateStats(data) {
  document.getElementById('users').textContent =
    data.activeUsers;

  document.getElementById('conversations').textContent =
    data.activeConversations;

  document.getElementById('waiting').textContent =
    data.waitingUsers;

  document.getElementById('reports').textContent =
    data.reports;

  document.getElementById('blocks').textContent =
    data.blocks;

  document.getElementById('monitoring').textContent =
    data.monitoringEnabled ? 'Enabled' : 'Disabled';

  const list = document.getElementById('conversationList');
  list.innerHTML = '';

  if (!data.conversationList.length) {
    list.textContent = 'No active conversations.';
    return;
  }

  data.conversationList.forEach((item, index) => {
    const div = document.createElement('div');
    div.className = 'live';
    div.textContent =
      'Conversation ' + (index + 1) +
      ': ' + item.first + ' ↔ ' + item.second;
    list.appendChild(div);
  });
}

function showLiveMessage(data) {
  const area = document.getElementById('liveMessages');
  const div = document.createElement('div');

  div.className = 'live';

  // Use textContent to prevent HTML injection.
  div.textContent =
    'Conversation ' + data.conversation +
    ': ' + data.text;

  area.prepend(div);

  while (area.children.length > 30) {
    area.removeChild(area.lastChild);
  }
}

document.getElementById('loginForm')
.addEventListener('submit', async function(e) {
  e.preventDefault();

  message.textContent = 'Checking login...';

  try {
    const response = await fetch('/admin/api/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        username: document.getElementById('username').value,
        password: document.getElementById('password').value
      })
    });

    const result = await response.json();

    if (response.ok) {
      showDashboard();
    } else {
      message.textContent = result.error;
    }
  } catch (error) {
    message.textContent = 'Connection error.';
  }
});

document.getElementById('logout')
.addEventListener('click', async () => {
  if (socket) socket.disconnect();

  await fetch('/admin/api/logout', {
    method: 'POST'
  });

  dashboard.style.display = 'none';
  login.style.display = 'block';
});

checkLogin();
</script>
</body>
</html>`);
});

app.post('/admin/api/login', (req, res) => {
  res.set('Cache-Control', 'no-store');

  if (!ADMIN_USERNAME || !ADMIN_PASSWORD ||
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

  const valid =
    safeEqual(username, ADMIN_USERNAME) &&
    verifyPassword(password);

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

// =====================================
// MATCHMAKING AND LIVE ACTIVITY
// =====================================

const waiting = [];
const partners = new Map();
const profiles = new Map();
const blocked = new Map();
const reports = [];

const LINK_RE =
  /(https?:\/\/|www\.|\b[a-z0-9-]+\.(com|net|org|bd|io)\b)/i;

function getAdminStats() {
  const conversationList = [];

  for (const [a, b] of partners) {
    if (a < b) {
      conversationList.push({
        first: a.slice(0, 6),
        second: b.slice(0, 6)
      });
    }
  }

  let blockCount = 0;

  for (const set of blocked.values()) {
    blockCount += set.size;
  }

  return {
    activeUsers: io.sockets.sockets.size,
    activeConversations: partners.size / 2,
    waitingUsers: waiting.length,
    reports: reports.length,
    blocks: blockCount,
    monitoringEnabled: CHAT_MONITORING_ENABLED,
    conversationList
  };
}

function broadcastAdminStats() {
  io.to('admins').emit('admin:stats', getAdminStats());
}

// Admin socket authentication.
// Normal student sockets remain unaffected.

io.use((socket, next) => {
  const cookie = socket.handshake.headers.cookie || '';

  const token = cookie
    .split(';')
    .map(item => item.trim())
    .find(item => item.startsWith(ADMIN_COOKIE + '='))
    ?.slice(ADMIN_COOKIE.length + 1);

  socket.data.isAdmin =
    !!token && verifyAdminToken(token);

  next();
});

function removeFromQueue(id) {
  const i = waiting.indexOf(id);

  if (i !== -1) waiting.splice(i, 1);
}

function isBlocked(a, b) {
  return (blocked.get(a) || new Set()).has(b) ||
    (blocked.get(b) || new Set()).has(a);
}

function unpair(id, notify = true) {
  const partner = partners.get(id);

  if (!partner) return null;

  partners.delete(id);
  partners.delete(partner);

  if (notify && io.sockets.sockets.has(partner)) {
    io.to(partner).emit('partner-left');
  }

  broadcastAdminStats();

  return partner;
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

  broadcastAdminStats();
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

    pairUp(id, other);
  } else {
    waiting.push(id);
    io.to(id).emit('searching');

    broadcastAdminStats();
  }
}

// =====================================
// SOCKET CONNECTIONS
// =====================================

io.on('connection', socket => {
  console.log('Connected:', socket.id);

  if (socket.data.isAdmin) {
    socket.join('admins');
    socket.emit('admin:stats', getAdminStats());
  } else {
    broadcastAdminStats();
  }

  socket.on('join', data => {
    if (socket.data.isAdmin) return;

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
    if (socket.data.isAdmin) return;

    findPartner(socket.id);
  });

  socket.on('message', raw => {
    if (socket.data.isAdmin) return;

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

    // Optional live monitoring.
    // No permanent message storage.
    if (CHAT_MONITORING_ENABLED) {
      io.to('admins').emit('admin:message', {
        conversation: socket.id.slice(0, 6) +
          '-' + partner.slice(0, 6),
        text: message
      });
    }

    io.to(partner).emit('message', {
      text: message,
      at: Date.now()
    });
  });

  socket.on('block', () => {
    if (socket.data.isAdmin) return;

    const partner = partners.get(socket.id);

    if (partner) {
      if (!blocked.has(socket.id)) {
        blocked.set(socket.id, new Set());
      }

      blocked.get(socket.id).add(partner);

      unpair(socket.id);
      socket.emit('report-received');

      broadcastAdminStats();
    }
  });

  socket.on('report', reason => {
    if (socket.data.isAdmin) return;

    const partner = partners.get(socket.id);

    reports.push({
      reporter: socket.id,
      reported: partner || null,
      reason: String(reason || 'Other').slice(0, 100),
      at: Date.now()
    });

    if (partner) unpair(socket.id);

    socket.emit('report-received');

    broadcastAdminStats();
  });

  socket.on('leave', () => {
    if (socket.data.isAdmin) return;

    removeFromQueue(socket.id);
    unpair(socket.id);

    broadcastAdminStats();
  });

  socket.on('disconnect', () => {
    if (!socket.data.isAdmin) {
      removeFromQueue(socket.id);
      unpair(socket.id);

      profiles.delete(socket.id);
      blocked.delete(socket.id);
    }

    broadcastAdminStats();

    console.log('Disconnected:', socket.id);
  });
});

// =====================================
// START SERVER
// =====================================

server.listen(PORT, () => {
  console.log(`IU GEZI running on port ${PORT}`);
});
