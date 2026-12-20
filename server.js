
const express = require('express');
const http = require('http');
const crypto = require('crypto');
const { Server } = require('socket.io');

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
  res.json({
    ok: true,
    service: 'IU GEZI',
    botEnabled: BOT_ENABLED,
    botWaitMs: BOT_WAIT_MS,
    monitoringEnabled: CHAT_MONITORING_ENABLED,
    adminConfigured: !!(ADMIN_USERNAME && ADMIN_PASSWORD &&
      ADMIN_SESSION_SECRET.length >= 32)
  });
});

// ========================================
// CONFIGURATION
// ========================================

const ADMIN_USERNAME = process.env.ADMIN_USERNAME || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const ADMIN_SESSION_SECRET = process.env.ADMIN_SESSION_SECRET || '';

const ADMIN_COOKIE = 'iu_gezi_admin';
const SESSION_DURATION = 4 * 60 * 60 * 1000;

// Actual monitoring switch.
// Accepts the new name and the previous name.
const CHAT_MONITORING_ENABLED =
  process.env.CHAT_MONITORING_ENABLED === 'true' ||
  process.env.CHAT_MONITORING_NOTICE_ENABLED === 'true';

const BOT_ENABLED = process.env.BOT_ENABLED !== 'false';
const BOT_WAIT_MS = Number(process.env.BOT_WAIT_MS) || 10000;
const BOT_LIFETIME_MS = Number(process.env.BOT_LIFETIME_MS) || 20000;

const LINK_RE =
  /(https?:\/\/|www\.|\b[a-z0-9-]+\.(com|net|org|bd|io)\b)/i;

// ========================================
// ADMIN AUTHENTICATION
// ========================================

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

  const signature = crypto
    .createHmac('sha256', ADMIN_SESSION_SECRET)
    .update(payload)
    .digest('base64url');

  return `${payload}.${signature}`;
}

function verifyAdminToken(token) {
  try {
    const [payload, signature] = String(token || '').split('.');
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
    .map(v => v.trim())
    .find(v => v.startsWith(ADMIN_COOKIE + '='))
    ?.slice(ADMIN_COOKIE.length + 1);
}

function adminAuth(req, res, next) {
  if (!verifyAdminToken(getCookie(req))) {
    return res.status(401).json({
      error: 'Admin authentication required.'
    });
  }

  next();
}

const loginAttempts = new Map();

// ========================================
// ADMIN DASHBOARD
// ========================================

app.get('/admin', (_req, res) => {
  res.set('Cache-Control', 'no-store');

  res.send(`<!doctype html>
<html lang="en">
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>IU GEZI Admin</title>
<style>
*{box-sizing:border-box}
body{font-family:Arial,sans-serif;background:#f1f4f9;margin:0;padding:18px;color:#17233b}
.container{max-width:720px;margin:25px auto}
.box{background:white;padding:22px;border-radius:12px;margin-bottom:16px;box-shadow:0 2px 10px #0001}
input,button{width:100%;padding:13px;margin:7px 0;border-radius:7px}
input{border:1px solid #ccc}
button{background:#173b70;color:white;border:0;font-weight:bold;cursor:pointer}
.stats{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.stat{background:#eef3fa;padding:14px;border-radius:9px}
.number{font-size:26px;font-weight:bold;margin-top:7px}
#dashboard{display:none}
#message{color:#c62828}
#liveMessages{max-height:420px;overflow-y:auto;overflow-wrap:anywhere}
.live{padding:11px;background:#f1f4f9;margin:8px 0;border-radius:7px;font-size:14px}
.notice{background:#fff4d8;padding:12px;border-radius:7px;font-size:13px;line-height:1.5}
.small{font-size:12px;color:#667}
</style>
</head>
<body>
<div class="container">

<div id="login" class="box">
<h2>IU GEZI Admin</h2>
<p>Owner Login</p>
<form id="loginForm">
<input id="username" placeholder="Username" autocomplete="username" required>
<input id="password" type="password" placeholder="Password" autocomplete="current-password" required>
<button type="submit">Login</button>
</form>
<p id="message"></p>
</div>

<div id="dashboard">
<div class="box">
<h2>IU GEZI Owner Dashboard</h2>
<p>Live administration panel</p>
<button id="logout">Logout</button>
</div>

<div class="box">
<h3>Live Activity</h3>
<div class="stats">
<div class="stat">Active Users<div class="number" id="users">0</div></div>
<div class="stat">Active Conversations<div class="number" id="conversations">0</div></div>
<div class="stat">Waiting Users<div class="number" id="waiting">0</div></div>
<div class="stat">Reports Received<div class="number" id="reports">0</div></div>
<div class="stat">Block Actions<div class="number" id="blocks">0</div></div>
<div class="stat">Live Monitoring<div class="number" id="monitoring">Disabled</div></div>
</div>
</div>

<div class="box">
<h3>Live Conversations</h3>
<div id="conversationList">Waiting for activity...</div>
</div>

<div class="box">
<h3>Live Message Monitor</h3>
<div class="notice">
Authorized administrators can monitor live messages while monitoring is enabled.
Messages are not permanently stored by this monitor. The live list is cleared when this dashboard is refreshed.
</div>
<div id="liveMessages"><p>Waiting for live messages...</p></div>
</div>

<div class="box">
<h3>System Status</h3>
<p id="connection">Connecting...</p>
<p class="small">Live monitoring: <span id="monitoringStatus">Checking...</span></p>
</div>
</div>
</div>

<script src="/socket.io/socket.io.js"></script>
<script>
const $ = id => document.getElementById(id);
let socket = null;

async function checkLogin() {
  try {
    const r = await fetch('/admin/api/me');
    if (r.ok) showDashboard();
  } catch (_) {}
}

function showDashboard() {
  $('login').style.display = 'none';
  $('dashboard').style.display = 'block';

  if (socket) socket.disconnect();
  socket = io();

  socket.on('connect', () => $('connection').textContent = 'Connected');
  socket.on('disconnect', () => $('connection').textContent = 'Disconnected');
  socket.on('admin:stats', updateStats);
  socket.on('admin:message', showLiveMessage);
  socket.on('admin:ready', d => {
    $('connection').textContent = 'Connected (admin channel active)';
    if (!d.monitoringEnabled) {
      $('liveMessages').innerHTML =
        '<p>Monitoring is OFF. Set CHAT_MONITORING_ENABLED=true on your host and redeploy.</p>';
    }
  });
}

function updateStats(data) {
  $('users').textContent = data.activeUsers;
  $('conversations').textContent = data.activeConversations;
  $('waiting').textContent = data.waitingUsers;
  $('reports').textContent = data.reports;
  $('blocks').textContent = data.blocks;

  const enabled = !!data.monitoringEnabled;
  $('monitoring').textContent = enabled ? 'Enabled' : 'Disabled';
  $('monitoringStatus').textContent = enabled ? 'Enabled' : 'Disabled';

  const list = $('conversationList');
  list.innerHTML = '';

  if (!data.conversationList.length) {
    list.textContent = 'No active conversations.';
    return;
  }

  data.conversationList.forEach((item, i) => {
    const div = document.createElement('div');
    div.className = 'live';
    div.textContent = 'Conversation ' + (i + 1) +
      ': ' + item.first + ' ↔ ' + item.second;
    list.appendChild(div);
  });
}

function showLiveMessage(data) {
  const area = $('liveMessages');
  const div = document.createElement('div');
  div.className = 'live';

  const time = new Date(data.at || Date.now()).toLocaleTimeString();
  div.textContent = '[' + time + '] Conversation ' +
    data.conversation + ' (' + (data.from || '?') + '): ' + data.text;

  area.prepend(div);

  while (area.children.length > 50) {
    area.removeChild(area.lastChild);
  }
}

$('loginForm').addEventListener('submit', async e => {
  e.preventDefault();
  $('message').textContent = 'Checking login...';

  try {
    const r = await fetch('/admin/api/login', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({
        username: $('username').value,
        password: $('password').value
      })
    });

    const data = await r.json();

    if (r.ok) showDashboard();
    else $('message').textContent = data.error || 'Login failed.';
  } catch (_) {
    $('message').textContent = 'Connection error.';
  }
});

$('logout').addEventListener('click', async () => {
  if (socket) socket.disconnect();

  await fetch('/admin/api/logout', {method:'POST'});

  $('dashboard').style.display = 'none';
  $('login').style.display = 'block';
  $('password').value = '';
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

  const valid = safeEqual(username, ADMIN_USERNAME) &&
    safeEqual(password, ADMIN_PASSWORD);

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
    secure: req.secure,
    sameSite: 'strict',
    path: '/',
    maxAge: SESSION_DURATION
  });

  res.json({success:true});
});

app.get('/admin/api/me', adminAuth, (_req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({authenticated:true});
});

app.post('/admin/api/logout', (_req, res) => {
  res.clearCookie(ADMIN_COOKIE, {
    httpOnly:true,
    secure:true,
    sameSite:'strict',
    path:'/'
  });

  res.json({success:true});
});

// ========================================
// MATCHMAKING STATE
// ========================================

const waiting = [];
const partners = new Map();
const profiles = new Map();
const blocked = new Map();
const reports = [];

const botSessions = new Map();
const botTimers = new Map();
const conversationIds = new Map();

function monitor(conversation, from, text) {
  if (!CHAT_MONITORING_ENABLED) return;
  io.to('admins').emit('admin:message', {
    conversation, from, text, at: Date.now()
  });
}

function removeFromQueue(id) {
  const i = waiting.indexOf(id);
  if (i !== -1) waiting.splice(i, 1);
}

function clearBot(id) {
  const timer = botTimers.get(id);
  if (timer) clearTimeout(timer);

  botTimers.delete(id);
  botSessions.delete(id);
}

function isBlocked(a, b) {
  return (blocked.get(a) || new Set()).has(b) ||
    (blocked.get(b) || new Set()).has(a);
}

function makeConversationId(a, b) {
  const id = crypto.randomBytes(4).toString('hex');
  conversationIds.set(a, id);
  conversationIds.set(b, id);
  return id;
}

function unpair(id, notify = true) {
  const partner = partners.get(id);
  if (!partner) return null;

  partners.delete(id);
  partners.delete(partner);

  conversationIds.delete(id);
  conversationIds.delete(partner);

  if (notify && io.sockets.sockets.has(partner)) {
    io.to(partner).emit('partner-left');
  }

  broadcastAdminStats();
  return partner;
}

function pairUp(a, b) {
  partners.set(a, b);
  partners.set(b, a);

  makeConversationId(a, b);

  const data = {partner:'Anonymous IU student'};

  io.to(a).emit('matched', data);
  io.to(b).emit('matched', data);

  console.log('Matched:', a, '<->', b);
  broadcastAdminStats();
}

// ========================================
// BOT FALLBACK
// ========================================

const BOT_OPENERS = [
  'Hey, ki obostha? 😄',
  'Ki khobor? Din kemon jacche?',
  'Hello! Campus er ki update?',
  'Accha, ajke ki niye busy chile?'
];

const BOT_REPLIES = [
  'Accha, tarpor?',
  'Haha 😂',
  'Ohh tai naki!',
  'Besh 😄',
  'Hmm bujhlam.',
  'Ar ki khobor?',
  'Tai naki!',
  'Same 😂'
];

function makeBotReply(message) {
  const m = message.toLowerCase();

  if (/^(hi|hello|hey|assalamu|salam)/i.test(m)) {
    return 'Hey! Kemon acho?';
  }

  if (m.includes('ki khobor') || m.includes('kemon acho')) {
    return 'Bhalo achi, tumi bolo?';
  }

  if (m.includes('department') || m.includes('dept')) {
    return 'Ohh, department life kemon jacche?';
  }

  if (m.includes('class') || m.includes('exam')) {
    return 'Haha, varsity life e egula legei thake 😅';
  }

  if (m.includes('love') || m.includes('crush')) {
    return 'Oho 👀 interesting!';
  }

  if (m.includes('bored') || m.includes('eka')) {
    return 'Tahole golpo koro, time pass hobe 😄';
  }

  return BOT_REPLIES[
    Math.floor(Math.random() * BOT_REPLIES.length)
  ];
}

function startBot(id) {
  if (!BOT_ENABLED || !io.sockets.sockets.has(id)) return;

  removeFromQueue(id);
  unpair(id);
  clearBot(id);

  botSessions.set(id, true);

  const opener = BOT_OPENERS[
    Math.floor(Math.random() * BOT_OPENERS.length)
  ];

  console.log('Bot started for:', id);
  monitor('bot-' + id.slice(0, 6), 'bot', opener);
  io.to(id).emit('bot:matched', { opener });

  const timer = setTimeout(() => {
    if (!botSessions.has(id)) return;

    clearBot(id);
    io.to(id).emit('bot:ended');
    broadcastAdminStats();
  }, BOT_LIFETIME_MS);

  botTimers.set(id, timer);
  broadcastAdminStats();
}

function startBotWait(id) {
  if (!BOT_ENABLED) return;

  clearBot(id);

  const timer = setTimeout(() => {
    if (!waiting.includes(id)) return;
    if (!io.sockets.sockets.has(id)) return;

    removeFromQueue(id);
    startBot(id);
  }, BOT_WAIT_MS);

  botTimers.set(id, timer);
}

// ========================================
// ADMIN LIVE STATS
// ========================================

function getAdminStats() {
  const conversationList = [];

  for (const [a, b] of partners) {
    if (a < b) {
      conversationList.push({
        first:a.slice(0, 6),
        second:b.slice(0, 6)
      });
    }
  }

  for (const id of botSessions.keys()) {
    conversationList.push({
      first:id.slice(0, 6),
      second:'auto-reply'
    });
  }

  let blockCount = 0;
  for (const set of blocked.values()) blockCount += set.size;

  let activeUsers = 0;
  for (const [id] of profiles) {
    if (io.sockets.sockets.has(id)) activeUsers++;
  }

  return {
    activeUsers,
    activeConversations: partners.size / 2 + botSessions.size,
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

// ========================================
// SOCKET AUTHENTICATION
// ========================================

io.use((socket, next) => {
  const cookie = socket.handshake.headers.cookie || '';

  const token = cookie
    .split(';')
    .map(v => v.trim())
    .find(v => v.startsWith(ADMIN_COOKIE + '='))
    ?.slice(ADMIN_COOKIE.length + 1);

  socket.data.isAdmin =
    !!token && verifyAdminToken(token);

  next();
});

// ========================================
// FIND PARTNER
// ========================================

function findPartner(id) {
  if (!io.sockets.sockets.has(id)) return;

  clearBot(id);
  removeFromQueue(id);
  unpair(id);

  const idx = waiting.findIndex(other =>
    other !== id &&
    io.sockets.sockets.has(other) &&
    profiles.has(other) &&
    !partners.has(other) &&
    !botSessions.has(other) &&
    !isBlocked(id, other)
  );

  if (idx !== -1) {
    const other = waiting.splice(idx, 1)[0];

    const otherTimer = botTimers.get(other);
    if (otherTimer) clearTimeout(otherTimer);
    botTimers.delete(other);

    pairUp(id, other);
  } else {
    waiting.push(id);
    io.to(id).emit('searching');

    startBotWait(id);
    broadcastAdminStats();
  }
}

// ========================================
// SOCKET EVENTS
// ========================================

io.on('connection', socket => {
  console.log('Connected:', socket.id);

  if (socket.data.isAdmin) {
    socket.join('admins');
    socket.emit('admin:ready', { monitoringEnabled: CHAT_MONITORING_ENABLED });
    socket.emit('admin:stats', getAdminStats());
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

    profiles.set(socket.id, {session, department});
    findPartner(socket.id);
  });

  socket.on('next', () => {
    if (socket.data.isAdmin) return;
    if (!profiles.has(socket.id)) return;

    findPartner(socket.id);
  });

  socket.on('message', raw => {
    if (socket.data.isAdmin) return;

    const message = String(raw || '').trim().slice(0, 500);
    if (!message) return;

    if (LINK_RE.test(message)) {
      return socket.emit(
        'error-message',
        'Links are not allowed in chat.'
      );
    }

    // Bot conversation
    if (botSessions.has(socket.id)) {
      const botConv = 'bot-' + socket.id.slice(0, 6);
      monitor(botConv, 'student', message);

      const delay = 2000 + Math.floor(Math.random() * 1000);

      setTimeout(() => {
        if (!botSessions.has(socket.id)) return;
        if (!io.sockets.sockets.has(socket.id)) return;

        const reply = makeBotReply(message);
        monitor(botConv, 'bot', reply);

        io.to(socket.id).emit('bot:message', {
          text:reply,
          at:Date.now()
        });
      }, delay);

      return;
    }

    // Real student conversation
    const partner = partners.get(socket.id);
    if (!partner) return;

    if (!io.sockets.sockets.has(partner)) {
      unpair(socket.id);
      return;
    }

    monitor(
      conversationIds.get(socket.id) || 'unknown',
      socket.id.slice(0, 6),
      message
    );

    io.to(partner).emit('message', {
      text:message,
      at:Date.now()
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
      reporter:socket.id,
      reported:partner || null,
      reason:String(reason || 'Other').slice(0, 100),
      at:Date.now()
    });

    if (partner) unpair(socket.id);
    if (botSessions.has(socket.id)) clearBot(socket.id);

    socket.emit('report-received');
    broadcastAdminStats();
  });

  socket.on('leave', () => {
    if (socket.data.isAdmin) return;

    removeFromQueue(socket.id);
    clearBot(socket.id);
    unpair(socket.id);
    broadcastAdminStats();
  });

  socket.on('disconnect', () => {
    if (!socket.data.isAdmin) {
      removeFromQueue(socket.id);
      clearBot(socket.id);
      unpair(socket.id);

      profiles.delete(socket.id);
      blocked.delete(socket.id);
    }

    broadcastAdminStats();
    console.log('Disconnected:', socket.id);
  });
});

// ========================================
// START
// ========================================

setInterval(broadcastAdminStats, 5000);

server.listen(PORT, () => {
  console.log('IU GEZI running on port ' + PORT);
});
