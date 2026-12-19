
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const path = require('path');

const app = express();
const server = http.createServer(app);

const io = new Server(server, {
  cors: { origin: false },
  maxHttpBufferSize: 1e5
});

const PORT = process.env.PORT || 3000;

app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/index.html', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/IMG_1479.webp', (_req, res) => {
  res.sendFile(path.join(__dirname, 'IMG_1479.webp'));
});

app.get('/health', (_req, res) =>
  res.json({ ok: true, service: 'IU GEZI' })
);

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
