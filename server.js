

function findPartner(id) {
  // Make sure the user is connected
  if (!io.sockets.sockets.has(id)) return;

  // Remove previous waiting status and pairing
  removeFromQueue(id);
  unpair(id);

  // Find an available partner
  const idx = waiting.findIndex(other =>
    other !== id &&
    io.sockets.sockets.has(other) &&
    profiles.has(other) &&
    !partners.has(other) &&
    !isBlocked(id, other)
  );

  if (idx !== -1) {
    // Remove partner from waiting queue
    const other = waiting.splice(idx, 1)[0];

    // Connect both users
    pairUp(id, other);

  } else {
    // No partner available
    waiting.push(id);

    // Show searching screen
    io.to(id).emit('searching');
  }
}
