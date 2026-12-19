
function findPartner(id) {
  removeFromQueue(id);
  unpair(id);

  const idx = waiting.findIndex(
    other => other !== id &&
    io.sockets.sockets.has(other) &&
    !isBlocked(id, other)
  );

  if (idx >= 0) {
    const other = waiting.splice(idx, 1)[0];
    pairUp(id, other);
  } else {
    waiting.push(id);
    io.to(id).emit('searching');
  }
}
